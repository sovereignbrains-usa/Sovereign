package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// loopbackResolver answers every question with 127.0.0.1.
func loopbackResolver(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &mDNS.Server{PacketConn: conn, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, query *mDNS.Msg) {
		reply := new(mDNS.Msg)
		reply.SetReply(query)
		reply.Answer = []mDNS.RR{&mDNS.A{
			Hdr: mDNS.RR_Header{Name: query.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60},
			A:   net.ParseIP("127.0.0.1")}}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// The tray's DNS layout (routing.cpp: OwnFrame's reverse_mapping, AnswerTyposAtOnce's three
// rules) in a real sing-box: what names nothing on the wire goes by the rule of the name its
// address was asked for, and a TLS hello's own name stays above it - one address serves many
// sites.
func TestNameOfTheAddressAsked(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer site.Close()
	plain, err := net.Listen("tcp", "127.0.0.1:0") // SSH's way: nothing in it says the name
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	go func() {
		for {
			conn, err := plain.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn); conn.Close() }()
		}
	}()
	taken := make(chan string, 8)
	way := func(name string) int {
		_, port, _ := net.SplitHostPort(socksServer(t, func(conn net.Conn, target string) {
			taken <- name
			remote, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				return
			}
			defer remote.Close()
			go func() { _, _ = io.Copy(remote, conn) }()
			_, _ = io.Copy(conn, remote)
		}))
		n, _ := strconv.Atoi(port)
		return n
	}
	inbound := freePort(t)
	config := fmt.Sprintf(`{
	  "log": {"disabled": true},
	  "dns": {
	    "servers": [{"type": "udp", "tag": "up", "server": "127.0.0.1", "server_port": %d}],
	    "final": "up", "reverse_mapping": true,
	    "rules": [
	      {"action": "evaluate", "server": "up"},
	      {"match_response": true, "response_rcode": "NXDOMAIN", "action": "predefined", "rcode": "NOERROR"},
	      {"action": "respond"}
	    ]
	  },
	  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
	  "outbounds": [
	    {"type": "socks", "tag": "ruled", "server": "127.0.0.1", "server_port": %d},
	    {"type": "socks", "tag": "rest", "server": "127.0.0.1", "server_port": %d}
	  ],
	  "route": {"rules": [{"action": "sniff"}, {"domain_suffix": ["ruled.test"], "outbound": "ruled"}],
	            "final": "rest", "default_domain_resolver": "up"}
	}`, loopbackResolver(t), inbound, way("ruled"), way("rest"))
	ctx := coreContext(context.Background())
	var options option.Options
	if err := singjson.UnmarshalContext(ctx, []byte(config), &options); err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	defer instance.Close()

	through := "127.0.0.1:" + strconv.Itoa(inbound)
	says := func() string { // a line and its echo, then the way it went
		conn := socksConnect(t, through, plain.Addr().String())
		defer conn.Close()
		if _, err := io.WriteString(conn, "hello\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, 6)); err != nil {
			t.Fatal(err)
		}
		return <-taken
	}
	greets := func(name string) string {
		conn := socksConnect(t, through, site.Listener.Addr().String())
		client := tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: true}) //nolint:gosec // a local test server
		defer client.Close()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		return <-taken
	}
	ask := func(name string) {
		message := new(mDNS.Msg)
		message.SetQuestion(mDNS.Fqdn(name), mDNS.TypeA)
		answered := make(chan error, 1)
		// The TUN's own way to ask (hijack-dns).
		service.FromContext[adapter.DNSRouter](ctx).ExchangeAsync(ctx, message, adapter.DNSQueryOptions{},
			func(_ *mDNS.Msg, err error) { answered <- err })
		if err := <-answered; err != nil {
			t.Fatal(err)
		}
	}
	if got := says(); got != "rest" {
		t.Fatalf("nothing asked yet: went by %q", got)
	}
	ask("git.ruled.test")
	if got := says(); got != "ruled" {
		t.Fatalf("the address was asked for by a ruled name: went by %q", got)
	}
	if got := greets("other.test"); got != "rest" {
		t.Fatalf("the hello names another site: went by %q", got)
	}
	ask("other.test")
	if got := greets("git.ruled.test"); got != "ruled" {
		t.Fatalf("the hello names the ruled site: went by %q", got)
	}
	if got := says(); got != "rest" {
		t.Fatalf("the last name asked is another's: went by %q", got)
	}
}
