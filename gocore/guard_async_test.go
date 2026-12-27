package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// slowResolver answers each question after `delay`, "metrics." ones with a CNAME a list holds and
// "never." ones not at all.
func slowResolver(t *testing.T, delay time.Duration) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &mDNS.Server{PacketConn: conn, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, query *mDNS.Msg) {
		name := query.Question[0].Name
		if strings.HasPrefix(name, "never.") {
			return
		}
		time.Sleep(delay)
		reply := new(mDNS.Msg)
		reply.SetReply(query)
		owner := name
		if strings.HasPrefix(name, "metrics.") {
			owner = "t.tracker.test."
			reply.Answer = append(reply.Answer, &mDNS.CNAME{
				Hdr: mDNS.RR_Header{Name: name, Rrtype: mDNS.TypeCNAME, Class: mDNS.ClassINET, Ttl: 60}, Target: owner})
		}
		reply.Answer = append(reply.Answer, &mDNS.A{
			Hdr: mDNS.RR_Header{Name: owner, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")})
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// The one goroutine that reads the TUN's packets asks the DNS itself (hijack-dns), through
// ExchangeAsync: a guard that waited for the answer inside it stopped every connection of the
// machine for the time of a lookup - of the whole timeout with a server that says nothing.
func TestGuardDoesNotHoldTheAsker(t *testing.T) {
	blocked = newBlockedWatch()
	const delay = 500 * time.Millisecond
	port := slowResolver(t, delay)
	ctx := coreContext(context.Background())
	var options option.Options
	if err := singjson.UnmarshalContext(ctx, prepareBlocker([]byte(fmt.Sprintf(blockerConfig, port))), &options); err != nil {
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
	router := service.FromContext[adapter.DNSRouter](ctx)

	type answer struct {
		name     string
		response *mDNS.Msg
		err      error
	}
	answers := make(chan answer, 16)
	ask := func(ctx context.Context, name string) {
		message := new(mDNS.Msg)
		message.SetQuestion(mDNS.Fqdn(name), mDNS.TypeA)
		router.ExchangeAsync(ctx, message, adapter.DNSQueryOptions{}, func(response *mDNS.Msg, err error) {
			answers <- answer{name, response, err}
		})
	}
	names := []string{"one.example", "two.example", "three.example", "metrics.shop.example"}
	began := time.Now()
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ask(short, "never.example") // a server that says nothing
	for _, name := range names {
		ask(ctx, name)
	}
	if held := time.Since(began); held > delay/2 {
		t.Fatalf("the asker was held for %v", held)
	}
	got := map[string]int{}
	for range len(names) + 1 {
		select {
		case a := <-answers:
			if a.name == "never.example" {
				if a.err == nil {
					t.Fatalf("a silent server answered: %v", a.response)
				}
				continue
			}
			if a.err != nil {
				t.Fatalf("%s: %v", a.name, a.err)
			}
			if a.response.Rcode != mDNS.RcodeSuccess {
				t.Fatalf("%s: %v", a.name, a.response)
			}
			got[a.name] = len(a.response.Answer)
		case <-time.After(10 * time.Second):
			t.Fatalf("answers so far: %v", got)
		}
	}
	// Side by side, not one after another; the cloaked one is still refused.
	if took := time.Since(began); took > 2*time.Second+2*delay {
		t.Fatalf("four lookups took %v", took)
	}
	for _, name := range names[:3] {
		if got[name] != 1 {
			t.Fatalf("%s: %d answers", name, got[name])
		}
	}
	if got["metrics.shop.example"] != 0 {
		t.Fatalf("a cloaked name: %d answers", got["metrics.shop.example"])
	}
	if _, cloaked := blocked.blockedApps(10); cloaked != 1 {
		t.Fatalf("cloaked: %d", cloaked)
	}
	if len(answers) != 0 {
		t.Fatal("an answer was given twice")
	}
}

// The names let through as the user wrote them: a dot before or after means
// nothing, and an empty line lets nothing through - least of all everything.
func TestGuardSkipNames(t *testing.T) {
	made, err := newGuard(context.Background(), log.NewNOPFactory().Logger(), "guard",
		guardOptions{Inner: "dns", Skip: []string{".Shop.example", "bank.example.", "", "."}})
	if err != nil {
		t.Fatal(err)
	}
	guard := made.(*guardTransport)
	for name, through := range map[string]bool{
		"shop.example": true, "www.shop.example": true, "bank.example": true, "notshop.example": false, "ads.example": false,
	} {
		if guard.letThrough(name) != through {
			t.Errorf("%s: let through %v (%q)", name, !through, guard.skip)
		}
	}
}
