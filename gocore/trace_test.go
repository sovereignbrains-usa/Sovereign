package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func traceCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"cut.example"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// traceListener: a TCP server on the loopback, each connection given to `serve`.
func traceListener(t *testing.T, serve func(conn net.Conn)) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// traceAll walks along "way" of a box of `outbounds` and gives its steps by id.
func traceAll(t *testing.T, outbounds, via string) (traceState, map[string]traceStep) {
	t.Helper()
	ctx := coreContext(context.Background())
	var options option.Options
	config := `{"log": {"disabled": true}, "outbounds": [` + outbounds + `]}`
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
	resetTrace(options.Outbounds)
	defer resetTrace(nil)
	way, _ := instance.Outbound().Outbound("way")
	var through adapter.Outbound
	if via != "" {
		through, _ = instance.Outbound().Outbound(via)
	}
	if state := traceAnswer(ctx, traceRequest{Tag: "way"}, way, through); state.Pending || state.Error != "" {
		t.Fatalf("a poll before the click: %+v", state)
	}
	state := traceAnswer(ctx, traceRequest{Tag: "way", Start: true}, way, through)
	if !state.Pending {
		t.Fatalf("not started: %+v", state)
	}
	if other := traceAnswer(ctx, traceRequest{Tag: "other", Start: true}, way, nil); other.Error != "another run is going" {
		t.Fatalf("a second run: %+v", other)
	}
	for deadline := time.Now().Add(traceBudget + 5*time.Second); state.Pending; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never ends: %+v", state)
		}
		state = traceAnswer(ctx, traceRequest{Tag: "way"}, way, through)
	}
	steps := map[string]traceStep{}
	for _, step := range state.Steps {
		if _, twice := steps[step.ID]; twice {
			t.Errorf("%s said twice", step.ID)
		}
		steps[step.ID] = step
	}
	t.Logf("%+v", state)
	if out, _ := json.Marshal(state); len(out) > 3500 {
		t.Errorf("%d bytes: over the pipe's one read", len(out))
	}
	return state, steps
}

// The world outside, on the loopback.
func traceWorld(t *testing.T) {
	t.Helper()
	open := fmt.Sprintf("127.0.0.1:%d", traceListener(t, func(net.Conn) {}))
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, traceData))
	}))
	home, abroad, servers, url := traceHome, traceAbroad, traceQUIC, traceURL
	traceHome, traceAbroad, traceURL = []string{open}, []string{open}, page.URL
	traceQUIC = []traceQUICServer{{traceQUICListener(t, nil), "known.example"}}
	t.Cleanup(func() {
		page.Close()
		traceHome, traceAbroad, traceQUIC, traceURL = home, abroad, servers, url
	})
}

func traceQUICListener(t *testing.T, refuse error) string {
	t.Helper()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{NextProtos: []string{"h3"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			certificate := traceCertificate(t)
			return &certificate, refuse
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().String()
}

const traceVLESS = `{"type": "vless", "tag": "%s", "server": "127.0.0.1", "server_port": %d,
  "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "tls": {"enabled": true, "server_name": "cut.example",
  "insecure": true, "utls": {"enabled": true, "fingerprint": "chrome"}}}`

func wantStep(t *testing.T, steps map[string]traceStep, id string, ok bool, kind string) {
	t.Helper()
	step, said := steps[id]
	if !said || step.OK != ok || step.Kind != kind {
		t.Errorf("%s: said %v, %+v; want ok %v, kind %q", id, said, step, ok, kind)
	}
}

func TestTraceRefused(t *testing.T) {
	traceWorld(t)
	other := traceListener(t, func(net.Conn) {})
	state, steps := traceAll(t, fmt.Sprintf(traceVLESS, "way", closedPort(t))+","+fmt.Sprintf(traceVLESS, "other", other), "")
	if state.Network != "tcp" || !state.TLS || state.Hidden {
		t.Errorf("%+v", state)
	}
	wantStep(t, steps, "line", true, "")
	wantStep(t, steps, "abroad", true, "")
	wantStep(t, steps, "tcp", false, "refused")
	wantStep(t, steps, "port", true, "")
	if steps["port"].Port != uint16(other) {
		t.Errorf("port: %+v", steps["port"])
	}
	wantStep(t, steps, "way", false, "refused")
	if _, said := steps["tls"]; said {
		t.Error("a hello with no connection")
	}
}

// A line that cuts by the name: silent on ours, answering any other - and the
// server itself, asked by way of another one, answers.
func TestTraceCutByName(t *testing.T) {
	traceWorld(t)
	certificate := traceCertificate(t)
	port := traceListener(t, func(conn net.Conn) {
		hello := make([]byte, 4096)
		n, err := conn.Read(hello)
		if err != nil {
			return
		}
		if strings.Contains(string(hello[:n]), "cut.example") {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		_ = tls.Server(&replayed{Conn: conn, first: hello[:n]}, &tls.Config{Certificates: []tls.Certificate{certificate}}).Handshake()
	})
	_, steps := traceAll(t, fmt.Sprintf(traceVLESS, "way", port), "")
	wantStep(t, steps, "tcp", true, "")
	wantStep(t, steps, "tls", false, "silent")
	if steps["tls"].Tries != 2 {
		t.Errorf("tls: %+v", steps["tls"])
	}
	wantStep(t, steps, "sni", true, "")
	wantStep(t, steps, "way", false, "silent")
}

type replayed struct {
	net.Conn
	first []byte
}

func (r *replayed) Read(p []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	return r.Conn.Read(p)
}

// Hung up on after the hello, under any name; asked through a way that
// works, the same port answers.
func TestTraceClosedAndThrough(t *testing.T) {
	traceWorld(t)
	certificate := traceCertificate(t)
	alive := traceListener(t, func(conn net.Conn) {
		_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}}).Handshake()
	})
	port := traceListener(t, func(conn net.Conn) { _, _ = conn.Read(make([]byte, 4096)) })
	// The working way: a SOCKS server that leads every connection to the port that answers.
	socks := traceListener(t, func(conn net.Conn) {
		buffer := make([]byte, 512)
		_, _ = conn.Read(buffer)
		_, _ = conn.Write([]byte{5, 0})
		_, _ = conn.Read(buffer)
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		to, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", alive))
		if err != nil {
			return
		}
		defer to.Close()
		go func() { _, _ = io.Copy(to, conn) }()
		_, _ = io.Copy(conn, to)
	})
	_, steps := traceAll(t, fmt.Sprintf(traceVLESS, "way", port)+
		fmt.Sprintf(`,{"type": "socks", "tag": "works", "server": "127.0.0.1", "server_port": %d}`, socks), "works")
	if kind := steps["tls"].Kind; steps["tls"].OK || (kind != "closed" && kind != "reset") {
		t.Errorf("tls: %+v", steps["tls"])
	}
	if steps["sni"].OK {
		t.Errorf("sni: %+v", steps["sni"])
	}
	wantStep(t, steps, "through", true, "")
}

// The server hears the hello and its certificate isn't the one asked for: an answer, no cut.
func TestTraceAnswered(t *testing.T) {
	traceWorld(t)
	certificate := traceCertificate(t)
	port := traceListener(t, func(conn net.Conn) {
		_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}}).Handshake()
	})
	_, steps := traceAll(t, strings.Replace(fmt.Sprintf(traceVLESS, "way", port), `"insecure": true,`, "", 1), "")
	wantStep(t, steps, "tls", false, "answered")
	if _, said := steps["sni"]; said {
		t.Error("another name tried though the server answered")
	}
}

func TestTraceWorks(t *testing.T) {
	traceWorld(t)
	state, steps := traceAll(t, traceSocks(t, func(to io.Writer, from io.Reader) { _, _ = io.Copy(to, from) }), "")
	if state.TLS {
		t.Errorf("%+v", state)
	}
	wantStep(t, steps, "way", true, "")
	if steps["way"].Bytes != traceData {
		t.Errorf("way: %+v", steps["way"])
	}
}

const traceTUIC = `{"type": "tuic", "tag": "way", "server": "127.0.0.1", "server_port": %s,
  "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "password": "x",
  "tls": {"enabled": true, "server_name": "cut.example", "insecure": true, "alpn": ["h3"]}}`

func portOf(address string) string { return address[strings.LastIndex(address, ":")+1:] }

func TestTraceQUIC(t *testing.T) {
	traceWorld(t)
	state, steps := traceAll(t, fmt.Sprintf(traceTUIC, portOf(traceQUICListener(t, nil))), "")
	if state.Network != "udp" || !state.TLS {
		t.Errorf("%+v", state)
	}
	wantStep(t, steps, "version", true, "")
	wantStep(t, steps, "quic", true, "")
	if _, said := steps["quicany"]; said {
		t.Error("another server asked though ours answered")
	}
}

func TestTraceQUICRefusedByServer(t *testing.T) {
	traceWorld(t)
	_, steps := traceAll(t, fmt.Sprintf(traceTUIC, portOf(traceQUICListener(t, errors.New("no certificate")))), "")
	wantStep(t, steps, "quic", false, "answered")
}

func TestTraceQUICSilent(t *testing.T) {
	traceWorld(t)
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	_, steps := traceAll(t, fmt.Sprintf(traceTUIC, portOf(silent.LocalAddr().String())), "")
	wantStep(t, steps, "version", false, "silent")
	wantStep(t, steps, "quic", false, "silent")
	wantStep(t, steps, "quicany", true, "")
}

// Whose server a way's packets go to, and what they are.
func TestTraceTargets(t *testing.T) {
	config := `{"outbounds": [
	  {"type": "shadowsocks", "tag": "ss", "server": "198.51.100.9", "server_port": 1, "method": "aes-128-gcm", "password": "x", "detour": "stls"},
	  {"type": "shadowtls", "tag": "stls", "server": "198.51.100.1", "server_port": 8443, "version": 3, "password": "x", "tls": {"enabled": true, "server_name": "a.example"}},
	  {"type": "hysteria2", "tag": "hy2", "server": "198.51.100.1", "server_ports": ["20000:20100"], "password": "x", "obfs": {"type": "salamander", "password": "y"}, "tls": {"enabled": true}},
	  {"type": "naive", "tag": "naive", "server": "198.51.100.1", "server_port": 443, "tls": {"enabled": true}},
	  {"type": "vless", "tag": "elsewhere", "server": "198.51.100.2", "server_port": 2053, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"},
	  {"type": "selector", "tag": "pick", "outbounds": ["ss", "hy2"]},
	  {"type": "direct", "tag": "direct"}
	]}`
	var options option.Options
	if err := singjson.UnmarshalContext(coreContext(context.Background()), []byte(config), &options); err != nil {
		t.Fatal(err)
	}
	of := func(tag string) *traceTarget {
		target, err := traceTargetOf(options.Outbounds, tag)
		if err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
		return target
	}
	if ss := of("ss"); ss.address.String() != "198.51.100.1:8443" || ss.tls == nil || fmt.Sprint(ss.ports) != "[443]" {
		t.Errorf("ss: %+v", ss)
	}
	if hy2 := of("hy2"); hy2.address.Port != 20000 || hy2.network != "udp" || !hy2.hidden || !hy2.parrot ||
		fmt.Sprint(hy2.ports) != "[8443 443]" {
		t.Errorf("hy2: %+v", hy2)
	}
	if naive := of("naive"); naive.network != "tcp" || naive.tls.UTLS == nil {
		t.Errorf("naive: %+v", naive)
	}
	if naive := options.Outbounds[3].Options.(*option.NaiveOutboundOptions); naive.TLS.UTLS != nil {
		t.Error("the box's own options changed")
	}
	for _, tag := range []string{"pick", "direct", "nobody"} {
		if _, err := traceTargetOf(options.Outbounds, tag); err == nil {
			t.Errorf("%s: a server", tag)
		}
	}
}

func TestTraceKinds(t *testing.T) {
	for _, c := range []struct {
		err  error
		got  int64
		want string
	}{
		{context.DeadlineExceeded, 0, "silent"},
		{fmt.Errorf("read: %w", os.ErrDeadlineExceeded), 0, "silent"},
		{os.ErrDeadlineExceeded, 5, "stalled"},
		{io.EOF, 0, "closed"},
		{io.EOF, 7, "answered"},
		{fmt.Errorf("read: %w", wsaConnReset), 7, "cut"},
		{fmt.Errorf("dial: %w", wsaConnRefused), 0, "refused"},
		{wsaConnReset, 0, "reset"},
		{wsaHostUnreach, 0, "unreachable"},
		{&quic.IdleTimeoutError{}, 0, "silent"},
		{errors.New("tls: something"), 0, "error"},
	} {
		if got := traceKind(c.err, c.got); got != c.want {
			t.Errorf("%v, %d bytes: %q, want %q", c.err, c.got, got, c.want)
		}
	}
}

// traceSocks: a way that works - a SOCKS server that leads a connection where
// it is asked to, `carry` copying what comes back.
func traceSocks(t *testing.T, carry func(to io.Writer, from io.Reader)) string {
	t.Helper()
	port := traceListener(t, func(conn net.Conn) {
		buffer := make([]byte, 512)
		_, _ = conn.Read(buffer)
		_, _ = conn.Write([]byte{5, 0})
		n, _ := conn.Read(buffer)
		if n < 10 || buffer[3] != 1 {
			return
		}
		to, err := net.Dial("tcp", net.JoinHostPort(net.IP(buffer[4:8]).String(), fmt.Sprint(int(buffer[8])<<8|int(buffer[9]))))
		if err != nil {
			return
		}
		defer to.Close()
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = io.Copy(to, conn) }()
		carry(conn, to)
	})
	return fmt.Sprintf(`{"type": "socks", "tag": "way", "server": "127.0.0.1", "server_port": %d}`, port)
}

// The data stops for good after its beginning, or goes on coming, slowly: two things to say.
func TestTraceStopsOrSlow(t *testing.T) {
	traceWorld(t)
	whole := traceWayTime
	traceWayTime = 3 * time.Second
	t.Cleanup(func() { traceWayTime = whole })
	_, steps := traceAll(t, traceSocks(t, func(to io.Writer, from io.Reader) {
		_, _ = io.CopyN(to, from, 16<<10)
		time.Sleep(4 * time.Second)
	}), "")
	wantStep(t, steps, "way", false, "stalled")
	if got := steps["way"].Bytes; got <= 0 || got >= traceData {
		t.Errorf("way: %+v", steps["way"])
	}
	_, steps = traceAll(t, traceSocks(t, func(to io.Writer, from io.Reader) {
		for range 40 {
			if _, err := io.CopyN(to, from, 1<<10); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}), "")
	wantStep(t, steps, "way", false, "slow")
}

// Refused once, then let in: the second try is said.
func TestTraceWorksAgain(t *testing.T) {
	traceWorld(t)
	page := strings.TrimPrefix(traceURL, "http://")
	var asked atomic.Int32
	port := traceListener(t, func(conn net.Conn) {
		buffer := make([]byte, 512)
		if n, _ := conn.Read(buffer); n == 0 || asked.Add(1) == 1 {
			return
		}
		_, _ = conn.Write([]byte{5, 0})
		_, _ = conn.Read(buffer)
		to, err := net.Dial("tcp", page)
		if err != nil {
			return
		}
		defer to.Close()
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = io.Copy(to, conn) }()
		_, _ = io.Copy(conn, to)
	})
	_, steps := traceAll(t, fmt.Sprintf(`{"type": "socks", "tag": "way", "server": "127.0.0.1", "server_port": %d}`, port), "")
	wantStep(t, steps, "way", true, "")
	if steps["way"].Tries != 2 {
		t.Errorf("way: %+v", steps["way"])
	}
}

// The answer to the hello begins and breaks off: another name isn't tried -
// its beginning would come as well and read as a cut by the name.
func TestTraceMidway(t *testing.T) {
	traceWorld(t)
	port := traceListener(t, func(conn net.Conn) {
		_, _ = conn.Read(make([]byte, 4096))
		_, _ = conn.Write([]byte{22, 3, 3, 0, 122, 2, 0, 0, 118, 3, 3}) // a ServerHello's first bytes
		_, _ = io.Copy(io.Discard, conn)
	})
	_, steps := traceAll(t, fmt.Sprintf(traceVLESS, "way", port), "")
	wantStep(t, steps, "tls", false, "stalled")
	if _, said := steps["sni"]; said {
		t.Error("another name tried")
	}
	if _, said := steps["ipv6"]; said {
		t.Error("IPv6 asked about a server on IPv4")
	}
}

// A server on IPv6: whether the line has any.
func TestTraceIPv6(t *testing.T) {
	traceWorld(t)
	silent := traceIPv6
	traceIPv6 = []string{fmt.Sprintf("127.0.0.1:%d", closedPort(t))}
	t.Cleanup(func() { traceIPv6 = silent })
	server := strings.Replace(fmt.Sprintf(traceVLESS, "way", closedPort(t)), `"127.0.0.1"`, `"::1"`, 1)
	_, steps := traceAll(t, server, "")
	wantStep(t, steps, "ipv6", false, "refused")
	if steps["tcp"].OK {
		t.Errorf("tcp: %+v", steps["tcp"])
	}
}
