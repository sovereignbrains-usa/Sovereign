package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

// The exit lookups' answers, as the services give them (trimmed), and what
// a broken or hostile one leaves.
func TestExitIPParsers(t *testing.T) {
	cases := []struct {
		name  string
		parse func([]byte) exitIPState
		body  string
		want  exitIPState
	}{
		{"ip.sb", parseIPSB,
			`{"organization":"Brainoza OU","isp":"Brainoza OU","asn_organization":"Brainoza OU","asn":214790,"ip":"5.181.201.59","country":"Estonia","country_code":"EE"}`,
			exitIPState{IP: "5.181.201.59", Country: "EE", ISP: "Brainoza OU"}},
		{"ip.sb without the AS's organization", parseIPSB,
			`{"isp":"Hetzner Online GmbH","ip":"2a01:04f8:0000:0000:0000:0000:0000:0001","country_code":"de"}`,
			exitIPState{IP: "2a01:4f8::1", Country: "DE", ISP: "Hetzner Online GmbH"}},
		{"ipinfo", parseIPInfo,
			`{"ip":"5.181.201.59","city":"Tallinn","country":"EE","org":"AS214790 Brainoza OU"}`,
			exitIPState{IP: "5.181.201.59", Country: "EE", ISP: "Brainoza OU", City: "Tallinn"}},
		{"ipinfo with a reverse name", parseIPInfo,
			`{"ip":"198.51.100.210","hostname":"210.100.51.198.HostBrr.com.","city":"Frankfurt am Main","region":"Hesse",` +
				`"country":"DE","org":"AS214902 Philip Fjaera trading as PFWeb Solutions"}`,
			exitIPState{IP: "198.51.100.210", Country: "DE", ISP: "Philip Fjaera trading as PFWeb Solutions",
				City: "Frankfurt am Main", Host: "210.100.51.198.hostbrr.com"}},
		{"ipinfo with a hostname that isn't one", parseIPInfo,
			`{"ip":"1.2.3.4","hostname":"evil host\r\n.com","country":"NL"}`,
			exitIPState{IP: "1.2.3.4", Country: "NL"}},
		{"ip.sb with a city", parseIPSB,
			`{"ip":"5.175.171.17","country_code":"DE","isp":"Supercell Network","city":"Bad Soden"}`,
			exitIPState{IP: "5.175.171.17", Country: "DE", ISP: "Supercell Network", City: "Bad Soden"}},
		{"cloudflare", parseTrace, "fl=1\nip=185.12.34.56\nloc=NL\nwarp=off\n",
			exitIPState{IP: "185.12.34.56", Country: "NL"}},
		{"cloudflare over Tor", parseTrace, "ip=185.12.34.56\nloc=T1\n", exitIPState{IP: "185.12.34.56"}},
		{"not json", parseIPSB, "<html>blocked</html>", exitIPState{}},
		{"wrong fields", parseIPInfo, `{"ip":"not an address","country":"Estonia","org":5}`, exitIPState{}},
		{"control characters and a long name", parseIPSB,
			`{"ip":"1.2.3.4","country_code":"NL","asn_organization":"Evil\r\nSet-Cookie: x\u0000 ` +
				`AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
			exitIPState{IP: "1.2.3.4", Country: "NL",
				ISP: "Evil Set-Cookie: x " + strings.Repeat("A", exitISPMaxRune-19)}},
	}
	for _, c := range cases {
		if got := c.parse([]byte(c.body)); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	if got := exitISP("Аэза Интернэшнл"); got != "Аэза Интернэшнл" {
		t.Errorf("non-Latin ISP: got %q", got)
	}
}

func TestExitHost(t *testing.T) {
	for value, want := range map[string]string{
		"static.1.2.3.4.clients.your-server.de": "static.1.2.3.4.clients.your-server.de",
		" VPS-1.Example.COM. ":                   "vps-1.example.com",
		"localhost":                              "",
		"1.2.3.4":                                "",
		"2a01:4f8::1":                            "",
		"-bad.example.com":                       "",
		"a..b":                                   "",
		"under_score.example.com":                "",
		"пример.рф":                              "",
		strings.Repeat("a", 64) + ".com":         "",
	} {
		if got := exitHost(value); got != want {
			t.Errorf("exitHost(%q) = %q, want %q", value, got, want)
		}
	}
}

// Every server of a real config looked up as the tray does, a few at a time
// (SOVEREIGN_PROBE_CONFIG: a config without inbounds, as for TestProbeLive).
func TestExitIPLive(t *testing.T) {
	path := os.Getenv("SOVEREIGN_PROBE_CONFIG")
	if path == "" {
		t.Skip("SOVEREIGN_PROBE_CONFIG not set")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := include.Context(context.Background())
	var options option.Options
	if err := singjson.UnmarshalContext(ctx, content, &options); err != nil {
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
	var wait sync.WaitGroup
	for _, outbound := range instance.Outbound().Outbounds() {
		switch outbound.Type() {
		case "direct", "block", "dns", "selector", "urltest":
			continue
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			exitSlots <- struct{}{}
			started := time.Now()
			state := lookupExitIP(ctx, outbound)
			<-exitSlots
			t.Logf("%-32s %-15s %-2s %-28q (%.1fs) %s", outbound.Tag(), state.IP, state.Country, state.ISP,
				time.Since(started).Seconds(), state.Error)
		}()
	}
	wait.Wait()
}

// What a QUIC-based outbound's stream returns at its end: the last data with
// io.EOF wrapped (sing-quic's qtls.WrapError). eofConn hands io.EOF itself,
// as crypto/tls needs, and leaves other errors alone.
type wrappedEOFConn struct {
	net.Conn
	err error
}

func (c wrappedEOFConn) Read(p []byte) (int, error) { return copy(p, "tail"), c.err }

func TestEOFConnUnwrapsEOF(t *testing.T) {
	buf := make([]byte, 8)
	n, err := eofConn{wrappedEOFConn{err: fmt.Errorf("stream: %w", io.EOF)}}.Read(buf)
	if n != 4 || err != io.EOF {
		t.Errorf("wrapped EOF: got %d, %v; want 4, io.EOF itself", n, err)
	}
	other := errors.New("reset")
	if _, err := (eofConn{wrappedEOFConn{err: other}}).Read(buf); err != other {
		t.Errorf("another error: got %v", err)
	}
}

// quietWay: a server that says nothing - to the dial itself, or to all that
// comes after it.
type quietWay struct {
	fallbackWay
	dials bool           // the dial succeeds, and then nothing is answered
	conns chan *deafConn // what it opened
	ended chan struct{}  // a dial given up
}

func (w quietWay) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	if !w.dials {
		<-ctx.Done()
		w.ended <- struct{}{}
		return nil, ctx.Err()
	}
	conn := &deafConn{closed: make(chan struct{})}
	w.conns <- conn
	return conn, nil
}

// A lookup that ran out of time takes its connection with it. net/http's
// dials (Go 1.23 on) outlive the request that asked for them, the TLS
// handshake in them too: without CloseIdleConnections every look through a
// server that says nothing left a socket and its goroutines until the box
// was stopped.
func TestLookupsLeaveNoConnections(t *testing.T) {
	lookups := map[string]func(ctx context.Context, way adapter.Outbound){
		"exit ip": func(ctx context.Context, way adapter.Outbound) { lookupExitIP(ctx, way) },
		"site": func(ctx context.Context, way adapter.Outbound) {
			checkSite(ctx, way, "https://example.com/", judgeReachable)
		},
		"speed": func(ctx context.Context, way adapter.Outbound) { speedFlow(ctx, way, new(atomic.Int64)) },
		"latency": func(ctx context.Context, way adapter.Outbound) {
			probe(ctx, "https://example.com/", way, 200*time.Millisecond, false)
		},
	}
	for name, look := range lookups {
		for _, dials := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, dials %v", name, dials), func(t *testing.T) {
				way := quietWay{dials: dials, conns: make(chan *deafConn, 100), ended: make(chan struct{}, 100)}
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				defer cancel()
				look(ctx, way)
				late := time.After(3 * time.Second)
				if !dials {
					select {
					case <-way.ended:
					case <-late:
						t.Fatal("the dial goes on after the lookup")
					}
					return
				}
				if len(way.conns) == 0 {
					t.Fatal("nothing was dialed")
				}
				for len(way.conns) > 0 {
					select {
					case <-(<-way.conns).closed:
					case <-late:
						t.Fatal("the connection stays open after the lookup")
					}
				}
			})
		}
	}
}
