package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"

	mDNS "github.com/miekg/dns"
)

// dnsAnswering: a DNS server on the loopback, `wait` before each answer but
// the first, which takes `first`; every `loses`-th question is left unanswered (0: none).
func dnsAnswering(t *testing.T, first, wait time.Duration, loses int64, rcode int) (int, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	asked := new(atomic.Int64)
	server := &mDNS.Server{PacketConn: conn, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, question *mDNS.Msg) {
		n := asked.Add(1)
		if loses != 0 && n%loses == 0 {
			return
		}
		if n == 1 {
			time.Sleep(first)
		} else {
			time.Sleep(wait)
		}
		answer := new(mDNS.Msg)
		answer.SetRcode(question, rcode)
		w.WriteMsg(answer)
	})}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	return conn.LocalAddr().(*net.UDPAddr).Port, asked
}

func dnsSilent(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func dnsBox(t *testing.T) context.Context {
	t.Helper()
	ctx := coreContext(context.Background())
	var options option.Options
	config := `{"log": {"disabled": true}, "dns": {"servers": [{"type": "local", "tag": "home"}]}, "outbounds": [
		{"type": "selector", "tag": "proxy", "outbounds": ["out"]}, {"type": "direct", "tag": "out"}],
		"route": {"default_domain_resolver": "home"}}`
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
	resetDns()
	t.Cleanup(func() {
		resetDns()
		instance.Close()
	})
	return ctx
}

func dnsServerAt(id, detour string, port int) dnsServer {
	way := ""
	if detour != "" {
		way = fmt.Sprintf(`, "detour": %q`, detour)
	}
	return dnsServer{ID: id, Server: json.RawMessage(fmt.Sprintf(`{"type": "udp", "server": "127.0.0.1", "server_port": %d%s}`, port, way))}
}

func dnsFinished(t *testing.T, ctx context.Context) map[string]dnsTime {
	t.Helper()
	deadline := time.Now().Add(dnsBudget)
	for {
		state := dnsAnswer(ctx, dnsRequest{})
		if !state.Pending {
			if state.Error != "" {
				t.Fatalf("the run failed: %s", state.Error)
			}
			results := map[string]dnsTime{}
			for _, result := range state.Results {
				results[result.ID] = result
			}
			return results
		}
		if time.Now().After(deadline) {
			t.Fatal("the run doesn't end")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func dnsImpatient(t *testing.T) {
	t.Helper()
	patience := dnsPatience
	dnsPatience = 400 * time.Millisecond
	t.Cleanup(func() { dnsPatience = patience })
}

func TestDnsTimes(t *testing.T) {
	dnsImpatient(t)
	ctx := dnsBox(t)
	if state := dnsAnswer(ctx, dnsRequest{}); state.Pending || len(state.Results) != 0 || state.Error != "" {
		t.Fatalf("a poll before a run: %+v", state)
	}
	near, nearAsked := dnsAnswering(t, 200*time.Millisecond, 0, 0, mDNS.RcodeSuccess)
	far, _ := dnsAnswering(t, 0, 60*time.Millisecond, 0, mDNS.RcodeSuccess)
	lossy, _ := dnsAnswering(t, 0, 0, 4, mDNS.RcodeSuccess) // one of the five is lost
	refusing, _ := dnsAnswering(t, 0, 0, 0, mDNS.RcodeRefused)
	servers := []dnsServer{
		dnsServerAt("near", "", near), dnsServerAt("far", "proxy", far), dnsServerAt("lossy", "", lossy),
		dnsServerAt("silent", "", dnsSilent(t)), dnsServerAt("refusing", "", refusing),
		dnsServerAt("nowhere", "no such way", near),
		{ID: "file", Server: json.RawMessage(`{"type": "hosts"}`)},
		{ID: "junk", Server: json.RawMessage(`[]`)},
	}
	if state := dnsAnswer(ctx, dnsRequest{Start: true, Servers: servers}); !state.Pending {
		t.Fatalf("not started: %+v", state)
	}
	// Asked to start while one goes: the same run, not another.
	if state := dnsAnswer(ctx, dnsRequest{Start: true, Servers: servers[:1]}); !state.Pending {
		t.Fatalf("the run was dropped: %+v", state)
	}
	results := dnsFinished(t, ctx)
	if len(results) != len(servers) {
		t.Fatalf("%d results of %d: %+v", len(results), len(servers), results)
	}
	// The first answer is the connection's and isn't counted.
	if got := results["near"]; got.MS < 1 || got.MS > 50 || got.Error != "" {
		t.Errorf("near: %+v", got)
	}
	if n := nearAsked.Load(); n != dnsAsked+1 {
		t.Errorf("near was asked %d times", n)
	}
	if got := results["far"]; got.MS < 60 || got.MS > 200 || got.Error != "" {
		t.Errorf("far: %+v", got)
	}
	if got := results["lossy"]; got.MS < 1 || got.Error != "" {
		t.Errorf("lossy: %+v", got)
	}
	for _, id := range []string{"silent", "refusing", "nowhere", "file", "junk"} {
		if got := results[id]; got.MS != 0 || got.Error == "" {
			t.Errorf("%s: %+v", id, got)
		}
	}
}

func TestDnsTimesLimits(t *testing.T) {
	dnsImpatient(t)
	ctx := dnsBox(t)
	if state := dnsAnswer(ctx, dnsRequest{Start: true}); state.Pending || state.Error == "" {
		t.Errorf("a run of nothing: %+v", state)
	}
	if state := dnsAnswer(ctx, dnsRequest{Start: true, Servers: make([]dnsServer, dnsMaxServers+1)}); state.Pending || state.Error == "" {
		t.Errorf("a run of too many: %+v", state)
	}
	// A box gone mid-run takes its run along: what it finds isn't the next box's.
	if state := dnsAnswer(ctx, dnsRequest{Start: true, Servers: []dnsServer{dnsServerAt("silent", "", dnsSilent(t))}}); !state.Pending {
		t.Fatalf("not started: %+v", state)
	}
	resetDns()
	time.Sleep(3 * dnsPatience)
	if state := dnsAnswer(ctx, dnsRequest{}); state.Pending || len(state.Results) != 0 {
		t.Errorf("the last box's run is still told: %+v", state)
	}
}
