package main

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A record stopped half-way: a cut only if the way still answers. The user's
// own line gone for a moment is none, and the connection lives on.
func TestStallIsACutOnlyOnALiveWay(t *testing.T) {
	const stall = 200 * time.Millisecond
	for name, c := range map[string]struct {
		up, quick   bool
		resume      time.Duration // the rest of the record comes; 0: never
		cuts, mutes int32
	}{
		"the way answers at once":                  {up: true, quick: true, cuts: 1},
		"nothing answers by it":                    {resume: 3 * stall, mutes: 1},
		"slow to answer, the record goes on":       {up: true, resume: stall * 3 / 2},
		"slow to answer, the record still doesn't": {up: true, cuts: 1},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			var cuts, mutes atomic.Int32
			conn := newCutConn(client, stall, func() { cuts.Add(1) }, nil)
			conn.onMute = func() { mutes.Add(1) }
			conn.alive = func() (bool, bool) { return c.up, c.quick }
			defer conn.Close()
			sent := record(1000)
			go func() {
				_, _ = server.Write(sent[:300])
				if c.resume > 0 {
					time.Sleep(c.resume)
					_, _ = server.Write(sent[300:])
				}
			}()
			_ = client.SetReadDeadline(time.Now().Add(5 * stall))
			got, _ := io.Copy(io.Discard, conn)
			whole := got == int64(len(sent))
			if cuts.Load() != c.cuts || mutes.Load() != c.mutes || whole != (c.resume > 0) {
				t.Fatalf("cuts %d, mutes %d, %d bytes of %d", cuts.Load(), mutes.Load(), got, len(sent))
			}
		})
	}
}

func TestWayAnswers(t *testing.T) {
	const wait = 900 * time.Millisecond // the grace is a third of it
	target := M.ParseSocksaddr("203.0.113.9:443")
	for name, c := range map[string]struct {
		way       fakeWay
		up, quick bool
	}{
		"at once":          {fakeWay{behave: "answer"}, true, true},
		"late":             {fakeWay{behave: "answer", delay: 500 * time.Millisecond}, true, false},
		"never":            {fakeWay{behave: "silent"}, false, false},
		"hangs up":         {fakeWay{behave: "reset"}, false, false},
		"doesn't connect":  {fakeWay{behave: "dial"}, false, false},
		"connects forever": {fakeWay{behave: "hang"}, false, false},
	} {
		started := time.Now()
		up, quick := wayAnswers(context.Background(), c.way, "site.example", target, wait)
		if up != c.up || quick != c.quick {
			t.Errorf("%s: up %v, quick %v", name, up, quick)
		}
		if took := time.Since(started); c.quick && took > wait/2 {
			t.Errorf("%s: held for %v after the first byte", name, took)
		}
	}

	// This way dead while the next one answers: the line is up, so it is the way.
	s := &smartOutbound{ctx: context.Background(), wait: wait}
	s.ways = []adapter.Outbound{fallbackWay{fakeWay{behave: "silent"}, "direct"}, fallbackWay{fakeWay{behave: "answer"}, "vpn"}}
	if up, quick := s.answers(0, "site.example", target); !up || !quick {
		t.Error("a dead way beside a live one is as good as cut")
	}
	s.ways[1] = fallbackWay{fakeWay{behave: "silent"}, "vpn"}
	if up, _ := s.answers(0, "site.example", target); up {
		t.Error("with no way answering, the line is down")
	}
}

// A site blocked after its way was remembered as good: the next connection
// asks every way again, not in six hours.
func TestMuteWayIsForgotten(t *testing.T) {
	const name = "mute.example"
	defer forget(name)
	metadata := &adapter.InboundContext{Domain: name, Destination: M.ParseSocksaddr("203.0.113.9:443")}
	remembered := func(behave string, use func(net.Conn)) bool {
		s := &smartOutbound{ctx: context.Background(), wait: 200 * time.Millisecond}
		s.ways = []adapter.Outbound{fallbackWay{fakeWay{behave: behave}, "direct"}, fallbackWay{fakeWay{behave: "answer"}, "vpn"}}
		smartMemo.remember(name, "direct", "", time.Now())
		conn, err := s.watched(0, name, metadata).DialContext(context.Background(), N.NetworkTCP, metadata.Destination)
		if err == nil {
			use(conn)
			conn.Close()
		}
		_, ok := smartMemo.verdict(name, time.Now())
		return ok
	}
	ask := func(conn net.Conn) {
		_, _ = conn.Write([]byte{tlsHandshake, 3, 1})
		go func() { _, _ = conn.Read(make([]byte, 64)) }()
		time.Sleep(400 * time.Millisecond)
	}
	for _, behave := range []string{"dial", "reset", "silent"} {
		if remembered(behave, ask) {
			t.Errorf("%s: the way is still taken for good", behave)
		}
	}
	if !remembered("answer", ask) {
		t.Error("a way that answered is forgotten")
	}
	if !remembered("silent", func(net.Conn) {}) {
		t.Error("closed by the client before a word: nothing is known of the way")
	}
}

// What began on one network says nothing of the way on the next one.
func TestVerdictOfTheNetworkLeft(t *testing.T) {
	now := time.Now()
	m := &smartMemory{items: map[string]smartVerdict{}}
	m.switchNet("home", now)
	began := m.network()
	m.rememberOn(began, "here.example", "vpn", "cut", now)
	m.switchNet("phone", now)
	m.remember("site.example", "direct", "", now)
	m.rememberOn(began, "late.example", "vpn", "cut", now)
	m.doubt(began, "site.example", "direct")
	if _, ok := m.verdict("late.example", now); ok {
		t.Fatal("a connection the move broke is taken for a cut on the new network")
	}
	if _, ok := m.verdict("site.example", now); !ok {
		t.Fatal("the new network's verdict is lost to a connection of the old one")
	}
	m.switchNet("home", now)
	if way, _ := m.verdict("here.example", now); way != "vpn" {
		t.Fatal("what was learned at home is lost")
	}
	m.doubt("home", "here.example", "direct")
	if _, ok := m.verdict("here.example", now); !ok {
		t.Fatal("another way's failure is no doubt of this one")
	}
}

// Past the cap an eighth goes, the oldest; what is dated ahead of the clock goes with the expired.
func TestSmartMemoryCap(t *testing.T) {
	now := time.Now()
	m := &smartMemory{items: map[string]smartVerdict{}}
	m.items["ahead.example"] = smartVerdict{Way: "vpn", Why: "cut", At: now.Add(48 * time.Hour)}
	if _, ok := m.verdict("ahead.example", now); ok {
		t.Fatal("a verdict of the day after tomorrow holds")
	}
	name := func(i int) string { return string([]rune{rune('a' + i%26), rune('a' + i/26%26), rune('a' + i/676)}) }
	for i := range smartKeep {
		m.remember(name(i), "direct", "", now.Add(time.Duration(i-smartKeep)*time.Second))
	}
	if len(m.items) != smartKeepLow {
		t.Fatalf("%d names kept, not %d", len(m.items), smartKeepLow)
	}
	_, ahead := m.items["ahead.example"]
	_, oldest := m.items[name(0)]
	_, newest := m.items[name(smartKeep-1)]
	if ahead || oldest || !newest {
		t.Fatalf("kept: ahead %v, oldest %v, newest %v", ahead, oldest, newest)
	}
}
