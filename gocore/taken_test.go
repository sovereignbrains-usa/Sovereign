package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func clientOf(source, destination, name string) *adapter.InboundContext {
	return &adapter.InboundContext{
		Network: N.NetworkTCP, Domain: name,
		Source: M.ParseSocksaddr(source), Destination: M.ParseSocksaddr(destination),
	}
}

// A verdict that changed is for the next connections: the ones made before
// it, and their bytes, stay with the way they took.
func TestTakenBySmart(t *testing.T) {
	const tag, name = "smart-taken", "taken.example"
	s := &smartOutbound{logger: log.NewNOPFactory().Logger()}
	s.ways = []adapter.Outbound{fallbackWay{fakeWay{behave: "answer"}, "direct"}, fallbackWay{fakeWay{behave: "answer"}, "vpn"}}
	smartLiveMu.Lock()
	smartLive[tag] = s
	smartLiveMu.Unlock()
	defer func() {
		smartLiveMu.Lock()
		delete(smartLive, tag)
		smartLiveMu.Unlock()
		forget(name)
	}()
	dial := func(metadata *adapter.InboundContext) {
		conn, err := s.DialContext(adapter.WithContext(context.Background(), metadata), N.NetworkTCP, metadata.Destination)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	old, later := clientOf("127.0.0.1:50001", "203.0.113.9:443", name), clientOf("127.0.0.1:50002", "203.0.113.9:443", name)
	dial(old)
	smartMemo.remember(name, "vpn", "cut", time.Now())
	if way, _ := smartWay(tag, later); way.Tag() != "vpn" {
		t.Fatalf("not dialed yet, it would go by the verdict: %s", way.Tag())
	}
	dial(later)
	for metadata, want := range map[*adapter.InboundContext]string{old: "direct", later: "vpn"} {
		if way, ok := smartWay(tag, metadata); !ok || way.Tag() != want {
			t.Errorf("%s went by %s, not %s", metadata.Source, way.Tag(), want)
		}
	}
}

func TestTakenByAuto(t *testing.T) {
	const tag = "auto-taken"
	a := testAuto(nil, newFake("one", "open", 0), newFake("two", "open", 0))
	autoLiveMu.Lock()
	autoLive[tag] = a
	autoLiveMu.Unlock()
	defer func() {
		autoLiveMu.Lock()
		delete(autoLive, tag)
		autoLiveMu.Unlock()
	}()
	resetDelays()
	dial := func(metadata *adapter.InboundContext, pick string) {
		a.SelectOutbound(pick)
		conn, err := a.DialContext(adapter.WithContext(context.Background(), metadata), N.NetworkTCP, metadata.Destination)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	first, second := clientOf("127.0.0.1:50011", "203.0.113.9:443", ""), clientOf("127.0.0.1:50012", "203.0.113.9:443", "")
	dial(first, "one")
	dial(second, "two")
	if got := autoWay(tag, N.NetworkTCP, first); got != "one" {
		t.Fatalf("the first connection moved to %s", got)
	}
	if got := autoWay(tag, N.NetworkTCP, second); got != "two" {
		t.Fatalf("the second: %s", got)
	}
	if got := autoWay(tag, N.NetworkTCP, clientOf("127.0.0.1:50013", "203.0.113.9:443", "")); got != "two" {
		t.Fatalf("one of no note: the last way, not %s", got)
	}
}

func TestTakenKeep(t *testing.T) {
	ways := &takenWays{notes: map[takenKey]takenNote{}}
	open, gone := clientOf("127.0.0.1:1", "203.0.113.9:443", ""), clientOf("127.0.0.1:2", "203.0.113.9:443", "")
	ways.note(open, "a")
	ways.note(gone, "b")
	ways.note(&adapter.InboundContext{Destination: open.Destination}, "c") // no client
	ways.note(nil, "d")
	if len(ways.notes) != 2 {
		t.Fatalf("%d notes", len(ways.notes))
	}
	listed := []*trafficcontrol.TrackerMetadata{{Metadata: *open}, nil}
	ways.keep(time.Now(), listed)
	if ways.of(gone) != "b" {
		t.Fatal("a note just made is dropped before its connection is listed")
	}
	ways.keep(time.Now().Add(2*takenGrace), listed)
	if ways.of(open) != "a" || ways.of(gone) != "" || len(ways.notes) != 1 {
		t.Fatalf("after a while: %v", ways.notes)
	}
}

// The machine left the network in the middle of a dial: that failure is held
// against the server on neither.
func TestAutoFailureOfTheNetworkLeft(t *testing.T) {
	a := testAuto(nil, newFake("one", "open", 0), newFake("two", "open", 0))
	a.switchNetwork("home-left")
	report := a.reported(N.NetworkTCP)
	a.switchNetwork("phone-come")
	report(a.ways[0], errors.New("connection reset"))
	if len(a.down["home-left"]) != 0 || len(a.down["phone-come"]) != 0 {
		t.Fatalf("held down: %+v", a.down)
	}
	a.reported(N.NetworkTCP)(a.ways[0], errors.New("connection reset"))
	if len(a.down["phone-come"]) != 1 {
		t.Fatal("a failure on the network the machine is on counts")
	}
	// Dated ahead of the clock, set right since: not down until then.
	now := time.Now()
	a.down["phone-come"]["one"] = autoDown{at: now.Add(48 * time.Hour), why: "reset", strikes: 3}
	if got := a.order(N.NetworkTCP, now); len(got) != 2 || got[0].Tag() != "one" {
		t.Fatalf("order: %s", tagsOf(got))
	}
}
