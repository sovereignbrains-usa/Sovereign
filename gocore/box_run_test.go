package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

// brokenOutbound panics once the inbounds are open, or when it is closed.
type brokenOutbound struct {
	fallbackWay
	onClose bool
}

func (b *brokenOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStatePostStart {
		if !b.onClose {
			panic("broken at the start")
		}
		scope.Add(func() error { panic("broken at the end") })
	}
	return nil
}

type brokenOptions struct {
	OnClose bool `json:"on_close"`
}

// brokenBox: a config with the broken outbound in it and an inbound on `port`.
func brokenBox(t *testing.T, port int, onClose bool) (context.Context, option.Options) {
	t.Helper()
	ctx := coreContext(context.Background())
	registry := service.FromContext[adapter.OutboundRegistry](ctx).(*outbound.Registry)
	outbound.Register[brokenOptions](registry, "sov-broken", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options brokenOptions) (adapter.Outbound, error) {
		return &brokenOutbound{fallbackWay: fallbackWay{tag: tag}, onClose: options.OnClose}, nil
	})
	config := fmt.Sprintf(`{
	  "log": {"disabled": true},
	  "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": %d}],
	  "outbounds": [
	    {"type": "direct", "tag": "direct"},
	    {"type": "sov-broken", "tag": "broken", "on_close": %v},
	    {"type": "sov-smart", "tag": "smart", "outbounds": ["direct"]},
	    {"type": "sov-auto", "tag": "auto", "outbounds": ["direct"]}
	  ]
	}`, port, onClose)
	var options option.Options
	if err := singjson.UnmarshalContext(ctx, []byte(config), &options); err != nil {
		t.Fatal(err)
	}
	return ctx, options
}

func panics(run func()) (message string) {
	defer func() {
		if value := recover(); value != nil {
			message = fmt.Sprint(value)
		}
	}()
	run()
	return ""
}

func liveCount() int {
	smartLiveMu.Lock()
	defer smartLiveMu.Unlock()
	autoLiveMu.Lock()
	defer autoLiveMu.Unlock()
	return len(smartLive) + len(autoLive)
}

// A start that panics half-way leaves nothing behind: its port is free, and the next start works.
func TestPanickedStartLeavesNothing(t *testing.T) {
	port := freePort(t)
	ctx, options := brokenBox(t, port, false)
	if message := panics(func() { _, _, _, _ = runBox(ctx, options) }); !strings.Contains(message, "broken at the start") {
		t.Fatalf("the start was to panic: %q", message)
	}
	again, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("the port is still held: %v", err)
	}
	again.Close()
	if n := liveCount(); n != 0 {
		t.Fatalf("%d outbounds of a box that never ran are kept", n)
	}
}

const plainBox = `{"log": {"disabled": true}, "outbounds": [
  {"type": "direct", "tag": "direct"},
  {"type": "sov-smart", "tag": "smart", "outbounds": ["direct"]},
  {"type": "sov-auto", "tag": "auto", "outbounds": ["direct"]}
]}`

// noDisk: a start of the core in a test keeps its memory and its rule-sets off the real ProgramData.
func noDisk(t *testing.T) {
	t.Helper()
	t.Setenv("ProgramData", "")
	t.Cleanup(func() { _ = panics(func() { stopCore() }) })
}

// The box stopped, nothing of it is kept, and its tests and probes end with it.
func TestStopForgetsTheBox(t *testing.T) {
	noDisk(t)
	if said := startCore([]byte(plainBox)); said != "" {
		t.Fatal(said)
	}
	if n := liveCount(); n != 2 {
		t.Fatalf("live outbounds: %d", n)
	}
	probes := boxContext
	if probes.Err() != nil {
		t.Fatal("the probes' context ended with the box running")
	}
	if said := stopCore(); said != "" {
		t.Fatal(said)
	}
	if probes.Err() == nil {
		t.Fatal("the probes go on without the box")
	}
	if n := liveCount(); n != 0 {
		t.Fatalf("%d outbounds of the stopped box are kept", n)
	}
	if said := stopCore(); said != "" {
		t.Fatalf("a second stop: %s", said)
	}
}

// The network the machine is on goes with the traffic, for the tray to see it move to another.
func TestFlowsNameTheNetwork(t *testing.T) {
	noDisk(t)
	network := func() string {
		t.Helper()
		var report struct {
			Net *string `json:"net"`
		}
		if err := json.Unmarshal([]byte(flowsReport()), &report); err != nil || report.Net == nil {
			t.Fatalf("no network in the report: %v", err)
		}
		return *report.Net
	}
	if key := network(); key != "" {
		t.Fatalf("a network with no box: %q", key)
	}
	if said := startCore([]byte(plainBox)); said != "" {
		t.Fatal(said)
	}
	ifc := service.FromContext[adapter.NetworkManager](boxContext).InterfaceMonitor().DefaultInterface()
	if ifc == nil {
		t.Skip("no network on this machine")
	}
	if key := network(); key == "" || key != smartNetKey(ifc) {
		t.Fatalf("the network is %q, not %q", key, smartNetKey(ifc))
	}
	if networkKey(context.Background()) != "" {
		t.Fatal("a network out of nowhere")
	}
}

// A Close that panics is told of once; the next start isn't refused for it.
func TestPanickedStopIsAStop(t *testing.T) {
	noDisk(t)
	ctx, options := brokenBox(t, freePort(t), true)
	instance, traffic, scope, err := runBox(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	boxMu.Lock()
	boxInstance, boxTraffic, boxTrafficScope = instance, traffic, scope
	boxContext, boxEnd = context.WithCancel(ctx)
	boxMu.Unlock()
	if message := panics(func() { stopCore() }); !strings.Contains(message, "broken at the end") {
		t.Fatalf("the stop was to panic: %q", message)
	}
	if said := startCore([]byte(plainBox)); said != "" {
		t.Fatalf("the start after it: %s", said)
	}
}
