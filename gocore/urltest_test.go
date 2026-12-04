package main

import (
	"context"
	"os"
	"sort"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func ms(values ...int) []time.Duration {
	out := make([]time.Duration, 0, len(values))
	for _, v := range values {
		out = append(out, time.Duration(v)*time.Millisecond)
	}
	return out
}

func TestQuartilesAndSettled(t *testing.T) {
	q1, q2, q3 := quartiles(ms(100, 90, 110, 95, 105))
	if q2 != 100*time.Millisecond || q1 != 95*time.Millisecond || q3 != 105*time.Millisecond {
		t.Fatalf("quartiles: %v %v %v", q1, q2, q3)
	}
	if !settled(ms(100, 102, 98, 101, 99)) {
		t.Fatal("a tight series must count as settled")
	}
	if settled(ms(100, 400, 90, 800, 120)) {
		t.Fatal("a scattered series must not count as settled")
	}
	if !settled(ms(5, 12, 7, 9, 6)) {
		t.Fatal("within 10 ms counts as settled even when it's a large share")
	}
	if median(ms(300)) != 300*time.Millisecond {
		t.Fatal("median of one")
	}
}

// Which ways carry UDP inside a stream, read from a config as box_start reads it.
func TestUDPInStream(t *testing.T) {
	config := `{"outbounds": [
	  {"type": "vless", "tag": "vless", "server": "198.51.100.1", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"},
	  {"type": "vless", "tag": "vless-quic", "server": "198.51.100.1", "server_port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "transport": {"type": "quic"}},
	  {"type": "trojan", "tag": "trojan", "server": "198.51.100.1", "server_port": 443, "password": "x"},
	  {"type": "anytls", "tag": "anytls", "server": "198.51.100.1", "server_port": 443, "password": "x"},
	  {"type": "shadowsocks", "tag": "ss", "server": "198.51.100.1", "server_port": 8388, "method": "aes-128-gcm", "password": "x"},
	  {"type": "shadowsocks", "tag": "ss-uot", "server": "198.51.100.1", "server_port": 8388, "method": "aes-128-gcm", "password": "x", "udp_over_tcp": true},
	  {"type": "hysteria2", "tag": "hy2", "server": "198.51.100.1", "server_port": 443, "password": "x"},
	  {"type": "direct", "tag": "direct"}
	]}`
	var options option.Options
	if err := singjson.UnmarshalContext(include.Context(context.Background()), []byte(config), &options); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"vless": true, "vless-quic": false, "trojan": true, "anytls": true,
		"ss": false, "ss-uot": true, "hy2": false, "direct": false}
	for _, outbound := range options.Outbounds {
		if got := udpInStream(outbound); got != want[outbound.Tag] {
			t.Errorf("%s: %v", outbound.Tag, got)
		}
	}
	setUDPStreams(options.Outbounds)
	defer setUDPStreams(nil)
	measure(t, delayResult{Tag: "vless", Delay: 50, UDPDelay: 40}, delayResult{Tag: "hy2", Delay: 60, UDPDelay: 55})
	got := measuredDelays([]string{"vless", "hy2"})
	if !got["vless"].UDPInTCP || got["hy2"].UDPInTCP {
		t.Fatalf("measured: %+v", got)
	}
}

// SOVEREIGN_PROBE_CONFIG=<a sing-box config with no TUN> go test -run
// TestProbeLive -v: every outbound of it measured, as the tray would.
func TestProbeLive(t *testing.T) {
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
	var tags []string
	for _, outbound := range instance.Outbound().Outbounds() {
		switch outbound.Type() {
		case "direct", "block", "dns", "selector", "urltest":
			continue
		}
		tags = append(tags, outbound.Tag())
	}
	sort.Strings(tags)
	for round := 1; round <= 2; round++ {
		for _, tag := range tags {
			outbound, _ := instance.Outbound().Outbound(tag)
			started := time.Now()
			var udp udpResult
			udpDone := make(chan struct{})
			go func() {
				defer close(udpDone)
				udp = probeOutboundUDP(ctx, outbound)
			}()
			r := probe(ctx, "", outbound, 5*time.Second, round == 1) // the first round cold, as after a start
			<-udpDone
			t.Logf("round %d %-28s delay %4d ms ±%3d  loss %3d%%  samples %2d  connect %4d ms  udp %4d ms ±%3d loss %3d%% %s (%.1fs) %s",
				round, tag, r.Delay, r.Jitter, r.Loss, r.Samples, r.Connect,
				millis(udp.Delay), millis(udp.Jitter), udp.Loss, udp.Error, time.Since(started).Seconds(), r.Error)
			if os.Getenv("SOVEREIGN_PROBE_RTTS") != "" && len(udp.rtts) > 0 {
				t.Logf("        udp round trips: %v", udp.rtts)
			}
		}
	}
}
