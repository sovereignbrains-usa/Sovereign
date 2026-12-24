package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func warpKeys(t *testing.T) (private, public string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func startBox(t *testing.T, config string) *box.Box {
	t.Helper()
	ctx := coreContext(context.Background())
	var options option.Options
	if err := singjson.UnmarshalContext(ctx, []byte(config), &options); err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance
}

// WARP as the tray builds it (routing.cpp): a WireGuard endpoint whose detour is a selector of the
// servers and, last, direct. The tray moves it with a select alone (main.cpp WatchWarp): the tunnel
// has to come up over the other way in the same box, and stop when it's put back on the dead one.
func TestWarpFollowsItsSelector(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer site.Close()
	serverPrivate, serverPublic := warpKeys(t)
	clientPrivate, clientPublic := warpKeys(t)

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wgPort := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	startBox(t, fmt.Sprintf(`{
	  "log": {"level": "error"},
	  "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.77.0.1/32"], "private_key": %q, "listen_port": %d,
	    "peers": [{"public_key": %q, "allowed_ips": ["10.77.0.2/32"]}]}],
	  "outbounds": [{"type": "direct", "tag": "direct"}]
	}`, serverPrivate, wgPort, clientPublic))

	inbound := freePort(t)
	dead := freePort(t) // nothing listens: refused
	client := startBox(t, fmt.Sprintf(`{
	  "log": {"level": "error"},
	  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
	  "endpoints": [{"type": "wireguard", "tag": "warp", "address": ["10.77.0.2/32"], "private_key": %q, "mtu": 1280,
	    "detour": "warp-via",
	    "peers": [{"address": "127.0.0.1", "port": %d, "public_key": %q, "allowed_ips": ["0.0.0.0/0"]}]}],
	  "outbounds": [
	    {"type": "selector", "tag": "warp-via", "outbounds": ["dead", "direct"], "interrupt_exist_connections": true},
	    {"type": "socks", "tag": "dead", "server": "127.0.0.1", "server_port": %d},
	    {"type": "direct", "tag": "direct"}
	  ],
	  "route": {"final": "warp"}
	}`, inbound, clientPrivate, wgPort, serverPublic, dead))
	via, found := client.Outbound().Outbound("warp-via")
	if !found {
		t.Fatal("no warp-via")
	}
	put := func(way string) {
		if !via.(interface{ SelectOutbound(string) bool }).SelectOutbound(way) {
			t.Fatal("select", way)
		}
	}
	// The endpoint's own address is answered by its host's loopback (the wireguard endpoint does it).
	address := fmt.Sprintf("http://10.77.0.1:%d/", site.Listener.Addr().(*net.TCPAddr).Port)
	ask := func(patience time.Duration) error {
		proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", inbound)}
		c := http.Client{Timeout: patience, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
		answer, err := c.Get(address)
		if err != nil {
			return err
		}
		defer answer.Body.Close()
		body, err := io.ReadAll(answer.Body)
		if err == nil && string(body) != "ok" {
			err = fmt.Errorf("body %q", body)
		}
		return err
	}
	// Till it answers, as the tray's checks do: a handshake is tried again every 5 s.
	comesUp := func(what string) {
		began := time.Now()
		var last error
		for time.Since(began) < 30*time.Second {
			if last = ask(6 * time.Second); last == nil {
				t.Logf("%s: up in %v", what, time.Since(began).Round(time.Millisecond))
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("%s: %v", what, last)
	}

	if ask(4*time.Second) == nil {
		t.Fatal("answers over a dead server")
	}
	put("direct")
	comesUp("dead -> direct")
	put("dead")
	if ask(4*time.Second) == nil {
		t.Fatal("still over the old way after the switch")
	}
	put("direct")
	comesUp("back again")
}
