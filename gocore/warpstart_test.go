package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// Servers that take the connection and say nothing, as one cut on the way does.
func silentServers(t *testing.T) map[string]string {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Kept, not dropped: the garbage collector closes a connection nobody holds, and a server
	// that hangs up isn't a silent one.
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		tcp.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			conn.Close()
		}
	})
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	port := tcp.Addr().(*net.TCPAddr).Port
	tls := `"tls": {"enabled": true, "server_name": "example.com", "utls": {"enabled": true, "fingerprint": "chrome"}}`
	return map[string]string{
		"anytls": fmt.Sprintf(`{"type": "anytls", "tag": "vpn", "server": "127.0.0.1", "server_port": %d, "password": "p", %s}`, port, tls),
		"vless": fmt.Sprintf(`{"type": "vless", "tag": "vpn", "server": "127.0.0.1", "server_port": %d,
		  "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", %s}`, port, tls),
		"socks": fmt.Sprintf(`{"type": "socks", "tag": "vpn", "server": "127.0.0.1", "server_port": %d}`, port),
		"hysteria2": fmt.Sprintf(`{"type": "hysteria2", "tag": "vpn", "server": "127.0.0.1", "server_port": %d, "password": "p",
		  "tls": {"enabled": true, "server_name": "example.com"}}`, udp.LocalAddr().(*net.UDPAddr).Port),
	}
}

// WARP's tunnel through a VPN server that answers, or doesn't: the box is up at once and lets go
// at once, and only what goes through WARP waits.
func TestWarpDoesNotHoldTheStart(t *testing.T) {
	private, _ := warpKeys(t)
	_, public := warpKeys(t)
	for name, server := range silentServers(t) {
		for _, peer := range []string{"engage.cloudflareclient.com", "162.159.192.1"} {
			for _, wait := range []time.Duration{0, time.Second} {
				t.Run(fmt.Sprintf("%s %s %v", name, peer, wait), func(t *testing.T) {
					began := time.Now()
					client := startBox(t, fmt.Sprintf(`{
					  "log": {"level": "error"},
					  "dns": {"servers": [{"type": "udp", "tag": "dns", "server": "1.1.1.1", "detour": "vpn"}]},
					  "endpoints": [{"type": "wireguard", "tag": "warp", "address": ["10.77.0.2/32"], "private_key": %q, "mtu": 1280,
					    "detour": "warp-via",
					    "peers": [{"address": %q, "port": 2408, "public_key": %q, "allowed_ips": ["0.0.0.0/0"],
					      "persistent_keepalive_interval": 25}]}],
					  "outbounds": [
					    {"type": "sov-via", "tag": "warp-via", "outbounds": ["vpn", "direct"]}, %s,
					    {"type": "direct", "tag": "direct"}
					  ],
					  "route": {"final": "warp", "default_domain_resolver": "dns"}
					}`, private, peer, public, server))
					took := time.Since(began)
					t.Logf("started in %v", took)
					if took > 2*time.Second {
						t.Errorf("the start took %v", took)
					}
					time.Sleep(wait)
					began = time.Now()
					client.Close()
					took = time.Since(began)
					t.Logf("closed in %v", took)
					if took > 2*time.Second {
						t.Errorf("the close took %v", took)
					}
				})
			}
		}
	}
}

// A VPN server that's slow to answer: what doesn't go through WARP doesn't notice, and a page asked
// for before the tunnel is up waits for it and comes.
func TestWarpConnectionsWaitForTheStart(t *testing.T) {
	const slowness = 2 * time.Second
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer site.Close()
	sitePort := site.Listener.Addr().(*net.TCPAddr).Port
	serverPrivate, serverPublic := warpKeys(t)
	clientPrivate, clientPublic := warpKeys(t)
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wgPort := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	vpnPort := freePort(t)
	startBox(t, fmt.Sprintf(`{
	  "log": {"level": "error"},
	  "inbounds": [{"type": "mixed", "tag": "vpn", "listen": "127.0.0.1", "listen_port": %d}],
	  "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.77.0.1/32"], "private_key": %q, "listen_port": %d,
	    "peers": [{"public_key": %q, "allowed_ips": ["10.77.0.2/32"]}]}],
	  "outbounds": [{"type": "direct", "tag": "direct"}]
	}`, vpnPort, serverPrivate, wgPort, clientPublic))

	slow, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	go func() {
		for {
			conn, err := slow.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				time.Sleep(slowness)
				server, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", vpnPort))
				if err != nil {
					return
				}
				defer server.Close()
				go func() { _, _ = io.Copy(server, conn) }()
				_, _ = io.Copy(conn, server)
			}()
		}
	}()

	inbound := freePort(t)
	startBox(t, fmt.Sprintf(`{
	  "log": {"level": "error"},
	  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
	  "endpoints": [{"type": "wireguard", "tag": "warp", "address": ["10.77.0.2/32"], "private_key": %q, "mtu": 1280,
	    "detour": "vpn",
	    "peers": [{"address": "127.0.0.1", "port": %d, "public_key": %q, "allowed_ips": ["0.0.0.0/0"],
	      "persistent_keepalive_interval": 25}]}],
	  "outbounds": [
	    {"type": "socks", "tag": "vpn", "server": "127.0.0.1", "server_port": %d},
	    {"type": "direct", "tag": "direct"}
	  ],
	  "route": {"rules": [{"ip_cidr": ["127.0.0.0/8"], "outbound": "direct"}], "final": "warp"}
	}`, inbound, clientPrivate, wgPort, serverPublic, slow.Addr().(*net.TCPAddr).Port))
	ask := func(host string) time.Duration {
		began := time.Now()
		proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", inbound)}
		c := http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
		answer, err := c.Get(fmt.Sprintf("http://%s:%d/", host, sitePort))
		if err != nil {
			t.Fatal(host, err)
		}
		defer answer.Body.Close()
		if body, err := io.ReadAll(answer.Body); err != nil || string(body) != "ok" {
			t.Fatalf("%s: %q, %v", host, body, err)
		}
		return time.Since(began)
	}
	if took := ask("127.0.0.1"); took > slowness/2 {
		t.Errorf("a direct page waited %v", took)
	}
	if took := ask("10.77.0.1"); took < slowness/2 {
		t.Errorf("WARP's page came in %v: the server wasn't slow", took)
	} else {
		t.Logf("WARP's page came in %v", took)
	}
}