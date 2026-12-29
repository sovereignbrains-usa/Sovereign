package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// WARP on a server that takes the connection and says nothing, moved to a way that works: the
// tunnel comes up there at once, not with WireGuard's own retry (5 s) and not when the silent
// server's handshake times out. Moved at once (the handshake just begun), and in its middle, when
// WireGuard has a second initiation for the first packet (viaPacketConn).
func TestWarpLeavesASilentServer(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(site.Close) // not a defer: the parallel subtests outlive this function
	sitePort := site.Listener.Addr().(*net.TCPAddr).Port
	for name, server := range silentServers(t) {
		for _, wait := range []time.Duration{100 * time.Millisecond, 6 * time.Second} {
			t.Run(fmt.Sprintf("%s %v", name, wait), func(t *testing.T) {
				t.Parallel()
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
				client := startBox(t, fmt.Sprintf(`{
				  "log": {"level": "error"},
				  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
				  "endpoints": [{"type": "wireguard", "tag": "warp", "address": ["10.77.0.2/32"], "private_key": %q, "mtu": 1280,
				    "detour": "warp-via",
				    "peers": [{"address": "127.0.0.1", "port": %d, "public_key": %q, "allowed_ips": ["0.0.0.0/0"],
				      "persistent_keepalive_interval": 25}]}],
				  "outbounds": [
				    {"type": "sov-via", "tag": "warp-via", "outbounds": ["vpn", "direct"]}, %s,
				    {"type": "direct", "tag": "direct"}
				  ],
				  "route": {"final": "warp"}
				}`, inbound, clientPrivate, wgPort, serverPublic, server))
				via, _ := client.Outbound().Outbound("warp-via")
				time.Sleep(wait)
				if !via.(interface{ SelectOutbound(string) bool }).SelectOutbound("direct") {
					t.Fatal("select")
				}
				began := time.Now()
				var last error
				for time.Since(began) < 4*time.Second {
					proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", inbound)}
					c := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
					var answer *http.Response
					if answer, last = c.Get(fmt.Sprintf("http://10.77.0.1:%d/", sitePort)); last == nil {
						answer.Body.Close()
						t.Logf("up in %v", time.Since(began).Round(time.Millisecond))
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
				t.Fatalf("not up %v after the switch: %v", time.Since(began).Round(time.Millisecond), last)
			})
		}
	}
}

func testVia(t *testing.T) *viaOutbound {
	t.Helper()
	client := startBox(t, fmt.Sprintf(`{
	  "log": {"level": "error"},
	  "outbounds": [
	    {"type": "sov-via", "tag": "warp-via", "outbounds": ["vpn", "direct"]}, %s,
	    {"type": "direct", "tag": "direct"}
	  ]
	}`, silentServers(t)["socks"]))
	via, found := client.Outbound().Outbound("warp-via")
	if !found {
		t.Fatal("no warp-via")
	}
	return via.(*viaOutbound)
}

type sentPackets struct {
	net.PacketConn
	sent chan []byte
	fail error
}

func (c *sentPackets) WriteTo(b []byte, _ net.Addr) (int, error) {
	if c.fail != nil {
		return 0, c.fail
	}
	c.sent <- append([]byte(nil), b...)
	return len(b), nil
}

func (c *sentPackets) Close() error { return nil }

func TestViaInitiations(t *testing.T) {
	initiation := func(n byte) []byte {
		b := make([]byte, 148)
		b[0], b[1], b[147] = 1, 0xAB, n // 1..3: WARP's "reserved"
		return b
	}
	open := func(fail error) (*viaPacketConn, *sentPackets, context.Context) {
		ctx, stop := context.WithCancelCause(t.Context())
		under := &sentPackets{sent: make(chan []byte, 8), fail: fail}
		return &viaPacketConn{NetPacketConn: bufio.NewPacketConn(under), stop: stop}, under, ctx
	}
	next := func(c *sentPackets) []byte {
		t.Helper()
		select {
		case b := <-c.sent:
			return b
		case <-time.After(5 * time.Second):
			t.Fatal("nothing sent")
			return nil
		}
	}
	write := func(c *viaPacketConn, b []byte) {
		t.Helper()
		if n, err := c.WriteTo(b, &net.UDPAddr{}); err != nil || n != len(b) {
			t.Fatalf("%d, %v", n, err)
		}
	}

	// The last of those together, whole, though the buffer is used again; everything else at once.
	conn, under, _ := open(nil)
	buffer := initiation(1)
	write(conn, buffer)
	copy(buffer, initiation(2))
	write(conn, buffer)
	clear(buffer)
	write(conn, []byte{4, 0, 0, 0})
	write(conn, append([]byte{4}, make([]byte, 147)...)) // of an initiation's size
	if a, b := next(under), next(under); len(a) != 4 || b[0] != 4 {
		t.Fatalf("not at once: %v, %v", a, b)
	}
	if b := next(under); string(b) != string(initiation(2)) {
		t.Fatalf("not the last one: %v", b)
	}
	// The next one isn't lost, and comes no closer than the gap.
	began := time.Now()
	write(conn, initiation(3))
	if b := next(under); b[147] != 3 || time.Since(began) < initiationGap {
		t.Fatalf("%d after %v", b[147], time.Since(began))
	}
	// Closed: what was held isn't sent, and nothing more is taken.
	write(conn, initiation(4))
	conn.Close()
	select {
	case b := <-under.sent:
		t.Fatalf("sent after the close: %d", b[147])
	case <-time.After(3 * initiationGap):
	}
	if _, err := conn.WriteTo(initiation(5), &net.UDPAddr{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("written after the close: %v", err)
	}

	// A write that fails later closes the connection: WireGuard opens another.
	conn, _, ctx := open(errors.New("no buffer"))
	write(conn, initiation(1))
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("still open")
	}
}

func (v *viaOutbound) openingNow() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.opening)
}

func TestViaOpening(t *testing.T) {
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 64)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], from)
		}
	}()
	to := M.SocksaddrFromNet(echo.LocalAddr())
	type opened struct {
		conn net.PacketConn
		err  error
	}
	open := func(ctx context.Context, v *viaOutbound) chan opened {
		done := make(chan opened, 1)
		go func() {
			conn, err := v.ListenPacket(ctx, to)
			done <- opened{conn, err}
		}()
		return done
	}
	result := func(done chan opened, patience time.Duration) opened {
		t.Helper()
		select {
		case o := <-done:
			return o
		case <-time.After(patience):
			t.Fatal("still opening")
			return opened{}
		}
	}

	// A server silent for good is given up with nothing to move to, in words the tray's log
	// watch takes for WARP's silence (routing.cpp WarpStalled).
	v := testVia(t)
	v.patience = 300 * time.Millisecond
	if o := result(open(t.Context(), v), 5*time.Second); o.err == nil || !strings.Contains(o.err.Error(), "timed out") ||
		strings.Contains(o.err.Error(), "canceled") {
		t.Fatalf("a silent server: %v", o.err)
	}

	// Moved meanwhile: the same call opens by the new way.
	v = testVia(t)
	done := open(t.Context(), v)
	time.Sleep(200 * time.Millisecond)
	if v.openingNow() != 1 {
		t.Fatalf("opening: %d", v.openingNow())
	}
	if !v.SelectOutbound("vpn") { // the same way: nothing is started again
		t.Fatal("select vpn")
	}
	select {
	case o := <-done:
		t.Fatalf("opened by a silent server: %v", o.err)
	case <-time.After(200 * time.Millisecond):
	}
	if v.SelectOutbound("nope") || !v.SelectOutbound("direct") {
		t.Fatal("select")
	}
	o := result(done, 2*time.Second)
	if o.err != nil {
		t.Fatal(o.err)
	}
	answers := func(conn net.PacketConn) error {
		if _, err := conn.WriteTo([]byte("ping"), echo.LocalAddr()); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 64)
		n, _, err := conn.ReadFrom(b)
		if err == nil && string(b[:n]) != "ping" {
			err = fmt.Errorf("%q", b[:n])
		}
		return err
	}
	if err := answers(o.conn); err != nil {
		t.Fatal(err)
	}
	// An open one goes with its way, as the selector does it.
	v.SelectOutbound("vpn")
	if answers(o.conn) == nil {
		t.Fatal("the old way's connection is still open")
	}
	o.conn.Close()

	// Whoever asked gave up: so does the opening, and TCP is no different.
	ctx, cancel := context.WithCancel(t.Context())
	done = open(ctx, v)
	time.Sleep(100 * time.Millisecond)
	cancel()
	if o := result(done, 2*time.Second); !errors.Is(o.err, context.Canceled) {
		t.Fatalf("given up: %v", o.err)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := v.DialContext(ctx, N.NetworkTCP, to); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("TCP given up: %v", err)
	}
	if v.openingNow() != 0 {
		t.Fatalf("left in the list: %d", v.openingNow())
	}
}
