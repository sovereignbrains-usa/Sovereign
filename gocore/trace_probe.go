package main

// The steps of box_trace (trace.go): what each one sends and how its failure
// is told apart. Every hello goes over a connection that counts what came
// back: one byte of an answer means the server heard it, whatever the
// handshake made of it - the difference between a cut line and a wrong key.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	boxtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/hysteria"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

const (
	traceStepTime = 5 * time.Second
	traceData     = 64 << 10 // what "way" downloads: a line that lets 16 KB of a connection through and no more shows
)

var traceWayTime = 15 * time.Second // the tests' is shorter

// What "line", "abroad", "ipv6", "sni" and "quicany" ask. By address: a DNS that
// fails must not read as a line that does. Variables for the tests.
var (
	traceHome   = []string{"77.88.8.8:443", "77.88.8.1:443"}            // Yandex's DNS over HTTPS
	traceAbroad = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"} // Cloudflare's, Google's, Quad9's
	traceIPv6   = []string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443", "[2a02:6b8::feed:ff]:443"}
	traceQUIC   = []traceQUICServer{{"1.1.1.1:443", "cloudflare-dns.com"}, {"8.8.8.8:443", "dns.google"}}
	traceName   = "ya.ru" // a name no one at home cuts
	traceURL    = fmt.Sprintf(speedURL, traceData)
)

type traceQUICServer struct{ address, name string }

// traceTarget: the server a way's packets really go to - the end of its
// detours (Shadowsocks over ShadowTLS dials the ShadowTLS server).
type traceTarget struct {
	address M.Socksaddr
	network string
	dial    option.DialerOptions
	tls     *option.OutboundTLSOptions // nil: no TLS of its own
	hidden  bool                       // Hysteria's obfs: a plain QUIC packet is dropped unanswered
	parrot  bool                       // Hysteria 2 hellos look like Chrome's unless told not to
	ports   []uint16                   // the server's other TCP ports in the configuration
}

func traceTargetOf(outbounds []option.Outbound, tag string) (*traceTarget, error) {
	find := func(tag string) *option.Outbound {
		for i := range outbounds {
			if outbounds[i].Tag == tag {
				return &outbounds[i]
			}
		}
		return nil
	}
	current := find(tag)
	if current == nil {
		return nil, errors.New("no server of its own")
	}
	for range 8 {
		wrapper, ok := current.Options.(option.DialerOptionsWrapper)
		if !ok {
			break
		}
		next := find(wrapper.TakeDialerOptions().Detour)
		if next == nil || next.Type == constant.TypeDirect {
			break
		}
		current = next
	}
	target := traceServer(*current)
	if target == nil {
		return nil, errors.New("no server of its own")
	}
	for _, other := range outbounds {
		peer := traceServer(other)
		if peer == nil || peer.network != N.NetworkTCP || peer.dial.Detour != "" ||
			!strings.EqualFold(peer.address.AddrString(), target.address.AddrString()) ||
			(target.network == N.NetworkTCP && peer.address.Port == target.address.Port) {
			continue
		}
		known := false
		for _, port := range target.ports {
			known = known || port == peer.address.Port
		}
		if !known && len(target.ports) < traceMaxPorts {
			target.ports = append(target.ports, peer.address.Port)
		}
	}
	return target, nil
}

// traceServer: an outbound's own server as configured; nil for one that has none.
func traceServer(outbound option.Outbound) *traceTarget {
	server, ok := outbound.Options.(option.ServerOptionsWrapper)
	if !ok {
		return nil
	}
	target := &traceTarget{address: server.TakeServerOptions().Build(), network: N.NetworkTCP}
	if wrapper, ok := outbound.Options.(option.DialerOptionsWrapper); ok {
		target.dial = wrapper.TakeDialerOptions()
	}
	if wrapper, ok := outbound.Options.(option.OutboundTLSOptionsWrapper); ok {
		if options := wrapper.TakeOutboundTLSOptions(); options != nil && options.Enabled {
			copied := *options
			target.tls = &copied
		}
	}
	quicTransport := func(transport *option.V2RayTransportOptions) {
		if transport != nil && transport.Type == constant.V2RayTransportTypeQUIC {
			target.network = N.NetworkUDP
		}
	}
	hops := func(ports []string) {
		if list, err := hysteria.ParsePorts(ports); err == nil && len(list) > 0 {
			target.address.Port = list[0]
		}
	}
	switch o := outbound.Options.(type) {
	case *option.Hysteria2OutboundOptions:
		target.network, target.hidden, target.parrot = N.NetworkUDP, o.Obfs != nil, !o.DisableChromeParrot
		hops(o.ServerPorts)
	case *option.HysteriaOutboundOptions:
		target.network, target.hidden = N.NetworkUDP, o.Obfs != ""
		hops(o.ServerPorts)
	case *option.TUICOutboundOptions:
		target.network = N.NetworkUDP
	case *option.NaiveOutboundOptions:
		if o.QUIC {
			target.network = N.NetworkUDP
		} else if target.tls != nil && target.tls.UTLS == nil {
			// It says hello as Chrome does, by a library of its own.
			target.tls.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"}
		}
	case *option.VLESSOutboundOptions:
		quicTransport(o.Transport)
	case *option.VMessOutboundOptions:
		quicTransport(o.Transport)
	case *option.TrojanOutboundOptions:
		quicTransport(o.Transport)
	}
	if !target.address.IsValid() || target.address.Port == 0 {
		return nil
	}
	return target
}

// traceConn counts what the other end sent.
type traceConn struct {
	net.Conn
	got  atomic.Int64
	last atomic.Int64 // when some of it came, Unix ns
}

func (c *traceConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.got.Add(int64(n))
		c.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// Winsock's numbers: Go's syscall.ECONNREFUSED on Windows is another one, invented.
const (
	wsaNetUnreach  = syscall.Errno(10051)
	wsaConnAborted = syscall.Errno(10053)
	wsaConnReset   = syscall.Errno(10054)
	wsaTimedOut    = syscall.Errno(10060)
	wsaConnRefused = syscall.Errno(10061)
	wsaHostUnreach = syscall.Errno(10065)
)

// traceKind: how a step failed that got `got` bytes back.
func traceKind(err error, got int64) string {
	var timeout net.Error
	silent := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, wsaTimedOut) || (errors.As(err, &timeout) && timeout.Timeout())
	switch {
	case got > 0 && silent:
		return "stalled"
	case got > 0 && (errors.Is(err, wsaConnReset) || errors.Is(err, wsaConnAborted)):
		return "cut"
	case got > 0:
		return "answered"
	case silent:
		return "silent"
	case errors.Is(err, wsaConnRefused):
		return "refused"
	case errors.Is(err, wsaConnReset), errors.Is(err, wsaConnAborted):
		return "reset"
	case errors.Is(err, wsaNetUnreach), errors.Is(err, wsaHostUnreach):
		return "unreachable"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "closed"
	}
	return "error"
}

func traceResult(id string, started time.Time, err error, got int64) traceStep {
	if err == nil {
		return traceStep{ID: id, OK: true, MS: max(1, time.Since(started).Milliseconds())}
	}
	return traceStep{ID: id, Kind: traceKind(err, got), Error: err.Error()}
}

type traceWalk struct {
	ctx      context.Context
	target   *traceTarget
	outbound adapter.Outbound
	via      adapter.Outbound
	found    func(step traceStep) // any goroutine
	address  M.Socksaddr          // the target's, its name resolved
}

// run: the line, the server's other ports and the way itself beside the
// steps to its server, which go one after another.
func (w *traceWalk) run() {
	var beside sync.WaitGroup
	along := func(id string, step func()) {
		beside.Add(1)
		go func() {
			defer beside.Done()
			defer catchPanic("trace "+id, func(message string) {
				w.found(traceStep{ID: id, Kind: "error", Error: message})
			})
			step()
		}()
	}
	along("line", func() { w.found(w.anyOf("line", traceHome)) })
	along("abroad", func() { w.found(w.anyOf("abroad", traceAbroad)) })
	along("way", func() {
		started := time.Now()
		first := w.way()
		if first.OK || first.Bytes > 0 || first.Kind == "error" || first.Kind == "answered" || time.Since(started) > traceStepTime {
			w.found(first) // what stayed silent this long was sent again by TCP itself
			return
		}
		second := w.way()
		second.Tries = 2
		w.found(second)
	})
	along("tcp", func() {
		if !w.resolve() {
			return
		}
		if w.address.Addr.Is6() && !w.address.Addr.Is4In6() {
			along("ipv6", func() { w.found(w.anyOf("ipv6", traceIPv6)) })
		}
		for _, port := range w.target.ports {
			along("port", func() {
				step := w.connect("port", M.Socksaddr{Addr: w.address.Addr, Port: port})
				step.Port = port
				w.found(step)
			})
		}
		if w.target.network == N.NetworkUDP {
			w.quicSteps()
		} else {
			w.tcpSteps()
		}
	})
	beside.Wait()
}

// again: a step lost once may be a lost packet; twice is an answer.
func again(step func() traceStep) traceStep {
	first := step()
	if first.OK || first.Kind == "error" || first.Kind == "answered" {
		return first
	}
	second := step()
	second.Tries = 2
	return second
}

func (w *traceWalk) resolve() bool {
	w.address = w.target.address
	if !w.address.IsDomain() {
		return true
	}
	ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
	defer cancel()
	started := time.Now()
	addresses, err := func() ([]netip.Addr, error) {
		options, err := dialer.NewDNSQueryOptions(ctx, w.target.dial.DomainResolver, false)
		if err != nil {
			return nil, err
		}
		return service.FromContext[adapter.DNSRouter](ctx).Lookup(ctx, w.address.Fqdn, options)
	}()
	if err == nil && len(addresses) == 0 {
		err = errors.New("no addresses")
	}
	w.found(traceResult("dns", started, err, 0))
	if err != nil {
		return false
	}
	address := addresses[0]
	for _, a := range addresses { // IPv4 first: a line without IPv6 is no cut
		if a.Is4() {
			address = a
			break
		}
	}
	w.address = M.Socksaddr{Addr: address, Port: w.address.Port}
	return true
}

// dial: by the way's own path, past the tunnel.
func (w *traceWalk) dial(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
	path, err := dialer.New(w.ctx, w.target.dial, false)
	if err != nil {
		return nil, err
	}
	return path.DialContext(ctx, network, to)
}

func (w *traceWalk) connect(id string, to M.Socksaddr) traceStep {
	ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
	defer cancel()
	started := time.Now()
	conn, err := w.dial(ctx, N.NetworkTCP, to)
	if err == nil {
		conn.Close()
	}
	return traceResult(id, started, err, 0)
}

// anyOf: the first of `addresses` to take a connection; a failure when none did.
func (w *traceWalk) anyOf(id string, addresses []string) traceStep {
	steps := make(chan traceStep, len(addresses))
	for _, address := range addresses {
		go func() {
			defer catchPanic("trace "+id, func(message string) { steps <- traceStep{ID: id, Kind: "error", Error: message} })
			steps <- w.connect(id, M.ParseSocksaddr(address))
		}()
	}
	var last traceStep
	for range addresses {
		if last = <-steps; last.OK {
			return last
		}
	}
	return last
}

func (w *traceWalk) tcpSteps() {
	tcp := again(func() traceStep { return w.connect("tcp", w.address) })
	w.found(tcp)
	if !tcp.OK {
		w.through(false)
		return
	}
	if w.target.tls == nil {
		return
	}
	hello := again(func() traceStep {
		return w.hello("tls", *w.target.tls, func(ctx context.Context) (net.Conn, error) {
			return w.dial(ctx, N.NetworkTCP, w.address)
		})
	})
	w.found(hello)
	if hello.OK || hello.Kind == "answered" || hello.Kind == "error" {
		return
	}
	if hello.midway() { // its beginning came under this name too: another one's shows nothing
		w.through(true)
		return
	}
	w.found(w.otherName())
	w.through(false)
}

// midway: an answer that began and didn't end.
func (s traceStep) midway() bool { return s.Kind == "stalled" || s.Kind == "cut" }

// hello: a TLS handshake as the way makes it.
func (w *traceWalk) hello(id string, options option.OutboundTLSOptions, dial func(ctx context.Context) (net.Conn, error)) traceStep {
	ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
	defer cancel()
	config, err := w.config(ctx, options)
	if err != nil {
		return traceStep{ID: id, Kind: "error", Error: err.Error()}
	}
	conn, err := dial(ctx)
	if err != nil {
		return traceResult(id, time.Now(), err, 0)
	}
	counted := &traceConn{Conn: conn}
	defer counted.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = counted.SetDeadline(deadline)
	}
	started := time.Now()
	_, err = boxtls.ClientHandshake(ctx, counted, config)
	return traceResult(id, started, err, counted.got.Load())
}

func (w *traceWalk) config(ctx context.Context, options option.OutboundTLSOptions) (boxtls.Config, error) {
	return boxtls.NewClientWithOptions(boxtls.ClientOptions{
		Context:        w.ctx,
		Logger:         log.NewNOPFactory().Logger(),
		ServerAddress:  w.target.address.AddrString(),
		Options:        options,
		DomainResolver: w.target.dial.DomainResolver,
	})
}

// otherName: a plain hello to the same address under a name nobody cuts. Any
// answer will do, a refusal too: the hello got there and back.
func (w *traceWalk) otherName() traceStep {
	ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
	defer cancel()
	conn, err := w.dial(ctx, N.NetworkTCP, w.address)
	if err != nil {
		return traceResult("sni", time.Now(), err, 0)
	}
	counted := &traceConn{Conn: conn}
	defer counted.Close()
	started := time.Now()
	// #nosec G402 -- nothing is sent over it: only whether an answer comes
	err = tls.Client(counted, &tls.Config{ServerName: traceName, InsecureSkipVerify: true}).HandshakeContext(ctx)
	if counted.got.Load() > 0 {
		err = nil
	}
	return traceResult("sni", started, err, 0)
}

// through: the server asked by way of another one. Only an answer says
// anything: a way's dial succeeds before its far end has connected, and what
// fails there may be that way's own. `whole`: the answer broke off midway
// without it, so its beginning alone says nothing.
func (w *traceWalk) through(whole bool) {
	if w.via == nil {
		return
	}
	var step traceStep
	switch {
	case w.target.network == N.NetworkUDP:
		if w.target.hidden {
			return
		}
		step = w.versions("through", func(ctx context.Context) (net.Conn, error) {
			return w.via.DialContext(ctx, N.NetworkUDP, w.address)
		})
	case w.target.tls != nil:
		step = w.hello("through", *w.target.tls, func(ctx context.Context) (net.Conn, error) {
			return w.via.DialContext(ctx, N.NetworkTCP, w.address)
		})
		if step.Kind == "answered" || (!whole && step.midway()) {
			step = traceStep{ID: "through", OK: true}
		}
	default:
		return
	}
	w.found(step)
}

func (w *traceWalk) quicSteps() {
	if w.target.tls == nil {
		return
	}
	alive := false
	if !w.target.hidden {
		direct := func(ctx context.Context) (net.Conn, error) { return w.dial(ctx, N.NetworkUDP, w.address) }
		w.found(w.versions("version", direct))
		hello := again(func() traceStep { return w.quicHello(direct) })
		w.found(hello)
		alive = hello.OK || hello.Kind == "answered" || hello.Kind == "error" || hello.midway()
	}
	if alive {
		return
	}
	other := w.quicAny()
	w.found(other)
	if !other.OK {
		w.found(w.anyUDP())
	}
	w.through(false)
}

// quicHello: a QUIC handshake with the way's TLS.
func (w *traceWalk) quicHello(dial func(ctx context.Context) (net.Conn, error)) traceStep {
	ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
	defer cancel()
	config, err := w.config(ctx, *w.target.tls)
	if err != nil {
		return traceStep{ID: "quic", Kind: "error", Error: err.Error()}
	}
	if len(config.NextProtos()) == 0 {
		config.SetNextProtos([]string{"h3"})
	}
	conn, err := dial(ctx)
	if err != nil {
		return traceResult("quic", time.Now(), err, 0)
	}
	counted := &traceConn{Conn: conn}
	defer counted.Close()
	started := time.Now()
	session, err := qtls.Dial(ctx, counted, config, &quic.Config{EnableDatagrams: true, ChromeParrot: w.target.parrot})
	if err == nil {
		_ = session.CloseWithError(0, "")
	}
	return traceResult("quic", started, err, counted.got.Load())
}

// quicAny: a real QUIC hello to servers everyone knows: silent too - it is
// QUIC the line cuts, not this server.
func (w *traceWalk) quicAny() traceStep {
	steps := make(chan traceStep, len(traceQUIC))
	for _, server := range traceQUIC {
		go func() {
			defer catchPanic("trace quicany", func(message string) {
				steps <- traceStep{ID: "quicany", Kind: "error", Error: message}
			})
			steps <- func() traceStep {
				ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
				defer cancel()
				conn, err := w.dial(ctx, N.NetworkUDP, M.ParseSocksaddr(server.address))
				if err != nil {
					return traceResult("quicany", time.Now(), err, 0)
				}
				counted := &traceConn{Conn: conn}
				defer counted.Close()
				started := time.Now()
				// #nosec G402 -- nothing is sent over it: only whether an answer comes
				session, err := quic.DialConn(ctx, counted, &tls.Config{ServerName: server.name,
					NextProtos: []string{"h3"}, InsecureSkipVerify: true}, &quic.Config{})
				if err == nil {
					_ = session.CloseWithError(0, "")
				} else if counted.got.Load() > 0 {
					err = nil
				}
				return traceResult("quicany", started, err, 0)
			}()
		}()
	}
	var last traceStep
	for range traceQUIC {
		if last = <-steps; last.OK {
			return last
		}
	}
	return last
}

// anyUDP: whether any UDP comes back on this line: a STUN server's answer.
func (w *traceWalk) anyUDP() traceStep {
	path, err := dialer.New(w.ctx, option.DialerOptions{}, true)
	if err != nil {
		return traceStep{ID: "udp", Kind: "error", Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
	defer cancel()
	result := probeUDP(ctx, path, []string{N.NetworkUDP})
	if result.Error != "" {
		return traceStep{ID: "udp", Kind: "silent", Error: result.Error}
	}
	return traceStep{ID: "udp", OK: true, MS: max(1, result.Delay.Milliseconds())}
}

// versions: a QUIC packet of a version there isn't. A server answers it with
// the ones it knows (RFC 9000, 6.1) before any handshake: the port is
// reached, and by a packet no filter of hellos knows.
func (w *traceWalk) versions(id string, dial func(ctx context.Context) (net.Conn, error)) traceStep {
	ctx, cancel := context.WithTimeout(w.ctx, traceStepTime)
	defer cancel()
	conn, err := dial(ctx)
	if err != nil {
		return traceResult(id, time.Now(), err, 0)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
	}
	packet, ours := versionProbe()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		defer catchPanic("trace versions", nil)
		for range 3 {
			if _, err := conn.Write(packet); err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(700 * time.Millisecond):
			}
		}
	}()
	defer func() {
		cancel()
		<-sent
	}()
	started := time.Now()
	buffer := make([]byte, 1500)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return traceResult(id, started, err, 0)
		}
		if versionAnswer(buffer[:n], ours) {
			return traceResult(id, started, nil, 0)
		}
	}
}

const traceVersion = 0x1a2a3a4a // of the form reserved to make a server name its own

func versionProbe() (packet, ours []byte) {
	packet = make([]byte, 1200) // a shorter one goes unanswered
	_, _ = rand.Read(packet)
	packet[0] |= 0xc0
	binary.BigEndian.PutUint32(packet[1:], traceVersion)
	packet[5] = 8  // the server's id: random
	packet[14] = 8 // ours
	return packet, packet[15:23]
}

func versionAnswer(packet, ours []byte) bool {
	return len(packet) >= 6+len(ours) && packet[0]&0x80 != 0 && binary.BigEndian.Uint32(packet[1:]) == 0 &&
		int(packet[5]) == len(ours) && bytes.Equal(packet[6:6+len(ours)], ours)
}

// way: the outbound itself, as a page would use it: the answer and all of its data.
func (w *traceWalk) way() traceStep {
	ctx, cancel := context.WithTimeout(w.ctx, traceWayTime)
	defer cancel()
	var counted atomic.Pointer[traceConn]
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			conn, err := w.outbound.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(addr))
			if err != nil {
				return nil, err
			}
			seen := &traceConn{Conn: conn}
			counted.Store(seen)
			return eofConn{seen}, nil
		},
		TLSClientConfig: &tls.Config{Time: ntp.TimeFuncFromContext(ctx), RootCAs: adapter.RootPoolFromContext(ctx)},
	}
	defer transport.CloseIdleConnections()
	started := time.Now()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return traceStep{ID: "way", Kind: "error", Error: err.Error()}
	}
	request.Header.Set("User-Agent", "sing-box "+constant.Version)
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return traceResult("way", started, errors.Unwrap(err), 0) // without the address asked
	}
	defer response.Body.Close()
	got, err := io.Copy(io.Discard, io.LimitReader(response.Body, traceData))
	step := traceResult("way", started, err, max(1, got))
	if conn := counted.Load(); step.Kind == "stalled" && conn != nil &&
		time.Since(time.Unix(0, conn.last.Load())) < traceWayTime/3 {
		step.Kind = "slow" // data was still coming
	}
	step.Bytes = got
	return step
}
