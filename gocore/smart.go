package main

// Smart routing, its first step (04.11.2026): the client decides the way of
// a site itself instead of the user's lists. An outbound of our own,
// "sov-smart", sits where a rule would name "direct" or the proxy; for a TLS
// connection to a name it knows nothing about it sends the client's hello
// down every way at once and keeps the first way, in the order given, whose
// server answered with a TLS handshake. What the race decided is remembered
// for the name, so the next connection goes straight there.
//
// Why the hello and not a plain dial: Russia's DPI lets the TCP handshake
// through and cuts the connection on the ClientHello's SNI (a reset, or
// silence), so a connect that succeeds says nothing; the server's first
// record does. The router hands an outbound that is an
// adapter.ConnectionHandler the whole connection (route.go), the sniffed
// hello still cached in it - that is what lets the race live in an outbound
// and not in a fork of sing-box.
//
// The "16 KB" cut (a handshake let through, the server's data dropped after
// the first ~16 KB - by the server's address, its hosting) a race can't see:
// a way with a way after it is watched (cutConn) - the server's data stopped
// in the middle of a TLS record while the client waits for it - and the name
// and the address go to the next way; that connection is lost, the next goes
// there (04.11.2026).
//
// A slowdown (records that come in drops: YouTube held to ~16 KB/s) is read
// the same way, from the waits in the middle of records (cutConn, 04.11.2026).
// Not yet: a site refusing the server's country.

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	smartType      = "sov-smart"
	smartRaceWait  = 3 * time.Second // how long a way may stay silent after the hello
	smartHelloWait = 2 * time.Second // the client's hello, if the sniffer hasn't kept it
	smartGraceWait = time.Second     // a silent way's wait once a later way answered
	smartHelloMax  = 16 * 1024       // a ClientHello with a post-quantum share is ~1.8 KB
	smartRemember  = 6 * time.Hour   // a verdict asked again after this
	smartKeep      = 4096            // names remembered
	smartKeepLow   = smartKeep * 7 / 8
	smartWatchMax  = 64 * 1024 // the cut is looked for in the server's first bytes, this many
	tlsRecordMax   = 18432     // 2^14 and the most a cipher adds
	tlsHandshake   = 0x16      // TLS record type of a ServerHello
	tlsAlert       = 0x15
)

// smartOptions: the ways, the preferred first ("direct" first: only what
// direct can't open goes through the server; the proxy first: only what the
// server can't open goes direct), and the race's patience in milliseconds.
type smartOptions struct {
	Outbounds []string `json:"outbounds"`
	RaceMS    int      `json:"race_ms,omitempty"`
}

func registerSmart(registry *outbound.Registry) {
	outbound.Register[smartOptions](registry, smartType, newSmart)
}

// coreContext is include.Context with three outbound types more, "sov-smart",
// "sov-auto" (auto.go) and "sov-via" (via.go), the DNS guard, and a WireGuard
// behind a detour that doesn't hold the start (warpstart.go):
// a config without it parses and runs exactly as `sing-box run` would - but for
// what a service that is SYSTEM does for nobody's configuration (limits.go).
func coreContext(ctx context.Context) context.Context {
	forgetLive() // a new box: the old one's are gone
	outbounds := include.OutboundRegistry()
	registerSmart(outbounds)
	registerAuto(outbounds)
	registerVia(outbounds)
	transports := include.DNSTransportRegistry()
	registerGuard(transports)
	endpoints := include.EndpointRegistry()
	registerLateWireGuard(endpoints)
	ctx = service.ContextWith[adapter.SecurityPolicy](ctx, noSystemFeatures{})
	return box.Context(ctx, include.InboundRegistry(), outbounds, endpoints,
		transports, include.ServiceRegistry(), include.CertificateProviderRegistry())
}

type smartOutbound struct {
	outbound.Adapter
	ctx         context.Context
	logger      logger.ContextLogger
	manager     adapter.OutboundManager
	connections adapter.ConnectionManager
	tags        []string
	ways        []adapter.Outbound
	wait        time.Duration
}

var (
	_ adapter.ConnectionHandler = (*smartOutbound)(nil)
	_ adapter.Lifecycle         = (*smartOutbound)(nil)
)

func newSmart(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options smartOptions) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("missing outbounds")
	}
	wait := smartRaceWait
	if options.RaceMS > 0 {
		wait = time.Duration(options.RaceMS) * time.Millisecond
	}
	return &smartOutbound{
		Adapter:     outbound.NewAdapter(smartType, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:         ctx,
		logger:      logger,
		manager:     service.FromContext[adapter.OutboundManager](ctx),
		connections: service.FromContext[adapter.ConnectionManager](ctx),
		tags:        options.Outbounds,
		wait:        wait,
	}, nil
}

func (s *smartOutbound) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	for i, tag := range s.tags {
		way, loaded := s.manager.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		s.ways = append(s.ways, way)
	}
	smartLiveMu.Lock()
	smartLive[s.Tag()] = s
	smartLiveMu.Unlock()
	s.followNetwork()
	return nil
}

// followNetwork: the memory is the one of the network the machine is on,
// and changes with it (home, a hotspot).
func (s *smartOutbound) followNetwork() {
	manager := service.FromContext[adapter.NetworkManager](s.ctx)
	if manager == nil {
		return
	}
	monitor := manager.InterfaceMonitor()
	if monitor == nil {
		return
	}
	smartMemo.switchNet(smartNetKey(monitor.DefaultInterface()), time.Now())
	monitor.RegisterCallback(func(ifc *control.Interface, _ int) {
		smartMemo.switchNet(smartNetKey(ifc), time.Now())
	})
}

// The running box's smart outbounds by tag: box_flows and box_route tell a
// connection's real way by them, not "sov-smart".
var (
	smartLiveMu sync.Mutex
	smartLive   = map[string]*smartOutbound{}
)

// smartWay: for a connection a rule sent to the smart outbound `tag`, the
// way it went (taken.go); not noted, the one it would go - remembered for its
// name, else the preferred. False: `tag` is no smart outbound.
func smartWay(tag string, metadata *adapter.InboundContext) (adapter.Outbound, bool) {
	smartLiveMu.Lock()
	s := smartLive[tag]
	smartLiveMu.Unlock()
	if s == nil || len(s.ways) == 0 {
		return nil, false
	}
	if taken := s.indexOf(takenSmart.of(metadata)); taken >= 0 {
		return s.ways[taken], true
	}
	return s.wayOf(metadata), true
}

// verdictOf: the way remembered for the connection's address (a cut: every
// name there is cut), else for its hoster (a cut on one Cloudflare address:
// every one is, smart_hosters.go), else for its name.
func verdictOf(metadata *adapter.InboundContext, now time.Time) (string, bool) {
	if tag, ok := smartMemo.verdict(smartIPKey(metadata), now); ok {
		return tag, true
	}
	if tag, ok := smartMemo.verdict(smartHosterKey(metadata), now); ok {
		return tag, true
	}
	return smartMemo.verdict(smartKey(metadata), now)
}

// wayOf: the remembered way for the connection, else the preferred.
func (s *smartOutbound) wayOf(metadata *adapter.InboundContext) adapter.Outbound {
	if tag, ok := verdictOf(metadata, time.Now()); ok {
		return s.byTag(tag)
	}
	return s.ways[0]
}

// way: wayOf the connection in ctx.
func (s *smartOutbound) way(ctx context.Context) adapter.Outbound {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		return s.ways[0]
	}
	way := s.wayOf(metadata)
	takenSmart.note(metadata, way.Tag())
	return way
}

// smartIPKey: the connection's address as a memory key, "ip:1.2.3.4", or "".
func smartIPKey(metadata *adapter.InboundContext) string {
	if !metadata.Destination.IsIP() {
		return ""
	}
	return "ip:" + metadata.Destination.Addr.Unmap().String()
}

// watched: `way` (the index-th) with its connections watched for the cut,
// when a way after it is left to fall to; else `way` itself.
func (s *smartOutbound) watched(index int, key string, metadata *adapter.InboundContext) N.Dialer {
	if index < 0 || index+1 >= len(s.ways) {
		return s.ways[max(index, 0)]
	}
	return s.watch(index, key, metadata)
}

func (s *smartOutbound) watch(index int, key string, metadata *adapter.InboundContext) *cutWatchDialer {
	way, network := s.ways[index], smartMemo.network()
	return &cutWatchDialer{
		Dialer:  way,
		stall:   s.wait,
		onCut:   s.onCut(index, key, metadata),
		onSlow:  s.onSlow(index, key, metadata),
		onMute:  func() { smartMemo.doubt(network, key, way.Tag()) },
		answers: func(destination M.Socksaddr) (bool, bool) { return s.answers(index, key, destination) },
	}
}

// answers: whether `destination` still says a word by the way `index`, and
// whether quickly (wayAnswers). The way after it is asked at the same time:
// that one quick and this one silent, the line is up and it is this way that
// is dead - as good as a quick answer after which nothing comes.
func (s *smartOutbound) answers(index int, key string, destination M.Socksaddr) (up, quick bool) {
	next := make(chan bool, 1)
	go func() {
		_, quick := wayAnswers(s.ctx, s.ways[index+1], key, destination, s.wait)
		next <- quick
	}()
	up, quick = wayAnswers(s.ctx, s.ways[index], key, destination, s.wait)
	if !up && <-next {
		return true, true
	}
	return up, quick
}

// onCut: what a cut on the index-th way does - the name and the address
// remembered for the next way.
func (s *smartOutbound) onCut(index int, key string, metadata *adapter.InboundContext) func() {
	return s.stopped(index, key, metadata, "cut")
}

// onSlow: what a slowdown on the index-th way does - the same, remembered
// as "slow".
func (s *smartOutbound) onSlow(index int, key string, metadata *adapter.InboundContext) func() {
	return s.stopped(index, key, metadata, "slow")
}

// stopped: what a cut or a slowdown on the index-th way does - the name and
// the address remembered for the next way, and, when it was the direct way
// and the address is a hoster's the country cuts whole, the hoster too.
func (s *smartOutbound) stopped(index int, key string, metadata *adapter.InboundContext, why string) func() {
	from, next := s.ways[index].Tag(), s.ways[index+1].Tag()
	ip := smartIPKey(metadata)
	hoster := ""
	if s.ways[index].Type() == constant.TypeDirect {
		hoster = smartHosterKey(metadata)
	}
	network := smartMemo.network()
	return func() {
		now := time.Now()
		smartMemo.rememberOn(network, key, next, why, now)
		smartMemo.rememberOn(network, ip, next, why, now)
		smartMemo.rememberOn(network, hoster, next, why, now)
		s.logger.Info("smart: ", key, " ", ip, " ", hoster, " ", why, " after the handshake on ", from, ", now via ", next)
	}
}

func (s *smartOutbound) indexOf(tag string) int {
	for i, way := range s.ways {
		if way.Tag() == tag {
			return i
		}
	}
	return -1
}

func (s *smartOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return s.way(ctx).DialContext(ctx, network, destination)
}

func (s *smartOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return s.way(ctx).ListenPacket(ctx, destination)
}

// smartKey: the name a connection is for, lowercased, or "".
func smartKey(metadata *adapter.InboundContext) string {
	name := metadata.Domain
	if name == "" {
		name = metadata.Destination.Fqdn
	}
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func (s *smartOutbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	// Every connection the smart route takes runs this on sing-box's own
	// goroutine, where nothing would stop a panic short of the service: it
	// ends this connection instead. Once: whoever got onClose before the
	// panic may have called it already.
	if onClose != nil {
		onClose = N.OnceClose(onClose)
	}
	defer catchPanic("smart: "+metadata.Destination.String(), func(message string) {
		conn.Close()
		if onClose != nil {
			onClose(E.New(message))
		}
	})
	key := smartKey(&metadata)
	now := time.Now()
	network := smartMemo.network()
	if tag, ok := verdictOf(&metadata, now); ok {
		takenSmart.note(&metadata, s.byTag(tag).Tag())
		var dialer N.Dialer = s.byTag(tag)
		if metadata.Protocol == constant.ProtocolTLS {
			dialer = s.watched(s.indexOf(tag), key, &metadata)
		}
		s.connections.NewConnection(ctx, dialer, conn, metadata, onClose)
		return
	}
	// Only what the sniffer saw as TLS races: a protocol whose server speaks
	// first (SSH, SMTP) would wait for a hello that never comes.
	if key == "" || metadata.Protocol != constant.ProtocolTLS || len(s.ways) < 2 {
		s.connections.NewConnection(ctx, s.dialFallback(&metadata), conn, metadata, onClose)
		return
	}
	hello := buf.NewSize(smartHelloMax)
	_ = conn.SetReadDeadline(now.Add(smartHelloWait))
	_, err := hello.ReadOnceFrom(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || hello.IsEmpty() || hello.Byte(0) != tlsHandshake {
		// Not TLS (or the client said nothing): the preferred way, the bytes
		// read given back.
		s.connections.NewConnection(ctx, s.dialFallback(&metadata), bufio.NewCachedConn(conn, hello), metadata, onClose)
		return
	}
	dialers := make([]N.Dialer, len(s.ways))
	for i, way := range s.ways {
		dialers[i] = way
	}
	result := raceWays(adapter.WithContext(ctx, &metadata), dialers, metadata.Destination, hello.Bytes(), s.wait)
	if result.index < 0 {
		// Nothing answered: the preferred way as usual, its error the one
		// the user sees; nothing remembered, the next connection races again.
		s.logger.InfoContext(ctx, "smart: ", key, " answered by no way (", strings.Join(result.why, ", "), ")")
		takenSmart.note(&metadata, s.ways[0].Tag())
		s.connections.NewConnection(ctx, s.ways[0], bufio.NewCachedConn(conn, hello), metadata, onClose)
		return
	}
	hello.Release()
	tag := s.ways[result.index].Tag()
	why := ""
	if result.index > 0 {
		why = strings.Join(result.why[:result.index], ", ")
	}
	takenSmart.note(&metadata, tag)
	smartMemo.rememberOn(network, key, tag, why, now)
	if why != "" {
		s.logger.InfoContext(ctx, "smart: ", key, " via ", tag, ": ", why)
	}
	won := result.conn
	if result.index+1 < len(s.ways) {
		won = s.watch(result.index, key, &metadata).over(won, metadata.Destination)
	}
	s.connections.NewConnection(ctx, &preDialed{conn: won}, conn, metadata, onClose)
}

// dialFallback: the dialer for what is not TLS (Telegram's own protocol, SSH,
// mail): no hello to race, so the way is found by the dialing itself.
func (s *smartOutbound) dialFallback(metadata *adapter.InboundContext) N.Dialer {
	if len(s.ways) < 2 {
		return s.ways[0]
	}
	return &fallbackDialer{ways: s.ways, wait: s.wait, ip: smartIPKey(metadata), network: smartMemo.network(), logger: s.logger,
		took: func(tag string) { takenSmart.note(metadata, tag) }}
}

// fallbackDialer: each way in turn, the connect given `wait` (the last, the
// whole of the caller's patience). An address blocked by IP gives no answer
// to the connect at all - the way after it takes the connection, and the
// address is remembered for it ("dial"), so the next connection there goes
// straight. Nothing is learned of a name: what answered on the way is not
// known to be the same site, only the address.
type fallbackDialer struct {
	ways    []adapter.Outbound
	wait    time.Duration
	ip      string
	network string // the one the machine was on as the connection came (smartMemory.network)
	logger  log.ContextLogger
	took    func(tag string) // nil: nobody asks
}

func (d *fallbackDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var last error
	for i, way := range d.ways {
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if i+1 < len(d.ways) && N.NetworkName(network) == N.NetworkTCP {
			attempt, cancel = context.WithTimeout(ctx, d.wait)
		}
		conn, err := way.DialContext(attempt, network, destination)
		cancel()
		if err == nil {
			if d.took != nil {
				d.took(way.Tag())
			}
			if i > 0 && d.ip != "" {
				smartMemo.rememberOn(d.network, d.ip, way.Tag(), "dial", time.Now())
				d.logger.InfoContext(ctx, "smart: ", d.ip, " did not connect on ", d.ways[0].Tag(), " (", failure(last), "), now via ", way.Tag())
			}
			return conn, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

func (d *fallbackDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.ways[0].ListenPacket(ctx, destination)
}

// cutWatchDialer: a way whose connections are watched for the cut.
type cutWatchDialer struct {
	N.Dialer
	stall   time.Duration
	onCut   func()
	onSlow  func()
	onMute  func()                                         // cutConn's; also a connection that does not open. nil: nobody asks
	answers func(destination M.Socksaddr) (up, quick bool) // smartOutbound.answers; nil: a stall is a cut
}

func (d *cutWatchDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		if d.onMute != nil && ctx.Err() == nil {
			d.onMute()
		}
		return nil, err
	}
	if N.NetworkName(network) != N.NetworkTCP {
		return conn, nil
	}
	return d.over(conn, destination), nil
}

// over: `conn`, a connection this way made to `destination`, watched.
func (d *cutWatchDialer) over(conn net.Conn, destination M.Socksaddr) net.Conn {
	c := newCutConn(conn, d.stall, d.onCut, d.onSlow)
	c.onMute = d.onMute
	if d.answers != nil {
		c.alive = func() (bool, bool) { return d.answers(destination) }
	}
	return c
}

// wayAnswers: whether a word comes back from `destination` by `way` within
// `wait`, and whether it came sooner than a lost packet is sent again. Asked
// with a TLS hello for the same name: a proxy's dial alone may succeed with
// nobody there. What the server is doesn't matter, so nothing is verified.
func wayAnswers(ctx context.Context, way N.Dialer, name string, destination M.Socksaddr, wait time.Duration) (up, quick bool) {
	defer catchPanic("smart: a way asked again", func(string) { up, quick = false, false })
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	conn, err := way.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return false, false
	}
	defer conn.Close()
	heard := &heardConn{Conn: conn}
	//nolint:gosec // nothing is sent by it or believed of it
	_ = tls.Client(heard, &tls.Config{ServerName: name, InsecureSkipVerify: true}).HandshakeContext(ctx)
	if heard.first.IsZero() {
		return false, false
	}
	return true, heard.first.Sub(started) < smartGrace(wait)
}

// heardConn: when the first byte came back; it ends there, nothing more is asked.
type heardConn struct {
	net.Conn
	first time.Time
}

func (h *heardConn) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	if n > 0 {
		h.first = time.Now()
		return 0, io.EOF
	}
	return n, err
}

// cutConn: a server's connection whose first smartWatchMax bytes are read as
// TLS records. A Read waiting `stall` with a record begun and not finished
// is the cut: an idle server stops between records, a client not reading
// (its own Read not called) is no stall. onCut is called once and the
// connection closed - the client sees it end, and its next one goes the
// next way.
//
// The user's own line gone for a few seconds stops a record in the middle
// too, and one such stop sent every Cloudflare site the other way for six
// hours. So the way is asked first (alive): not a word by it is no cut, and a
// word slow to come is an outage just over or a poor line - the connection
// has another `stall` to go on by itself.
//
// A server that says nothing to the hello, or hangs up on it, by a way
// remembered as good for the name: onMute, and the next connection asks every
// way again. A site blocked in the middle of the day didn't open for six
// hours.
type cutConn struct {
	net.Conn
	stall  time.Duration
	onCut  func()
	onMute func()                  // nil: nobody asks
	alive  func() (up, quick bool) // nil: taken for alive

	mu      sync.Mutex
	timer   *time.Timer
	done    bool // not watched any more: past smartWatchMax, not TLS, closed or cut
	total   int
	head    [5]byte // the record header being read
	headN   int
	left    int // the current record's bytes still to come
	reading bool
	since   time.Time // the Read waiting began

	// The slowdown (a record that comes, but in drops - YouTube held to
	// ~16 KB/s): only the Reads begun in the middle of a record count, the
	// time they waited and the bytes they brought. A connection idle between
	// records (keep-alive) waits for nothing the server owes it.
	onSlow   func() // nil: the slowdown isn't looked for
	waitMid  time.Duration
	bytesMid int
}

// The slowdown: at least smartSlowWindow of waiting in the middle of records,
// at least smartSlowMin bytes in it, less than smartSlowRate bytes a second.
// Var, not const: the tests shorten the window.
var (
	smartSlowWindow = 4 * time.Second
	smartSlowMin    = 4096
	smartSlowRate   = 16.0 * 1024
)

func watchCut(conn net.Conn, stall time.Duration, onCut func()) net.Conn {
	return watchSlow(conn, stall, onCut, nil)
}

// watchSlow: watchCut that also calls onSlow (once, the connection closed)
// on a slowdown; nil onSlow looks for the cut only.
func watchSlow(conn net.Conn, stall time.Duration, onCut, onSlow func()) net.Conn {
	return newCutConn(conn, stall, onCut, onSlow)
}

func newCutConn(conn net.Conn, stall time.Duration, onCut, onSlow func()) *cutConn {
	c := &cutConn{Conn: conn, stall: stall, onCut: onCut, onSlow: onSlow}
	c.timer = time.AfterFunc(time.Hour, c.check)
	c.timer.Stop()
	return c
}

func (c *cutConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	watching := !c.done
	mid := false
	if watching {
		c.reading = true
		c.since = time.Now()
		mid = c.left > 0 || c.headN > 0
		c.timer.Reset(c.stall)
	}
	c.mu.Unlock()
	n, err := c.Conn.Read(p)
	if !watching {
		return n, err
	}
	c.mu.Lock()
	c.reading = false
	c.timer.Stop()
	slow, mute := false, false
	if !c.done {
		if mid && c.onSlow != nil {
			c.waitMid += time.Since(c.since)
			c.bytesMid += n
		}
		c.feed(p[:n])
		if err != nil || c.total > smartWatchMax {
			c.done = true
			mute = c.total == 0 && c.onMute != nil
		} else if c.slowNow() {
			c.done = true
			slow = true
		}
	}
	c.mu.Unlock()
	if slow {
		c.onSlow()
		_ = c.Conn.Close() // what came is given; the next Read ends
	}
	if mute {
		c.onMute()
	}
	return n, err
}

// slowNow: the record stream is held down. The lock is held.
func (c *cutConn) slowNow() bool {
	return c.onSlow != nil && !c.done && c.waitMid >= smartSlowWindow && c.bytesMid >= smartSlowMin &&
		float64(c.bytesMid) < smartSlowRate*c.waitMid.Seconds()
}

// feed: the record state after `b` from the server.
func (c *cutConn) feed(b []byte) {
	c.total += len(b)
	for len(b) > 0 {
		if c.left > 0 {
			k := min(c.left, len(b))
			c.left -= k
			b = b[k:]
			continue
		}
		k := copy(c.head[c.headN:], b)
		c.headN += k
		b = b[k:]
		if c.headN < len(c.head) {
			return
		}
		c.headN = 0
		c.left = int(c.head[3])<<8 | int(c.head[4])
		if c.head[0] < 20 || c.head[0] > 23 || c.left > tlsRecordMax {
			c.done = true // not TLS: nothing to tell a cut by
			return
		}
	}
}

// stalled: the Read begun at `since` still waits. The lock is held.
func (c *cutConn) stalled(since time.Time) bool {
	return !c.done && c.reading && c.since.Equal(since) && time.Since(since) >= c.stall-50*time.Millisecond
}

func (c *cutConn) check() {
	c.mu.Lock()
	since := c.since
	stalled, silent, mid := c.stalled(since), c.total == 0, c.left > 0 || c.headN > 0
	c.mu.Unlock()
	if stalled && silent && c.onMute != nil {
		c.onMute()
	}
	if !stalled || !mid {
		return
	}
	up, quick := true, true
	if c.alive != nil {
		up, quick = c.alive()
	}
	if up && !quick {
		time.Sleep(c.stall)
	}
	c.mu.Lock()
	cut := up && c.stalled(since)
	if cut || !quick {
		c.done = true // after an outage the waits say nothing of a slowdown either
	}
	c.mu.Unlock()
	if cut {
		c.onCut()
		_ = c.Conn.Close()
	} else if !up && c.onMute != nil {
		c.onMute()
	}
}

func (c *cutConn) Close() error {
	c.mu.Lock()
	c.done = true
	c.timer.Stop()
	c.mu.Unlock()
	return c.Conn.Close()
}

// Only the server's side is watched: what the client sends goes to the connection itself. sing-box
// looks for its CloseWrite through these two; without them a client that closed its side after the
// request had the whole connection closed, the answer lost. No Upstream(): that would take the
// Reads past the watch as well.
func (c *cutConn) UpstreamWriter() any     { return c.Conn }
func (c *cutConn) WriterReplaceable() bool { return true }

func (s *smartOutbound) byTag(tag string) adapter.Outbound {
	for _, way := range s.ways {
		if way.Tag() == tag {
			return way
		}
	}
	return s.ways[0]
}

// raceResult: the way kept (-1: none), its connection with the server's
// first bytes given back, and for each way why it lost ("" - it answered or
// wasn't waited for).
type raceResult struct {
	index int
	conn  net.Conn
	why   []string
}

type wayAnswer struct {
	index int
	conn  net.Conn
	first *buf.Buffer
	why   string
}

// raceWays sends `hello` down every dialer at once and keeps the first in
// their order whose server answered with a TLS handshake record within
// `wait`: a way is chosen once every way before it has failed - or, a later
// way having answered, stayed silent for the grace more. The others are
// closed as they come.
func raceWays(ctx context.Context, dialers []N.Dialer, destination M.Socksaddr, hello []byte, wait time.Duration) raceResult {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	answers := make(chan wayAnswer, len(dialers))
	for i, dialer := range dialers {
		go func() { answers <- tryWay(ctx, i, dialer, destination, hello, wait) }()
	}
	result := raceResult{index: -1, why: make([]string, len(dialers))}
	got := make([]*wayAnswer, len(dialers))
	failed := make([]bool, len(dialers))
	next := 0 // the way the choice waits for: all before it failed
	// A later way answered while an earlier one is silent: the earlier gets
	// `grace` more, not the whole wait. DPI that drops the hello stays silent
	// to the end, and a server reached directly answers sooner than through
	// a server abroad - on his line every blocked site's first visit took the
	// full 3 s (04.11.2026).
	var graceOver <-chan time.Time
	choose := func() {
		for next < len(dialers) && failed[next] {
			next++
		}
		if result.index < 0 && next < len(dialers) && got[next] != nil && !failed[next] {
			result.index = next
			result.conn = bufio.NewCachedConn(got[next].conn, got[next].first)
			cancel() // the slower ways stop waiting
		}
	}
	for left := len(dialers); left > 0; {
		select {
		case a := <-answers:
			left--
			got[a.index] = &a
			switch {
			case failed[a.index]:
				// Lost by the grace already: its late word (an answer, or
				// "silent" from the cancel) doesn't replace the grace's.
			case a.why != "":
				failed[a.index] = true
				result.why[a.index] = a.why
			case graceOver == nil && a.index > next:
				graceOver = time.After(smartGrace(wait))
			}
			choose()
		case <-graceOver:
			graceOver = nil
			// The silent ones before the later way that answered lose; their
			// goroutines still report (closed by the cancel) and are counted.
			for i := next; i < len(dialers) && got[i] == nil; i++ {
				failed[i] = true
				result.why[i] = "silent"
			}
			choose()
		}
	}
	for i, a := range got {
		if i != result.index && a != nil && a.conn != nil {
			_ = a.conn.Close()
			a.first.Release()
		}
	}
	return result
}

// smartGrace: how much longer a silent way is waited for once a later way
// answered - a direct handshake takes ~0.2 s, a second is plenty; never more
// than a third of the whole wait.
func smartGrace(wait time.Duration) time.Duration {
	return min(smartGraceWait, wait/3)
}

func tryWay(ctx context.Context, index int, dialer N.Dialer, destination M.Socksaddr, hello []byte, wait time.Duration) (answer wayAnswer) {
	var conn net.Conn
	// A goroutine of raceWays, around the outbound's code: a panic in it is
	// this way failing, not the service.
	defer catchPanic("smart: a way", func(string) {
		if conn != nil {
			_ = conn.Close()
		}
		answer = wayAnswer{index: index, why: "panic"}
	})
	conn, err := dialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return wayAnswer{index: index, why: "dial"}
	}
	// The end of the wait closes the connection rather than setting it a
	// deadline: gRPC, WebSocket and HTTP/2 have none (os.ErrInvalid), and with
	// a server that says nothing the race never ended.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(wait)) // where there is one: "silent" is told from "reset" by it
	first := buf.NewSize(smartHelloMax)
	why := ""
	if _, err = conn.Write(hello); err != nil {
		why = failure(err)
	} else if _, err = first.ReadOnceFrom(conn); err != nil {
		why = failure(err)
	} else if first.IsEmpty() || first.Byte(0) == tlsAlert {
		why = "alert"
	} else if first.Byte(0) != tlsHandshake {
		why = "not tls"
	}
	// The hook has run: the wait is over (or another way was chosen), and the
	// connection is closed. Whatever the Read said then, it was the silence.
	if !stop() && (why == "" || why == "reset") {
		why = "silent"
	}
	if why != "" {
		_ = conn.Close()
		first.Release()
		return wayAnswer{index: index, why: why}
	}
	_ = conn.SetDeadline(time.Time{})
	return wayAnswer{index: index, conn: conn, first: first}
}

// failure names how a way failed: "silent" (no answer in time), else
// "reset" (closed or reset after the hello - DPI's usual answer).
func failure(err error) string {
	var timeout interface{ Timeout() bool }
	if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return "silent"
	}
	return "reset"
}

// preDialed hands the connection manager a connection already made: the
// race's winner, the server's first bytes cached in it.
type preDialed struct {
	mu   sync.Mutex
	conn net.Conn
}

func (d *preDialed) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn == nil {
		return nil, E.New("smart: the race's connection is already used")
	}
	conn := d.conn
	d.conn = nil
	return conn, nil
}

func (d *preDialed) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("smart: no packets on a race's connection")
}

// smartMemory: what the races decided, by name. It outlives a restart of the
// core (a reconnect shouldn't forget), not the service.
type smartMemory struct {
	saving sync.Mutex // one write at a time; taken before mu

	mu    sync.Mutex
	items map[string]smartVerdict // the current network's (smart_store.go)

	nets    map[string]*smartNet // by network; nets[cur].Items is items
	cur     string               // "": the network isn't known yet
	path    string               // "": nothing is kept on disk
	pending bool                 // a write is scheduled
}

type smartVerdict struct {
	Way string    `json:"way"`
	Why string    `json:"why,omitempty"` // how the ways before it failed; "" - the preferred answered
	At  time.Time `json:"at"`
}

var smartMemo = &smartMemory{items: map[string]smartVerdict{}}

func (m *smartMemory) verdict(key string, now time.Time) (string, bool) {
	if key == "" {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[key]
	if !ok || !fresh(v.At, now, smartRemember) {
		return "", false
	}
	return v.Way, true
}

// network: the one the machine is on, "" while it isn't known.
func (m *smartMemory) network() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur
}

// rememberOn: remember, for what began on `network`. The machine having moved
// to another since, it is dropped: the move breaks connections by itself, and
// what a way did there says nothing of it here.
func (m *smartMemory) rememberOn(network, key, way, why string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if network == "" || network == m.cur {
		m.rememberLocked(key, way, why, now)
	}
}

// doubt: the way remembered for the name brought nothing this time; the next
// connection asks every way again. As rememberOn, only on the same network.
func (m *smartMemory) doubt(network, key, way string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[key]
	if !ok || v.Way != way || (network != "" && network != m.cur) {
		return
	}
	delete(m.items, key)
	if v.Why != "" {
		m.touchLocked()
	}
}

func (m *smartMemory) remember(key, way, why string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rememberLocked(key, way, why, now)
}

func (m *smartMemory) rememberLocked(key, way, why string, now time.Time) {
	if key == "" {
		return
	}
	if why != "" || m.items[key].Why != "" {
		m.touchLocked() // only what the preferred way failed is kept on disk
	}
	m.items[key] = smartVerdict{Way: way, Why: why, At: now}
	if len(m.items) <= smartKeep {
		return
	}
	// Over the cap: what has expired goes, then the oldest - to an eighth
	// under it, so that not every new name past the cap sorts the whole.
	keys := make([]string, 0, len(m.items))
	for k, v := range m.items {
		if fresh(v.At, now, smartRemember) {
			keys = append(keys, k)
		} else {
			delete(m.items, k)
		}
	}
	if len(keys) <= smartKeepLow {
		return
	}
	sort.Slice(keys, func(a, b int) bool { return m.items[keys[a]].At.Before(m.items[keys[b]].At) })
	for _, k := range keys[:len(keys)-smartKeepLow] {
		delete(m.items, k)
	}
}

// learned: the names whose preferred way failed - what the tray shows as
// "the client decided itself" - newest first.
func (m *smartMemory) learned(now time.Time) map[string]smartVerdict {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]smartVerdict{}
	for k, v := range m.items {
		if v.Why != "" && fresh(v.At, now, smartRemember) {
			out[k] = v
		}
	}
	return out
}

// smartLine: one thing the client decided for itself.
type smartLine struct {
	Name string `json:"name"` // a site, "ip:1.2.3.4" (a whole address cut) or "hoster:cloudflare" (all of it)
	Way  string `json:"way"`  // the outbound tag it goes by
	Why  string `json:"why"`  // reset, silent, cut, ...
	At   int64  `json:"at"`   // unix seconds
}

// smartReport: what the preferred way failed, newest first.
func smartReport(now time.Time) []smartLine {
	learned := smartMemo.learned(now)
	lines := make([]smartLine, 0, len(learned))
	for name, v := range learned {
		lines = append(lines, smartLine{Name: name, Way: v.Way, Why: v.Why, At: v.At.Unix()})
	}
	sort.Slice(lines, func(a, b int) bool {
		if lines[a].At != lines[b].At {
			return lines[a].At > lines[b].At
		}
		return lines[a].Name < lines[b].Name
	})
	return lines
}

// box_smart: what the smart outbound decided itself, {"learned":[{"name",
// "way","why","at"}]}, newest first. Freed with box_free.
//
//export box_smart
func box_smart() (reply *C.char) {
	defer catchPanic("box_smart", func(string) { reply = C.CString(`{"learned":[]}`) })
	out, err := json.Marshal(map[string]any{"learned": smartReport(time.Now())})
	if err != nil {
		return C.CString(`{"learned":[]}`)
	}
	return C.CString(string(out))
}
