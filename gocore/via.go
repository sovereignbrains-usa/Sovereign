package main

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// WARP's way out ("warp-via", routing.cpp): sing-box's own selector, with the
// connections still being opened moved by a switch too. The selector closes
// only those it has; WireGuard opens one at a time and holds a lock meanwhile,
// so with a server that took the connection and said nothing the tunnel stayed
// on it for 14-20 s after the tray had moved it, and for good over SOCKS, whose
// handshake has no time limit (measured 29.12.2026) - and the tray's check of
// the new way, 8 s after the switch, blamed that one.
//
// A type of its own and not the selector's replaced: the Clash API of a user's
// config takes nothing but *group.Selector for a choice.
const viaType = "sov-via"

type viaOutbound struct {
	*group.Selector
	patience time.Duration // how long a server may take to open one
	mu       sync.Mutex
	opening  map[*viaOpening]struct{}
}

type viaOpening struct {
	way  adapter.Outbound
	stop context.CancelCauseFunc
}

var (
	errViaMoved  = E.New("moved to another way")
	errViaSilent = E.New("the server took the connection and said nothing: timed out")
)

var (
	_ adapter.OutboundGroup = (*viaOutbound)(nil)
	_ adapter.Referrer      = (*viaOutbound)(nil)
)

func registerVia(registry *outbound.Registry) {
	outbound.Register[option.SelectorOutboundOptions](registry, viaType, newVia)
}

func newVia(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SelectorOutboundOptions) (adapter.Outbound, error) {
	created, err := group.NewSelector(ctx, router, logger, tag, options)
	if err != nil {
		return nil, err
	}
	return &viaOutbound{
		Selector: created.(*group.Selector),
		patience: C.TCPTimeout,
		opening:  map[*viaOpening]struct{}{},
	}, nil
}

// SelectOutbound: what is open the selector closes itself; what is being opened
// by another way starts again by this one.
func (v *viaOutbound) SelectOutbound(tag string) bool {
	if !v.Selector.SelectOutbound(tag) {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	way := v.Selected("")
	for o := range v.opening {
		if o.way != way {
			o.stop(errViaMoved)
		}
	}
	return true
}

func (v *viaOutbound) begin(stop context.CancelCauseFunc) *viaOpening {
	v.mu.Lock()
	defer v.mu.Unlock()
	// Read under the lock: a switch either finds this one in the list or has
	// already changed what is read here.
	o := &viaOpening{way: v.Selected(""), stop: stop}
	v.opening[o] = struct{}{}
	return o
}

// end says whether the way is still the chosen one.
func (v *viaOutbound) end(o *viaOpening) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.opening, o)
	return v.Selected("") == o.way
}

// openVia opens by the way chosen now, again if it changes meanwhile. The
// context a connection was opened under lives as long as it does (a transport
// may keep its stream on it): `stop` is called when the connection is closed.
func openVia[T io.Closer](ctx context.Context, v *viaOutbound, open func(context.Context) (T, error)) (conn T, stop context.CancelCauseFunc, err error) {
	var none T
	for {
		attempt, cancel := context.WithCancelCause(ctx)
		opening := v.begin(cancel)
		patience := time.AfterFunc(v.patience, func() { cancel(errViaSilent) })
		conn, err = open(attempt)
		patience.Stop()
		chosen := v.end(opening)
		cause := context.Cause(attempt)
		if err == nil && chosen && cause == nil {
			return conn, cancel, nil
		}
		if err == nil {
			conn.Close()
			err = cause
		}
		cancel(nil)
		switch {
		case ctx.Err() != nil:
			return none, nil, ctx.Err()
		case !chosen || cause == errViaMoved:
			continue
		case cause == errViaSilent:
			return none, nil, E.Cause(errViaSilent, opening.way.Tag())
		}
		return none, nil, err
	}
}

func (v *viaOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, stop, err := openVia(ctx, v, func(ctx context.Context) (net.Conn, error) {
		return v.Selector.DialContext(ctx, network, destination)
	})
	if err != nil {
		return nil, err
	}
	return &viaConn{Conn: conn, stop: stop}, nil
}

func (v *viaOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, stop, err := openVia(ctx, v, func(ctx context.Context) (net.PacketConn, error) {
		return v.Selector.ListenPacket(ctx, destination)
	})
	if err != nil {
		return nil, err
	}
	return &viaPacketConn{NetPacketConn: bufio.NewPacketConn(conn), stop: stop}, nil
}

type viaConn struct {
	net.Conn
	stop context.CancelCauseFunc
}

func (c *viaConn) Close() error {
	defer c.stop(net.ErrClosed)
	return c.Conn.Close()
}

func (c *viaConn) Upstream() any           { return c.Conn }
func (c *viaConn) ReaderReplaceable() bool { return true }
func (c *viaConn) WriterReplaceable() bool { return true }

// viaPacketConn keeps WireGuard's handshake initiations apart, and of those
// written close together sends the last alone. One that waited out a silent
// server goes as soon as there is a way, and the first packet after it makes
// WireGuard, whose last was over 5 s ago, begin another at once. The other end
// answers the first, which is forgotten here by then, and drops the second as a
// flood (20 ms): 5 s more without WARP nearly every time. And when that answer
// came just as the second was being made, wireguard-go put the keys of the one
// under the index of the other: a tunnel nothing comes back through, for 15 s
// (seen 29.12.2026, 4 of 168 on loopback).
type viaPacketConn struct {
	N.NetPacketConn
	stop context.CancelCauseFunc

	mu     sync.Mutex
	held   []byte // the initiation waiting for its time
	to     net.Addr
	timer  *time.Timer
	closed bool
}

// Over the 20 ms in which WireGuard takes a second initiation for a flood
// (HandshakeInitationRate), with room for a timer's own lateness.
const initiationGap = 50 * time.Millisecond

// A WireGuard handshake initiation: its type and its size. The three bytes
// after the type are zero, or WARP's "reserved".
func isInitiation(packet []byte) bool {
	return len(packet) == 148 && packet[0] == 1
}

func (c *viaPacketConn) WriteTo(packet []byte, to net.Addr) (int, error) {
	if !isInitiation(packet) {
		return c.NetPacketConn.WriteTo(packet, to)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	// A copy: the buffer is WireGuard's again once this returns.
	c.held, c.to = append([]byte(nil), packet...), to
	if c.timer == nil {
		c.timer = time.AfterFunc(initiationGap, c.sendHeld)
	}
	return len(packet), nil
}

func (c *viaPacketConn) sendHeld() {
	c.mu.Lock()
	packet, to := c.held, c.to
	c.held, c.timer = nil, nil
	c.mu.Unlock()
	if packet == nil { // closed meanwhile
		return
	}
	if _, err := c.NetPacketConn.WriteTo(packet, to); err != nil {
		c.Close() // WireGuard's reader sees it and opens another, as after a write that failed
	}
}

func (c *viaPacketConn) Close() error {
	c.mu.Lock()
	c.closed, c.held = true, nil
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	defer c.stop(net.ErrClosed)
	return c.NetPacketConn.Close()
}

func (c *viaPacketConn) Upstream() any           { return c.NetPacketConn }
func (c *viaPacketConn) ReaderReplaceable() bool { return true }
func (c *viaPacketConn) WriterReplaceable() bool { return false } // the initiations go through WriteTo
