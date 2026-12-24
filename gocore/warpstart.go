package main

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/wireguard"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// lateWireGuard is sing-box's own WireGuard endpoint, started behind the box's
// back. With a keepalive (WARP has one, warp.cpp) wireguard-go sends its first
// handshake inside the start itself, and that goes through the detour: a VPN
// server that takes the connection and says nothing held box.Start for 15-20 s
// (measured 24.12.2026: Hysteria 2, AnyTLS, VLESS), and with it everything that
// doesn't go through WARP at all. The packets are the same, only the box doesn't
// wait for them; a connection made meanwhile does.
type lateWireGuard struct {
	*wireguard.Endpoint
	logger  log.ContextLogger
	cancel  context.CancelFunc
	inner   *adapter.Scope // the endpoint's own cleanups: run once its start is over
	begun   bool
	over    chan struct{} // closed when the start is over
	failure error         // how it ended; read after over
}

var (
	_ adapter.OutboundWithPreferredRoutes = (*lateWireGuard)(nil)
	_ adapter.InterfaceUpdateListener     = (*lateWireGuard)(nil)
	_ adapter.OutboundWithMultiplex       = (*lateWireGuard)(nil)
	_ adapter.FlowOutbound                = (*lateWireGuard)(nil)
	_ dialer.PacketDialerWithDestination  = (*lateWireGuard)(nil)
)

// How long the box's close waits for this one; past that it finishes behind.
const lateWireGuardGrace = 500 * time.Millisecond

func registerLateWireGuard(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard, newLateWireGuard)
}

// Without a detour nothing on the way can hold it: sing-box's own, as it is.
func newLateWireGuard(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
	if options.Detour == "" {
		return wireguard.NewEndpoint(ctx, router, logger, tag, options)
	}
	ctx, cancel := context.WithCancel(ctx)
	created, err := wireguard.NewEndpoint(ctx, router, logger, tag, options)
	if err != nil {
		cancel()
		return nil, err
	}
	return &lateWireGuard{
		Endpoint: created.(*wireguard.Endpoint),
		logger:   logger,
		cancel:   cancel,
		inner:    adapter.NewScope(ctx, logger),
		over:     make(chan struct{}),
	}, nil
}

func (w *lateWireGuard) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		// The box's scope is cancelled as its close begins: a handshake still
		// waiting for the server gives up then, not when its turn to close comes.
		context.AfterFunc(scope.Context(), w.cancel)
		scope.Add(w.close)
		return w.Endpoint.Start(stage, w.inner)
	case adapter.StartStatePostStart:
		w.begun = true
		go w.start()
	}
	return nil
}

func (w *lateWireGuard) start() {
	defer close(w.over)
	defer catchPanic("WireGuard's start", func(message string) { w.failure = E.New(message) })
	// StartStateStart brings up a peer given by its address, PostStart one by name.
	for _, stage := range []adapter.StartStage{adapter.StartStateStart, adapter.StartStatePostStart} {
		if err := w.Endpoint.Start(stage, w.inner); err != nil {
			w.failure = err
			w.logger.Error(E.Cause(err, "start"))
			return
		}
	}
}

// close never runs beside the start: the endpoint's own Close isn't made for it.
// It waits too: wireguard-go stops its timers under a lock that a handshake
// being sent holds (up to 5 s of the box's close, measured with a silent server).
func (w *lateWireGuard) close() error {
	w.cancel()
	if !w.begun {
		return w.inner.Close()
	}
	done := make(chan error, 1)
	go func() {
		defer catchPanic("WireGuard's close", func(message string) { done <- E.New(message) })
		<-w.over
		done <- w.inner.Close()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(lateWireGuardGrace):
		return nil
	}
}

// ready waits for the start, no longer than a connection waits for a server.
func (w *lateWireGuard) ready(ctx context.Context) error {
	select {
	case <-w.over:
		return w.failure
	default:
	}
	patience := time.NewTimer(C.TCPTimeout)
	defer patience.Stop()
	select {
	case <-w.over:
		return w.failure
	case <-ctx.Done():
		return ctx.Err()
	case <-patience.C:
		return E.New("WireGuard is still starting: timed out")
	}
}

func (w *lateWireGuard) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := w.ready(ctx); err != nil {
		return nil, err
	}
	return w.Endpoint.DialContext(ctx, network, destination)
}

func (w *lateWireGuard) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := w.ready(ctx); err != nil {
		return nil, err
	}
	return w.Endpoint.ListenPacket(ctx, destination)
}

func (w *lateWireGuard) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if err := w.ready(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	return w.Endpoint.ListenPacketWithDestination(ctx, destination)
}
