package main

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/route"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A client that says all it has to say and closes its side (a FIN after the request) still gets the
// answer: the watch for the cut must not turn its half-close into the end of the connection.
func TestWatchedConnectionKeepsTheAnswerAfterHalfClose(t *testing.T) {
	const size = 40_000
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		conn, err := server.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn) // to the client's end
		time.Sleep(200 * time.Millisecond)
		for sent := 0; sent < size; sent += 1005 {
			_, _ = conn.Write(record(1000))
		}
	}()

	inbound, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()
	client, err := net.Dial("tcp", inbound.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := inbound.Accept()
	if err != nil {
		t.Fatal(err)
	}

	manager := route.NewConnectionManager(context.Background(), log.NewNOPFactory().Logger())
	defer manager.CloseAll()
	watched := &cutWatchDialer{Dialer: N.SystemDialer, stall: 3 * time.Second, onCut: func() {}, onSlow: func() {}}
	manager.NewConnection(context.Background(), watched, accepted, adapter.InboundContext{
		Destination: M.SocksaddrFromNet(server.Addr()),
	}, nil)

	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.Copy(io.Discard, client)
	if err != nil || got < size {
		t.Fatalf("the answer after a half-close: %d bytes of %d, %v", got, size, err)
	}
}

// deafConn: a transport without deadlines (gRPC, WebSocket, HTTP/2), its server silent - a Read
// ends only with the connection's Close.
type deafConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *deafConn) Read([]byte) (int, error)         { <-c.closed; return 0, net.ErrClosed }
func (c *deafConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *deafConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *deafConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *deafConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *deafConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }

type deafWay struct{ conn *deafConn }

func (w deafWay) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return w.conn, nil
}

func (w deafWay) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func TestRaceEndsWithoutDeadlines(t *testing.T) {
	for name, other := range map[string]fakeWay{"the other answers": {behave: "answer"}, "nobody does": {behave: "silent"}} {
		t.Run(name, func(t *testing.T) {
			deaf := &deafConn{closed: make(chan struct{})}
			defer deaf.Close()
			done := make(chan raceResult, 1)
			const wait = 600 * time.Millisecond
			go func() {
				done <- raceWays(context.Background(), []N.Dialer{deafWay{deaf}, other}, M.ParseSocksaddr("example.com:443"), []byte{tlsHandshake, 3, 1}, wait)
			}()
			select {
			case r := <-done:
				want := 1
				if other.behave == "silent" {
					want = -1
				}
				if r.index != want || r.why[0] != "silent" {
					t.Fatalf("kept %d, why %v", r.index, r.why)
				}
				if r.conn != nil {
					r.conn.Close()
				}
			case <-time.After(5 * wait):
				t.Fatal("the race waits for a way that never says anything")
			}
			select {
			case <-deaf.closed:
			default:
				t.Fatal("the silent way's connection is left open")
			}
		})
	}
}
