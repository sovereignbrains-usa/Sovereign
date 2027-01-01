package main

// How long each DNS server the user can pick takes to answer, each asked by
// the way its pick would take: the ones "through the VPN" by the servers'
// selector, the ones "directly" past the tunnel. The tray hands them over as
// sing-box's own DNS servers (src/tray/routing.cpp, DnsProbes), so what is
// timed is what the box would run.
//
// Every server gets a transport of its own for the run, not the DNS router's:
// no cache, no rules. Its first question only opens the connection - a TLS
// handshake is several times the answer and happens once - and isn't
// counted; of the next ones the middle time is. Like box_speed it only
// starts the run and reports what it knows, one run at a time.

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

const (
	dnsBudget     = 20 * time.Second // the whole run, whatever its servers do
	dnsMaxServers = 16
	dnsAsked      = 5   // the counted questions
	dnsMaxError   = 100 // of a server's words: the answer fits the pipe's one read
)

var (
	dnsPatience = 3 * time.Second // for one answer; a test shortens it
	dnsPause    = 50 * time.Millisecond
)

// The names asked for: ones every resolver has at hand, so the time is the
// road's, not of the search for an answer. None twice in a row: a resolver on
// the router may keep the last.
var dnsNames = []string{"google.com.", "cloudflare.com.", "microsoft.com.", "apple.com.", "github.com.", "wikipedia.org."}

// The kinds of a server that is asked over the network (not a file, not fakeip).
var dnsKinds = []string{"local", "udp", "tcp", "tls", "https", "quic", "h3"}

type dnsTime struct {
	ID    string `json:"id"`
	MS    int64  `json:"ms,omitempty"` // the middle answer's, at least 1; 0: none
	Error string `json:"error,omitempty"`
}

type dnsState struct {
	Pending bool      `json:"pending,omitempty"`
	Results []dnsTime `json:"results,omitempty"` // in the order they came in
	Error   string    `json:"error,omitempty"`
}

type dnsServer struct {
	ID     string          `json:"id"`
	Server json.RawMessage `json:"server"`
}

type dnsRequest struct {
	Start   bool        `json:"start"`
	Servers []dnsServer `json:"servers"`
}

var (
	dnsMu    sync.Mutex
	dnsLast  dnsState
	dnsRound int64
	dnsStop  context.CancelFunc // the run's; nil: none goes
)

// resetDns forgets the last box's times and ends the run that still goes.
func resetDns() {
	dnsMu.Lock()
	defer dnsMu.Unlock()
	if dnsStop != nil {
		dnsStop()
		dnsStop = nil
	}
	dnsLast = dnsState{}
	dnsRound++
}

// box_dns reports the DNS servers' times as JSON (dnsState); with "start" it
// first starts timing "servers", unless a run goes. A poll without it never
// starts one.
//
//export box_dns
func box_dns(requestJSON *C.char) (reply *C.char) {
	defer catchPanic("box_dns", func(message string) { reply = marshalDns(dnsState{Error: message}) })
	var request dnsRequest
	if err := json.Unmarshal([]byte(C.GoString(requestJSON)), &request); err != nil {
		return marshalDns(dnsState{Error: fmt.Sprintf("parse request: %s", err)})
	}
	boxMu.Lock()
	instance, ctx := boxInstance, boxContext
	boxMu.Unlock()
	if instance == nil {
		return marshalDns(dnsState{Error: "box not running"})
	}
	return marshalDns(dnsAnswer(ctx, request))
}

func marshalDns(state dnsState) *C.char {
	reply, err := json.Marshal(state)
	if err != nil {
		return C.CString(`{"error":"marshal the DNS times"}`)
	}
	return hostString(string(reply))
}

func (s dnsState) copied() dnsState {
	s.Results = slices.Clone(s.Results)
	return s
}

func dnsAnswer(ctx context.Context, request dnsRequest) dnsState {
	dnsMu.Lock()
	defer dnsMu.Unlock()
	if !request.Start || dnsLast.Pending {
		return dnsLast.copied()
	}
	if len(request.Servers) == 0 || len(request.Servers) > dnsMaxServers {
		return dnsState{Error: "no servers to ask, or too many"}
	}
	ctx, cancel := context.WithTimeout(ctx, dnsBudget)
	dnsStop = cancel
	dnsRound++
	round := dnsRound
	dnsLast = dnsState{Pending: true}
	tell := func(change func(state *dnsState)) {
		dnsMu.Lock()
		defer dnsMu.Unlock()
		if dnsRound == round {
			change(&dnsLast)
		}
	}
	go func() {
		defer cancel()
		var all sync.WaitGroup
		for _, server := range request.Servers {
			all.Add(1)
			go func() {
				defer all.Done()
				result := dnsTime{ID: server.ID}
				func() {
					defer catchPanic("dns times", func(message string) { result = dnsTime{ID: server.ID, Error: message} })
					took, err := dnsTimeOf(ctx, server.Server)
					if err != nil {
						result.Error = err.Error()
						return
					}
					result.MS = max(took.Milliseconds(), 1)
				}()
				result.Error = shortened(result.Error, dnsMaxError)
				tell(func(state *dnsState) { state.Results = append(state.Results, result) })
			}()
		}
		all.Wait()
		tell(func(state *dnsState) {
			state.Pending = false
			dnsStop = nil
		})
	}()
	return dnsLast.copied()
}

// dnsTimeOf asks one server, given as sing-box's JSON, and gives the middle of
// its answers' times.
func dnsTimeOf(ctx context.Context, server []byte) (time.Duration, error) {
	var options option.DNSServerOptions
	if err := singjson.UnmarshalContext(ctx, server, &options); err != nil {
		return 0, fmt.Errorf("parse server: %w", err)
	}
	if _, err := limitOptions(&options); err != nil {
		return 0, fmt.Errorf("parse server: %w", err)
	}
	if !slices.Contains(dnsKinds, options.Type) {
		return 0, fmt.Errorf("not a server to ask: %s", options.Type)
	}
	registry := service.FromContext[adapter.DNSTransportRegistry](ctx)
	if registry == nil {
		return 0, errors.New("no DNS transports in this box")
	}
	quiet := log.NewNOPFactory().Logger()
	transport, err := registry.CreateDNSTransport(ctx, quiet, "sov-dns-time", options.Type, options.Options)
	if err != nil {
		return 0, err
	}
	scope := adapter.NewScope(ctx, quiet)
	defer scope.Close()
	for _, stage := range adapter.ListStartStages {
		if err := scope.Start("dns time", transport, stage); err != nil {
			return 0, err
		}
	}
	// The connection's question, once more if it's lost: one packet may be.
	if _, err := dnsAsk(ctx, transport, 0); err != nil {
		if _, err = dnsAsk(ctx, transport, 0); err != nil {
			return 0, err
		}
	}
	times := make([]time.Duration, 0, dnsAsked)
	var lost error
	for i := 1; i <= dnsAsked; i++ {
		select {
		case <-time.After(dnsPause):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
		took, err := dnsAsk(ctx, transport, i)
		if err != nil {
			lost = err
			if i-len(times) > dnsAsked/2 { // most of them won't come: nothing to wait for
				return 0, lost
			}
			continue
		}
		times = append(times, took)
	}
	slices.Sort(times)
	return times[len(times)/2], nil
}

func dnsAsk(ctx context.Context, transport adapter.DNSTransport, turn int) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsPatience)
	defer cancel()
	message := new(mDNS.Msg)
	message.SetQuestion(dnsNames[turn%len(dnsNames)], mDNS.TypeA)
	began := time.Now()
	response, err := transport.Exchange(ctx, message)
	took := time.Since(began)
	if err != nil {
		return 0, err
	}
	if response == nil || response.Rcode != mDNS.RcodeSuccess {
		return 0, errors.New("answered with a refusal")
	}
	return took, nil
}
