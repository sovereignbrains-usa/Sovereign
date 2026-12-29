package main

// Where a way that doesn't connect is cut, by the user's click ("проверить,
// где режут"): the road to its server walked one step at a time, past the
// tunnel - by the outbound's own dialer options, so over the very path the
// outbound takes - and beside each step that fails, the same thing done so
// that only one circumstance differs:
//
//   - "line", "abroad": does the line reach anything at all, at home and
//     abroad, without the VPN;
//   - "dns": the server's name resolves;
//   - "ipv6": the line has IPv6, when the server is at such an address;
//   - "tcp": its port takes a connection;
//   - "tls": the way's own hello (its fingerprint, its name, REALITY) gets an
//     answer; failing that, "sni": the same hello under a name nobody cuts;
//   - "version", "quic": a QUIC server names its versions; a real QUIC hello
//     gets an answer; failing that, "quicany": some other server's does,
//     and "udp": any UDP comes back;
//   - "port": the server's other ports of this configuration;
//   - "through": the server asked by way of another one that works: it is
//     alive and the line cuts it, or it isn't;
//   - "way": the outbound itself, a page and 64 KB of data through it; a
//     quick failure is tried again.
//
// The core only says what it saw; what it means is the tray's to judge
// (src/tray/way_trace.cpp). Like box_speed it only starts the run and reports
// what it knows, one run at a time.

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

const (
	traceBudget   = 40 * time.Second // the whole run, whatever its steps do
	traceMaxTags  = 512
	traceMaxError = 100 // of a step's words: the answer fits the pipe's one read
	traceMaxPorts = 3   // the server's other ports tried
)

// traceStep: one thing tried. Kind says how it failed: "silent" (nothing
// came back in time), "refused", "reset", "closed" (hung up without a word),
// "unreachable", "answered" (the other end spoke, and it still failed),
// "stalled" (it spoke, then fell silent), "cut" (it spoke, then the
// connection was reset), "slow" (it was still speaking when the time ran
// out), "error" (ours, or unknown).
type traceStep struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok,omitempty"`
	Kind  string `json:"kind,omitempty"`
	MS    int64  `json:"ms,omitempty"`
	Port  uint16 `json:"port,omitempty"`  // "port": which
	Bytes int64  `json:"bytes,omitempty"` // "way": the data that came
	Tries int    `json:"tries,omitempty"` // over one: the first failed
	Error string `json:"error,omitempty"`
}

type traceState struct {
	Tag     string      `json:"tag"`
	Pending bool        `json:"pending,omitempty"`
	Network string      `json:"net,omitempty"` // what the line sees to the server: "tcp" or "udp"
	Port    uint16      `json:"port,omitempty"`
	TLS     bool        `json:"tls,omitempty"`    // a TLS or QUIC hello is part of it
	Hidden  bool        `json:"hidden,omitempty"` // obfuscated: a plain hello gets no answer by design
	Steps   []traceStep `json:"steps,omitempty"`
	Error   string      `json:"error,omitempty"`
}

type traceEntry struct {
	state traceState
	round int64
}

var (
	traceMu        sync.Mutex
	traceStates    = map[string]*traceEntry{}
	traceRound     int64
	traceBusy      bool
	traceOutbounds []option.Outbound // the running box's, as configured
)

func resetTrace(outbounds []option.Outbound) {
	traceMu.Lock()
	defer traceMu.Unlock()
	traceStates = map[string]*traceEntry{}
	traceRound++
	traceBusy = false
	traceOutbounds = outbounds
}

type traceRequest struct {
	Tag   string `json:"tag"`
	Via   string `json:"via"` // a way that works, for "through"; empty: none
	Start bool   `json:"start"`
}

// box_trace reports the walk along the outbound `tag` as JSON (traceState);
// with "start" (the click) it starts one first, unless one runs. As with
// box_speed a poll without it never starts one.
//
//export box_trace
func box_trace(requestJSON *C.char) (reply *C.char) {
	var request traceRequest
	defer catchPanic("box_trace", func(message string) { reply = marshalTrace(traceState{Tag: request.Tag, Error: message}) })
	if err := json.Unmarshal([]byte(C.GoString(requestJSON)), &request); err != nil {
		return marshalTrace(traceState{Error: fmt.Sprintf("parse request: %s", err)})
	}
	boxMu.Lock()
	instance, ctx := boxInstance, boxContext
	boxMu.Unlock()
	if instance == nil {
		return marshalTrace(traceState{Tag: request.Tag, Error: "box not running"})
	}
	outbound, found := instance.Outbound().Outbound(request.Tag)
	if !found {
		return marshalTrace(traceState{Tag: request.Tag, Error: "no such outbound"})
	}
	var via adapter.Outbound
	if request.Via != "" && request.Via != request.Tag {
		via, _ = instance.Outbound().Outbound(request.Via) // gone: the step is left out
	}
	return marshalTrace(traceAnswer(ctx, request, outbound, via))
}

func traceAnswer(ctx context.Context, request traceRequest, outbound, via adapter.Outbound) traceState {
	traceMu.Lock()
	defer traceMu.Unlock()
	if entry, known := traceStates[request.Tag]; known && (entry.state.Pending || !request.Start) {
		return entry.state.copied()
	}
	if !request.Start {
		return traceState{Tag: request.Tag} // not walked
	}
	if traceBusy {
		return traceState{Tag: request.Tag, Error: "another run is going"}
	}
	target, err := traceTargetOf(traceOutbounds, request.Tag)
	if err != nil {
		return traceState{Tag: request.Tag, Error: err.Error()}
	}
	entry, known := traceStates[request.Tag]
	if !known {
		if len(traceStates) >= traceMaxTags {
			return traceState{Tag: request.Tag, Error: "too many outbounds asked"}
		}
		entry = &traceEntry{}
		traceStates[request.Tag] = entry
	}
	traceRound++
	round := traceRound
	entry.round = round
	entry.state = traceState{Tag: request.Tag, Pending: true, Network: target.network, Port: target.address.Port,
		TLS: target.tls != nil, Hidden: target.hidden}
	traceBusy = true
	tell := func(change func(state *traceState)) {
		traceMu.Lock()
		defer traceMu.Unlock()
		if current, ok := traceStates[request.Tag]; ok && current.round == round {
			change(&current.state)
		}
	}
	go func() {
		defer func() {
			traceMu.Lock()
			defer traceMu.Unlock()
			if current, ok := traceStates[request.Tag]; ok && current.round == round {
				current.state.Pending = false
				traceBusy = false
			}
		}()
		defer catchPanic("trace", func(message string) {
			tell(func(state *traceState) { state.Error = shortened(message, traceMaxError) })
		})
		ctx, cancel := context.WithTimeout(ctx, traceBudget)
		defer cancel()
		walk := &traceWalk{ctx: ctx, target: target, outbound: outbound, via: via, found: func(step traceStep) {
			step.Error = shortened(step.Error, traceMaxError)
			tell(func(state *traceState) { state.Steps = append(state.Steps, step) })
		}}
		walk.run()
	}()
	return entry.state.copied()
}

// copied: the steps go on being appended while the answer is written out.
func (s traceState) copied() traceState {
	s.Steps = append([]traceStep(nil), s.Steps...)
	return s
}

func marshalTrace(state traceState) *C.char {
	out, err := json.Marshal(state)
	if err != nil {
		return C.CString(`{"error":"marshal"}`)
	}
	return hostString(string(out))
}
