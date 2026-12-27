package main

// The way each connection went, noted as it was dialed: by the smart
// outbound the way it took, by the core's auto the server. sing-box's chain
// ends at the two of them, and what they would choose now is not what they
// chose then: a verdict that changed, or the next connection of an auto
// going by another server, moved the bytes of every connection before it to
// the new way - a spike in the window's streams, and a speed no one had seen
// on a server's row for an hour.

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	M "github.com/sagernet/sing/common/metadata"
)

// takenGrace: a note this young is kept whether its connection is listed or not.
const takenGrace = time.Minute

// takenKey: a connection, as the router tells it to its tracker and to the outbound alike.
type takenKey struct {
	network             string
	source, destination M.Socksaddr
}

func takenKeyOf(metadata *adapter.InboundContext) takenKey {
	return takenKey{metadata.Network, metadata.Source, metadata.Destination}
}

type takenNote struct {
	tag string
	at  time.Time
}

type takenWays struct {
	mu    sync.Mutex
	notes map[takenKey]takenNote
}

var (
	takenSmart = &takenWays{notes: map[takenKey]takenNote{}}
	takenAuto  = &takenWays{notes: map[takenKey]takenNote{}}
)

// note: the connection goes by `tag`. One of no client (a probe's own) isn't noted.
func (t *takenWays) note(metadata *adapter.InboundContext, tag string) {
	if metadata == nil || !metadata.Source.IsValid() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.notes[takenKeyOf(metadata)] = takenNote{tag, time.Now()}
}

// of: the way noted for the connection, or "".
func (t *takenWays) of(metadata *adapter.InboundContext) string {
	if metadata == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.notes[takenKeyOf(metadata)].tag
}

// keep: only the notes of the connections listed, and the young ones, stay.
func (t *takenWays) keep(now time.Time, connections ...[]*trafficcontrol.TrackerMetadata) {
	listed := map[takenKey]bool{}
	for _, list := range connections {
		for _, m := range list {
			if m != nil {
				listed[takenKeyOf(&m.Metadata)] = true
			}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, note := range t.notes {
		if !listed[key] && !fresh(note.at, now, takenGrace) {
			delete(t.notes, key)
		}
	}
}
