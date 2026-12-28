package main

// Where the traffic went: bytes up and down per outbound a rule sent it to -
// "direct", the WARP endpoint, a proxy selector - for the main window's live
// streams round the switch (each way drawn its own). The tray polls it and
// takes rates from the differences, as with box_stats.

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/common/trafficcontrol"
)

// How far back and how many sites box_flows reports for the "Маршруты"
// page's "сейчас:" lines.
const (
	sitesWindow = 10 * time.Minute
	sitesLimit  = 300
)

// ruledProgram names the program a connection went its way for: the file name of
// the program that opened it, where the rule that sent it is one of programs
// ("Telegram.exe" directly: whatever it opens goes directly, apple.com too).
// "" where a site's rule, a list or the route's final decided - whose
// connection it was says nothing about its way then.
func ruledProgram(m *trafficcontrol.TrackerMetadata) string {
	if m.Rule == nil || !strings.HasPrefix(m.Rule.String(), "process_") {
		return ""
	}
	return programFile(m)
}

// programFile is the file name of the program that opened the connection; "" where
// it wasn't looked up (the core does only for a rule that needs it).
func programFile(m *trafficcontrol.TrackerMetadata) string {
	if m.Metadata.ProcessInfo == nil {
		return ""
	}
	path := m.Metadata.ProcessInfo.ProcessPath
	return path[strings.LastIndexAny(path, `\/`)+1:]
}

// wayTag is the outbound a connection's rule picked: the last of the chain
// (sing-box keeps it from the server back to the rule's outbound), the smart
// one resolved to the way it took - "direct" or the proxy, not "sov-smart". ""
// with no chain.
func wayTag(m *trafficcontrol.TrackerMetadata) string {
	tag := ""
	if n := len(m.Chain); n > 0 {
		tag = m.Chain[n-1]
	}
	if way, ok := smartWay(tag, &m.Metadata); ok {
		tag = way.Tag()
	}
	return tag
}

// ProgramWays counts the connections of a program ("Telegram.exe", in any case)
// by the outbound their rule picked: the routes check's evidence for one, which
// has no address to try.
func ProgramWays(exe string, connections ...[]*trafficcontrol.TrackerMetadata) map[string]int {
	ways := map[string]int{}
	for _, list := range connections {
		for _, m := range list {
			if m == nil || !strings.EqualFold(programFile(m), exe) {
				continue
			}
			if tag := wayTag(m); tag != "" {
				ways[tag]++
			}
		}
	}
	return ways
}

// RecentSites lists the names connections went to since `since`, newest
// first, each with the way it took ("direct", "warp", a proxy selector; the
// smart outbound resolved to its real way) and the program it went so for
// (ruledProgram, the newest connection's), one entry per name and way, at
// most `limit`. Only routed connections are tracked, so the client's own
// probes (latency, exit IP, sites, speed) and the losing leg of a smart race
// are not here, as they are in the log. A connection by address alone (no
// sniffed or asked name) is left out.
func RecentSites(since time.Time, limit int, connections ...[]*trafficcontrol.TrackerMetadata) [][3]string {
	type seen struct {
		host, tag string
		at        time.Time
		m         *trafficcontrol.TrackerMetadata
	}
	var all []seen
	for _, list := range connections {
		for _, m := range list {
			if m == nil || m.CreatedAt.Before(since) {
				continue
			}
			host := m.Metadata.Domain
			if host == "" && m.Metadata.Destination.IsFqdn() {
				host = m.Metadata.Destination.Fqdn
			}
			host = strings.TrimSuffix(strings.ToLower(host), ".")
			if host == "" {
				continue
			}
			tag := wayTag(m)
			if tag == "" {
				continue
			}
			all = append(all, seen{host, tag, m.CreatedAt, m})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].at.After(all[j].at) })
	sites := [][3]string{}
	done := map[[2]string]bool{}
	for _, s := range all {
		key := [2]string{s.host, s.tag}
		if done[key] {
			continue
		}
		done[key] = true
		sites = append(sites, [3]string{s.host, s.tag, ruledProgram(s.m)})
		if len(sites) >= limit {
			break
		}
	}
	return sites
}

// FlowTotals sums connections by the outbound their rule picked (wayTag). A
// connection with no chain counts under ""; one listed as open and as closed
// (it closed between the two reads) counts once.
func FlowTotals(connections ...[]*trafficcontrol.TrackerMetadata) map[string][2]int64 {
	flows := map[string][2]int64{}
	counted := map[uuid.UUID]bool{}
	for _, list := range connections {
		for _, m := range list {
			if counted[m.ID] {
				continue
			}
			counted[m.ID] = true
			tag := wayTag(m)
			f := flows[tag]
			if m.Upload != nil {
				f[0] += m.Upload.Load()
			}
			if m.Download != nil {
				f[1] += m.Download.Load()
			}
			flows[tag] = f
		}
	}
	return flows
}

// box_flows reports the running instance's traffic by outbound: open
// connections plus the closed ones the manager still keeps (the oldest fall
// off its list - a total may drop; the tray counts a drop as nothing).
// {"flows":{"<tag>":[up,down],...},"recent":[["<host>","<tag>","<program>"],...]}
// (the sites of the last 10 minutes, RecentSites), empty while nothing runs;
// and the network the machine is on, "net":"<key>" (networkKey), for the tray
// to see it move to another. Freed with box_free.
//
//export box_flows
func box_flows() (reply *C.char) {
	defer catchPanic("box_flows", func(string) { reply = C.CString(`{"flows":{},"recent":[]}`) })
	return C.CString(flowsReport())
}

func flowsReport() string {
	boxMu.Lock()
	defer boxMu.Unlock()
	flows := map[string][2]int64{}
	recent := [][3]string{}
	network := ""
	if boxTraffic != nil {
		network = networkKey(boxContext)
		open, closed := boxTraffic.Connections(), boxTraffic.ClosedConnections()
		flows = FlowTotals(open, closed)
		recent = RecentSites(time.Now().Add(-sitesWindow), sitesLimit, open, closed)
	}
	out, err := json.Marshal(map[string]any{"flows": flows, "recent": recent, "net": network})
	if err != nil {
		return `{"flows":{},"recent":[]}`
	}
	return string(out)
}
