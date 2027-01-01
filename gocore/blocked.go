package main

import (
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// What the ads lists block, said for the tray: its "Реклама" chip lists the
// names, so a site the list breaks can be let through. sing-box says it only
// at debug level, in two lines tied by the request's ID - what's asked
//
//	[3712645 0ms] dns: exchange ads.example.com. IN A
//	[3712645 0ms] router: sniffed protocol: tls, domain: ads.example.com
//
// and then the rule it matched:
//
//	[3712645 1ms] dns: match[9] rule_set=[sov-ads sov-ads-adguard] => predefined(rcode=NOERROR)
//
// Platform writers get every level (log.level filters after, in
// platformWriter), so every line comes here first; a blocked name comes back
// as one info line of its own, "ads: blocked ads.example.com", at most once in
// blockedRepeat whatever log.level is. The names asked also name the sites
// behind bare addresses (withSiteName).

const (
	adsListPrefix = "sov-ads"        // routing.cpp's ads lists: sov-ads, sov-ads-adguard
	blockedRepeat = 10 * time.Minute // a name said again after this
	askedKeep     = 4096             // requests remembered, their names
	appsKeep      = 256              // programs counted
	appNamesKeep  = 10               // names remembered a program
	blockedNotice = "ads: blocked "  // what the tray looks for

	// The Russian sites' block (routing.cpp kRussianZones, kGeositeRu, kGeoipRu): the category its
	// refusals count for, and what its match lines show.
	russiaCategory = "russia"
	russiaGeosite  = "sov-geosite-ru"
	russiaGeoip    = "sov-geoip-ru"
	russiaZones    = "domain_suffix=[ru su xn--p1ai" // sing-box prints a list's first three
)

var idLine = regexp.MustCompile(`\[(\d+) [^\]]+\] (.+)$`)

type blockedWatch struct {
	mu    sync.Mutex
	asked map[string]string // request ID -> the name it's about
	order []string          // the IDs in `asked`, oldest first
	said  map[string]time.Time
	// What each block category refused, every match counted (the notice above says a name
	// once in ten minutes): "ads", "trackers", "cookies", "malware". box_blocked says it.
	counts  map[string]uint64
	counted map[string]time.Time // category+name -> when last counted
	// Who asked: the program (its path) -> how many refusals; and how many of all were a
	// name behind a CNAME (guard.go). Only what the core itself refuses says a program.
	apps    map[string]uint64
	cloaked uint64
	// And what each of them asked, the names it was refused lately, newest first (appNamesKeep).
	appNames map[string][]string
	// When each name was last refused, every refusal (not once in ten minutes as the notice):
	// what a page that just broke had cut - the tray's "Сломалось только что" lets it through.
	// Not the malware lists' names: those are let through one by one, if at all.
	last map[string]time.Time
	// The same for what the Russian sites' block refused ("Российские сайты → Блок"): kept apart,
	// those names are let through directly, not the way the ads' are.
	lastRu map[string]time.Time
	// What refused each name last, and when - every category, since the box started: "Куда пойдёт сайт?"
	// asks what stopped the one it was told of (route.go).
	refused map[string]shutName
}

type shutName struct {
	by string // the category: "ads", "trackers", "cookies", "malware", "russia"
	at time.Time
}

const (
	recentWindow = 2 * time.Minute // "just now": what box_blocked's "recent" holds
	recentShown  = 40              // at most so many names in it
)

var blocked = newBlockedWatch()

func newBlockedWatch() *blockedWatch {
	return &blockedWatch{asked: map[string]string{}, said: map[string]time.Time{}, counts: map[string]uint64{},
		counted: map[string]time.Time{}, apps: map[string]uint64{}, appNames: map[string][]string{}, last: map[string]time.Time{},
		lastRu: map[string]time.Time{}, refused: map[string]shutName{}}
}

// recentNames: the names refused within recentWindow of `now`, newest first, at most `most`.
func (w *blockedWatch) recentNames(now time.Time, most int) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return recentOf(w.last, now, most)
}

// recentRussia: the same for what the Russian sites' block refused.
func (w *blockedWatch) recentRussia(now time.Time, most int) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return recentOf(w.lastRu, now, most)
}

// recentOf: of `last` the names within recentWindow of `now`, newest first, at most `most`; w.mu is held.
func recentOf(last map[string]time.Time, now time.Time, most int) []string {
	type seen struct {
		name string
		at   time.Time
	}
	var list []seen
	for name, at := range last {
		if now.Sub(at) < recentWindow {
			list = append(list, seen{name, at})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].at.Equal(list[j].at) {
			return list[i].at.After(list[j].at)
		}
		return list[i].name < list[j].name
	})
	if len(list) > most {
		list = list[:most]
	}
	names := make([]string, 0, len(list))
	for _, s := range list {
		names = append(names, s.name)
	}
	return names
}

// askedName: the name a line says is asked or sniffed, or "".
func askedName(text string) string {
	switch {
	case strings.HasPrefix(text, "dns: exchange "):
		if fields := strings.Fields(strings.TrimPrefix(text, "dns: exchange ")); len(fields) > 0 {
			return strings.TrimSuffix(fields[0], ".")
		}
	case strings.HasPrefix(text, "dns: lookup domain "):
		return strings.TrimSpace(strings.TrimPrefix(text, "dns: lookup domain "))
	case strings.HasPrefix(text, "router: sniffed "):
		if at := strings.Index(text, ", domain: "); at >= 0 {
			name, _, _ := strings.Cut(text[at+len(", domain: "):], ",")
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// category: which block category the rule of a match line belongs to, by the first list in its
// rule_set - routing.cpp makes one rule a category, so its lists are all one category.
func category(text string) string {
	at := strings.Index(text, "rule_set=")
	if at < 0 {
		return "ads"
	}
	tag := strings.TrimPrefix(text[at+len("rule_set="):], "[")
	if end := strings.IndexAny(tag, " ]"); end >= 0 {
		tag = tag[:end]
	}
	switch {
	case strings.HasPrefix(tag, "sov-ads-trackers"):
		return "trackers"
	case strings.HasPrefix(tag, "sov-ads-malware"), tag == "sov-ads-phishing", tag == "sov-ads-scams":
		return "malware"
	case tag == "sov-ads-cookies":
		return "cookies"
	}
	return "ads"
}

// countWindow: the A and the AAAA of one name, asked together, are one block.
const countWindow = 3 * time.Second

// count: one block of `name` by `cat`, asked by the program `app` (its path, or ""), a name
// behind a CNAME when `cloaked`; w.mu is held.
func (w *blockedWatch) count(cat, name, app string, cloaked bool, now time.Time) {
	if name != "" {
		if len(w.refused) >= askedKeep {
			for n, r := range w.refused {
				if now.Sub(r.at) >= recentWindow {
					delete(w.refused, n)
				}
			}
			if len(w.refused) >= askedKeep {
				w.refused = map[string]shutName{}
			}
		}
		w.refused[name] = shutName{by: cat, at: now}
	}
	if name != "" && cat != "malware" { // a phishing name isn't let through in a bunch
		last := w.last
		if cat == russiaCategory {
			last = w.lastRu
		}
		last[name] = now
		if len(last) > askedKeep {
			for n, at := range last {
				if now.Sub(at) >= recentWindow {
					delete(last, n)
				}
			}
		}
	}
	if name != "" {
		key := cat + " " + name
		if last, ok := w.counted[key]; ok && now.Sub(last) < countWindow {
			return
		}
		w.counted[key] = now
		if len(w.counted) > askedKeep {
			for k, at := range w.counted {
				if now.Sub(at) >= countWindow {
					delete(w.counted, k)
				}
			}
		}
	}
	w.counts[cat]++
	if cloaked {
		w.cloaked++
	}
	if app != "" {
		if _, known := w.apps[app]; !known && len(w.apps) >= appsKeep {
			w.dropApp()
		}
		w.apps[app]++
		if name != "" {
			w.appNames[app] = recentFirst(w.appNames[app], name, appNamesKeep)
		}
	}
}

// dropApp: room for a program not seen yet - the one refused the least goes.
// A program's path changes with its updates, and in a service that runs for
// months the new ones weren't counted once there were appsKeep. w.mu is held.
func (w *blockedWatch) dropApp() {
	least, count := "", uint64(0)
	for app, n := range w.apps {
		if least == "" || n < count {
			least, count = app, n
		}
	}
	delete(w.apps, least)
	delete(w.appNames, least)
}

// refusedBy: the category that refused one of `names` last, unless a connection went out `after` it.
func (w *blockedWatch) refusedBy(names map[string]bool, after time.Time) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	by := ""
	for name := range names {
		if r, ok := w.refused[name]; ok && r.at.After(after) {
			by, after = r.by, r.at
		}
	}
	return by
}

// forgetRefused: a box starts with rules of its own, what the last one's refused says nothing of them.
func (w *blockedWatch) forgetRefused() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.refused = map[string]shutName{}
}

// blockedCounts: what each category has refused since the service loaded this DLL - not
// since the box started: box_start doesn't reset them, and every routing change restarts
// the box, which would zero the chips' counts each time (11.11.2026, review).
func (w *blockedWatch) blockedCounts() map[string]uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]uint64, len(w.counts))
	for cat, n := range w.counts {
		out[cat] = n
	}
	return out
}

// blockedApps: the programs that asked most for what was refused, most first (at most `most`),
// and how many of all refusals were behind a CNAME.
type appCount struct {
	App   string   `json:"app"`  // the program's file name
	Path  string   `json:"path"` // and where it is
	Count uint64   `json:"count"`
	Names []string `json:"names"` // what it was refused lately, newest first
}

// recentFirst: `names` with `name` at the front (once), at most `most`.
func recentFirst(names []string, name string, most int) []string {
	out := make([]string, 0, min(len(names)+1, most))
	out = append(out, name)
	for _, n := range names {
		if n != name && len(out) < most {
			out = append(out, n)
		}
	}
	return out
}

func (w *blockedWatch) blockedApps(most int) (apps []appCount, cloaked uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for path, n := range w.apps {
		apps = append(apps, appCount{App: programName(path), Path: path, Count: n,
			Names: append([]string{}, w.appNames[path]...)})
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].Count != apps[j].Count {
			return apps[i].Count > apps[j].Count
		}
		return apps[i].Path < apps[j].Path
	})
	if len(apps) > most {
		apps = apps[:most]
	}
	return apps, w.cloaked
}

// notice: the line to say for a log `message` (sing-box's, formatted), or "".
func (w *blockedWatch) notice(message string, now time.Time) string {
	if !strings.Contains(message, "] dns: ") && !strings.Contains(message, "] router: ") {
		return ""
	}
	m := idLine.FindStringSubmatch(strings.TrimRight(message, "\r\n"))
	if m == nil {
		return ""
	}
	id, text := m[1], m[2]
	w.mu.Lock()
	defer w.mu.Unlock()
	if name := askedName(text); name != "" {
		if _, known := w.asked[id]; !known {
			w.order = append(w.order, id)
		}
		w.asked[id] = strings.ToLower(name)
		for len(w.order) > askedKeep {
			delete(w.asked, w.order[0])
			w.order = w.order[1:]
		}
		return ""
	}
	if !strings.Contains(text, "match[") ||
		(!strings.Contains(text, "=> predefined") && !strings.Contains(text, "=> reject")) {
		return ""
	}
	name := w.asked[id]
	if russiaRule(text) {
		// Counted and listed, not said: the tray's "Недавно" is the ads', this one has its own.
		w.count(russiaCategory, name, "", false, now)
		return ""
	}
	if !strings.Contains(text, "rule_set=") || !strings.Contains(text, adsListPrefix) {
		return ""
	}
	w.count(category(text), name, "", false, now)
	return w.say(name, now)
}

// outboundTo: a way's line that a connection went out - "[id age] outbound/tuic[TUIC]: outbound
// connection to 1.2.3.4:443" (or "outbound packet connection", or an endpoint's).
// A tag may hold spaces ("AnyTLS + ECH"), so up to the first ": outbound ".
var outboundTo = regexp.MustCompile(`\[(\d+) [^\]]+\] (?:outbound|endpoint)/.+?: outbound (?:packet )?connection to (\S+)$`)

// withSiteName: `message` (without colours), and when it is a connection to a bare address the
// core sniffed a name for (the sniff rule doesn't put the name in the destination, routing.cpp),
// the name after it: "... outbound connection to 1.2.3.4:443 (youtube.com)". The log page shows
// the site, not its address.
func (w *blockedWatch) withSiteName(message string) string {
	line := strings.TrimRight(message, "\r\n")
	if !strings.Contains(line, " connection to ") {
		return message
	}
	m := outboundTo.FindStringSubmatch(line)
	if m == nil {
		return message
	}
	host, _, err := net.SplitHostPort(m[2])
	if err != nil || net.ParseIP(host) == nil {
		return message // a name already, or not an address
	}
	w.mu.Lock()
	name := w.asked[m[1]]
	w.mu.Unlock()
	if name == "" || name == host {
		return message
	}
	return line + " (" + name + ")" + message[len(line):]
}

// russiaRule: a match line of the rule that blocks the Russian sites - routing.cpp makes them one
// way: their zones (sing-box shows only the first three of a list), the geosite lists and the
// geoip list, each but for the names Russia's way leaves out (google.ru). The ads' lines don't
// come here: they say "sov-ads". Nor the refusal of the QUIC those sites have through the VPN
// (RefuseQuic): the browser takes TCP, the site opens.
func russiaRule(text string) bool {
	if strings.Contains(text, adsListPrefix) || strings.Contains(text, "protocol=quic") {
		return false
	}
	return strings.Contains(text, russiaGeosite) || strings.Contains(text, russiaGeoip) ||
		strings.Contains(text, russiaZones)
}

// say: the notice for a blocked `name`, or "" when it was said lately; w.mu is held.
func (w *blockedWatch) say(name string, now time.Time) string {
	if name == "" {
		return ""
	}
	if last, ok := w.said[name]; ok && now.Sub(last) < blockedRepeat {
		return ""
	}
	w.said[name] = now
	if len(w.said) > askedKeep {
		for n, at := range w.said {
			if now.Sub(at) >= blockedRepeat {
				delete(w.said, n)
			}
		}
	}
	return blockedNotice + name
}
