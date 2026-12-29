#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Where a way that doesn't connect is cut ("где режут?", the servers page): the core walks the road to
// its server a step at a time and says only what it saw (gocore/trace.go); what that means is judged
// here, and put into words. A fact and a guess are worded apart: "похоже" is a guess.

namespace sovereign::tray {

// One thing tried, as the service's box_trace reports it.
struct TraceStep {
  // "line", "abroad", "dns", "ipv6", "tcp", "tls", "sni", "version", "quic", "quicany", "udp", "port", "through", "way"
  std::string id;
  bool ok = false;
  // how it failed: "silent", "refused", "reset", "closed", "unreachable", "answered", "error"; midway through
  // the answer: "stalled", "cut"; "way" alone, its data still coming when the time was up: "slow"
  std::string kind;
  int ms = 0;
  int port = 0;            // "port": which of the server's others
  std::int64_t bytes = 0;  // "way": the data that came
  int tries = 0;           // over one: the first failed
  std::string error;       // the core's words
};

struct WayTrace {
  bool pending = false;  // the walk goes, or waits for another to end; `steps` are what's been seen so far
  bool udp = false;      // what the line sees to the server
  int port = 0;
  bool tls = false;      // a TLS or QUIC hello is part of it
  bool hidden = false;   // obfuscated (Hysteria's obfs): a plain hello gets no answer by design
  std::vector<TraceStep> steps;  // in the order they ended
  std::string error;     // why there is nothing
  // The tray's:
  bool viaSameHost = false;  // the way it was asked by ends on the same server: its firewall isn't on that road
  std::int64_t at = 0;       // when it ended (unix s); 0: not yet
};

// Asked for at all: something to show under the way.
inline bool TraceKnown(const WayTrace& t) { return t.pending || !t.steps.empty() || !t.error.empty(); }

// The service's answer; nullopt if it isn't a box_trace's. Steps of the wrong shape are left out.
std::optional<WayTrace> ParseTraceResponse(std::string_view response);

enum class TraceFinding : std::uint8_t {
  Unknown,        // nothing tried shows a cut
  Works,          // it connects now
  WorksAgain,     // ...by the second try
  DataStops,      // it opens, the data stops midway
  Slow,           // it opens, the data comes, but hardly
  NoInternet,     // nothing answers without the VPN either
  HomeOnly,       // without the VPN only the addresses at home answer: a white list
  NoName,         // the server's name doesn't resolve
  NoIpv6,         // the server's address is IPv6, the line has none
  PortClosed,     // the port refuses at once
  PortCut,        // silent directly, answers by way of another
  PortElsewhere,  // this port isn't reached, another of the same server is
  ServerSilent,   // nothing of the server answers
  NameCut,        // TLS is answered under another site's name only
  TlsCut,         // TLS is answered by way of another only
  TlsSilent,      // TCP passes, TLS gets no answer
  AnswerCut,      // the answer to the hello begins and breaks off midway
  ProtocolSilent, // TCP passes, a protocol without TLS gets no answer
  Certificate,    // the server answered with a certificate that doesn't pass
  Refused,        // the server answered the hello and wouldn't have it: a key, a site's name
  Beyond,         // the hello is answered, the VPN isn't: a key or the server itself
  QuicCut,        // UDP passes, a QUIC hello doesn't
  QuicLineCut,    // no QUIC to other servers either, UDP passes
  UdpLineCut,     // no UDP at all
  HiddenSilent,   // obfuscated: only that it's silent can be seen
};

// What a finished walk shows.
TraceFinding JudgeTrace(const WayTrace& t);
// It in a sentence or two; "проверяю…" while the walk goes, why there's nothing when it failed.
std::wstring TraceVerdict(const WayTrace& t);

// The step it broke off at, as a way's short reason: "не прошёл TCP". Empty while the walk goes and
// where every step tried passed.
std::wstring TraceReason(const WayTrace& t);

// What was tried, in the road's order, whatever order it ended in: "TCP 443 проходит", "TLS молчит".
struct TraceFact {
  std::wstring text;
  bool bad = false;
};
std::vector<TraceFact> TraceFacts(const WayTrace& t);

}  // namespace sovereign::tray
