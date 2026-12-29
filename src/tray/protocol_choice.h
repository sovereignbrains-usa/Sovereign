#pragma once

#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Which proxy the box uses: subscriptions (packetlab's among them) route
// through a selector outbound - "proxy": ["auto", "AnyTLS-REALITY", ...] -
// and sing-box starts it on its `default` (or on what its cache file kept).
// The tray switches the running selector to the user's pick (box_select)
// rather than restart the box with another default; for an "auto" option it
// picks the server itself, from its own measurements (delays.h). Unit-tested
// in tests/unit/protocol_choice_test.cpp.

namespace sovereign::tray {

// NOLINTNEXTLINE(bugprone-exception-escape): moving a std::map allocates in MSVC's library
struct ProtocolChoices {
  std::string selector;              // the selector's tag; empty if the config has none
  std::vector<std::string> options;  // its outbounds, in the config's order
  std::string configDefault;         // its `default`, or the first option
  // The options that are URL tests ("auto"): their servers, the ones of
  // them that are options too.
  std::map<std::string, std::vector<std::string>> groups;
};

// The selector route.final points at, else the first selector outbound.
ProtocolChoices FindProtocolChoices(std::string_view config);

// `config` with the selector's default set to `choice` (for a box started
// without the tray to steer it - the conformance harness) - unchanged (but
// re-dumped, as the service hashes it) if `choice` is empty or not one of the
// options, e.g. after the subscription dropped a protocol.
std::string ApplyProtocolChoice(std::string_view config, const std::string& choice);

// The service's core runs an "auto" option itself (gocore/auto.go): every URL
// test that is an option of the selector becomes a sov-auto outbound over the
// same servers, which opens each connection through the best one and, when
// that fails, through the next at once (the same host first - `hosts` says
// which servers share one). The tray still reads the original config for the
// list; this is only what the box runs. Unchanged if there is no such group.
std::string ApplyCoreAuto(std::string_view config);

// Auto on one server (17.12.2026, his ask: "а если я хочу только на 1 сервере
// авто режим, а не из всех"): every host with two ways or more among the
// servers auto picks from gets a URL test over them - "sov-host:<host>", an
// option of the selector as auto is - which the core runs as sov-auto too
// (ApplyCoreAuto): a way that fails goes to the next one of the same server,
// never to another server. Picked like any option (box_select, no restart);
// the tag is the host's, so a pick of it outlives a refresh. Only where the
// config has an auto of its own; the lists leave these out (IsHostAuto).
// Unchanged if no host has two ways, or each has its group already; and with
// one server alone - the config's own auto is over its ways then.
inline constexpr std::string_view kHostAutoPrefix = "sov-host:";
std::string AddHostAuto(std::string_view config);
bool IsHostAuto(std::string_view tag);

// The ways auto picks from that are ways to `host`, in the selector's order
// (AutoHosts): what's left of a server whose own auto went (a refresh took its
// ways but one, or every other server).
std::vector<std::string> HostWays(std::string_view config, std::string_view host);

// What a server is, from its outbound - not from the name a subscription
// gave it: "AnyTLS + REALITY", "Hysteria 2", "VLESS + Vision + REALITY",
// "VLESS + WebSocket + TLS", "Shadowsocks 2022"; a URL test is "Авто".
struct ServerTitle {
  std::string title;
  std::string host;  // where it connects ("de1.example.com"), for telling apart two of one title
  int port = 0;
  // The ports it hops over instead (Hysteria's server_ports): "20000–20100" with an en dash, several
  // joined with ", "; empty: the one port above.
  std::string ports;
  bool udp = false;  // it rides UDP (Hysteria, TUIC, WireGuard, QUIC), not TCP
};
// By tag, for every outbound and endpoint it can tell (an unknown type, a
// selector: none - shown by its tag).
std::map<std::string, ServerTitle> ServerTitles(std::string_view config);

// What auto picks from, by server (AddHostAuto counts with this, and so do the
// ⚡ key and HostWays - one count): the selector's options that are ways, not
// groups, in an auto of the config's own (not one server's), with a host they
// connect to; each host's ways in the selector's order, the hosts in the order
// their first ways come. A way of no host (a chain's link alone) isn't one.
using HostList = std::vector<std::pair<std::string, std::vector<std::string>>>;
HostList AutoHosts(const ProtocolChoices& choices, const std::map<std::string, ServerTitle>& titles);

// Whether a server's name says no more than its title: "AnyTLS-REALITY" for
// "AnyTLS + REALITY", "hysteria2" for "Hysteria 2" - the same letters and
// digits, case and the rest aside - or a name of protocol words, a country's
// two letters and numbers alone ("REALITY", "NL-Naive", "AnyTLS-REALITY 2").
bool NameIsTitle(std::string_view name, std::string_view title);

// A server's name without the title's words it starts with, for the note
// beside the title: "Hysteria2 · порты 20000-20100" under "Hysteria 2" is
// "порты 20000-20100" - the protocol said twice, the ports cut off by it
// (20.11.2026, his screenshot). Protocol words, the title's number after them
// and a country's two letters before them go; a number of its own stays
// ("REALITY 2 (резерв)": "2 (резерв)"); a name that doesn't start with them
// is as it is. Empty: nothing but them.
std::string NoteWithoutTitle(std::string_view name, std::string_view title);

// A server's row on its configuration's page: each thing said once
// (22.12.2026, his screenshot: "AnyTLS-REALITY · порт 2053 | AnyTLS · REALITY").
// - a name of the protocol and its port alone: the title, and the port beside
//   it - "AnyTLS + REALITY | TCP 2053", as the servers page says them;
// - a name with the protocol and words of its own ("NL-Naive", "AnyTLS ·
//   Нидерланды", "REALITY 2"): as it is, the port beside it;
// - any other ("Германия"): as it is, the protocol beside it - `label`.
// One behind another server says so after the port, as `label` does.
// Two rows that would read the same keep their names. `titles`: the
// configuration's own (ServerTitles); a server without one is by its label.
struct ServerLine {
  std::string name;
  std::string detail;
};
struct NamedServer {
  std::string tag;
  std::string label;  // combine.h ServerInfo's
};
std::vector<ServerLine> ServerLines(const std::vector<NamedServer>& servers,
                                    const std::map<std::string, ServerTitle>& titles);

}  // namespace sovereign::tray
