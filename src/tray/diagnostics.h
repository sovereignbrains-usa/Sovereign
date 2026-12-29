#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "routing.h"

// The checks the "Проверка" page runs - what the internet sees, DNS and
// WebRTC leaks, IPv6, the local network, DNS latency, speed, where an
// address goes - the parts that don't touch the network: building and
// reading what goes over it, and judging the results. The runs themselves
// are in diagnose.cpp. Unit-tested in tests/unit/diagnostics_test.cpp, fuzzed
// in tests/fuzz/tray_input_fuzz.cpp.

namespace sovereign::tray {

// What can be done about a failed check, the page's way out of it: the
// connection restarted, the kill switch on (anything going round the VPN
// stops), the routing or its DNS opened, the local network's settings.
enum class CheckFix : std::uint8_t { None, Reconnect, KillSwitch, Routing, Dns, LocalNetwork };

// How the way of an address asked about ended (the route check of one typed address): out by one of
// the ways, on the user's own block, on a filter's list, with no address to its name, on the kill
// switch with the VPN down, or with nothing seen.
enum class SiteEnd : std::uint8_t { None, Went, Blocked, Filter, NoName, Held, Silent };

struct CheckResult {
  enum class Status : std::uint8_t { NotRun, Running, Ok, Warn, Fail };
  Status status = Status::NotRun;
  std::string summary;  // one line: "198.51.100.210 · DE"
  std::string detail;   // what it means, what to do
  CheckFix fix = CheckFix::None;  // with a Fail: the way out, if there's one
  // The speed test's throughput, Mbit/s every kSpeedSampleMs - down, then up:
  // the page draws them as they come (a speed test's graph).
  std::vector<float> speedDown;
  std::vector<float> speedUp;
  // The route check of one typed address: the address, and the way it went as a rule's action
  // (RouteRule::Action as int; -1: not seen) - the page offers the other ways under it.
  std::string site;
  int siteWay = -1;
  SiteEnd siteEnd = SiteEnd::None;
  std::string siteFilter;  // SiteEnd::Filter: whose list ("ads", "trackers", "cookies", "malware")
  bool program = false;    // `site` is a program ("Telegram.exe"), judged by the rules (JudgeProgram)
  std::string exe{};       // where it lies, for its icon; empty: not known
};

// The speed test: a download and an upload, each this long at most, the
// throughput taken this often.
inline constexpr int kSpeedDownSeconds = 8;
inline constexpr int kSpeedUpSeconds = 6;
inline constexpr int kSpeedSampleMs = 250;

// A stream's speed from its samples: the mean of all but the first second's
// (the connection still speeding up), or of all when that's all there is.
double StreamMbps(const std::vector<float>& samples);

// Cloudflare's /cdn-cgi/trace: "ip=...\nloc=DE\n...".
struct Trace {
  std::string ip;
  std::string loc;
};
std::optional<Trace> ParseTrace(std::string_view body);

// Yandex's ipv4-internet API: the address in quotes.
std::optional<std::string> ParseQuotedIp(std::string_view body);

// An address as text, IPv4 or IPv6, nothing else.
bool LooksLikeIp(std::string_view text);

// STUN (RFC 5389): a Binding Request with `id`, and the address a response
// to it carries (XOR-MAPPED-ADDRESS, else MAPPED-ADDRESS) - what a browser's
// WebRTC would tell a site.
using StunId = std::array<std::uint8_t, 12>;
std::string StunRequest(const StunId& id);
std::optional<std::string> ParseStunResponse(std::string_view bytes, const StunId& id);

// bash.ws's DNS leak test: the resolvers that asked for the test's names.
struct DnsResolverSeen {
  std::string ip;
  std::string country;  // "de"
  std::string org;      // "i3D.net B.V"
};
std::vector<DnsResolverSeen> ParseDnsLeak(std::string_view json);
// Judged: a resolver in Russia means names went out past the proxy - most
// likely the provider's DNS.
CheckResult JudgeDnsLeak(const std::vector<DnsResolverSeen>& resolvers);

// Where the newest connection to an address went, as the core's traffic
// manager keeps it (the service's box_route) - the core's log said it too,
// but only at info level: the outbound it left by (a server, "direct",
// WARP's endpoint), that outbound's type, the outbounds from it back to the
// rule's one, and the core's rule (empty: none - the route's final).
struct RouteWay {
  std::string outbound;
  std::string type;
  std::vector<std::string> chain;
  std::string rule;
  std::string blocked{};  // the block category that refused the name instead ("ads"): no outbound then
  // Asked for a program: the connections it has open, by the outbound a rule sent them to ("direct",
  // "warp", a server's or a group's tag) - the rest is empty then.
  std::vector<std::pair<std::string, int>> program{};
};
// The service's box_route answer; nullopt - no way in it (none kept, an error).
std::optional<RouteWay> ParseRouteAnswer(std::string_view json);
// As the user reads it: "напрямую", "через WARP", "через VPN".
std::string WayText(const RouteWay& way);
// The way as the rule that would send an address there: RouteRule::Action as int.
int WayAction(const RouteWay& way);

// The sites "Проверить всё" sends a request to: a Russian one should go the
// Russian sites' way (RoutingSettings::russia), the foreign ones through the VPN.
struct RouteProbe {
  std::string_view host;
  std::string_view where;  // what it stands for, as the page names it
  bool russian = false;
};
inline constexpr std::array<RouteProbe, 3> kRouteProbes = {{{.host = "ya.ru", .where = "Россия", .russian = true},
                                                            {.host = "spiegel.de", .where = "Европа", .russian = false},
                                                            {.host = "chatgpt.com", .where = "США", .russian = false}}};

// One site's request: whether its name resolved, and where it went.
struct SiteWay {
  std::string host;
  std::string where;  // the summary's name for it ("Европа"); empty: the host itself
  bool russian = false;
  bool resolved = false;
  std::optional<RouteWay> way;  // nullopt: the core kept no connection to it
  std::string blocked{};        // the block category that refused it (RouteWay::blocked)
};
// Judged for the one asked about: where it goes and why, in the user's words - the road's answer
// (his 23.12.2026). `up`: the VPN runs; `held`: without it the kill switch lets nothing out.
CheckResult JudgeSite(const SiteWay& site, const RoutingSettings& routing, bool up, bool held);
// The address in what was typed: "https://youtube.com/watch?v=1" is "youtube.com".
std::string HostIn(std::string_view typed);

// A program asked about (his 23.12.2026: "на exe проверку будем делать?"): there's no address to try, so
// it's judged by the rules, and what it has open now is the evidence.
struct ProgramWay {
  std::string name;    // its exe's, as the rules and the core spell it
  std::string path{};  // where it lies: its icon, and whose game it is; empty: not known
  bool running = false;
  std::vector<std::pair<std::string, int>> open{};  // RouteWay::program
};
// The program in what was typed: "dota2.exe", a path to it, quoted or not, or its name alone - "telegram" -
// where a rule, a service or `known` (the running ones) has such; spelled as they spell it, for the core
// compares letter by letter. Empty: it's no program, but an address (HostIn).
std::string ProgramIn(std::string_view typed, const RoutingSettings& routing, std::span<const std::string> known);
// Which way it goes and why, in the order the core asks the rules (routing.cpp ApplyRouting).
CheckResult JudgeProgram(const ProgramWay& program, const RoutingSettings& routing, bool up, bool held);
// A site's line for the detail: "chatgpt.com — через VPN (AnyTLS), правило
// ядра: …" - the user's own rule, if one names it, before the core's.
std::string SiteLine(const SiteWay& site, const RoutingSettings& routing);
// Judged: a foreign site going directly with none of the user's rules
// saying so fails (blocked sites won't open, the user's own address shows) -
// unless only chosen things go through the VPN (`selective`): then that's
// the mode; a Russian one going other than the Russian sites' way (blocked:
// its name with no address, or no connection seen, is as meant), or a site
// not seen, warns.
CheckResult JudgeRoutes(const std::vector<SiteWay>& sites, const RoutingSettings& routing, bool selective = false);

// Judged: a Russian site that answered, the Russian ones being sent through
// WARP - by the way the core says the request went (nullopt: it doesn't).
// `serverIp`: the site saw the VPN server's address. The address alone won't
// do: the user's own isn't the server's either, and "directly" passed for WARP
// (till 0.6.115). `selective` - only chosen things through the VPN: the
// request, the client's own, may go past them.
CheckResult JudgeRussiaWarp(const std::optional<RouteWay>& way, bool serverIp, bool selective);

// Which of the client's rules - the user's, or Russia's zones - names `host`
// (lists aren't read: they're the core's), as a line for the user; empty if
// none does.
std::string ClientRuleFor(std::string_view host, const RoutingSettings& routing);

// What the computer shows to the local network (the Exposure check), as
// read off the system.
struct ExposureFacts {
  // Per profile (domain, private, public): the firewall on, and what it does
  // with inbound connections no rule names (absent in the registry = block).
  struct Profile {
    bool firewallOn = true;
    bool inboundBlocked = true;
  };
  std::array<Profile, 3> profiles{};
  std::vector<std::string> sharingServices;  // running: file sharing, remote registry, remote desktop
  std::size_t openPorts = 0;                 // TCP listeners on all addresses (not loopback)
  // The local network closed by our filters (DiagnoseInput lanClosed, in force now; lanClosedAlways:
  // with the VPN off too) and the addresses let through them: the services are out of the network's
  // reach then.
  bool lanClosed = false;
  bool lanClosedAlways = false;
  std::size_t lanAllowed = 0;
};

// Fail: a firewall profile is off, or lets unnamed inbound through; Warn: a
// sharing service is running (anyone on the network can try its door) and
// the local network isn't closed by our filters; otherwise Ok. Open ports alone are only counted - programs listen for
// reasons, the firewall is what shuts them.
CheckResult JudgeExposure(const ExposureFacts& facts);

// Megabits per second for `bytes` in `seconds`.
double Mbps(std::uint64_t bytes, double seconds);

}  // namespace sovereign::tray
