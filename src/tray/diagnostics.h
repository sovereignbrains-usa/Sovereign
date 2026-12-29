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

// The checks the window runs - what the internet sees, DNS and WebRTC leaks,
// IPv6, where an address goes, whether the computer is seen on its network -
// the parts that don't touch the network: building and reading what goes
// over it, and judging the results. The runs themselves
// are in diagnose.cpp. Unit-tested in tests/unit/diagnostics_test.cpp, fuzzed
// in tests/fuzz/tray_input_fuzz.cpp.

namespace sovereign::tray {

// What can be done about a failed check, the page's way out of it: the
// connection restarted, the kill switch on (anything going round the VPN
// stops), the routing or its DNS opened.
enum class CheckFix : std::uint8_t { None, Reconnect, KillSwitch, Routing, Dns };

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
  // The route check of one typed address: the address, and the way it went as a rule's action
  // (RouteRule::Action as int; -1: not seen) - the page offers the other ways under it.
  std::string site;
  int siteWay = -1;
  SiteEnd siteEnd = SiteEnd::None;
  std::string siteFilter;  // SiteEnd::Filter: whose list ("ads", "trackers", "cookies", "malware"), or "doh"
  bool program = false;    // `site` is a program ("Telegram.exe"), judged by the rules (JudgeProgram)
  std::string exe{};       // where it lies, for its icon; empty: not known
};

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

// What the protection's checks are judged against. Their requests are the
// tray's, going by the user's rules like any program's: what a site saw is
// the VPN's address, the user's own or WARP's by the way the request went.
struct ExitFacts {
  std::string vpnIp;       // the VPN's exit, as the core finds it through the server in use; empty: not known
  std::string vpnCountry;  // "DE"; empty: not known
  std::vector<std::string> serverExits{};  // what sites see through each server of the list, where known
  std::string ownIp{};     // the user's own IPv4 address, asked for directly; empty: not known
  // Only chosen things go through the VPN: what no rule names goes directly, and that's as meant.
  bool selective = false;
  bool nativeIpv6 = false;  // an adapter of the computer has a global IPv6 address: IPv6 could leave without the VPN
};
// Whether `trace` is of a request that went round the VPN: an address that is none of the servers' - by
// the country too, for a server may let out from several - or, for certain, the user's own.
bool RoundVpn(const Trace& trace, const ExitFacts& facts);
// "Выход через VPN": `trace` - what the site asked saw (nullopt: it didn't answer), `way` - how the core says
// the request went (nullopt: it doesn't). A site the rules send past the VPN tells nothing of it.
CheckResult JudgeExit(const std::optional<Trace>& trace, const std::optional<RouteWay>& way, const ExitFacts& facts);
// WebRTC: `mapped` - the address a STUN server saw (nullopt: no answer), `way` - how the request went.
CheckResult JudgeWebRtc(const std::optional<std::string>& mapped, const std::optional<RouteWay>& way,
                        const ExitFacts& facts);
// IPv6: `own` - the address the site saw is of one of the computer's adapters.
CheckResult JudgeIpv6(const std::optional<Trace>& trace, bool own, const ExitFacts& facts);
// DNS: a resolver in Russia means names went out past the VPN - most likely the provider's DNS. Not told with
// the VPN's exit in Russia, or with a DNS of the user's own choosing (`ownDns`): those may be there themselves.
CheckResult JudgeDnsLeak(const std::vector<DnsResolverSeen>& resolvers, std::string_view vpnCountry, bool ownDns);

// What the DNS said to a site's name: nothing (it didn't answer), no address - our DNS rules say so both of
// what they close and of a name there's none of (routing.cpp SetNoAddress, AnswerTyposAtOnce) - or its addresses.
enum class NameAnswer : std::uint8_t { Failed, NoAddress, Found };

// One site's request: what its name came to, and where the request went.
struct SiteWay {
  std::string host;
  NameAnswer name = NameAnswer::Failed;
  std::vector<std::string> addresses{};  // NameAnswer::Found: a rule may take the site by them
  std::optional<RouteWay> way{};         // nullopt: the core kept no connection to it
  std::string blocked{};                 // the block category that refused it (RouteWay::blocked)
};
// Judged for the one asked about: where it goes and why, in the user's words - the road's answer
// (his 23.12.2026). `up`: the VPN runs; `held`: without it the kill switch lets nothing out.
CheckResult JudgeSite(const SiteWay& site, const RoutingSettings& routing, bool up, bool held);
// The address in what was typed, by the one name it has in a rule and in the core (web_address.h HostName):
// "https://youtube.com/watch?v=1" is "youtube.com", "[2001:db8::1]:443" is "2001:db8::1", "почта.рф" is its
// xn-- form. What can't be a host comes back as typed: there's no such, and the check says so.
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
  bool firewallRuns = true;  // its service: stopped, the profiles say nothing
  std::vector<std::string> sharingServices;  // running: file sharing, remote registry, remote desktop
  std::size_t openPorts = 0;                 // TCP listeners on all addresses (not loopback)
  // The local network closed by our filters (DiagnoseInput lanClosed, in force now; lanClosedAlways:
  // with the VPN off too) and the addresses let through them: the services are out of the network's
  // reach then.
  bool lanClosed = false;
  bool lanClosedAlways = false;
  std::size_t lanAllowed = 0;
};

// Fail: the firewall's service is stopped, a profile is off, or lets unnamed inbound through; Warn: a
// sharing service is running (anyone on the network can try its door) and
// the local network isn't closed by our filters; otherwise Ok. Open ports alone are only counted - programs listen for
// reasons, the firewall is what shuts them.
CheckResult JudgeExposure(const ExposureFacts& facts);

}  // namespace sovereign::tray
