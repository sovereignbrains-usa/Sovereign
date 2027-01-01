#pragma once

#include <algorithm>
#include <chrono>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "app_rules.h"
#include "warp.h"

// Where traffic goes and how names are resolved - the client's to decide,
// not each subscription's. The tray builds the whole frame - TUN, DNS,
// routing - and the subscriptions give only servers (combine.h); their own
// routing and DNS never get in (dropped in 0.4.29: one client's routing for
// everyone - services like Netflix are the client's to send, through WARP
// or a country).
//
// Russia directly is the default: a Russian site or app that sees the proxy
// server's address can tie it to the user (and the server to a VPN), so
// Russian domains, Russian IPs and their DNS go around the proxy. Through
// WARP they see Cloudflare's address instead, neither the user's nor the
// server's; or they can be blocked (RoutingSettings::russia).
//
// No Win32 here: unit-tested, the configs through the pinned sing-box's
// `check`, in tests/unit/routing_test.cpp.

namespace sovereign::tray {

struct RouteRule {
  enum class Action : std::uint8_t { Direct, Proxy, Block, Warp };  // Warp: the WARP endpoint (warp.h), if it's on
  std::vector<std::string> domains;    // domain_suffix: the domain and its subdomains
  std::vector<std::string> keywords;   // domain_keyword
  std::vector<std::string> ips;        // ip_cidr ("1.2.3.0/24", a bare address is /32 or /128)
  std::vector<std::string> processes;  // process_name ("app.exe")
  Action action = Action::Direct;
  // What the user calls it - "Qwen" for its sites and its app together, a
  // service of their own; empty: none, the board says what's in it.
  // Sites and programs of a rule match either, not both (ApplyRouting).
  std::string name;
  // Sites let through the block lists ("Сломалось только что?", "Заблокировано
  // недавно"): routed as any rule - where everything else goes - but shown
  // under the block as "Не закрывать" (12.11.2026), not as a site of their own.
  bool pass = false;
  // Which rule this is, while the tray runs (GiveRuleIds; not kept): the
  // window names the one it means by it - its place may be another's by the
  // time the change is made.
  unsigned id = 0;
  bool operator==(const RouteRule&) const = default;
};

// A whole service sent its own way: Netflix through WARP (from a VPS's
// country it cuts its catalogue or doesn't let in at all). Matched by its
// SagerNet sing-geosite list - nothing for the user to type.
struct ServiceRoute {
  // Warp: through WARP. Country: through the fastest server whose measured
  // exit is in `country`, whatever the provider named it - picked by the
  // tray as the exits and delays come in (PickCountryServer), switched with
  // box_select, no restart; none there: as usual. Direct: around the proxy,
  // its names resolved here too. Proxy: through the proxy whatever else says
  // otherwise (Russian sites directly, everything else directly). Block: not
  // at all.
  enum class Way : std::uint8_t { Warp, Country, Direct, Proxy, Block };
  std::string id;       // ServiceCatalog's, "netflix"
  Way way = Way::Warp;
  std::string country;  // Country: "US"
  bool operator==(const ServiceRoute&) const = default;
};

// The outbound a service sent through a country goes to: a selector of the
// main group (its default: as usual) and the servers.
std::string ServiceOutboundTag(std::string_view id);

// The server for a service through `country`: of `servers` (the main group's,
// in order), the ones whose exit is measured in `country`; the fastest by
// delay, one not measured yet after any that is. Empty if none is there.
std::string PickCountryServer(std::string_view country, const std::vector<std::string>& servers,
                              const std::map<std::string, std::string>& exitCountry,
                              const std::map<std::string, int>& delayMs);

// "Нидерланды" for "NL" (the countries VPN servers are usually in); the code
// itself for others.
std::string CountryName(std::string_view code);
// The same after "через": "Германию" for "DE", "Польшу" for "PL"; "США",
// "Нидерланды" as they are.
std::string CountryNameVia(std::string_view code);

// Two uppercase Latin letters.
bool IsCountryCode(std::string_view code);
// A service is its site and its app together: its names (the geosite
// list), its addresses where its app dials them rather than names
// (Telegram's), and its desktop app's exes - picked once, it takes all three.
struct ServiceInfo {
  std::string_view id;
  std::string_view name;     // as people know it: "Netflix"
  std::string_view geosite;  // the list: geosite-<geosite>.srs
  std::string_view apps;     // its desktop app's exe names, ","-separated: "steam.exe,steamwebhelper.exe"
  std::string_view geoip;    // a list of its addresses (an .srs URL); empty: none
  // Where the games it installs are (a process_path_regex): a game is a
  // program of its own, dialing its servers' addresses - neither the
  // service's names nor its app catch it. Empty: none.
  std::string_view games;
};
// A service's apps, one name each.
std::vector<std::string> ServiceApps(const ServiceInfo& service);
// Whether a program lying at `path` is one of the service's games (ServiceInfo::games).
bool IsGameOf(const ServiceInfo& service, std::string_view path);
// The services that can be sent their own way, in the order offered.
std::span<const ServiceInfo> ServiceCatalog();
// The names a service signs in through, sent its way with it (Gemini: google.com and the rest).
// Empty: none.
std::span<const std::string_view> ServiceCompanions(std::string_view id);
// The names in Russia's zones that the Russian sites' way leaves out, being a foreign service's own
// (google.ru: Google's sign-in); they go as google.com goes.
std::span<const std::string_view> NotRussian();
const ServiceInfo* FindService(std::string_view id);
// The service a program is the app of, by its exe's name: one of its apps
// ("EpicGamesLauncher.exe"), or named as it ("Telegram.exe"); nullptr: none.
const ServiceInfo* ServiceOfProgram(std::string_view exe);
// The service a site's name belongs to, by its registered name and the
// service's other domains ("login.live.com", "fonts.gstatic.com" - Microsoft,
// Google); nullptr: none known.
const ServiceInfo* ServiceOfSite(std::string_view domain);
// What people call a site: its service's name, else its registered name,
// capitalised ("cdn.brave.com" - "Brave", "a.b.example.co.uk" - "Example").
std::string PassName(std::string_view domain);

struct RoutingSettings {
  // Auto: Cloudflare (through the VPN which one hardly matters: the provider
  // sees none of it). Custom: remoteDnsCustom, as typed (ParseCustomDns).
  enum class RemoteDns : std::uint8_t { Cloudflare, Google, Quad9, Auto, Custom };
  // Direct names - Russian, the user's direct ones, the servers' own - over
  // encrypted DNS straight from here (the provider doesn't see what's
  // asked). Its one server is the user's pick; when that stops answering
  // (an ISP blocks its address) the tray moves the box on to the next of
  // LocalDnsOrder, the system's resolver last - the pick stays as it is.
  // Auto: that order from Cloudflare - the default. Custom: localDnsCustom,
  // first (ParseCustomDns); given way from only when dialled by its address.
  // Yandex: in Russia never blocked - the last of the encrypted ones before the system's.
  enum class LocalDns : std::uint8_t { Cloudflare, Google, System, Quad9, Auto, Custom, Yandex };
  // Where the Russian sites go - Russia's domain zones, its names' lists and
  // its addresses: directly (the default, their names resolved here too),
  // through the proxy, blocked (no addresses for their names either) or
  // through WARP (waits while WARP is off, as a rule does). After the
  // user's sites and the services, before the programs. Nullopt: no way of
  // their own - where everything else goes.
  std::optional<RouteRule::Action> russia = RouteRule::Action::Direct;
  bool blockAds = true;
  // The "accept cookies?" windows of sites: the names their scripts are
  // loaded from (OneTrust, Cookiebot, Usercentrics...) given no addresses, so
  // the window never comes up and nothing is agreed to. Only a window that's
  // someone else's script - a site's own stays; and a site that waits for the
  // answer may not work without it, so it's off until asked for.
  bool cookieWindows = false;
  // The trackers (analytics, telemetry, fingerprinting): their names given no
  // addresses, like the ads' - on, as ads are (0.5.91).
  bool trackers = true;
  // Malware and phishing hosts, the scams: on, a site's break by them is rare.
  bool malware = true;
  // A browser's own "secure DNS" (DoH to dns.google, cloudflare-dns.com...;
  // DoT and DoQ on 853) asks past the client, the lists above cut nothing for
  // it: with any of them on, the known resolvers are refused (their names given
  // no addresses, their connections cut; Firefox's canary name says "no DoH"),
  // so the browser falls back to the system's DNS - this one. A browser set to
  // a DoH service with no fallback (Chrome's "secure DNS: Cloudflare") stops
  // opening sites: the switch is there for that.
  bool closeDoh = true;
  // QUIC (HTTP/3 over UDP) refused, so browsers take TCP. Auto: refused
  // unless every server carries UDP as UDP (Hysteria, TUIC) - through a TCP
  // one (VLESS, Trojan, AnyTLS...) it's UDP packed in TCP, worse than TCP - for
  // whatever goes through the servers, WARP over them too; what goes directly
  // keeps it. Block: refused for everything, the user's sites too.
  enum class Quic : std::uint8_t { Auto, Block, Allow };
  Quic quic = Quic::Auto;
  // The line's speed for Hysteria 2, Mbit/s each way: told to the server
  // (up_mbps/down_mbps), it sends at that rate whatever the losses (Brutal) -
  // steady over a lossy Wi-Fi, but more than the line takes floods it. 0: the
  // server picks its rate (BBR). A config's own speeds stay.
  int hysteriaMbps = 0;
  bool finalDirect = false;  // what no rule matches: directly (else through the proxy)
  // With finalDirect: "в обход блокировок" - what no rule matches goes
  // directly unless it's cut there, then through the proxy. The core's
  // sov-smart (gocore/smart.go) sends a site's TLS hello both ways and keeps
  // the direct one if its server answers, remembering the verdict per name
  // (04.11.2026, his: "клиент сам понимает че заблокировано").
  bool smart = false;
  RemoteDns remoteDns = RemoteDns::Auto;  // through the proxy
  LocalDns localDns = LocalDns::Auto;     // directly: Russian and direct names, the servers' own
  std::string remoteDnsCustom;            // RemoteDns::Custom's address, as typed
  std::string localDnsCustom;             // LocalDns::Custom's
  bool ipv4Only = true;
  // Not a setting and not kept: the tray sets it when the computer has no
  // IPv6 of its own (diagnose.h HasNativeIpv6). Names resolved for a direct
  // connection then get IPv4 addresses only - an IPv6 one would be reset at
  // once, and a program that picks IPv6 itself (curl) would stop there.
  bool directIpv4Only = false;
  // Not a setting and not kept: the tray sets it while the local network is
  // closed (and the connection on, as the service shuts it). DNS to the
  // local network is shut then, the core's too (kill_switch.h), and the
  // system's resolver is mostly the router: the local server picked as
  // "system" is Auto's encrypted one, the one that resolves a typed server's
  // name too, and LocalDnsOrder ends without the system's (11.11.2026, review).
  bool lanClosed = false;
  // Not kept here either (settings.h keeps them): the programs of the window's
  // "Приложения" list and its mode, which the tray copies in. ApplyRouting puts
  // their rule after the blocks (the LAN, blocked programs, the user's sites,
  // the block lists, the browsers' own DNS closed). Before 11.11.2026 it came
  // ahead of them all: an included app's LAN went through the proxy, its DoH
  // past the lists (review). Include: those through the proxy, the rest directly.
  AppsMode appsMode = AppsMode::Exclude;
  std::vector<std::string> apps;
  // The user's, first of all, in the order they were added - but what is
  // narrower goes ahead of the broader that goes another way
  // ("mail.google.com" of "google.com").
  std::vector<RouteRule> rules;
  std::vector<ServiceRoute> services;  // after the user's rules

  // Cloudflare WARP (warp.h): an endpoint the box has while warp is on and
  // there's an account; only rules with Action::Warp go to it (IPv6 of
  // everything through it made WARP the way out for most sites - dropped).
  // On without an account: one is registered once the VPN is up (main.cpp
  // RegisterWarpDue), till then its rules wait.
  bool warp = false;
  std::optional<WarpAccount> warpAccount;
  bool operator==(const RoutingSettings&) const = default;
};

// The WARP endpoint's tag in the config - "warp 2" where a server of the
// configurations has taken it: FindWarp says which.
inline constexpr std::string_view kWarpTag = "warp";
// "В обход блокировок": the core's sov-smart outbound everything else goes to.
inline constexpr std::string_view kSmartTag = "sov-smart";
// WARP goes out through this one of the proxy's servers, the direct outbound
// last (the core's sov-via outbound); which one is the tray's to pick
// (warp_watch.h).
inline constexpr std::string_view kWarpViaTag = "warp-via";

// Whether WARP has work: on, and some rule sends sites to it.
inline bool WarpWanted(const RoutingSettings& s) {
  return s.warp &&
         (s.russia == RouteRule::Action::Warp ||
          std::any_of(s.rules.begin(), s.rules.end(), [](const RouteRule& r) { return r.action == RouteRule::Action::Warp; }) ||
          std::any_of(s.services.begin(), s.services.end(),
                      [](const ServiceRoute& r) { return r.way == ServiceRoute::Way::Warp; }));
}

// Whether the box gets the WARP endpoint: wanted and registered - an endpoint
// nobody uses only keeps a tunnel up for nothing (and over the proxy it broke
// every 5 min idle, filling the log).
inline bool WarpReady(const RoutingSettings& s) { return WarpWanted(s) && s.warpAccount.has_value(); }

// tray.json's "routing", read defensively (a wrong field keeps its default).
nlohmann::json RoutingToJson(const RoutingSettings& settings);
RoutingSettings RoutingFromJson(const nlohmann::json& json);

// What the user typed for a rule: "qwen.ai, alicdn.com 10.0.0.0/8 app.exe" -
// names, address ranges and programs told apart; a program with a space in
// its name goes in quotes ("SSH Client.exe"). Nothing usable: nullopt.
std::optional<RouteRule> ParseRule(std::string_view text, RouteRule::Action action);
// A rule for `hosts` (web_address.h HostName's: names and address literals),
// and `hosts` left with the ones it really holds - whoever asks whether a host
// goes through the VPN (main.cpp BoxCovers) goes by that. Nullopt: none of them.
std::optional<RouteRule> HostsRule(std::vector<std::string>& hosts, RouteRule::Action action);
// Whether such a rule, made of `hosts`, takes `host`: a name with everything
// under it, an address itself.
bool HostsCover(const std::vector<std::string>& hosts, std::string_view host);
// A rule for one program by its exe's name as it is - "SSH Client.exe" with
// its space, which typed text would split (there it takes quotes). Nullopt
// if it isn't an exe's name.
std::optional<RouteRule> ProgramRule(std::string_view exe, RouteRule::Action action);
// A rule as one line: "qwen.ai, alicdn.com, 10.0.0.0/8".
std::string RuleText(const RouteRule& rule);
// A rule as said on its chip and in its menu: RuleText, but a word in names
// is "в имени: tracker", not the "~tracker" typed (RuleInput keeps that).
std::string RuleLabel(const RouteRule& rule);

// The user's rule that takes a site, as the core comes to it (ApplyRouting): the narrow ahead of the broad,
// one that waits for WARP passed over.
struct SiteRule {
  std::string entry;  // what in the rule took it: "google.com", "tracker", "10.0.0.0/8"
  bool word = false;  // `entry` is a word in its name
  RouteRule::Action action = RouteRule::Action::Direct;
};
// Of `host` (web_address.h HostName's) at `addresses`, the ones its name came to: a range may take it by them.
// Nullopt: none does - or it's the local network's address, which goes directly ahead of the rules for names.
std::optional<SiteRule> RuleOfSite(const RoutingSettings& settings, std::string_view host,
                                   std::span<const std::string> addresses = {});
// Whether only chosen things go through the VPN: what no rule names goes directly, or only the programs
// listed go through (an empty list chooses nothing: all goes through then).
bool OnlyChosenThroughVpn(const RoutingSettings& settings);
// Russia's zone the Russian sites' rule takes a host by ("ru", "xn--p1ai"); empty: none, or it's of NotRussian.
std::string_view RussianZoneOf(std::string_view host);
// Whether a host is closed as somebody else's secure DNS (RoutingSettings::closeDoh, in force).
bool ClosedAsDoh(const RoutingSettings& settings, std::string_view host);

// A config's own simple rules - names, keywords, address ranges, programs
// sent directly, through its proxy or blocked - as the user's: what
// "copy from the subscription" takes, and the first start of this keeps.
std::vector<RouteRule> ImportRules(std::string_view config);
// `into` with `more` added, the ones it has already left out.
void MergeRules(std::vector<RouteRule>& into, const std::vector<RouteRule>& more);
// Rules for the same things - names, keywords, addresses, programs - whatever
// their way; programs' names case-blind, as Windows has them.
bool SameThings(const RouteRule& a, const RouteRule& b);
// `rule` put on the board: each thing it holds leaves the rules that had it,
// one left with nothing goes - one thing, one bucket (only the first of them
// ever worked). One that only lets a name past the lists (pass) takes nothing
// from the user's: just the same rule gives way to it.
void AddRule(std::vector<RouteRule>& rules, const RouteRule& rule);

// Ids for the rules that have none yet, counting on from `last`: never one
// that was another's.
void GiveRuleIds(std::vector<RouteRule>& rules, unsigned& last);
// Where the rule with this id is now; nullopt: gone (or 0, no rule's).
std::optional<std::size_t> FindRule(const std::vector<RouteRule>& rules, unsigned id);

// A rule as it's typed back to ParseRule: RuleText, a program with a space
// in quotes - what editing it starts from.
std::string RuleInput(const RouteRule& rule);
// The rule at `index` holding what `text` says instead (ParseRule's), its
// way, name, id and pass kept; what it didn't hold before leaves the other
// rules, as in AddRule. False: nothing understood (or no such rule), nothing
// changed.
[[nodiscard]] bool EditRule(std::vector<RouteRule>& rules, std::size_t index, std::string_view text);
// `exe` added to the rule at `index` (not twice, case-blind): the app with
// its sites, either matching. It leaves the other rules, one that was that
// program alone goes. False: not an exe's name, or no such rule.
[[nodiscard]] bool AddProgramToRule(std::vector<RouteRule>& rules, std::size_t index, std::string_view exe);
// A rule's name as kept: one line, spaces trimmed, at most 40 characters.
std::string CleanRuleName(std::string_view name);

// The lists the rules need: downloaded by the tray (rule_set.srs files),
// given to the box as local files - a list that can't be fetched never
// keeps the box from starting.
struct RuleSetSource {
  std::string tag;   // in the config, and the file's name: <tag>.srs (AdGuard's: .json)
  std::string url;
  bool ips = false;  // addresses (geoip): routing only, not DNS
  bool adguard = false;  // an AdGuard filter, text: AdGuardRuleSet makes it a source rule-set
};
std::vector<RuleSetSource> NeededRuleSets(const RoutingSettings& settings);
// What needs the lists of `missing` (their tags), as the user knows it, each once: the services by
// their names, "фильтры", "российские сайты".
std::vector<std::string> ListUsers(const RoutingSettings& settings, std::span<const std::string> missing);

// What the core's smart outbound decided itself (the service's box_smart): a
// site, or "ip:<address>" (a whole address), the outbound it goes by now, why
// its first way failed ("reset", "silent", "cut"), when (unix seconds).
struct SmartSeen {
  std::string name;
  std::string way;
  std::string why;
  std::int64_t at = 0;
};
// «В обход блокировок»: the services sent through the VPN by themselves, the
// ones a race can't see shut (Telegram's addresses, TikTok and the AIs shut to
// Russia by the service, YouTube slowed) and the user gave no way of their
// own - their ids, in the board's order. Empty in the other mode, and with
// "Только эти программы": the rest goes directly then, whatever the service.
std::vector<std::string_view> SmartViaVpnServices(const RoutingSettings& settings);
// One of them the user sent through WARP, while WARP is off or has no key yet:
// through the VPN till it's up, not directly with the rest.
bool WaitsViaVpn(const RoutingSettings& settings, const ServiceRoute& service);
// The box_smart answer's list, newest first as sent; an entry of the wrong
// shape is skipped.
std::vector<SmartSeen> ParseSmartAnswer(std::string_view response);
// The box_blocked answer: what each block category ("ads", "trackers", "cookies",
// "malware") has refused; a wrong shape is empty.
std::map<std::string, std::uint64_t> ParseBlockedAnswer(std::string_view response);
// The same answer's other half: the programs that asked for what was refused (most first)
// and how many refusals were a name behind a CNAME. A wrong shape is empty.
struct BlockedProgram {
  std::string app;   // the file name
  std::string path;  // where it is; empty when the engine didn't know
  std::uint64_t count = 0;
  std::vector<std::string> names;  // what it was refused lately, newest first
};
struct BlockedPrograms {
  std::uint64_t cloaked = 0;
  std::vector<BlockedProgram> apps;
  std::vector<std::string> recent;  // the names refused in the last two minutes, newest first
  // The same for "Российские сайты → Блок" (by the lists of ads kept apart: the way out of it is a Direct pass).
  std::vector<std::string> recentRussia;
};
BlockedPrograms ParseBlockedPrograms(std::string_view response);
// A check of the lists as it goes (the tray's UpdateRuleSets): one download
// after another, each list tried once a round - one that fails isn't fetched
// again every second, nor does it hold back the ones after it - and the box gets
// the lists only when the round is over: one restart for them all, not one a
// list.
class RuleSetRound {
 public:
  // Of the lists `due` (missing or a day old, in NeededRuleSets' order), the
  // first one not tried in this round, taken as tried now; nullopt: all tried.
  std::optional<std::string> Next(std::span<const std::string> due);
  // Every list `due` tried: the round is over.
  bool Over(std::span<const std::string> due) const;

 private:
  std::set<std::string> tried_;
};
// How long the lists rest till the next check, after `failures` checks in a row with a download that
// failed: soon after the first (a network that was just restarting), ten minutes with none or many.
std::chrono::seconds RuleSetRest(int failures);
// The lists that downloaded fine but failed a start (FailedRuleSet). The first failure may be the
// file's: it's fetched again. Another within a day is the source's own fault: the list is left
// out, or the box would fail every few seconds - but not for good: the client runs for weeks, and
// a source put right the next day was never looked at again. Once a day it's fetched, and taken
// only if it isn't the very one that failed: the same one would cost a start a day.
class BrokenLists {
 public:
  using Clock = std::chrono::steady_clock;
  static constexpr std::chrono::hours kRest{24};

  // `tag` failed a start with the content hashed `sha256` (empty: couldn't be read).
  void Failed(const std::string& tag, std::string sha256, Clock::time_point now);
  // Left out: not given to the box, nor fetched unless Due.
  bool Shunned(const std::string& tag) const;
  // One left out, to be looked at again.
  bool Due(const std::string& tag, Clock::time_point now) const;
  // Fetched: whether to take it.
  bool Take(const std::string& tag, std::string_view sha256, Clock::time_point now);

 private:
  struct Broken {
    int failures = 0;
    std::string sha256;
    Clock::time_point at;  // the last failure, or the last look at it
  };
  std::map<std::string, Broken> lists_;
};
// What a download must start with to be a list (sing-box's "SRS" magic) -
// not a captive portal's page or an error text.
inline bool IsRuleSetFile(std::string_view bytes) { return bytes.starts_with("SRS"); }
// The tag of the list a start failed on: sing-box says "initialize rule-set[3]: ..." by its
// place in route.rule_set of `config` (the one started). Nullopt: not a list's failure, or no
// such list. The tray drops a file of its own that fails so and fetches it again - before
// 11.11.2026 a broken one stopped every start for a day, and no list is fetched while the
// box is wanted on but down (review).
std::optional<std::string> FailedRuleSet(std::string_view error, std::string_view config);
// An AdGuard filter ("||ads.example.com^", "@@||ok.example.com^" its
// exceptions) as a sing-box source rule-set, JSON: the plain names, the rest
// (masks, regular expressions, ~0.4%) left out. A browser filter's
// "||cmp.example.com^$third-party" is a plain name too: by name there's no
// telling whose page asks, so it's blocked everywhere; its rules for a path
// or for some sites only are left out. Nullopt if it has none - not a filter.
std::optional<std::string> AdGuardRuleSet(std::string_view filter);

// The frame of "own" mode: TUN, DNS (remote through "proxy", local direct),
// sniffing and DNS hijacking, the local network directly, a "proxy"
// selector with an "auto" URL test for the configurations' servers.
std::string OwnFrame(const RoutingSettings& settings);

// `config` with the client's rules first: the user's, ads blocked, Russia its
// way (names and addresses; directly, their DNS locally), QUIC blocked - and, in
// own mode, what no rule matches. `files`: the lists there are, tag -> path;
// a missing one is left out (the domain zones still go directly). JSON text,
// or `config` unchanged if it isn't a JSON object.
std::string ApplyRouting(std::string_view config, const RoutingSettings& settings,
                         const std::map<std::string, std::string>& files);

// The tag of `config`'s first direct outbound - the way around the proxy the
// tray measures the user's own network by - or empty.
std::string DirectOutboundTag(std::string_view config);

// Whether `config` with these settings refuses QUIC - what Quic::Auto comes
// to with its servers.
bool QuicBlocked(const RoutingSettings& settings, std::string_view config);

// The local DNS servers in the order a silent one gives way in, to the first
// that answers (dns_fallback.h): the user's pick, then the other encrypted
// ones (Cloudflare, Google, Quad9, Yandex), the system's resolver last. The
// local network closed (lanClosed), no system's resolver: the system's picked
// is Auto, the order Cloudflare's.
std::vector<RoutingSettings::LocalDns> LocalDnsOrder(RoutingSettings::LocalDns pick, bool lanClosed = false);

// The address an encrypted local server is dialled at ("1.1.1.1"; Auto:
// Cloudflare's); empty for the system's resolver and a custom one.
std::string_view LocalDnsAddress(RoutingSettings::LocalDns dns);

// "Cloudflare", "Google", "Quad9", "Яндекс", "системный", "авто", "свой".
std::string_view LocalDnsName(RoutingSettings::LocalDns dns);

// Whether a core log line says the local server at `address`:`port` couldn't
// be reached: a dial to it timed out, was refused or reset, had no route. A
// query that timed out without saying where isn't counted - it may have been
// the remote DNS, through the proxy.
bool LocalDnsUnreachable(std::string_view line, std::string_view address, int port = 443);

// A DNS server the user typed: "8.8.8.8", "1.2.3.4:5353", "tls://dns.example",
// "https://dns.example/dns-query", "quic://dns.example", "tcp://..." -
// UDP when no scheme. Nullopt: not one.
struct CustomDns {
  std::string type;  // sing-box's: udp, tcp, tls, https, quic
  std::string host;  // an address (IPv6 without brackets) or a name
  int port = 53;
  std::string path;  // https: "/dns-query"
  bool named = false;  // `host` a name: resolved first, by the system's resolver
};
std::optional<CustomDns> ParseCustomDns(std::string_view text);

// A pick's name among the timed ones (dns_times.h): "remote:google",
// "local:yandex"; Auto's is Cloudflare's, which it is.
std::string RemoteDnsId(RoutingSettings::RemoteDns dns);
std::string LocalDnsId(RoutingSettings::LocalDns dns);
// Every server the user can pick, as the box would run it - what box_dns asks
// for its time: a JSON array of {"id", "server"}. The ones through the VPN by
// `selector`, the box's main one (empty: they're left out, not asked past
// it); a typed one when there is one; the system's not with the local network
// closed. `settings`: as the running box has them - whose DNS server resolves
// a typed one's name goes by them.
std::string DnsProbes(const RoutingSettings& settings, const std::string& selector);

// WARP's own endpoint in a config, told by the account's key: a server of the
// configurations may be named "warp" too, and ours is then "warp 2" (till
// 24.12.2026 the tray watched theirs). With the selector it goes through and
// that one's members: the servers in their order, the direct outbound apart;
// no selector (`via` empty) - it goes directly, there's no server.
struct WarpTunnel {
  std::string tag;
  std::string via;
  std::vector<std::string> servers;
  std::string direct;
};
std::optional<WarpTunnel> FindWarp(std::string_view config, std::string_view privateKey);

// Whether a core log line says WARP's tunnel (the endpoint `tag`) isn't
// getting through: a connection through it timed out, or WireGuard couldn't
// reach its server.
bool WarpStalled(std::string_view line, std::string_view tag);

}  // namespace sovereign::tray
