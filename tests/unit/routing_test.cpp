// The client's routing and DNS (src/tray/routing.h) - the own frame, the
// rules first in whatever config runs, Russia its way. With `--check
// <sing-box.exe>` the configs go through the pinned sing-box's `check`, the
// lists compiled by it from small sources (ctest routing-configs-singbox-check).

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "check.h"
#include "combine.h"
#include "routing.h"
#include "share_links.h"

namespace {

using json = nlohmann::json;
using namespace sovereign::tray;

// A subscription's config with routing of its own, as packetlab's.
constexpr std::string_view kSubscription = R"({
  "dns": {"servers": [{"type": "tls", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"},
                      {"type": "local", "tag": "local"}],
          "rules": [{"domain_suffix": ["qwen.ai"], "server": "local"}], "final": "remote"},
  "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true}],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["auto", "NL"]},
    {"type": "urltest", "tag": "auto", "outbounds": ["NL"]},
    {"type": "trojan", "tag": "NL", "server": "nl.example.com", "server_port": 443, "password": "p", "tls": {"enabled": true}},
    {"type": "direct", "tag": "direct"}],
  "route": {"rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
                      {"ip_is_private": true, "outbound": "direct"},
                      {"domain_suffix": ["qwen.ai", "alicdn.com"], "outbound": "direct"},
                      {"domain": ["exact.example.com"], "domain_keyword": ["tracker"], "action": "reject"},
                      {"ip_cidr": ["10.9.0.0/16"], "outbound": "proxy"},
                      {"rule_set": "ads", "action": "reject"},
                      {"protocol": "quic", "action": "reject"}],
            "final": "proxy", "auto_detect_interface": true, "default_domain_resolver": "local"}
})";

std::string Keys() {
  return BuildConfigFromLinks({"trojan://pw@nl2.example.com:443#NL", "trojan://pw@de.example.com:443#DE"})
      .config.value_or("{}");
}

std::vector<std::pair<std::string, std::string>>& Checked() {
  static std::vector<std::pair<std::string, std::string>> checked;
  return checked;
}

// The config as the reference sing-box takes it: the outbounds of our own
// (gocore/smart.go) are unknown to it, a selector stands in their place.
std::string ForReference(const std::string& config) {
  json c = json::parse(config);
  if (const auto outbounds = c.find("outbounds"); outbounds != c.end()) {
    for (json& out : *outbounds) {
      if (const std::string type = out.value("type", ""); type == "sov-smart" || type == "sov-via") {
        out["type"] = "selector";
      }
    }
  }
  return c.dump();
}

std::map<std::string, std::string>& Files() {
  static std::map<std::string, std::string> files;
  return files;
}

// The DNS rules that ask a server, in order.
std::vector<json> Asked(const json& dns) {
  std::vector<json> out;
  for (const json& rule : dns["rules"]) {
    if (rule.value("action", "") == "evaluate") {
      out.push_back(rule);
    }
  }
  return out;
}

void TestJsonAndParse() {
  RoutingSettings s;
  s.russia.reset();
  s.remoteDns = RoutingSettings::RemoteDns::Quad9;
  s.localDns = RoutingSettings::LocalDns::System;
  s.rules.push_back(*ParseRule("qwen.ai ~tracker 10.0.0.0/8 App.exe", RouteRule::Action::Block));
  const RoutingSettings back = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
  // A tray.json from before 0.4.29 with "source": "profile": read, the field ignored.
  CHECK(RoutingFromJson(json{{"source", "profile"}, {"sourceProfile", "p1"}, {"blockAds", false}}).blockAds == false);
  CHECK(!back.russia && back.blockAds && back.remoteDns == RoutingSettings::RemoteDns::Quad9);
  CHECK(back.localDns == RoutingSettings::LocalDns::System);
  // Auto by default, and for a tray.json that says nothing of it.
  CHECK(RoutingSettings{}.localDns == RoutingSettings::LocalDns::Auto &&
        RoutingSettings{}.remoteDns == RoutingSettings::RemoteDns::Auto);
  CHECK(RoutingFromJson(json::object()).localDns == RoutingSettings::LocalDns::Auto);
  CHECK(back.rules.size() == 1 && back.rules[0].action == RouteRule::Action::Block);
  CHECK(!back.rules.empty() && back.rules[0].keywords == std::vector<std::string>({"tracker"}));
  CHECK(RoutingFromJson(json::parse(R"({"russiaDirect":"yes","rules":[5,{"domains":[1]}]})")).russia ==
        RouteRule::Action::Direct);
  // A program with a space in its name: whole when picked, in quotes when
  // typed, and whole back from tray.json (it came back split before 0.4.68).
  const auto ssh = ProgramRule("SSH Client.exe", RouteRule::Action::Proxy);
  CHECK(ssh && ssh->processes == std::vector<std::string>({"SSH Client.exe"}) && ssh->domains.empty());
  CHECK(!ProgramRule("C:\\x\\app.exe", RouteRule::Action::Proxy) && !ProgramRule("readme.txt", RouteRule::Action::Proxy));
  const auto typed = ParseRule("\"SSH Client.exe\", bank.ru", RouteRule::Action::Direct);
  CHECK(typed && typed->processes == std::vector<std::string>({"SSH Client.exe"}) &&
        typed->domains == std::vector<std::string>({"bank.ru"}));
  RoutingSettings spaced;
  spaced.rules.push_back(*ssh);
  const RoutingSettings spacedBack = RoutingFromJson(json::parse(RoutingToJson(spaced).dump()));
  CHECK(spacedBack.rules.size() == 1 && spacedBack.rules[0].processes == std::vector<std::string>({"SSH Client.exe"}) &&
        spacedBack.rules[0].domains.empty());
  // One thing, one bucket: added again elsewhere, it moves; twice in tray.json
  // (before 0.4.57), the first - the one that worked - stays.
  std::vector<RouteRule> board;
  AddRule(board, *ParseRule("Telegram.exe", RouteRule::Action::Proxy));
  AddRule(board, *ParseRule("example.com", RouteRule::Action::Direct));
  AddRule(board, *ParseRule("telegram.exe", RouteRule::Action::Block));
  CHECK(board.size() == 2 && board[0].domains == std::vector<std::string>({"example.com"}) &&
        board[1].action == RouteRule::Action::Block);
  const RoutingSettings twice = RoutingFromJson(json::parse(
      R"({"rules":[{"action":"proxy","processes":["Telegram.exe"]},{"action":"direct","processes":["Telegram.exe"]},
                   {"action":"warp","domains":["a.com"]}]})"));
  CHECK(twice.rules.size() == 2 && twice.rules[0].action == RouteRule::Action::Proxy);
  CHECK(RoutingFromJson(json("x")).quic == RoutingSettings::Quic::Auto);
  // "blockQuic" before 0.4.56: on (the default) is auto now, off stays off.
  CHECK(RoutingFromJson(json{{"blockQuic", true}}).quic == RoutingSettings::Quic::Auto);
  CHECK(RoutingFromJson(json{{"blockQuic", false}}).quic == RoutingSettings::Quic::Allow);
  RoutingSettings blocked;
  blocked.quic = RoutingSettings::Quic::Block;
  CHECK(RoutingFromJson(json::parse(RoutingToJson(blocked).dump())).quic == RoutingSettings::Quic::Block);

  const auto rule = ParseRule("https://WWW.Example.com/path, *.cdn.example.net; .ru 1.2.3.4 2001:db8::/32 Telegram.exe ~ads",
                              RouteRule::Action::Direct);
  CHECK(rule.has_value());
  if (rule) {
    CHECK(rule->domains == std::vector<std::string>({"www.example.com", "cdn.example.net", "ru"}));
    CHECK(rule->ips == std::vector<std::string>({"1.2.3.4/32", "2001:db8::/32"}));
    CHECK(rule->processes == std::vector<std::string>({"Telegram.exe"}));
    CHECK(rule->keywords == std::vector<std::string>({"ads"}));
    CHECK(RuleText(*rule) == "www.example.com, cdn.example.net, ru, ~ads, 1.2.3.4/32, 2001:db8::/32, Telegram.exe");
    CHECK(RuleLabel(*rule) ==
          "www.example.com, cdn.example.net, ru, 1.2.3.4/32, 2001:db8::/32, Telegram.exe, в имени: ads");
  }
  if (const auto words = ParseRule("~tracker ~ads", RouteRule::Action::Block)) {
    CHECK(RuleLabel(*words) == "в имени: tracker, ads");
    CHECK(RuleInput(*words) == "~tracker, ~ads");
  }
  CHECK(!ParseRule("  ,; ", RouteRule::Action::Direct));
  CHECK(!ParseRule("!!! ?? @@", RouteRule::Action::Direct));  // nothing a name, an address or a program
  const auto hex = ParseRule("cafe.de", RouteRule::Action::Direct);
  CHECK(hex.has_value() && hex->domains.size() == 1);  // hex letters, still a name

  // An address sing-box would refuse is dropped, the whole config with it before (11.11.2026, review).
  for (const char* bad : {"999.1.1.1", "1.2.3.256", "01.2.3.4", "10.0.0.0/33", "1.2.3.4/", "1::2::3", "2001:db8::/129",
                          "1:2:3:4:5:6:7:8:9", "dead:beef:1", "1.2.3.4:99999", "[::1]:x"}) {
    CHECK(!ParseRule(bad, RouteRule::Action::Direct));
  }
  const auto ips = ParseRule("1.2.3.4:443 [2001:db8::1]:443 ::ffff:1.2.3.4 10.0.0.0/8 :: 999.1.1.1", RouteRule::Action::Proxy);
  CHECK(ips.has_value());
  if (ips) {
    CHECK(ips->ips == std::vector<std::string>({"1.2.3.4/32", "2001:db8::1/128", "::ffff:1.2.3.4/128", "10.0.0.0/8", "::/128"}));
    CHECK(ips->domains.empty());
  }
  const auto named = ParseRule("cafe.de:443 ad:8080", RouteRule::Action::Direct);
  CHECK(named.has_value() && named->domains == std::vector<std::string>({"cafe.de", "ad"}) && named->ips.empty());
}

// The rule of the client's own hosts, and what it covers of what's to be asked (main.cpp BoxCovers).
void TestHostsRule() {
  std::vector<std::string> hosts = {"sub.example.com", "203.0.113.7", "", "2001:db8::1", "1:2", "a b"};
  const auto rule = HostsRule(hosts, RouteRule::Action::Proxy);
  CHECK(rule.has_value());
  if (rule) {
    CHECK(rule->action == RouteRule::Action::Proxy && rule->processes.empty() && rule->keywords.empty());
    CHECK(rule->domains == std::vector<std::string>({"sub.example.com"}));
    CHECK(rule->ips == std::vector<std::string>({"203.0.113.7/32", "2001:db8::1/128"}));
  }
  CHECK(hosts == std::vector<std::string>({"sub.example.com", "203.0.113.7", "2001:db8::1"}));  // what it holds, no more

  // A host that reads as a program's name is a host here: the rule typed by hand would take it for one.
  std::vector<std::string> exe = {"panel.exe"};
  const auto named = HostsRule(exe, RouteRule::Action::Proxy);
  CHECK(named && named->domains == exe && named->processes.empty());

  std::vector<std::string> none = {"", "a b"};
  CHECK(!HostsRule(none, RouteRule::Action::Proxy));
  CHECK(none.empty());

  CHECK(HostsCover(hosts, "sub.example.com"));
  CHECK(HostsCover(hosts, "cdn.sub.example.com"));  // the rule is by the suffix
  CHECK(!HostsCover(hosts, "example.com"));
  CHECK(!HostsCover(hosts, "evilsub.example.com"));
  CHECK(HostsCover(hosts, "203.0.113.7") && HostsCover(hosts, "2001:db8::1"));
  CHECK(!HostsCover(hosts, "203.0.113.70") && !HostsCover(hosts, "1.203.0.113.7"));
  CHECK(!HostsCover(hosts, "") && !HostsCover({}, "sub.example.com"));
}

void TestImport() {
  const auto rules = ImportRules(kSubscription);
  CHECK(rules.size() == 3);
  if (rules.size() == 3) {
    CHECK(rules[0].action == RouteRule::Action::Direct &&
          rules[0].domains == std::vector<std::string>({"qwen.ai", "alicdn.com"}));
    CHECK(rules[1].action == RouteRule::Action::Block && rules[1].domains == std::vector<std::string>({"exact.example.com"}) &&
          rules[1].keywords == std::vector<std::string>({"tracker"}));
    CHECK(rules[2].action == RouteRule::Action::Proxy && rules[2].ips == std::vector<std::string>({"10.9.0.0/16"}));
  }
  std::vector<RouteRule> merged = rules;
  MergeRules(merged, rules);
  CHECK(merged.size() == 3);
  CHECK(ImportRules("not json").empty());
  // A program and a site at once there is both together; a rule here is
  // either - not taken over.
  CHECK(ImportRules(R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[)"
                    R"({"process_name":["app.exe"],"domain_suffix":["a.example"],"outbound":"d"},)"
                    R"({"process_name":["app.exe"],"outbound":"d"}]}})")
            .size() == 1);
}

// QUIC: auto refuses it through TCP servers, lets it through when every
// server is Hysteria or TUIC; block and allow as said.
void TestQuic() {
  const auto hasQuicRule = [](const std::string& text) {
    const json c = json::parse(text);
    return std::any_of(c["route"]["rules"].begin(), c["route"]["rules"].end(),
                       [](const json& r) { return r.value("protocol", "") == "quic"; });
  };
  RoutingSettings s;
  const auto own = [&](const std::vector<std::string>& links) {
    const auto keys = BuildConfigFromLinks(links).config.value_or("{}");
    return CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}");
  };
  const std::string tcp = own({"trojan://pw@nl.example.com:443#NL", "hysteria2://pw@hy.example.com:443#HY"});
  const std::string udp = own({"hysteria2://pw@hy.example.com:443#HY", "tuic://uuid:pw@tu.example.com:443#TU"});
  CHECK(QuicBlocked(s, tcp) && hasQuicRule(ApplyRouting(tcp, s, {})));
  CHECK(!QuicBlocked(s, udp) && !hasQuicRule(ApplyRouting(udp, s, {})));
  s.quic = RoutingSettings::Quic::Block;
  CHECK(QuicBlocked(s, udp) && hasQuicRule(ApplyRouting(udp, s, {})));
  s.quic = RoutingSettings::Quic::Allow;
  CHECK(!QuicBlocked(s, tcp) && !hasQuicRule(ApplyRouting(tcp, s, {})));
  s.quic = RoutingSettings::Quic::Auto;
  CHECK(QuicBlocked(s, "not json"));  // no servers to go by: refused
  CHECK(DirectOutboundTag(tcp) == "direct" && DirectOutboundTag("not json").empty());
}

// AdGuard's filter made a rule-set: the plain names, its exceptions as an
// inverted half; masks, expressions and other modifiers left out.
// Hysteria 2 at the line's speed: up/down said to the server (Brutal); other
// servers and a config's own speeds as they are; tray.json read safely.
void TestHysteriaSpeed() {
  const auto speeds = [](const std::string& text, const char* type) {
    const json c = json::parse(text);
    for (const json& o : c["outbounds"]) {
      if (o.value("type", "") == type) {
        return std::pair<int, int>{o.value("up_mbps", -1), o.value("down_mbps", -1)};
      }
    }
    return std::pair<int, int>{-2, -2};
  };
  RoutingSettings s;
  const auto keys =
      BuildConfigFromLinks({"hysteria2://pw@hy.example.com:443#HY", "trojan://pw@nl.example.com:443#NL"}).config.value_or("{}");
  const std::string config = CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}");
  CHECK((speeds(ApplyRouting(config, s, {}), "hysteria2") == std::pair<int, int>(-1, -1)));  // 0: BBR
  s.hysteriaMbps = 300;
  const std::string brutal = ApplyRouting(config, s, {});
  Checked().emplace_back("hysteria-brutal", brutal);
  CHECK((speeds(brutal, "hysteria2") == std::pair<int, int>(300, 300)));
  CHECK((speeds(brutal, "trojan") == std::pair<int, int>(-1, -1)));
  CHECK(RoutingFromJson(json{{"hysteriaMbps", 300}}).hysteriaMbps == 300);
  CHECK(RoutingFromJson(json{{"hysteriaMbps", "300"}}).hysteriaMbps == 0);
  CHECK(RoutingFromJson(json{{"hysteriaMbps", 999999}}).hysteriaMbps == 10000);
  CHECK(RoutingFromJson(json::parse(RoutingToJson(s).dump())).hysteriaMbps == 300);
}

void TestCountryVia() {
  CHECK(CountryNameVia("DE") == "Германию" && CountryNameVia("PL") == "Польшу" && CountryNameVia("LT") == "Литву");
  CHECK(CountryNameVia("US") == "США" && CountryNameVia("NL") == "Нидерланды" && CountryNameVia("CY") == "Кипр");
  CHECK(CountryNameVia("KR") == "Корею" && CountryNameVia("XX") == "XX");
  CHECK(CountryNameVia("UA") == "Украину" && CountryNameVia("CN") == "Китай" && CountryNameVia("PH") == "Филиппины");
}

void TestAdGuard() {
  const auto list = AdGuardRuleSet(
      "! Title: AdGuard DNS filter\r\n||ads.example.com^\r\n||Tracker.NET^$important\n@@||ok.ads.example.com^|\n"
      "||bad*.example.org^\n/^139\\.45\\.197\\.2/\n||x.example^$badfilter\n||.dot.example^\n");
  CHECK(list.has_value());
  if (list) {
    const json rules = json::parse(*list)["rules"];
    CHECK(rules.size() == 1 && rules[0]["type"] == "logical" && rules[0]["mode"] == "and");
    CHECK(rules[0]["rules"][0]["domain_suffix"] == json::array({"ads.example.com", "tracker.net"}));
    CHECK(rules[0]["rules"][1]["domain_suffix"] == json::array({"ok.ads.example.com"}) &&
          rules[0]["rules"][1]["invert"] == true);
  }
  const auto plain = AdGuardRuleSet("||ads.example.com^\n");
  CHECK(plain && json::parse(*plain)["rules"][0]["domain_suffix"] == json::array({"ads.example.com"}));
  CHECK(!AdGuardRuleSet("<!DOCTYPE html><title>Page not found</title>"));
  // A browser's filter (the cookie windows' one): a third party's name is a
  // plain one; a path, some sites only, a page's element - left out.
  const auto cookies = AdGuardRuleSet(
      "||cookielaw.org^$3p\n||cookiebot.com^$third-party\n||cmp.osano.com^\n||cdn.iubenda.com^$domain=a.it|b.it\n"
      "||app.termly.io/resource-blocker/\n||x.example^$3p,script\nexample.com###cookie-banner\n");
  CHECK(cookies && json::parse(*cookies)["rules"][0]["domain_suffix"] ==
                       json::array({"cookielaw.org", "cookiebot.com", "cmp.osano.com"}));

  // Both ads lists in one rule; a site the user sent through the proxy has
  // its DNS said ahead of them - an ad name sent there gets through.
  RoutingSettings s;
  s.rules.push_back(*ParseRule("criteo.com", RouteRule::Action::Proxy));
  const auto keys = BuildConfigFromLinks({"trojan://pw@nl.example.com:443#NL"}).config.value_or("{}");
  const std::string config = CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}");
  const json c = json::parse(
      ApplyRouting(config, s, {{"sov-ads", "C:/lists/sov-ads.srs"}, {"sov-ads-adguard", "C:/lists/sov-ads-adguard.json"}}));
  bool sourceFormat = false;
  for (const json& set : c["route"]["rule_set"]) {
    sourceFormat = sourceFormat || (set["tag"] == "sov-ads-adguard" && set["format"] == "source");
  }
  CHECK(sourceFormat);
  int criteo = -1;
  int ads = -1;
  for (std::size_t n = 0; n < c["dns"]["rules"].size(); ++n) {
    const std::string rule = c["dns"]["rules"][n].dump();
    criteo = criteo < 0 && rule.find("criteo.com") != std::string::npos ? static_cast<int>(n) : criteo;
    ads = ads < 0 && rule.find("sov-ads-adguard") != std::string::npos ? static_cast<int>(n) : ads;
  }
  CHECK(criteo >= 0 && ads > criteo);

  // The cookie windows' list: off by default and kept in tray.json; on - in
  // the ads' rule, blocked the same way, with the ads off too.
  CHECK(!RoutingSettings{}.cookieWindows && !c.dump().contains("sov-ads-cookies"));
  s.cookieWindows = true;
  s.blockAds = false;
  s.trackers = false;
  s.malware = false;
  CHECK(RoutingFromJson(json::parse(RoutingToJson(s).dump())).cookieWindows);
  bool needed = false;
  for (const RuleSetSource& source : NeededRuleSets(s)) {
    needed = needed || (source.tag == "sov-ads-cookies" && source.adguard);
  }
  CHECK(needed);
  const json k = json::parse(ApplyRouting(
      config, s, {{"sov-ads", "C:/lists/sov-ads.srs"}, {"sov-ads-cookies", "C:/lists/sov-ads-cookies.json"}}));
  bool refused = false;
  for (const json& rule : k["route"]["rules"]) {
    refused = refused || (rule.value("rule_set", json()) == "sov-ads-cookies" && rule.value("action", "") == "reject");
  }
  CHECK(refused && k["dns"]["rules"].dump().contains("sov-ads-cookies") && !k.dump().contains("\"sov-ads\""));
}

// The block's catalog: the trackers and the malware lists are on by default, a reject
// rule a category holds its lists, each switch takes its own lists out.
void TestBlockCategories() {
  const RoutingSettings fresh;
  CHECK(fresh.trackers && fresh.malware && fresh.blockAds && !fresh.cookieWindows);
  RoutingSettings s;
  s.trackers = false;
  s.malware = false;
  CHECK(RoutingFromJson(json::parse(RoutingToJson(s).dump())).trackers == false);
  CHECK(RoutingFromJson(json::parse(RoutingToJson(s).dump())).malware == false);

  const auto tags = [](const RoutingSettings& settings) {
    std::set<std::string> out;
    for (const RuleSetSource& source : NeededRuleSets(settings)) {
      if (source.tag.starts_with("sov-ads")) {
        out.insert(source.tag);
      }
    }
    return out;
  };
  const auto has = [&](const RoutingSettings& settings, const char* tag) { return tags(settings).contains(tag); };
  CHECK(!has(s, "sov-ads-trackers") && !has(s, "sov-ads-malware") && has(s, "sov-ads"));
  s.trackers = true;
  CHECK(has(s, "sov-ads-trackers") && has(s, "sov-ads-trackers-lowe") && !has(s, "sov-ads-phishing"));
  s.malware = true;
  CHECK(has(s, "sov-ads-malware") && has(s, "sov-ads-malware-dandelion") && has(s, "sov-ads-phishing") &&
        has(s, "sov-ads-scams"));
  s.blockAds = false;
  CHECK(!has(s, "sov-ads") && !has(s, "sov-ads-adguard") && has(s, "sov-ads-trackers"));

  // Every list that is on, in the one rule; the DNS rule gives no address for them too.
  const auto keys = BuildConfigFromLinks({"trojan://pw@nl.example.com:443#NL"}).config.value_or("{}");
  const std::string config = CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}");
  const json c = json::parse(ApplyRouting(config, s,
                                          {{"sov-ads-trackers", "C:/lists/t.json"},
                                           {"sov-ads-trackers-lowe", "C:/lists/t2.json"},
                                           {"sov-ads-phishing", "C:/lists/p.json"}}));
  bool trackers = false;
  bool malware = false;
  for (const json& rule : c["route"]["rules"]) {
    const std::string text = rule.dump();
    if (rule.value("action", "") != "reject") {
      continue;
    }
    // One rule a category: the log tells which rule matched, by its lists.
    trackers = trackers || (text.contains("sov-ads-trackers-lowe") && !text.contains("sov-ads-phishing"));
    malware = malware || (text.contains("sov-ads-phishing") && !text.contains("sov-ads-trackers"));
  }
  CHECK(trackers && malware && c["dns"]["rules"].dump().contains("sov-ads-trackers"));
}

// A browser's own DoH closed while the block is on: its resolvers refused by
// name, by address on 443 and DoT on 853, no addresses for them in DNS - but
// for the one the client's own DNS is; nothing of it with the switch or the
// whole block off.
void TestCloseDoh() {
  CHECK(RoutingSettings{}.closeDoh);
  RoutingSettings off;
  off.closeDoh = false;
  CHECK(!RoutingFromJson(json::parse(RoutingToJson(off).dump())).closeDoh);
  CHECK(RoutingFromJson(json::parse(RoutingToJson(RoutingSettings{}).dump())).closeDoh);

  const auto keys = BuildConfigFromLinks({"trojan://pw@nl.example.com:443#NL"}).config.value_or("{}");
  const auto apply = [&](const RoutingSettings& s) {
    const std::string config = CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}");
    return json::parse(ApplyRouting(config, s, {{"sov-ads", "C:/lists/sov-ads.srs"}}));
  };
  struct Seen {
    bool names = false, addresses = false, dot = false, dns = false, canary = false, googleName = false, googleAddress = false;
  };
  const auto seen = [](const json& c) {
    Seen out;
    for (const json& r : c["route"]["rules"]) {
      if (r.value("action", "") != "reject") {
        continue;
      }
      const std::string text = r.dump();
      out.names = out.names || (r.contains("domain_suffix") && text.contains("\"cloudflare-dns.com\""));
      out.addresses = out.addresses || (r.contains("ip_cidr") && r.value("port", 0) == 443);
      out.dot = out.dot || (r.size() == 2 && r.value("port", 0) == 853);
      out.googleName = out.googleName || (r.contains("domain_suffix") && text.contains("\"dns.google\""));
      out.googleAddress = out.googleAddress || (r.contains("ip_cidr") && text.contains("8.8.8.8/32"));
    }
    for (const json& r : c["dns"]["rules"]) {
      const std::string text = r.dump();
      out.dns = out.dns || (r.contains("domain_suffix") && text.contains("\"cloudflare-dns.com\"") &&
                            r.value("action", "") == "predefined");
      out.canary = out.canary || text.contains("use-application-dns.net");
    }
    return out;
  };

  RoutingSettings s;  // the ads on by default
  const Seen on = seen(apply(s));
  CHECK(on.names && on.addresses && on.dot && on.dns && on.canary);
  const Seen none = seen(apply(off));
  CHECK(!none.names && !none.addresses && !none.dot && !none.dns && !none.canary);
  RoutingSettings unfiltered;
  unfiltered.blockAds = unfiltered.trackers = unfiltered.malware = unfiltered.cookieWindows = false;
  const Seen bare = seen(apply(unfiltered));
  CHECK(!bare.names && !bare.addresses && !bare.dot && !bare.canary);
  // The block names the program it refused for: sing-box looks programs up.
  CHECK(apply(s)["route"].value("find_process", false));
  CHECK(!apply(unfiltered)["route"].value("find_process", false));

  // The client's own DNS through Google: dns.google closed to the browsers all the same (the
  // client's DNS isn't routed), its name resolved first, locally, past the "no address".
  // Before 11.11.2026 it was spared, found as a piece of the text: our security.cloudflare-dns.com
  // opened all cloudflare-dns.com (review).
  const auto resolvedFirst = [](const json& c, const std::string& host) {
    const json& first = c["dns"]["rules"][0];
    return first.value("server", "") == "sov-local" && first.contains("domain") &&
           std::find(first["domain"].begin(), first["domain"].end(), host) != first["domain"].end();
  };
  RoutingSettings custom;
  custom.remoteDns = RoutingSettings::RemoteDns::Custom;
  custom.remoteDnsCustom = "https://dns.google/dns-query";
  const json google1 = apply(custom);
  CHECK(google1["dns"]["servers"].dump().contains("\"dns.google\""));
  const Seen ours = seen(google1);
  CHECK(ours.names && ours.dot && ours.googleName && on.googleName && on.googleAddress);
  CHECK(resolvedFirst(google1, "dns.google") && resolvedFirst(google1, "nl.example.com"));
  CHECK(!resolvedFirst(apply(s), "dns.google"));  // not ours: no need
  custom.remoteDnsCustom = "https://security.cloudflare-dns.com/dns-query";
  const json cloudflare = apply(custom);
  CHECK(seen(cloudflare).names && resolvedFirst(cloudflare, "security.cloudflare-dns.com"));
  CHECK(!resolvedFirst(cloudflare, "cloudflare-dns.com"));
  custom.remoteDnsCustom = "https://dns.google.com/dns-query";
  const json longer = apply(custom);
  CHECK(resolvedFirst(longer, "dns.google.com") && !resolvedFirst(longer, "dns.google"));
  RoutingSettings notClosed = custom;
  notClosed.closeDoh = false;
  CHECK(!resolvedFirst(apply(notClosed), "dns.google.com"));  // nothing closed: nothing to resolve past
  RoutingSettings google;
  google.remoteDns = RoutingSettings::RemoteDns::Google;
  const Seen preset = seen(apply(google));
  CHECK(preset.googleAddress && ours.googleAddress);  // the addresses close anyway: the client's DNS isn't routed
}

// The order: a blocked program first (no network at all), then the sites, the
// lists and QUIC, the other programs last - a browser sent through the proxy
// still has its ads cut.
void TestOrder() {
  RoutingSettings s;
  s.rules.push_back(*ParseRule("msedge.exe", RouteRule::Action::Proxy));
  s.rules.push_back(*ParseRule("bank.example", RouteRule::Action::Direct));
  s.rules.push_back(*ParseRule("Bad.exe", RouteRule::Action::Block));
  const auto keys = BuildConfigFromLinks({"trojan://pw@nl.example.com:443#NL"}).config.value_or("{}");
  const std::string config = CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}");
  const json c = json::parse(ApplyRouting(config, s, {{"sov-ads", "C:/lists/sov-ads.srs"}}));
  std::vector<std::string> order;
  for (const json& r : c["route"]["rules"]) {
    if (r.contains("process_name")) {
      order.push_back(r["process_name"][0].get<std::string>());
    } else if (r.contains("domain_suffix") && r["domain_suffix"][0] == "bank.example") {
      order.emplace_back("bank");
    } else if (r.value("rule_set", json()) == "sov-ads" || r.value("rule_set", json()) == json::array({"sov-ads"})) {
      order.emplace_back("ads");
    } else if (r.value("protocol", "") == "quic") {
      order.emplace_back("quic");
    } else if (r.contains("ip_is_private")) {
      order.emplace_back("private");
    }
  }
  // The blocked program before the private addresses directly too: no LAN either.
  CHECK(order == std::vector<std::string>({"Bad.exe", "private", "bank", "ads", "quic", "msedge.exe"}));

  // A service among them: after the ads (its ad names blocked too), before
  // the Russian sites (its own .ru names go its way) - in routing and DNS.
  {
    RoutingSettings v = s;
    v.services.push_back({.id = "youtube", .way = ServiceRoute::Way::Direct, .country = {}});
    const std::string vc = CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(v)).config.value_or("{}");
    const json applied = json::parse(
        ApplyRouting(vc, v, {{"sov-ads", "C:/lists/sov-ads.srs"}, {"sov-svc-youtube", "C:/lists/yt.srs"}}));
    const auto seen = [](const json& rules) {
      std::vector<std::string> out;
      for (const json& r : rules) {
        if (r.value("rule_set", json()) == "sov-ads" || r.value("rule_set", json()) == json::array({"sov-ads"})) {
          out.emplace_back("ads");
        } else if (r.value("rule_set", json()) == "sov-svc-youtube") {
          out.emplace_back("youtube");
        } else if (r.value("type", "") == "logical" && r.dump().find("xn--p1ai") != std::string::npos) {
          out.emplace_back("russia");  // its zones but for google.ru (TestRussiaWays)
        }
      }
      // DNS's rules come in pairs (evaluate, respond: AnswerTyposAtOnce) - each once.
      out.erase(std::unique(out.begin(), out.end()), out.end());
      return out;
    };
    CHECK(seen(applied["route"]["rules"]) == std::vector<std::string>({"ads", "youtube", "russia"}));
    CHECK(seen(applied["dns"]["rules"]) == std::vector<std::string>({"ads", "youtube", "russia"}));
  }

  // A site and a program in one rule: either matches - each its own sing-box
  // rule in its place, neither asking for both at once.
  s.rules.push_back(*ParseRule("qwen.ai, Qwen.exe", RouteRule::Action::Direct));
  const json m = json::parse(ApplyRouting(config, s, {{"sov-ads", "C:/lists/sov-ads.srs"}}));
  std::vector<std::string> parts;
  for (const json& r : m["route"]["rules"]) {
    if (r.contains("process_name") && r.contains("domain_suffix")) {
      parts.emplace_back("both");
    } else if (r.contains("domain_suffix") && r["domain_suffix"][0] == "qwen.ai") {
      parts.emplace_back("qwen.ai");
    } else if (r.contains("process_name") && r.contains("protocol")) {
      parts.emplace_back("Qwen.exe quic");
    } else if (r.contains("process_name") && r["process_name"][0] == "Qwen.exe") {
      parts.emplace_back("Qwen.exe");
    } else if (r.value("rule_set", json()) == "sov-ads" || r.value("rule_set", json()) == json::array({"sov-ads"})) {
      parts.emplace_back("ads");
    }
  }
  CHECK(parts == std::vector<std::string>({"qwen.ai", "ads", "Qwen.exe quic", "Qwen.exe"}));

  // QUIC refused on its own (through a TCP server): a program sent directly
  // keeps it, right before the refusal - not one an earlier rule sent
  // elsewhere; refused by the user's choice, refused for all.
  const auto quicDirect = [&](const std::string& text) {
    const json q = json::parse(text);
    const json& rules = q["route"]["rules"];
    for (std::size_t i = 0; i + 1 < rules.size(); ++i) {
      if (rules[i].value("protocol", "") == "quic" && rules[i].contains("process_name")) {
        CHECK(rules[i].value("outbound", "") == "direct" && rules[i + 1].value("protocol", "") == "quic" &&
              rules[i + 1].value("action", "") == "reject");
        return rules[i]["process_name"].get<std::vector<std::string>>();
      }
    }
    return std::vector<std::string>();
  };
  RoutingSettings q;
  q.rules.push_back(*ParseRule("msedge.exe", RouteRule::Action::Proxy));
  q.rules.push_back(*ParseRule("MSEdge.exe, game.exe", RouteRule::Action::Direct));
  const std::string kept = ApplyRouting(config, q, {});
  Checked().emplace_back("quic-direct", kept);
  CHECK(quicDirect(kept) == std::vector<std::string>({"game.exe"}));
  q.quic = RoutingSettings::Quic::Block;
  CHECK(quicDirect(ApplyRouting(config, q, {})).empty());
}

void TestOwn() {
  RoutingSettings s;
  s.rules.push_back(*ParseRule("qwen.ai", RouteRule::Action::Direct));
  s.rules.push_back(*ParseRule("blocked.example", RouteRule::Action::Block));
  s.rules.push_back(*ParseRule("10.9.0.0/16", RouteRule::Action::Proxy));
  const auto combined = CombineConfigs({{"Ключи", Keys(), {"DE"}}, {"Подписка", std::string(kSubscription), {}}},
                                       OwnFrame(s));
  CHECK(combined.config.has_value());
  const std::string text = ApplyRouting(combined.config.value_or("{}"), s, Files());
  Checked().emplace_back("own", text);
  const json c = json::parse(text);
  // Only servers from the configurations: theirs, not their routing.
  std::vector<std::string> members;
  for (const json& o : c["outbounds"]) {
    if (o["tag"] == "proxy") {
      members = o["outbounds"].get<std::vector<std::string>>();
    }
  }
  CHECK(members == std::vector<std::string>({"auto", "NL", "NL · Подписка"}));
  CHECK(c["inbounds"].size() == 1 && c["inbounds"][0]["stack"] == "mixed");
  const json& rules = c["route"]["rules"];
  CHECK(rules[0]["action"] == "sniff" && rules[1]["action"] == "hijack-dns");
  // A local network the user sent through the VPN: before the private addresses directly.
  CHECK(rules[2].value("ip_cidr", json()) == json::array({"10.9.0.0/16"}) && rules[2].value("outbound", "") == "proxy");
  CHECK(rules[3].contains("ip_is_private"));
  CHECK(rules[4].value("domain_suffix", json()) == json::array({"qwen.ai"}) &&
        rules[4].value("outbound", "") == "direct");  // the user's first
  CHECK(rules[5].value("action", "") == "reject");
  const std::string dump = rules.dump();
  CHECK(dump.find("xn--p1ai") != std::string::npos);  // .рф directly
  CHECK(rules.back()["protocol"] == "quic");
  CHECK(c["route"]["final"] == "proxy");
  CHECK(c["dns"]["strategy"] == "ipv4_only");
  // The servers' own names directly, first: through the proxy a server's name
  // (its ECH config too) would need that very server.
  const std::vector<json> asked = Asked(c["dns"]);
  CHECK(asked.size() >= 3 && asked[0]["server"] == "sov-local");
  CHECK(asked[0]["domain"] == json::array({"nl.example.com", "nl2.example.com"}));
  CHECK(asked[1]["server"] == "sov-local");  // qwen.ai resolved directly
  CHECK(asked.back()["server"] == "remote" && asked.back().size() == 2);  // everything else
  // Blocked names: "no addresses" - REFUSED and NXDOMAIN both made Windows wait ~11 s.
  int noAddress = 0;
  for (const json& rule : c["dns"]["rules"]) {
    CHECK(rule.value("action", "") != "reject");
    noAddress += rule.value("action", "") == "predefined" && rule.value("rcode", "") == "NOERROR" && !rule.contains("answer") &&
                         !rule.contains("match_response")
                     ? 1
                     : 0;
  }
  // The user's block rule, the DoH resolvers (closeDoh), and the ads list when it's there.
  CHECK(noAddress == (Files().empty() ? 2 : 3));
  if (!Files().empty()) {
    CHECK(c["route"]["rule_set"].size() == 4);
    CHECK(dump.find("sov-geoip-ru") != std::string::npos);
  }

  // Everything else directly, Google for the direct names, IPv6 allowed.
  s.finalDirect = true;
  s.localDns = RoutingSettings::LocalDns::Google;
  s.ipv4Only = false;
  const auto direct = CombineConfigs({{"Ключи", Keys(), {}}}, OwnFrame(s));
  const json d = json::parse(ApplyRouting(direct.config.value_or("{}"), s, Files()));
  Checked().emplace_back("own-direct", d.dump());
  CHECK(d["route"]["final"] == "direct");
  CHECK(!d["dns"].contains("strategy"));
  CHECK(d["dns"]["servers"][1]["server"] == "8.8.8.8" && d["dns"]["servers"][1]["type"] == "https");

  // No IPv6 on the computer (the tray sets directIpv4Only): the names that go
  // out directly get IPv4 addresses only, the rest of the dns block as it was.
  {
    RoutingSettings v4 = s;
    v4.directIpv4Only = true;
    const json w = json::parse(ApplyRouting(direct.config.value_or("{}"), v4, Files()));
    CHECK(!w["dns"].contains("strategy"));
    int local = 0;
    for (const json& rule : w["dns"]["rules"]) {
      if (rule.value("server", "") == "sov-local" && rule.contains("domain_suffix")) {
        ++local;
        CHECK(rule.value("strategy", "") == "ipv4_only");
      } else if (rule.contains("server") && rule["server"] != "sov-local") {
        CHECK(!rule.contains("strategy"));
      }
    }
    CHECK(local >= 1);
    // The user's own IPv4-only choice, or IPv6 present: nothing added.
    for (const json& rule : d["dns"]["rules"]) {
      CHECK(!rule.contains("strategy"));
    }
  }

  // "В обход блокировок": everything else to the core's sov-smart, directly
  // first, then the proxy; sniffed before it. (Not for `sing-box check`: the
  // type is the core's own.)
  s.smart = true;
  const json a = json::parse(ApplyRouting(direct.config.value_or("{}"), s, Files()));
  CHECK(a["route"]["final"] == "sov-smart");
  CHECK(a["route"]["rules"][0] == json({{"action", "sniff"}}));
  const json* smart = nullptr;
  for (const json& o : a["outbounds"]) {
    if (o.value("tag", "") == "sov-smart") {
      smart = &o;
    }
  }
  CHECK(smart != nullptr && (*smart)["type"] == "sov-smart" && (*smart)["outbounds"].size() == 2 &&
        (*smart)["outbounds"][0] == "direct" && (*smart)["outbounds"][1] == "proxy");
  CHECK(RoutingFromJson(RoutingToJson(s)).smart);
  // "Напрямую" alone is gone (0.6.19): a setting saved with it reads back as
  // "в обход блокировок"; "через VPN" stays as it was.
  {
    RoutingSettings old = s;
    old.smart = false;
    CHECK(RoutingFromJson(RoutingToJson(old)).smart);
    old.finalDirect = false;
    CHECK(!RoutingFromJson(RoutingToJson(old)).smart);
    CHECK(SmartViaVpnServices(old).empty());
    // The services the client sends through the VPN by itself (the board's
    // quiet chip): not one the user put in a list.
    RoutingSettings chosen = s;
    chosen.services.push_back(ServiceRoute{.id = "youtube", .way = ServiceRoute::Way::Direct});
    const auto vpn = SmartViaVpnServices(chosen);
    CHECK(std::find(vpn.begin(), vpn.end(), "telegram") != vpn.end());
    // Groq's API answers 403 to a Russian address, its hello goes through: a race can't see it.
    CHECK(std::find(vpn.begin(), vpn.end(), "groq") != vpn.end());
    CHECK(std::find(vpn.begin(), vpn.end(), "youtube") == vpn.end());
  }
  // What a race can't see goes through the VPN by itself: Telegram's
  // addresses, TikTok shut to Russia by itself - unless the user chose.
  {
    RoutingSettings m = s;
    m.services.push_back(ServiceRoute{.id = "youtube", .way = ServiceRoute::Way::Direct});
    const auto needed = NeededRuleSets(m);
    const auto has = [&](std::string_view tag) {
      return std::any_of(needed.begin(), needed.end(), [&](const RuleSetSource& r) { return r.tag == tag; });
    };
    CHECK(has("sov-svc-telegram") && has("sov-svc-telegram-ip") && has("sov-svc-tiktok"));
    const json t = json::parse(ApplyRouting(direct.config.value_or("{}"), m,
                                            {{"sov-svc-tiktok", "C:/lists/tt.srs"}, {"sov-svc-youtube", "C:/lists/yt.srs"}}));
    std::string tiktok;
    std::string youtube;
    for (const json& r : t["route"]["rules"]) {
      const std::string sets = r.value("rule_set", json()).dump();
      tiktok = sets.find("sov-svc-tiktok") != std::string::npos ? r.value("outbound", "") : tiktok;
      youtube = sets.find("sov-svc-youtube") != std::string::npos ? r.value("outbound", "") : youtube;
    }
    CHECK(tiktok == "proxy");
    CHECK(youtube == "direct");
    // Sent through WARP while it isn't up - off, or with no key yet - it goes through the VPN meanwhile, not
    // directly with the rest (its app's addresses and all); with WARP up through it.
    const auto tiktokWay = [&](const RoutingSettings& settings) {
      const json made =
          json::parse(ApplyRouting(direct.config.value_or("{}"), settings, {{"sov-svc-tiktok", "C:/lists/tt.srs"}}));
      std::string way;
      for (const json& r : made["route"]["rules"]) {
        const bool its = r.value("rule_set", json()).dump().find("sov-svc-tiktok") != std::string::npos;
        way = its ? r.value("outbound", "") : way;
      }
      return way;
    };
    RoutingSettings warped = m;
    warped.services.push_back(ServiceRoute{.id = "tiktok", .way = ServiceRoute::Way::Warp});
    warped.warp = false;
    CHECK(WaitsViaVpn(warped, warped.services.back()));
    CHECK(tiktokWay(warped) == "proxy");
    warped.warp = true;  // on, its key not here yet
    CHECK(WaitsViaVpn(warped, warped.services.back()));
    CHECK(tiktokWay(warped) == "proxy");
    WarpAccount account;
    account.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
    account.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    account.address4 = "172.16.0.2";
    warped.warpAccount = account;
    CHECK(!WaitsViaVpn(warped, warped.services.back()));
    CHECK(tiktokWay(warped) == "warp");
    // Not a service that has no need of the VPN, nor in the other mode, where the rest goes there anyway.
    warped.warpAccount.reset();
    CHECK(!WaitsViaVpn(warped, ServiceRoute{.id = "steam", .way = ServiceRoute::Way::Warp}));
    CHECK(!WaitsViaVpn(warped, ServiceRoute{.id = "tiktok", .way = ServiceRoute::Way::Direct}));
    warped.finalDirect = false;
    CHECK(!WaitsViaVpn(warped, warped.services.back()));
    RoutingSettings plain = m;
    plain.smart = false;
    const auto plainNeeded = NeededRuleSets(plain);
    CHECK(std::none_of(plainNeeded.begin(), plainNeeded.end(),
                       [](const RuleSetSource& r) { return r.tag == "sov-svc-tiktok"; }));
  }
  // Not without "напрямую": through the VPN everything goes there anyway.
  s.finalDirect = false;
  CHECK(json::parse(ApplyRouting(direct.config.value_or("{}"), s, Files()))["route"]["final"] != "sov-smart");
  s.finalDirect = true;
  s.smart = false;

  // The lists not downloaded yet: the zones still go directly, nothing refers to a missing list.
  RoutingSettings bare;
  const json b = json::parse(ApplyRouting(CombineConfigs({{"Ключи", Keys(), {}}}, OwnFrame(bare)).config.value_or("{}"),
                                          bare, {}));
  Checked().emplace_back("own-no-lists", b.dump());
  CHECK(!b["route"].contains("rule_set"));
  CHECK(b["route"]["rules"].dump().find("sov-") == std::string::npos);
  CHECK(b["route"]["rules"].dump().find("xn--p1ai") != std::string::npos);
}

// A subscription's own routing and DNS (packetlab's: qwen.ai directly, its
// "ads" list rejected, DNS over TLS through the proxy) never get in: from a
// configuration only its servers - routing and DNS are the client's.
// Sites let through the block lists (RouteRule::pass): kept in tray.json, found among the old rules
// by their shape, shown under the block by their service's name.
void TestPassSites() {
  RoutingSettings s;
  RouteRule pass = *ParseRule("login.live.com", RouteRule::Action::Proxy);
  pass.pass = true;
  s.rules.push_back(pass);
  s.rules.push_back(*ParseRule("example.com", RouteRule::Action::Proxy));
  const RoutingSettings back = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
  CHECK(back.rules.size() == 2 && back.rules[0].pass && !back.rules[1].pass);

  // A tray.json from before the mark: the hosts nobody named, in the bucket the rest goes to, are passes;
  // a domain, a named rule, another bucket are not.
  const RoutingSettings old = RoutingFromJson(json::parse(R"({"rules":[
      {"action":"proxy","domains":["login.live.com","usage-ping.brave.com"]},
      {"action":"proxy","domains":["example.com"]},
      {"action":"proxy","name":"Mine","domains":["a.b.example.com"]},
      {"action":"direct","domains":["a.b.example.org"]}]})"));
  CHECK(old.rules.size() == 4 && old.rules[0].pass && !old.rules[1].pass && !old.rules[2].pass && !old.rules[3].pass);
  // With the mark nothing is guessed any more.
  const RoutingSettings marked = RoutingFromJson(
      json::parse(R"({"passMarked":true,"rules":[{"action":"proxy","domains":["a.b.example.com"]}]})"));
  CHECK(marked.rules.size() == 1 && !marked.rules[0].pass);
  // And what was saved is marked.
  CHECK(RoutingToJson(s).value("passMarked", false));

  // A host's service: its name, its logo's id.
  const ServiceInfo* live = ServiceOfSite("login.live.com");
  CHECK(live != nullptr && live->id == "microsoft");
  CHECK(PassName("login.live.com") == "Microsoft");
  CHECK(PassName("fonts.gstatic.com") == "Google");
  // None known: the registered name, capitalized.
  CHECK(PassName("usage-ping.brave.com") == "Brave");
  CHECK(PassName("http-intake.logs.us5.datadoghq.com") == "Datadoghq");
  CHECK(PassName("a.b.example.co.uk") == "Example");
  CHECK(ServiceOfSite("usage-ping.brave.com") == nullptr);
  // An address stays as it is.
  CHECK(PassName("1.2.3.4") == "1.2.3.4");
  CHECK(PassName("www.xn--80a1acny.xn--p1ai") == "www.почта.рф");
  CHECK(PassName("xn--pple-43d.com") == "xn--pple-43d.com");
}
void TestSubscriptionRulesDropped() {
  RoutingSettings s;
  s.rules.push_back(*ParseRule("my.example", RouteRule::Action::Direct));
  const auto combined = CombineConfigs({{"sub", std::string(kSubscription), {}}}, OwnFrame(s));
  const json c = json::parse(ApplyRouting(combined.config.value_or("{}"), s, Files()));
  Checked().emplace_back("subscription", c.dump());
  CHECK(c["route"]["rules"].dump().find("alicdn.com") == std::string::npos);
  CHECK(c["route"]["rules"].dump().find("\"ads\"") == std::string::npos);
  CHECK(c["route"]["rules"].dump().find("my.example") != std::string::npos);
  CHECK(c["dns"]["rules"].dump().find("qwen.ai") == std::string::npos);
  for (const json& server : c["dns"]["servers"]) {
    CHECK(server["type"] != "tls");  // its DNS server: gone
  }
  CHECK(c["route"]["final"] == "proxy" && c["dns"]["strategy"] == "ipv4_only");  // ours
  bool nl = false;
  for (const json& o : c["outbounds"]) {
    nl = nl || o.value("tag", "").starts_with("NL");
  }
  CHECK(nl);  // its server is there

  // A config with no direct outbound and no DNS: they're added.
  const json bare = json::parse(ApplyRouting(R"({"outbounds":[{"type":"selector","tag":"p","outbounds":["x"]},)"
                                             R"({"type":"trojan","tag":"x","server":"a","server_port":1,"password":"p"}],)"
                                             R"("route":{"final":"p"}})",
                                             s, {}));
  bool direct = false;
  for (const json& o : bare["outbounds"]) {
    direct = direct || o["type"] == "direct";
  }
  CHECK(direct && bare["dns"]["servers"].size() == 1);
  CHECK(ApplyRouting("not json", s, {}) == "not json");
}

// Typos: NXDOMAIN made Windows wait ~11 s for the Wi-Fi's DNS. Each server
// asked, then NXDOMAIN -> no addresses, then its answer under the same
// condition (a failed query fails, never falls to the next server).
void TestTypos() {
  RoutingSettings s;
  const json c = json::parse(ApplyRouting(kSubscription, s, Files()));
  const json& rules = c["dns"]["rules"];
  for (std::size_t i = 0; i < rules.size(); ++i) {
    const json& ask = rules[i];
    if (ask["action"] != "evaluate") {
      CHECK(ask["action"] == "predefined" && !ask.contains("match_response"));  // a blocked name
      continue;
    }
    CHECK(ask.contains("server") && i + 2 < rules.size());
    if (i + 2 >= rules.size()) {
      break;
    }
    CHECK(rules[i + 1] ==
          json({{"match_response", true}, {"response_rcode", "NXDOMAIN"}, {"action", "predefined"}, {"rcode", "NOERROR"}}));
    json condition = ask;
    condition.erase("server");
    condition["action"] = "respond";
    CHECK(rules[i + 2] == condition);
    i += 2;
  }
  CHECK(rules.back() == json({{"action", "respond"}}));

  // Rules sing-box reads the old way can't sit next to evaluate: left as they are.
  const std::string old = R"({"dns": {"servers": [{"type": "local", "tag": "local"}],
                                      "rules": [{"ip_cidr": ["10.0.0.0/8"], "server": "local"}]},
                              "outbounds": [{"type": "direct", "tag": "direct"}],
                              "route": {"default_domain_resolver": "local"}})";
  const json o = json::parse(ApplyRouting(old, s, {}));
  Checked().emplace_back("typos-old-style", o.dump());
  CHECK(Asked(o["dns"]).empty() && o["dns"]["rules"].back()["ip_cidr"] == json::array({"10.0.0.0/8"}));

  // Fakeip routes stay routes; the rest is asked.
  const std::string fake = R"({"dns": {"servers": [{"type": "local", "tag": "local"},
                                                   {"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15"}],
                                       "rules": [{"domain_suffix": ["fake.example"], "server": "fake"}],
                                       "final": "local"},
                               "outbounds": [{"type": "direct", "tag": "direct"}],
                               "route": {"default_domain_resolver": "local"}})";
  const json f = json::parse(ApplyRouting(fake, s, {}));
  Checked().emplace_back("typos-fakeip", f.dump());
  CHECK(f["dns"]["rules"].dump().find(R"("server":"fake")") != std::string::npos);
  CHECK(Asked(f["dns"]).size() == 2 && Asked(f["dns"]).back()["server"] == "local");

  // The configuration's own rule set (packetlab's "ads"): what's in it can't
  // be told here - laid out all the same, the core decides.
  const std::string theirs = R"({"dns": {"servers": [{"type": "local", "tag": "local"}],
                                         "rules": [{"rule_set": "theirs", "action": "reject"}]},
                                 "outbounds": [{"type": "direct", "tag": "direct"}],
                                 "route": {"default_domain_resolver": "local"}})";
  CHECK(Asked(json::parse(ApplyRouting(theirs, s, {}))["dns"]).size() == 2);
}

int Run(const std::wstring& command) {
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  DWORD code = 1;
  std::wstring line = command;
  if (CreateProcessW(nullptr, line.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process)) {
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
  }
  return static_cast<int>(code);
}

// Lists for the check: compiled by the pinned sing-box from small sources.
bool MakeLists(const std::filesystem::path& singBox, const std::filesystem::path& dir) {
  const std::map<std::string, std::string> sources = {
      {"sov-geosite-ru", R"({"version":3,"rules":[{"domain_suffix":["vk.com","yandex.net"]}]})"},
      {"sov-geosite-gov-ru", R"({"version":3,"rules":[{"domain_suffix":["gosuslugi.ru"]}]})"},
      {"sov-geoip-ru", R"({"version":3,"rules":[{"ip_cidr":["5.0.0.0/16"]}]})"},
      {"sov-ads", R"({"version":3,"rules":[{"domain_suffix":["doubleclick.net"]}]})"},
      {"sov-svc-netflix", R"({"version":3,"rules":[{"domain_suffix":["netflix.com","nflxvideo.net"]}]})"},
      {"sov-svc-youtube", R"({"version":3,"rules":[{"domain_suffix":["youtube.com","googlevideo.com"]}]})"},
      {"sov-svc-gemini", R"({"version":3,"rules":[{"domain_suffix":["gemini.google.com"]}]})"},
  };
  for (const auto& [tag, source] : sources) {
    const auto in = dir / (tag + ".json");
    const auto out = dir / (tag + ".srs");
    std::ofstream(in, std::ios::binary) << source;
    if (Run(L"\"" + singBox.wstring() + L"\" rule-set compile \"" + in.wstring() + L"\" -o \"" + out.wstring() + L"\"") != 0) {
      return false;
    }
    Files()[tag] = out.string();
  }
  return true;
}

}  // namespace

// `--try <sing-box.exe> <lists dir> <config.json>...`: real configurations,
// real lists (<tag>.srs in the dir), own mode and each one's routing - all
// through sing-box's check. Prints names and results only.
int TryReal(int argc, char** argv) {
  const std::filesystem::path singBox = argv[2];
  const std::filesystem::path lists = argv[3];
  RoutingSettings s;
  for (const RuleSetSource& source : NeededRuleSets(s)) {
    if (std::filesystem::exists(lists / (source.tag + ".srs"))) {
      Files()[source.tag] = (lists / (source.tag + ".srs")).string();
    }
  }
  std::vector<ProfileConfig> parts;
  for (int i = 4; i < argc; ++i) {
    std::ifstream in(std::filesystem::path(argv[i]), std::ios::binary);
    parts.push_back({.name = "c" + std::to_string(i), .config = {std::istreambuf_iterator<char>(in), {}}, .disabled = {}});
    for (const RouteRule& rule : ImportRules(parts.back().config)) {
      MergeRules(s.rules, {rule});
    }
  }
  std::cout << "lists: " << Files().size() << ", imported rules: " << s.rules.size() << "\n";
  const auto own = CombineConfigs(parts, OwnFrame(s));
  Checked().emplace_back("real-own", ApplyRouting(own.config.value_or("{}"), s, Files()));
  for (std::size_t i = 0; i < parts.size(); ++i) {
    std::vector<ProfileConfig> ordered = parts;
    std::rotate(ordered.begin(), ordered.begin() + static_cast<std::ptrdiff_t>(i), ordered.end());
    const auto combined = CombineConfigs(ordered);
    Checked().emplace_back("real-profile-" + std::to_string(i), ApplyRouting(combined.config.value_or("{}"), s, Files()));
  }
  const auto dir = std::filesystem::temp_directory_path() / "sovereign-routing-check";
  std::filesystem::create_directories(dir);
  int failed = 0;
  for (const auto& [name, config] : Checked()) {
    const auto path = dir / (name + ".json");
    std::ofstream(path, std::ios::binary) << ForReference(config);
    const int code = Run(L"\"" + singBox.wstring() + L"\" check -c \"" + path.wstring() + L"\"");
    std::cout << (code == 0 ? "ok     " : "FAILED ") << name << "\n";
    failed += code == 0 ? 0 : 1;
  }
  return failed == 0 ? 0 : 1;
}

// Naive with "insecure" (a Karing export): the official core refuses the whole
// config for it - gone, the rest of its TLS kept, and sing-box check passes.
void TestNaiveInsecure() {
  const RoutingSettings s;
  const std::string naive = BuildConfigFromLinks({"trojan://pw@nl2.example.com:443#NL"}).config.value_or("{}");
  json withNaive = json::parse(naive);
  withNaive["outbounds"].push_back(json::parse(
      R"({"type":"naive","tag":"Naive","server":"cloud.example.com","server_port":443,"username":"u","password":"p",)"
      R"("tls":{"enabled":true,"server_name":"cloud.example.com","insecure":true}})"));
  const auto combined = CombineConfigs({{"ключи", withNaive.dump(), {}}}, OwnFrame(s));
  const std::string text = ApplyRouting(combined.config.value_or("{}"), s, Files());
  Checked().emplace_back("naive", text);
  bool found = false;
  for (const json& o : json::parse(text)["outbounds"]) {
    if (o.value("type", "") == "naive") {
      found = true;
      CHECK(!o["tls"].contains("insecure"));
      CHECK(o["tls"].value("server_name", "") == "cloud.example.com");
      // UDP over TCP on: Naive has no UDP otherwise (WARP, QUIC, DNS).
      CHECK(o.contains("udp_over_tcp") && o["udp_over_tcp"].value("enabled", false));
    }
  }
  CHECK(found);
  // TLS to an address with no server_name asks for the transport's Host (his "Whitelist … IP"
  // ways, 11.12.2026); a name given, a domain server, "insecure", REALITY and no Host stay as
  // they are.
  {
    json mixed = json::parse(naive);
    const auto add = [&](const char* text) { mixed["outbounds"].push_back(json::parse(text)); };
    add(R"({"type":"vless","tag":"ws-ip","server":"192.0.2.11","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661",)"
        R"("tls":{"enabled":true},"transport":{"type":"ws","path":"/","headers":{"Host":"cdn.example.com"}}})");
    add(R"({"type":"vless","tag":"ws-ip-port","server":"2001:db8::11","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661",)"
        R"("tls":{"enabled":true,"server_name":""},"transport":{"type":"ws","path":"/","headers":{"host":["cdn.example.com:8443"]}}})");
    add(R"({"type":"trojan","tag":"upgrade-ip","server":"192.0.2.12","server_port":443,"password":"p",)"
        R"("tls":{"enabled":true},"transport":{"type":"httpupgrade","host":"up.example.com","path":"/"}})");
    add(R"({"type":"vless","tag":"named","server":"192.0.2.13","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661",)"
        R"("tls":{"enabled":true,"server_name":"own.example.com"},"transport":{"type":"ws","headers":{"Host":"cdn.example.com"}}})");
    add(R"({"type":"vless","tag":"domain","server":"srv.example.com","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661",)"
        R"("tls":{"enabled":true},"transport":{"type":"ws","headers":{"Host":"cdn.example.com"}}})");
    add(R"({"type":"vless","tag":"insecure","server":"192.0.2.14","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661",)"
        R"("tls":{"enabled":true,"insecure":true},"transport":{"type":"ws","headers":{"Host":"cdn.example.com"}}})");
    add(R"({"type":"vless","tag":"host-ip","server":"192.0.2.15","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661",)"
        R"("tls":{"enabled":true},"transport":{"type":"ws","headers":{"Host":"192.0.2.15"}}})");
    add(R"({"type":"vless","tag":"bare","server":"192.0.2.16","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661",)"
        R"("tls":{"enabled":true}})");
    const auto mixedCombined = CombineConfigs({{"ключи", mixed.dump(), {}}}, OwnFrame(s));
    const std::string mixedText = ApplyRouting(mixedCombined.config.value_or("{}"), s, Files());
    Checked().emplace_back("tls-host-sni", mixedText);
    std::map<std::string, std::string> names;
    for (const json& o : json::parse(mixedText)["outbounds"]) {
      if (o.contains("tls") && o["tls"].is_object()) {
        names[o.value("tag", "")] = o["tls"].value("server_name", "-");
      }
    }
    CHECK(names["ws-ip"] == "cdn.example.com");
    CHECK(names["ws-ip-port"] == "cdn.example.com");
    CHECK(names["upgrade-ip"] == "up.example.com");
    CHECK(names["named"] == "own.example.com");
    CHECK(names["domain"] == "-");
    CHECK(names["insecure"] == "-");
    CHECK(names["host-ip"] == "-");
    CHECK(names["bare"] == "-");
  }
  // What the configuration itself says of UDP over TCP is kept.
  json off = json::parse(naive);
  off["outbounds"].push_back(json::parse(
      R"({"type":"naive","tag":"Naive","server":"cloud.example.com","server_port":443,"username":"u","password":"p",)"
      R"("udp_over_tcp":{"enabled":false},"tls":{"enabled":true,"server_name":"cloud.example.com"}})"));
  const auto keptCombined = CombineConfigs({{"ключи", off.dump(), {}}}, OwnFrame(s));
  for (const json& o : json::parse(ApplyRouting(keptCombined.config.value_or("{}"), s, Files()))["outbounds"]) {
    if (o.value("type", "") == "naive") {
      CHECK(!o["udp_over_tcp"].value("enabled", true));
    }
  }
}

// WARP: its endpoint over the proxy, rules "через WARP" to it and nothing
// else; off, none of it - and the rules wait.
// Services: Netflix through WARP by its list - kept in tray.json, its list
// downloaded, WARP's endpoint there for it alone, the rule after the user's.
void TestServices() {
  RoutingSettings s;
  s.services.push_back({.id = "netflix", .way = ServiceRoute::Way::Warp, .country = {}});
  const RoutingSettings back = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
  CHECK(back.services.size() == 1 && back.services[0].id == "netflix");
  CHECK(RoutingFromJson(json{{"services", json::array({json{{"id", "nope"}}, json{{"id", "netflix"}}, json{{"id", "netflix"}}})}})
            .services.size() == 1);  // unknown and repeated ones dropped
  // Of another type: that one's loss, not the whole tray.json's.
  CHECK(RoutingFromJson(json::parse(R"({"services":[{"id":5},{"id":"netflix","way":7,"country":[]},"x",null]})"))
            .services.size() <= 1);  bool list = false;
  for (const RuleSetSource& set : NeededRuleSets(s)) {
    list = list || (set.tag == "sov-svc-netflix" && set.url.ends_with("/geosite-netflix.srs"));
  }
  CHECK(list);
  CHECK(FindService("chatgpt") != nullptr && FindService("chatgpt")->geosite == "openai");
  CHECK(ServiceCatalog().size() >= 10);
  // A service of the user's own: sites and the app in one rule, named; kept.
  {
    std::vector<RouteRule> rules = {*ParseRule("qwen.ai", RouteRule::Action::Proxy),
                                    *ParseRule("Qwen.exe", RouteRule::Action::Direct),
                                    *ParseRule("other.example", RouteRule::Action::Block)};
    CHECK(AddProgramToRule(rules, 0, "Qwen.exe"));  // its lone rule goes: part of this one now
    CHECK(rules.size() == 2 && rules[0].processes == std::vector<std::string>({"Qwen.exe"}) &&
          rules[0].action == RouteRule::Action::Proxy);
    CHECK(AddProgramToRule(rules, 0, "QWEN.EXE") && rules[0].processes.size() == 1);  // not twice
    CHECK(!AddProgramToRule(rules, 0, "not a program") && !AddProgramToRule(rules, 7, "a.exe"));
    rules[0].name = CleanRuleName("  Qwen\n ");
    CHECK(rules[0].name == "Qwen");
    CHECK(EditRule(rules, 0, "qwen.ai, qwenlm.ai, \"Qwen Chat.exe\""));
    CHECK(rules[0].name == "Qwen" && rules[0].action == RouteRule::Action::Proxy && rules[0].domains.size() == 2 &&
          rules[0].processes == std::vector<std::string>({"Qwen Chat.exe"}));
    CHECK(RuleInput(rules[0]) == "qwen.ai, qwenlm.ai, \"Qwen Chat.exe\"");
    CHECK(!EditRule(rules, 0, "!!!") && rules[0].domains.size() == 2);  // nothing understood: as it was
    CHECK(EditRule(rules, 0, "other.example") && rules.size() == 1);    // the same as another: that one gives way
    RoutingSettings named;
    named.rules = rules;
    CHECK(RoutingFromJson(json::parse(RoutingToJson(named).dump())).rules.at(0).name == "Qwen");
    CHECK(CleanRuleName(std::string(50, 'a')).size() == 40);
    CHECK(CleanRuleName("Российские нейронки и ещё кое-что очень длинное") == "Российские нейронки и ещё кое-что очень");
  }
  // Which rule is which, whatever its place: ids given once and never again, not kept in the file.
  {
    unsigned last = 0;
    std::vector<RouteRule> rules = {*ParseRule("a.example", RouteRule::Action::Proxy),
                                    *ParseRule("b.example", RouteRule::Action::Proxy),
                                    *ParseRule("c.example", RouteRule::Action::Proxy)};
    GiveRuleIds(rules, last);
    const unsigned b = rules[1].id;
    const unsigned c = rules[2].id;
    CHECK(FindRule(rules, b) == std::size_t{1} && FindRule(rules, c) == std::size_t{2} && b != c);
    CHECK(!FindRule(rules, 0) && !FindRule(rules, 99));
    rules.erase(rules.begin());
    CHECK(FindRule(rules, c) == std::size_t{1});
    CHECK(EditRule(rules, 1, "c.example, d.example") && FindRule(rules, c) == std::size_t{1});  // still the same one
    rules.erase(rules.begin());
    CHECK(!FindRule(rules, b));
    AddRule(rules, *ParseRule("e.example", RouteRule::Action::Direct));
    CHECK(!FindRule(rules, 0));  // a rule without one yet isn't found by none
    GiveRuleIds(rules, last);
    CHECK(rules[0].id == c && rules[1].id != b && rules[1].id != c && rules[1].id != 0);
    RoutingSettings kept;
    kept.rules = rules;
    CHECK(RoutingFromJson(json::parse(RoutingToJson(kept).dump())).rules.at(0).id == 0);
  }
  // A program by its service: the exe's name, any case; not a part of it.
  CHECK(ServiceOfProgram("Telegram.exe") == FindService("telegram"));
  CHECK(ServiceOfProgram("STEAM.EXE") == FindService("steam"));
  CHECK(ServiceOfProgram("EpicGames.exe") == FindService("epicgames"));
  CHECK(ServiceOfProgram("Telegram") == nullptr);
  CHECK(ServiceOfProgram("TelegramDesktop.exe") == nullptr);
  CHECK(ServiceOfProgram("chrome.exe") == nullptr);
  // Gemini takes Google's sign-in its way; the others nothing.
  CHECK(std::find(ServiceCompanions("gemini").begin(), ServiceCompanions("gemini").end(), "google.com") !=
        ServiceCompanions("gemini").end());
  CHECK(ServiceCompanions("netflix").empty() && ServiceCompanions("google").empty());

  WarpAccount account;
  account.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
  account.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
  account.address4 = "172.16.0.2";
  s.warpAccount = account;
  s.warp = true;
  CHECK(WarpReady(s));  // a service alone is reason enough for WARP
  s.rules.push_back(*ParseRule("my.example", RouteRule::Action::Direct));
  const auto combined = CombineConfigs({{"keys", Keys(), {}}}, OwnFrame(s));
  const std::string text = ApplyRouting(combined.config.value_or("{}"), s, Files());
  Checked().emplace_back("services", text);
  const json c = json::parse(text);
  CHECK(c.contains("endpoints") && c["endpoints"].size() == 1);
  if (!Files().empty()) {
    int mine = -1;
    int netflix = -1;
    for (std::size_t i = 0; i < c["route"]["rules"].size(); ++i) {
      const json& r = c["route"]["rules"][i];
      mine = r.dump().find("my.example") != std::string::npos ? static_cast<int>(i) : mine;
      netflix = r.value("rule_set", json()) == "sov-svc-netflix" && r.value("outbound", "") == "warp" ? static_cast<int>(i) : netflix;
    }
    CHECK(netflix > mine && mine >= 0);  // after the user's own rules
  }
}

// A service is its site and its app: Telegram by its names, its addresses
// (its app dials them) and Telegram.exe, all one way. The app sent apart by
// the user goes before the service - else the service's lists took it.
void TestServiceApps() {
  CHECK(ServiceOfProgram("EpicGamesLauncher.exe") == FindService("epicgames"));
  CHECK(ServiceOfProgram("steamwebhelper.exe") == FindService("steam"));
  CHECK(ServiceApps(*FindService("steam")) == std::vector<std::string>({"steam.exe", "steamwebhelper.exe"}));
  // A game by where it lies, the core's expression read as a piece of the path.
  CHECK(IsGameOf(*FindService("steam"), R"(d:\Library\SteamApps\Common\Portal 2\portal2.exe)"));
  CHECK(IsGameOf(*FindService("epicgames"), R"(C:\Program Files\Epic Games\Fortnite\Fortnite.exe)"));
  CHECK(!IsGameOf(*FindService("steam"), R"(C:\Program Files (x86)\Steam\steam.exe)"));
  CHECK(!IsGameOf(*FindService("steam"), "") && !IsGameOf(*FindService("telegram"), R"(C:\x\Telegram.exe)"));
  CHECK(ServiceApps(*FindService("netflix")).empty());
  RoutingSettings s;
  s.services.push_back({.id = "telegram", .way = ServiceRoute::Way::Proxy, .country = {}});
  bool ips = false;
  for (const RuleSetSource& set : NeededRuleSets(s)) {
    ips = ips || (set.tag == "sov-svc-telegram-ip" && set.ips && set.url.ends_with("/telegram.srs"));
  }
  CHECK(ips);
  const auto keys = BuildConfigFromLinks({"trojan://pw@nl.example.com:443#NL"}).config.value_or("{}");
  const std::string config = CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}");
  const std::map<std::string, std::string> files = {{"sov-svc-telegram", "C:/lists/a.srs"},
                                                    {"sov-svc-telegram-ip", "C:/lists/b.srs"}};
  const auto order = [&](const RoutingSettings& settings) {
    std::vector<std::string> seen;
    for (const json& r : json::parse(ApplyRouting(config, settings, files))["route"]["rules"]) {
      if (r.value("rule_set", json()) == json::array({"sov-svc-telegram", "sov-svc-telegram-ip"})) {
        seen.push_back("lists:" + r.value("outbound", ""));
      } else if (r.contains("process_name") && r["process_name"][0] == "Telegram.exe") {
        seen.push_back("app:" + r.value("outbound", ""));
      }
    }
    return seen;
  };
  CHECK(order(s) == std::vector<std::string>({"lists:proxy", "app:proxy"}));
  s.rules.push_back(*ParseRule("Telegram.exe", RouteRule::Action::Direct));  // the app apart
  CHECK(order(s) == std::vector<std::string>({"app:direct", "lists:proxy"}));

  // Steam's games by where they lie, its way; after a game the user sent
  // elsewhere. The real sing-box checks the regex (Checked).
  RoutingSettings g;
  g.services.push_back({.id = "steam", .way = ServiceRoute::Way::Direct, .country = {}});
  g.rules.push_back(*ParseRule("cs2.exe", RouteRule::Action::Proxy));
  const std::string text = ApplyRouting(config, g, {});
  Checked().emplace_back("games", text);
  int game = -1;
  int games = -1;
  const json parsed = json::parse(text);
  const json& rules = parsed["route"]["rules"];
  for (std::size_t i = 0; i < rules.size(); ++i) {
    const json& r = rules[i];
    game = r.contains("process_name") && r["process_name"][0] == "cs2.exe" ? static_cast<int>(i) : game;
    if (r.contains("process_path_regex")) {
      CHECK(r["process_path_regex"] == json::array({R"((?i)\\steamapps\\common\\)"}) && r.value("outbound", "") == "direct");
      games = static_cast<int>(i);
    }
  }
  CHECK(game >= 0 && games > game);

  // The torrent clients: programs only - no list to fetch - sent directly past the VPN.
  RoutingSettings t;
  t.services.push_back({.id = "torrents", .way = ServiceRoute::Way::Direct, .country = {}});
  CHECK(ServiceOfProgram("qbittorrent.exe") == FindService("torrents"));
  for (const RuleSetSource& set : NeededRuleSets(t)) {
    CHECK(!set.tag.starts_with("sov-svc-torrents"));
  }
  const std::string torrentText = ApplyRouting(config, t, {});
  Checked().emplace_back("torrents", torrentText);
  bool torrent = false;
  for (const json& r : json::parse(torrentText)["route"]["rules"]) {
    torrent = torrent || (r.contains("process_name") && r["process_name"].dump().contains("qbittorrent.exe") &&
                          r.value("outbound", "") == "direct");
  }
  CHECK(torrent);
}

// The routing board: a service directly, through the proxy or blocked, kept
// in tray.json; a site the user sent somewhere wins over a program sent
// elsewhere - the program rules after the site rules, whatever the order
// they were added in.
void TestBoard() {
  for (const ServiceRoute::Way way : {ServiceRoute::Way::Direct, ServiceRoute::Way::Proxy, ServiceRoute::Way::Block}) {
    RoutingSettings s;
    s.services.push_back({.id = "netflix", .way = way, .country = {}});
    const RoutingSettings back = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
    CHECK(back.services.size() == 1 && back.services[0].way == way);
    CHECK(!WarpReady(s));
    const auto combined = CombineConfigs({{"keys", Keys(), {}}}, OwnFrame(s));
    const std::string text = ApplyRouting(combined.config.value_or("{}"), s, Files());
    Checked().emplace_back("board", text);
    if (!Files().empty()) {
      const json c = json::parse(text);
      bool routed = false;
      for (const json& r : c["route"]["rules"]) {
        if (r.value("rule_set", json()) != "sov-svc-netflix") {
          continue;
        }
        routed = way == ServiceRoute::Way::Block   ? r.value("action", "") == "reject"
                 : way == ServiceRoute::Way::Proxy ? r.value("outbound", "") != "direct" && r.contains("outbound")
                                                   : r.value("outbound", "") == "direct";
      }
      CHECK(routed);
      // Directly: asked here (AnswerTyposAtOnce makes it evaluate, then
      // respond); blocked: no addresses; through the proxy: the config's own DNS.
      bool asked = false;
      bool empty = false;
      for (const json& r : c["dns"]["rules"]) {
        if (r.value("rule_set", json()) == "sov-svc-netflix") {
          asked = asked || r.value("server", "") == "sov-local";
          empty = empty || r.value("action", "") == "predefined";
        }
      }
      CHECK(asked == (way == ServiceRoute::Way::Direct));
      CHECK(empty == (way == ServiceRoute::Way::Block));
    }
  }

  RoutingSettings s;
  s.rules.push_back(*ParseRule("chrome.exe", RouteRule::Action::Proxy));
  s.rules.push_back(*ParseRule("bank.example", RouteRule::Action::Direct));
  const auto combined = CombineConfigs({{"keys", Keys(), {}}}, OwnFrame(s));
  const json c = json::parse(ApplyRouting(combined.config.value_or("{}"), s, Files()));
  int site = -1;
  int program = -1;
  for (std::size_t i = 0; i < c["route"]["rules"].size(); ++i) {
    const std::string r = c["route"]["rules"][i].dump();
    site = r.find("bank.example") != std::string::npos ? static_cast<int>(i) : site;
    program = r.find("chrome.exe") != std::string::npos ? static_cast<int>(i) : program;
  }
  CHECK(site >= 0 && program > site);
}

// The window's apps list: after the LAN, a blocked program, the user's sites
// and the blocks (the browsers' own DNS closed) - before 11.11.2026 ahead of
// them all (review); included ones through the proxy itself, not sov-smart.
// The list a start failed on, by its place in the config started (11.11.2026, review).
void TestFailedRuleSet() {
  const std::string config =
      R"({"route":{"rule_set":[{"tag":"sov-ads","type":"local","path":"a.json"},{"tag":"sov-svc-telegram","type":"local","path":"t.srs"}]}})";
  CHECK(FailedRuleSet("start box: initialize rule-set[1]: invalid sing-box rule-set file", config) == "sov-svc-telegram");
  CHECK(FailedRuleSet("start box: initialize rule-set[0]: parse rule_set.rules.[3]: x", config) == "sov-ads");
  CHECK(!FailedRuleSet("start box: initialize rule-set[2]: x", config));  // no such list
  CHECK(!FailedRuleSet("start box: initialize rule-set[]: x", config));
  CHECK(!FailedRuleSet("start box: initialize rule-set[1", config));
  CHECK(!FailedRuleSet("start box: initialize outbound[1]: x", config));
  CHECK(!FailedRuleSet("start box: initialize rule-set[0]: x", "{not json"));
  CHECK(!FailedRuleSet("start box: initialize rule-set[0]: x", R"({"route":{}})"));
}

void TestAppsInRouting() {
  RoutingSettings s;
  s.blockAds = true;
  s.closeDoh = true;
  s.rules.push_back(*ParseRule("bad.exe", RouteRule::Action::Block));
  s.rules.push_back(*ParseRule("bank.example", RouteRule::Action::Direct));
  s.apps = {"chrome.exe"};
  s.appsMode = AppsMode::Include;
  s.finalDirect = true;
  s.smart = true;
  const auto combined = CombineConfigs({{"keys", Keys(), {}}}, OwnFrame(s));
  const std::string text = ApplyRouting(combined.config.value_or("{}"), s, Files());
  Checked().emplace_back("apps-include", text);
  const json c = json::parse(text);
  const auto at = [&](const json& config, const auto& match) {
    for (std::size_t i = 0; i < config["route"]["rules"].size(); ++i) {
      if (match(config["route"]["rules"][i])) {
        return static_cast<int>(i);
      }
    }
    return -1;
  };
  const auto app = [](const json& r) { return r.value("process_name", json()) == json({"chrome.exe"}); };
  const int apps = at(c, app);
  CHECK(apps > at(c, [](const json& r) { return r.contains("ip_is_private"); }));
  CHECK(apps > at(c, [](const json& r) { return r.value("process_name", json()) == json({"bad.exe"}); }));
  CHECK(apps > at(c, [](const json& r) { return r.dump().find("bank.example") != std::string::npos; }));
  CHECK(apps > at(c, [](const json& r) { return r.value("port", 0) == 853; }));
  CHECK(at(c, [](const json& r) { return r.value("port", 0) == 853; }) >= 0);
  CHECK(apps >= 0 && c["route"]["rules"][apps]["outbound"] == "proxy");
  CHECK(c["route"]["final"] == "direct");
  CHECK(c.dump().find("sov-smart") == std::string::npos);  // only those through the VPN

  s.appsMode = AppsMode::Exclude;
  const json e = json::parse(ApplyRouting(combined.config.value_or("{}"), s, Files()));
  const int excluded = at(e, app);
  CHECK(excluded > at(e, [](const json& r) { return r.value("port", 0) == 853; }));
  CHECK(excluded >= 0 && e["route"]["rules"][excluded]["outbound"] == "direct");
  CHECK(e["route"]["final"] == "sov-smart");  // the rest as it was
  s.apps.clear();
  CHECK(json::parse(ApplyRouting(combined.config.value_or("{}"), s, Files())).dump().find("chrome.exe") ==
        std::string::npos);
}

// A service through a country: its own selector (the main group by default,
// then the servers), switched by the tray to the fastest server measured
// there; none there - as usual.
void TestServiceCountry() {
  RoutingSettings s;
  s.services.push_back({.id = "netflix", .way = ServiceRoute::Way::Country, .country = "US"});
  const RoutingSettings back = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
  CHECK(back.services.size() == 1 && back.services[0].way == ServiceRoute::Way::Country &&
        back.services[0].country == "US");
  CHECK(RoutingFromJson(json{{"services", json::array({json{{"id", "netflix"}, {"way", "country"}, {"country", "usa"}}})}})
            .services[0]
            .way == ServiceRoute::Way::Warp);  // not a country code: WARP, as before
  CHECK(!WarpReady(s));  // through a country: no WARP needed for it

  const auto combined = CombineConfigs({{"keys", Keys(), {}}}, OwnFrame(s));
  const std::string text = ApplyRouting(combined.config.value_or("{}"), s, Files());
  Checked().emplace_back("service-country", text);
  const json c = json::parse(text);
  if (!Files().empty()) {
    json selector;
    for (const json& out : c["outbounds"]) {
      selector = out["tag"] == ServiceOutboundTag("netflix") ? out : selector;
    }
    CHECK(selector["type"] == "selector" && selector["default"] == "proxy");
    CHECK(selector["outbounds"] == json::array({"proxy", "NL", "DE"}));
    bool rule = false;
    for (const json& r : c["route"]["rules"]) {
      rule = rule || (r.value("rule_set", json()) == "sov-svc-netflix" && r.value("outbound", "") == "sov-out-netflix");
    }
    CHECK(rule);
  }

  const std::vector<std::string> servers = {"A", "B", "C", "D"};
  const std::map<std::string, std::string> exits = {{"A", "DE"}, {"B", "US"}, {"C", "US"}, {"D", "US"}};
  CHECK(PickCountryServer("US", servers, exits, {{"B", 180}, {"C", 90}}) == "C");  // the fastest there
  CHECK(PickCountryServer("US", servers, exits, {{"D", 300}}) == "D");             // measured beats not
  CHECK(PickCountryServer("US", servers, exits, {}) == "B");                       // none measured: the first
  CHECK(PickCountryServer("JP", servers, exits, {}).empty());                      // none there
  CHECK(CountryName("NL") == "Нидерланды" && CountryName("XQ") == "XQ");
  CHECK(IsCountryCode("US") && !IsCountryCode("us") && !IsCountryCode("USA"));
}

// The servers behind the main group: the groups in it opened, in order, each once - ways past the VPN
// none of them - and a subscription of thousands isn't gone through anew for each server of each group.
void TestServersOfGroups() {
  RoutingSettings s;
  s.services.push_back({.id = "netflix", .way = ServiceRoute::Way::Country, .country = "US"});
  const std::map<std::string, std::string> lists = {{"sov-svc-netflix", "C:/lists/netflix.json"}};
  const auto members = [&](const json& outbounds) {
    const json made = json::parse(
        ApplyRouting(json{{"outbounds", outbounds}, {"route", {{"final", "proxy"}}}}.dump(), s, lists));
    for (const json& out : made["outbounds"]) {
      if (out.value("tag", "") == ServiceOutboundTag("netflix")) {
        return out["outbounds"];
      }
    }
    return json();
  };
  const auto group = [](const char* type, const char* tag, const std::vector<std::string>& in) {
    return json{{"type", type}, {"tag", tag}, {"outbounds", in}};
  };
  const auto server = [](const std::string& tag) {
    return json{{"type", "trojan"}, {"tag", tag}, {"server", "a.example.com"}, {"server_port", 443}, {"password", "p"}};
  };
  // A group in a group, one that holds its own holder, a member that isn't there, and direct among the servers.
  CHECK(members({group("selector", "proxy", {"auto", "B", "direct", "gone", "A"}), group("urltest", "auto", {"A", "inner"}),
                 group("selector", "inner", {"C", "proxy", "A"}), server("A"), server("B"), server("C"),
                 json{{"type", "direct"}, {"tag", "direct"}}}) == json::array({"proxy", "A", "C", "B"}));

  constexpr std::size_t kMany = 4000;
  std::vector<std::string> tags;
  json outbounds = json::array();
  json expected = json::array({"proxy"});
  for (std::size_t i = 0; i < kMany; ++i) {
    tags.push_back("server " + std::to_string(i));
    outbounds.push_back(server(tags.back()));
    expected.push_back(tags.back());
  }
  outbounds.push_back(group("urltest", "auto", tags));
  tags.insert(tags.begin(), "auto");
  outbounds.push_back(group("selector", "proxy", tags));
  outbounds.push_back(json{{"type", "direct"}, {"tag", "direct"}});
  CHECK(members(outbounds) == expected);
}

// What the tray goes by to leave the config as it is (main.cpp CombineInputs): any setting changed, a
// rule's or a service's too, is a change.
void TestSettingsCompared() {
  RoutingSettings a;
  a.rules.push_back({.domains = {"example.com"}, .action = RouteRule::Action::Proxy});
  a.services.push_back({.id = "netflix"});
  a.warpAccount = WarpAccount{.privateKey = "key"};
  RoutingSettings b = a;
  CHECK(a == b);
  b.rules[0].domains.emplace_back("example.org");
  CHECK(a != b);
  b = a;
  b.services[0].way = ServiceRoute::Way::Direct;
  CHECK(a != b);
  b = a;
  b.warpAccount = WarpAccount{.privateKey = "key", .reserved = {0, 0, 7}};
  CHECK(a != b);
  b = a;
  b.directIpv4Only = true;
  CHECK(a != b);
  sovereign::tray::ProfileConfig part{.name = "A", .config = "{}", .disabled = {"NL"}, .id = "p1"};
  sovereign::tray::ProfileConfig other = part;
  CHECK(part == other);
  other.disabled.clear();
  CHECK(part != other);
}

void TestWarp() {
  RoutingSettings s;
  s.rules.push_back(*ParseRule("chatgpt.com", RouteRule::Action::Warp));
  WarpAccount account;
  account.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
  account.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
  account.address4 = "172.16.0.2";
  account.address6 = "2606:4700:110:87bf:c0a0:2c80:262b:5924";
  account.reserved = {0x21, 0xEE, 0x10};
  s.warpAccount = account;

  // Off: no endpoint, the rule left out.
  const auto off = CombineConfigs({{"ключи", Keys(), {}}}, OwnFrame(s));
  const json o = json::parse(ApplyRouting(off.config.value_or("{}"), s, Files()));
  CHECK(!o.contains("endpoints"));
  CHECK(o["route"]["rules"].dump().find("chatgpt.com") == std::string::npos);
  CHECK(o["dns"]["strategy"] == "ipv4_only");

  s.warp = true;
  const auto on = CombineConfigs({{"ключи", Keys(), {}}}, OwnFrame(s));
  const std::string text = ApplyRouting(on.config.value_or("{}"), s, Files());
  Checked().emplace_back("warp", text);
  const json c = json::parse(text);
  CHECK(c["endpoints"].size() == 1);
  if (c["endpoints"].size() == 1) {
    // Over the proxy through a group of its own: a switch of the selector moved
    // WireGuard's UDP and WARP went quiet until its next handshake (15-25 s).
    CHECK(c["endpoints"][0]["type"] == "wireguard" && c["endpoints"][0]["tag"] == "warp" &&
          c["endpoints"][0]["detour"] == "warp-via");
  }
  json via;
  json selector;
  for (const json& out : c["outbounds"]) {
    via = out["tag"] == "warp-via" ? out : via;
    selector = out["tag"] == "proxy" ? out : selector;
  }
  CHECK(via["type"] == "sov-via");  // the tray picks its server by WARP answering
  // The servers, "auto" expanded, each once; the way around them last: gone to
  // with no restart, once a check has shown WARP to answer there.
  const std::string direct = DirectOutboundTag(text);
  CHECK(!direct.empty() && via["outbounds"] == json::array({"NL", "DE", direct}));
  const auto tunnel = FindWarp(text, account.privateKey);
  CHECK(tunnel && tunnel->tag == "warp" && tunnel->via == "warp-via" && tunnel->direct == direct &&
        tunnel->servers == std::vector<std::string>({"NL", "DE"}));
  CHECK(!FindWarp(text, account.peerKey) && !FindWarp(text, ""));
  CHECK(selector["outbounds"].dump().find("warp-via") == std::string::npos);  // not a choice for the user
  // Only its sites go to WARP - no IPv6 of everything (that made WARP global).
  bool rule = false;
  for (const json& r : c["route"]["rules"]) {
    rule = rule || (r.value("outbound", "") == "warp" && r.dump().find("chatgpt.com") != std::string::npos);
    CHECK(!r.contains("ip_version"));
  }
  CHECK(rule);
  // "Только IPv4" stays what it says, WARP or not.
  CHECK(c["dns"]["strategy"] == "ipv4_only");

  // On, but no site sent to it: no endpoint - a tunnel nobody uses isn't kept up.
  RoutingSettings unused = s;
  unused.rules.clear();
  const json idle = json::parse(ApplyRouting(on.config.value_or("{}"), unused, Files()));
  CHECK(!idle.contains("endpoints") || idle["endpoints"].empty());

  // Servers of the user's own named as ours are: theirs keep the names, ours
  // is found by its key, not taken for theirs.
  json taken = json::parse(on.config.value_or("{}"));
  taken["endpoints"] = json::array({json{{"type", "wireguard"}, {"tag", "warp"}, {"private_key", account.peerKey}}});
  taken["outbounds"].push_back(
      json{{"type", "socks"}, {"tag", "warp-via"}, {"server", "198.51.100.7"}, {"server_port", 1080}});
  const auto ours = FindWarp(ApplyRouting(taken.dump(), s, Files()), account.privateKey);
  CHECK(ours && ours->tag == "warp 2" && ours->via == "warp-via 2" &&
        ours->servers == std::vector<std::string>({"NL", "DE"}) && !ours->direct.empty());

  // tray.json keeps it all.
  const RoutingSettings back = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
  CHECK(back.warp && back.warpAccount.has_value() && back.rules.size() == 1 &&
        back.rules[0].action == RouteRule::Action::Warp);

  // Wanted, not registered yet (the VPN is off): kept so, its rule waits and
  // the box gets no endpoint.
  s.warpAccount.reset();
  CHECK(WarpWanted(s) && !WarpReady(s));
  const RoutingSettings waits = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
  CHECK(waits.warp && !waits.warpAccount && WarpWanted(waits));
  const json without = json::parse(ApplyRouting(on.config.value_or("{}"), s, Files()));
  CHECK(!without.contains("endpoints") || without["endpoints"].empty());
  CHECK(without["route"]["rules"].dump().find("chatgpt.com") == std::string::npos);
}

// The Russian sites' way (23.10.2026: through WARP or blocked, not only
// directly): their zones, names' and addresses' lists end the same; their
// names resolved here directly, given no address blocked, by the config's DNS
// through the proxy or WARP.
void TestRussiaWays() {
  WarpAccount account;
  account.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
  account.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
  account.address4 = "172.16.0.2";
  account.address6 = "2606:4700:110:87bf:c0a0:2c80:262b:5924";
  account.reserved = {0x21, 0xEE, 0x10};
  const std::map<std::string, std::string> lists = {{"sov-geosite-ru", "C:/lists/ru.srs"},
                                                    {"sov-geosite-gov-ru", "C:/lists/gov.srs"},
                                                    {"sov-geoip-ru", "C:/lists/ip.srs"}};
  // Each Russian route rule's ending ("direct", "reject"...), and its DNS rules'. Each matches its
  // zones or lists but for google.ru - Google's sign-in, broken with the Russian sites blocked
  // (14.11.2026): a rule that'd take it in fails the test.
  const json notRussian{{"domain_suffix", json::array({"google.ru"})}, {"invert", true}};
  const auto russian = [&](const json& rule) {
    if (rule.value("type", "") != "logical" || !rule.contains("rules") || rule["rules"].size() != 2) {
      const bool bare = (rule.contains("domain_suffix") && rule["domain_suffix"].dump().find("xn--p1ai") != std::string::npos) ||
                        rule.value("rule_set", json()) == json::array({"sov-geosite-ru", "sov-geosite-gov-ru"}) ||
                        rule.value("rule_set", json()) == "sov-geoip-ru";
      CHECK(!bare);
      return false;
    }
    const json& match = rule["rules"][0];
    const bool is = (match.contains("domain_suffix") && match["domain_suffix"].dump().find("xn--p1ai") != std::string::npos) ||
                    match.value("rule_set", json()) == json::array({"sov-geosite-ru", "sov-geosite-gov-ru"}) ||
                    match.value("rule_set", json()) == "sov-geoip-ru";
    CHECK(!is || rule["rules"][1] == notRussian);
    return is;
  };
  struct Ways {
    std::vector<std::string> route;
    std::vector<std::string> dns;  // the server asked; "none": no address given
    bool warp = false;             // the endpoint there
    std::string text;
  };
  const auto ways = [&](const RoutingSettings& s, const std::map<std::string, std::string>& files) {
    const auto combined = CombineConfigs({{"ключи", Keys(), {}}}, OwnFrame(s));
    Ways out;
    out.text = ApplyRouting(combined.config.value_or("{}"), s, files);
    const json c = json::parse(out.text);
    for (const json& r : c["route"]["rules"]) {
      if (russian(r)) {
        out.route.push_back(r.value("outbound", r.value("action", "")));
      }
    }
    for (const json& r : c["dns"]["rules"]) {
      // The answers' own rules (AnswerTyposAtOnce: respond, match_response) left out.
      if (!russian(r) || r.contains("match_response") || r.value("action", "") == "respond") {
        continue;
      }
      out.dns.push_back(r.value("action", "") == "predefined" ? "none" : r.value("server", ""));
    }
    out.dns.erase(std::unique(out.dns.begin(), out.dns.end()), out.dns.end());
    out.warp = c.contains("endpoints") && !c["endpoints"].empty();
    return out;
  };
  using Names = std::vector<std::string>;

  RoutingSettings s;
  const Ways direct = ways(s, lists);
  CHECK(direct.route == Names({"direct", "direct", "direct"}) && direct.dns == Names({"sov-local"}) && !direct.warp);

  s.russia = RouteRule::Action::Proxy;
  const Ways proxy = ways(s, lists);
  CHECK(proxy.route == Names({"proxy", "proxy", "proxy"}) && proxy.dns.empty());

  s.russia = RouteRule::Action::Block;
  const Ways block = ways(s, lists);
  CHECK(block.route == Names({"reject", "reject", "reject"}) && block.dns == Names({"none"}));
  Checked().emplace_back("russia-block", ways(s, Files()).text);

  // Through WARP while it's off: left out, as a rule is - where everything else goes.
  s.russia = RouteRule::Action::Warp;
  s.warpAccount = account;
  const Ways waiting = ways(s, lists);
  CHECK(waiting.route.empty() && waiting.dns.empty() && !waiting.warp);
  // On: the endpoint for them alone, no rule of the user's needed.
  s.warp = true;
  CHECK(WarpReady(s));
  const Ways warp = ways(s, lists);
  CHECK(warp.route == Names({"warp", "warp", "warp"}) && warp.dns.empty() && warp.warp);
  Checked().emplace_back("russia-warp", ways(s, Files()).text);

  // None of their own: no rules, no lists of theirs downloaded.
  s.russia.reset();
  const Ways none = ways(s, lists);
  CHECK(none.route.empty() && none.dns.empty() && !none.warp);
  const std::vector<RuleSetSource> needed = NeededRuleSets(s);
  CHECK(std::none_of(needed.begin(), needed.end(),
                     [](const RuleSetSource& set) { return set.tag.find("-ru") != std::string::npos; }));

  // tray.json: each way back as it was; before 0.5.36 "russiaDirect".
  for (const auto way : {RouteRule::Action::Direct, RouteRule::Action::Proxy, RouteRule::Action::Block,
                         RouteRule::Action::Warp}) {
    s.russia = way;
    CHECK(RoutingFromJson(json::parse(RoutingToJson(s).dump())).russia == way);
  }
  s.russia.reset();
  CHECK(!RoutingFromJson(json::parse(RoutingToJson(s).dump())).russia);
  CHECK(!RoutingFromJson(json{{"russiaDirect", false}}).russia);
  CHECK(RoutingFromJson(json{{"russiaDirect", true}}).russia == RouteRule::Action::Direct);
  CHECK(RoutingFromJson(json{{"russia", "nonsense"}}).russia == RouteRule::Action::Direct);
}
// The local DNS giving way when it stops answering: in what order, and what
// in the core's log says it doesn't (07.10.2026: 8.8.8.8:443 stopped
// answering from a home ISP and the box resolved nothing).
void TestLocalDnsFallback() {
  using LocalDns = RoutingSettings::LocalDns;
  CHECK(LocalDnsOrder(LocalDns::Google) ==
        (std::vector{LocalDns::Google, LocalDns::Cloudflare, LocalDns::Quad9, LocalDns::Yandex, LocalDns::System}));
  CHECK(LocalDnsOrder(LocalDns::Quad9).front() == LocalDns::Quad9 && LocalDnsOrder(LocalDns::Quad9).back() == LocalDns::System);
  // The system's picked: it first (a failing system resolver doesn't say an address, so it's never left).
  CHECK(LocalDnsOrder(LocalDns::System) ==
        (std::vector{LocalDns::System, LocalDns::Cloudflare, LocalDns::Google, LocalDns::Quad9, LocalDns::Yandex}));
  CHECK(LocalDnsOrder(LocalDns::Yandex) ==
        (std::vector{LocalDns::Yandex, LocalDns::Cloudflare, LocalDns::Google, LocalDns::Quad9, LocalDns::System}));
  // The local network closed: no system's resolver (the router's, shut out) -
  // picked, it's auto; the order ends with the last encrypted one.
  CHECK(LocalDnsOrder(LocalDns::System, true) == LocalDnsOrder(LocalDns::Auto, true));
  CHECK(LocalDnsOrder(LocalDns::Google, true) ==
        (std::vector{LocalDns::Google, LocalDns::Cloudflare, LocalDns::Quad9, LocalDns::Yandex}));
  CHECK(LocalDnsOrder(LocalDns::Auto, true) ==
        (std::vector{LocalDns::Cloudflare, LocalDns::Google, LocalDns::Quad9, LocalDns::Yandex}));
  {
    RoutingSettings s;
    s.localDns = LocalDns::System;
    const auto localServer = [&] {
      const json applied = json::parse(ApplyRouting(R"({"outbounds":[{"type":"direct","tag":"direct"}]})", s, {}));
      for (const json& server : applied["dns"]["servers"]) {
        if (server.value("tag", "") == "sov-local") {
          return server;
        }
      }
      return json();
    };
    CHECK(localServer().value("type", "") == "local");
    s.lanClosed = true;
    CHECK(localServer().value("type", "") == "https" && localServer().value("server", "") == "1.1.1.1");
  }
  CHECK(LocalDnsAddress(LocalDns::Google) == "8.8.8.8" && LocalDnsAddress(LocalDns::System).empty());
  CHECK(LocalDnsAddress(LocalDns::Yandex) == "77.88.8.8");
  CHECK(LocalDnsName(LocalDns::Quad9) == "Quad9");
  {
    RoutingSettings s;
    s.localDns = LocalDns::Yandex;
    CHECK(RoutingFromJson(json::parse(RoutingToJson(s).dump())).localDns == LocalDns::Yandex);
  }

  // The lines the box wrote that evening.
  CHECK(LocalDnsUnreachable("ERROR[0101] outbound/urltest[auto]: lookup main.spacevpn.com: dial tcp 8.8.8.8:443: "
                            "i/o timeout",
                            "8.8.8.8"));
  CHECK(LocalDnsUnreachable("dns: exchange failed for x. IN A: dial tcp 1.1.1.1:443: connectex: No connection could "
                            "be made because the target machine actively refused it.",
                            "1.1.1.1"));
  CHECK(LocalDnsUnreachable("dial tcp 1.1.1.1:443: connectex: A connection attempt failed because the connected party "
                            "did not properly respond after a period of time, or established connection failed because "
                            "connected host has failed to respond.",
                            "1.1.1.1"));
  // Not that server, or not a dial to it.
  CHECK(!LocalDnsUnreachable("lookup main.spacevpn.com: dial tcp 8.8.8.8:443: i/o timeout", "1.1.1.1"));
  CHECK(!LocalDnsUnreachable("dial tcp 18.8.8.8:443: i/o timeout", "8.8.8.8"));
  CHECK(!LocalDnsUnreachable("dns: exchange failed for google.ru. IN A: context deadline exceeded", "8.8.8.8"));
  CHECK(!LocalDnsUnreachable("outbound/direct: connected to 8.8.8.8:443", "8.8.8.8"));
  CHECK(!LocalDnsUnreachable("dial tcp 8.8.8.8:443: i/o timeout", ""));
  // The box not seeing a network yet, right after its start: not the server.
  CHECK(!LocalDnsUnreachable("dns: exchange failed for www.youtube.com. IN A: lookup ee-1-ll.124515.xyz: "
                             "dial tcp 1.1.1.1:443: no route to internet",
                             "1.1.1.1"));
  CHECK(LocalDnsUnreachable("dial tcp 1.1.1.1:443: connect: no route to host", "1.1.1.1"));

  // Quad9 is a pick of its own, kept in tray.json; its server is its address.
  RoutingSettings s;
  s.localDns = LocalDns::Quad9;
  CHECK(RoutingFromJson(json::parse(RoutingToJson(s).dump())).localDns == LocalDns::Quad9);
  const json applied = json::parse(ApplyRouting(R"({"outbounds":[{"type":"direct","tag":"direct"}]})", s, {}));
  bool quad9 = false;
  for (const json& server : applied["dns"]["servers"]) {
    quad9 = quad9 || (server.value("tag", "") == "sov-local" && server.value("server", "") == "9.9.9.9");
  }
  CHECK(quad9);

  // Auto: Cloudflare first, then on; a name of its own.
  CHECK(LocalDnsOrder(LocalDns::Auto) == LocalDnsOrder(LocalDns::Cloudflare));
  CHECK(LocalDnsAddress(LocalDns::Auto) == "1.1.1.1" && LocalDnsName(LocalDns::Auto) == "авто");
  // A custom one: watched at its own port, an IPv6 one in brackets.
  CHECK(LocalDnsUnreachable("dial udp 77.88.8.8:53: i/o timeout", "77.88.8.8", 53));
  CHECK(!LocalDnsUnreachable("dial udp 77.88.8.8:53: i/o timeout", "77.88.8.8"));
  CHECK(LocalDnsUnreachable("dial tcp [2a02:6b8::feed:ff]:853: i/o timeout", "2a02:6b8::feed:ff", 853));
}

// A DNS server typed by the user: what's understood, and how it lands in the
// config - a name resolved first by the system's resolver.
void TestCustomDns() {
  const auto check = [](std::string_view text, std::string_view type, std::string_view host, int port,
                        std::string_view path, bool named) {
    const auto dns = ParseCustomDns(text);
    CHECK(dns.has_value() && dns->type == type && dns->host == host && dns->port == port && dns->path == path &&
          dns->named == named);
  };
  check("77.88.8.8", "udp", "77.88.8.8", 53, "", false);
  check(" 77.88.8.8:5353 ", "udp", "77.88.8.8", 5353, "", false);
  check("tcp://1.1.1.1", "tcp", "1.1.1.1", 53, "", false);
  check("tls://dns.adguard-dns.com", "tls", "dns.adguard-dns.com", 853, "", true);
  check("https://dns.Example.com/dns-query", "https", "dns.example.com", 443, "/dns-query", true);
  check("https://dns.example.com", "https", "dns.example.com", 443, "/dns-query", true);
  check("https://dns.example.com:8443/q/", "https", "dns.example.com", 8443, "/q", true);
  check("quic://[2a10:50c0::ad1:ff]", "quic", "2a10:50c0::ad1:ff", 853, "", false);
  check("[2a10:50c0::ad1:ff]:53", "udp", "2a10:50c0::ad1:ff", 53, "", false);
  for (const std::string_view bad : {"", "  ", "ftp://1.1.1.1", "1.1.1", "1.1.1.256", "tls://1.1.1.1/path",
                                     "2a10:50c0::ad1:ff", "localhost", "dns.example.com:0", "dns.example.com:70000",
                                     "https://dns example.com", "[2a10::1", "http://1.1.1.1"}) {
    CHECK(!ParseCustomDns(bad));
  }

  RoutingSettings s;
  s.remoteDns = RoutingSettings::RemoteDns::Custom;
  s.remoteDnsCustom = "https://dns.example.com/dns-query";
  s.localDns = RoutingSettings::LocalDns::Custom;
  s.localDnsCustom = "77.88.8.8";
  const RoutingSettings back = RoutingFromJson(json::parse(RoutingToJson(s).dump()));
  CHECK(back.remoteDns == RoutingSettings::RemoteDns::Custom && back.remoteDnsCustom == s.remoteDnsCustom &&
        back.localDns == RoutingSettings::LocalDns::Custom && back.localDnsCustom == "77.88.8.8");
  // One that doesn't parse isn't kept: auto instead.
  json broken = RoutingToJson(s);
  broken["localDnsCustom"] = "not a server";
  CHECK(RoutingFromJson(broken).localDns == RoutingSettings::LocalDns::Auto);

  const auto keys = BuildConfigFromLinks({"trojan://pw@nl.example.com:443#NL"}).config.value_or("{}");
  const std::string text = ApplyRouting(CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(s)).config.value_or("{}"), s, {});
  Checked().emplace_back("custom-dns", text);
  const json c = json::parse(text);
  bool remote = false;
  bool local = false;
  bool bootstrap = false;
  for (const json& server : c["dns"]["servers"]) {
    const std::string tag = server.value("tag", "");
    remote = remote || (tag == "remote" && server.value("type", "") == "https" &&
                        server.value("server", "") == "dns.example.com" && server.value("detour", "") == "proxy" &&
                        server.value("domain_resolver", "") == "sov-bootstrap");
    local = local || (tag == "sov-local" && server.value("type", "") == "udp" && server.value("server", "") == "77.88.8.8" &&
                      server.value("server_port", 0) == 53 && !server.contains("domain_resolver"));
    bootstrap = bootstrap || (tag == "sov-bootstrap" && server.value("type", "") == "local");
  }
  CHECK(remote && local && bootstrap);

  // The local network closed: the typed server's name resolved by Auto's
  // encrypted one - the system's resolver is mostly the router, shut out.
  RoutingSettings closed = s;
  closed.lanClosed = true;
  const std::string closedText =
      ApplyRouting(CombineConfigs({{"Ключи", keys, {}}}, OwnFrame(closed)).config.value_or("{}"), closed, {});
  Checked().emplace_back("custom-dns-lan-closed", closedText);
  bool encrypted = false;
  for (const json& server : json::parse(closedText)["dns"]["servers"]) {
    CHECK(server.value("type", "") != "local");
    encrypted = encrypted || (server.value("tag", "") == "sov-bootstrap" && server.value("type", "") == "https" &&
                              server.value("server", "") == "1.1.1.1");
  }
  CHECK(encrypted);
}

// What box_dns is asked to time (DnsProbes): each server the user can pick, by the way its pick goes.
void TestDnsProbes() {
  const auto probes = [](const RoutingSettings& s, const std::string& selector) {
    std::map<std::string, json> byId;
    for (const json& probe : json::parse(DnsProbes(s, selector))) {
      byId[probe.value("id", "")] = probe["server"];
    }
    return byId;
  };
  RoutingSettings s;
  auto plain = probes(s, "proxy");
  CHECK(plain.size() == 8);  // three through the VPN, five directly
  CHECK(plain["remote:google"].value("server", "") == "8.8.8.8" && plain["remote:google"].value("detour", "") == "proxy");
  CHECK(plain["remote:quad9"].value("server", "") == "9.9.9.9");
  CHECK(plain["local:yandex"].value("server", "") == "77.88.8.8" && !plain["local:yandex"].contains("detour"));
  CHECK(plain["local:system"].value("type", "") == "local");
  // No selector to go by: not asked past the VPN instead.
  const auto direct = probes(s, "");
  CHECK(direct.size() == 5 && !direct.contains("remote:cloudflare"));
  // The local network closed: the system's resolver isn't there to be picked.
  s.lanClosed = true;
  CHECK(!probes(s, "proxy").contains("local:system"));
  // The user's own; its name resolved by the box's DNS server that is there.
  s.lanClosed = false;
  s.remoteDnsCustom = "https://dns.example.com/dns-query";
  s.localDnsCustom = "77.88.8.1";
  auto own = probes(s, "proxy");
  CHECK(own.size() == 10 && own["remote:custom"].value("domain_resolver", "") == "sov-local" &&
        own["remote:custom"].value("detour", "") == "proxy" && own["local:custom"].value("server", "") == "77.88.8.1");
  s.remoteDns = RoutingSettings::RemoteDns::Custom;
  own = probes(s, "proxy");
  CHECK(own["remote:custom"].value("domain_resolver", "") == "sov-bootstrap");
  // The core makes each of them as the box would: in a box that runs them all.
  json box = json::parse(ApplyRouting(CombineConfigs({{"Ключи", Keys(), {}}}, OwnFrame(s)).config.value_or("{}"), s, {}));
  for (auto& [id, server] : own) {
    server["tag"] = id;
    box["dns"]["servers"].push_back(server);
  }
  Checked().emplace_back("dns-probes", box.dump());
  // Every pick has its probe, Auto's is Cloudflare's.
  CHECK(RemoteDnsId(RoutingSettings::RemoteDns::Auto) == "remote:cloudflare" &&
        LocalDnsId(RoutingSettings::LocalDns::Auto) == "local:cloudflare" &&
        LocalDnsId(RoutingSettings::LocalDns::System) == "local:system");
}

// WARP's tunnel not getting through, as the core logs it; ours in a config
// that isn't as expected.
void TestWarpWatch() {
  CHECK(WarpStalled("ERROR[0412] [1234 30.0s] connection: open connection to github.com:443 using "
                    "endpoint/wireguard[warp]: connect tcp 140.82.121.3:443: operation timed out", "warp"));
  CHECK(WarpStalled("ERROR endpoint/wireguard[warp]: peer(bmXO.fgyo) - failed to send handshake initiation: "
                    "no known endpoint for peer", "warp"));
  constexpr std::string_view kSession =
      "ERROR endpoint/wireguard[warp]: connect to server: failed to create session: dial tcp 198.51.100.210:443: "
      "i/o timeout";
  CHECK(WarpStalled(kSession, "warp") && !WarpStalled(kSession, "warp 2") && !WarpStalled(kSession, ""));
  CHECK(!WarpStalled("ERROR endpoint/wireguard[warp]: read packet: use of closed network connection", "warp"));
  CHECK(!WarpStalled("ERROR endpoint/wireguard[warp]: peer(bmXO.fgyo) - failed to send handshake initiation: "
                     "failed to create session: dial tcp 198.51.100.210:443: operation was canceled", "warp"));
  CHECK(WarpStalled("ERROR connection: open connection to github.com:443 using endpoint/wireguard[warp]: "
                    "WireGuard is still starting: timed out", "warp"));
  CHECK(!WarpStalled("ERROR outbound/vless[NL]: dial tcp 1.2.3.4:443: i/o timeout", "warp"));
  CHECK(!FindWarp(R"({"outbounds":[{"type":"direct","tag":"direct"}]})", "k"));
  CHECK(!FindWarp("not json", "k"));
  const auto odd = FindWarp(
      R"({"endpoints":[7,{"type":"wireguard","tag":"w","private_key":"k","detour":"v"}],"outbounds":[5,{"tag":7},)"
      R"({"type":"direct","tag":"d"},{"tag":"v","outbounds":["a",3,"d","b"]}]})",
      "k");
  CHECK(odd && odd->tag == "w" && odd->direct == "d" && odd->servers == std::vector<std::string>({"a", "b"}));
  const auto alone = FindWarp(R"({"endpoints":[{"type":"wireguard","tag":"w","private_key":"k"}]})", "k");
  CHECK(alone && alone->via.empty() && alone->servers.empty() && alone->direct.empty());
}

// Nothing in the routing but what the test puts there.
RoutingSettings Bare() {
  RoutingSettings s;
  s.russia.reset();
  s.blockAds = false;
  s.cookieWindows = false;
  s.trackers = false;
  s.malware = false;
  s.closeDoh = false;
  s.quic = RoutingSettings::Quic::Allow;
  return s;
}

void GiveWarp(RoutingSettings& s) {
  WarpAccount account;
  account.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
  account.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
  account.address4 = "172.16.0.2";
  s.warpAccount = account;
  s.warp = true;
}

// The config `s` makes over two TCP servers; with a name, one for `--check` too.
json Applied(const RoutingSettings& s, const std::string& name = {}) {
  static const std::map<std::string, std::string> kLists = {{"sov-svc-netflix", "C:/lists/n.srs"},
                                                            {"sov-svc-youtube", "C:/lists/y.srs"},
                                                            {"sov-svc-gemini", "C:/lists/g.srs"}};
  const std::string text = ApplyRouting(CombineConfigs({{"Ключи", Keys(), {}}}, OwnFrame(s)).config.value_or("{}"), s,
                                        Files().empty() ? kLists : Files());
  if (!name.empty()) {
    Checked().emplace_back(name, text);
  }
  return json::parse(text);
}

// What a rule matches, in a word: its lists, names, "~words" and ranges; "russia", "private".
std::string Matched(const json& rule) {
  if (rule.dump().find("xn--p1ai") != std::string::npos) {
    return "russia";
  }
  if (rule.contains("ip_is_private")) {
    return "private";
  }
  std::string out;
  const auto put = [&](const char* key, const char* before) {
    if (!rule.contains(key)) {
      return;
    }
    const json values = rule[key].is_array() ? rule[key] : json::array({rule[key]});
    for (const json& value : values) {
      out += (out.empty() ? "" : ",") + std::string(before) + value.get<std::string>();
    }
  };
  put("rule_set", "");
  put("domain_suffix", "");
  put("domain_keyword", "~");
  put("ip_cidr", "");
  return out;
}

using Lines = std::vector<std::string>;

// The routing's rules for sites, "proxy google.com" each, in order.
Lines RouteLines(const json& config) {
  Lines out;
  for (const json& rule : config["route"]["rules"]) {
    if (const std::string what = Matched(rule); !what.empty()) {
      out.push_back(rule.value("outbound", rule.value("action", "")) + " " + what);
    }
  }
  return out;
}

// The DNS rules for sites: the server asked, or "none" where no address is given.
Lines DnsLines(const json& config) {
  Lines out;
  for (const json& rule : config["dns"]["rules"]) {
    const std::string action = rule.value("action", "");
    if (rule.contains("match_response") || action == "respond" || rule.contains("domain")) {
      continue;  // the answers' own (AnswerTyposAtOnce), the servers' names
    }
    if (const std::string what = Matched(rule); !what.empty()) {
      out.push_back((action == "predefined" ? "none" : rule.value("server", "")) + " " + what);
    }
  }
  return out;
}

RouteRule Rule(std::string_view text, RouteRule::Action action) { return ParseRule(text, action).value_or(RouteRule{}); }

// The user's sites: what is narrower first where it goes another way, whatever it was added after.
void TestSiteOrder() {
  using enum RouteRule::Action;
  const auto sent = [](std::vector<RouteRule> rules) {
    RoutingSettings s = Bare();
    s.rules = std::move(rules);
    Lines out = RouteLines(Applied(s));
    std::erase(out, "direct private");
    return out;
  };
  CHECK(sent({Rule("google.com", Proxy), Rule("mail.google.com", Direct)}) ==
        Lines({"direct mail.google.com", "proxy google.com"}));
  // The same way, or not one under the other: as they were added.
  CHECK(sent({Rule("google.com", Proxy), Rule("mail.google.com", Proxy)}) ==
        Lines({"proxy google.com", "proxy mail.google.com"}));
  CHECK(sent({Rule("google.com", Proxy), Rule("notgoogle.com", Direct)}) ==
        Lines({"proxy google.com", "direct notgoogle.com"}));
  // One within another, three deep; and with one of the broad one's own way between.
  CHECK(sent({Rule("a.test", Proxy), Rule("b.a.test", Direct), Rule("c.b.a.test", Proxy)}) ==
        Lines({"proxy c.b.a.test", "direct b.a.test", "proxy a.test"}));
  CHECK(sent({Rule("a.test", Proxy), Rule("c.b.a.test", Block), Rule("b.a.test", Direct)}) ==
        Lines({"reject c.b.a.test", "direct b.a.test", "proxy a.test"}));
  // Only what is narrower of a rule moves; the rest of it stays in its place.
  CHECK(sent({Rule("a.test", Proxy), Rule("x.test, b.a.test", Direct)}) ==
        Lines({"direct b.a.test", "proxy a.test", "direct x.test"}));
  // Words and ranges.
  CHECK(sent({Rule("~google", Block), Rule("google.com ~googlemail", Direct)}) ==
        Lines({"direct google.com,~googlemail", "reject ~google"}));
  CHECK(sent({Rule("8.0.0.0/8", Proxy), Rule("8.8.8.0/24", Direct), Rule("9.0.0.0/8", Block)}) ==
        Lines({"direct 8.8.8.0/24", "proxy 8.0.0.0/8", "reject 9.0.0.0/8"}));
  CHECK(sent({Rule("2001:db8::/32", Proxy), Rule("2001:db8:1::/48", Direct), Rule("2001:db9::/48", Direct)}) ==
        Lines({"direct 2001:db8:1::/48", "proxy 2001:db8::/32", "direct 2001:db9::/48"}));
  // Said twice (a tray.json by hand): the first.
  CHECK(sent({Rule("a.test", Proxy), Rule("a.test, b.test", Direct)}) == Lines({"proxy a.test", "direct b.test"}));
  // One that waits for WARP is not there, in the DNS either: it goes with the rest.
  CHECK(sent({Rule("a.test", Warp), Rule("a.test", Direct)}) == Lines({"direct a.test"}));
  RoutingSettings s = Bare();
  s.rules = {Rule("google.com", Proxy), Rule("mail.google.com", Direct), Rule("a.test", Warp)};
  CHECK(DnsLines(Applied(s, "site-order")) == Lines({"sov-local mail.google.com", "remote google.com"}));
  GiveWarp(s);
  CHECK(DnsLines(Applied(s)) == Lines({"sov-local mail.google.com", "remote google.com", "remote a.test"}));
}

// What the "a site doesn't open" check says of a site: the rule that takes it is the one the core comes to.
void TestRuleOfSite() {
  using enum RouteRule::Action;
  const auto name = [](RouteRule::Action action) -> std::string {
    return action == Direct ? "direct" : action == Proxy ? "proxy" : action == Block ? "block" : "warp";
  };
  const auto of = [&](const RoutingSettings& s, std::string_view host, std::vector<std::string> at = {}) -> std::string {
    const auto rule = RuleOfSite(s, host, at);
    return rule ? name(rule->action) + " " + (rule->word ? "~" : "") + rule->entry : "none";
  };
  RoutingSettings s = Bare();
  CHECK(of(s, "google.com") == "none");
  // The narrow ahead of the broad, whichever was added first; a name's end isn't a site.
  s.rules = {Rule("google.com ~tracker", Proxy), Rule("mail.google.com", Direct), Rule("ads.test", Block)};
  CHECK(of(s, "mail.google.com") == "direct mail.google.com");
  CHECK(of(s, "a.mail.google.com") == "direct mail.google.com");
  CHECK(of(s, "MAPS.Google.com") == "proxy google.com");
  CHECK(of(s, "notgoogle.com") == "none");
  CHECK(of(s, "x.ads.test") == "block ads.test");
  CHECK(of(s, "my-tracker.org") == "proxy ~tracker");
  // Ranges: by the address itself or by those the name came to.
  s.rules = {Rule("8.0.0.0/8", Proxy), Rule("8.8.8.0/24", Direct), Rule("9.9.9.9", Block), Rule("2001:db8::/32", Block)};
  CHECK(of(s, "8.8.8.8") == "direct 8.8.8.0/24");
  CHECK(of(s, "8.1.1.1") == "proxy 8.0.0.0/8");
  CHECK(of(s, "a.test", {"9.9.9.9"}) == "block 9.9.9.9");
  CHECK(of(s, "a.test", {"7.7.7.7"}) == "none" && of(s, "a.test") == "none");
  CHECK(of(s, "2001:db8::5") == "block 2001:db8::/32");
  s.rules = {Rule("2001:db8::7", Direct)};
  CHECK(of(s, "a.test", {"2001:db8::7"}) == "direct 2001:db8::7");
  // The local network goes directly ahead of the names' rules, unless a range of it was sent elsewhere.
  s.rules = {Rule("0.0.0.0/0", Proxy)};
  CHECK(of(s, "192.168.7.5") == "none" && of(s, "8.8.8.8") == "proxy 0.0.0.0/0");
  s.rules = {Rule("192.168.7.0/24", Proxy)};
  CHECK(of(s, "192.168.7.5") == "proxy 192.168.7.0/24" && of(s, "192.168.8.5") == "none");
  // One that waits for WARP isn't there yet: the next takes the site.
  s.rules = {Rule("a.test", Warp), Rule("a.test", Direct), Rule("b.test", Warp)};
  CHECK(of(s, "a.test") == "direct a.test" && of(s, "b.test") == "none");
  GiveWarp(s);
  CHECK(of(s, "a.test") == "warp a.test" && of(s, "b.test") == "warp b.test");
}

void TestSiteLists() {
  // Russia's zones, as its rule has them.
  CHECK(RussianZoneOf("ya.ru") == "ru" && RussianZoneOf("Shop.YA.Ru") == "ru");
  CHECK(RussianZoneOf("xn--80a1acny.xn--p1ai") == "xn--p1ai");
  CHECK(RussianZoneOf("google.ru").empty() && RussianZoneOf("www.google.ru").empty());
  CHECK(RussianZoneOf("notgoogle.ru") == "ru");
  CHECK(RussianZoneOf("guru").empty() && RussianZoneOf("ru.example.com").empty() && RussianZoneOf("").empty());
  // Somebody else's secure DNS: closed only while something is blocked, or it had nothing to protect.
  RoutingSettings s = Bare();
  s.closeDoh = true;
  CHECK(!ClosedAsDoh(s, "dns.google"));
  s.blockAds = true;
  CHECK(ClosedAsDoh(s, "dns.google") && ClosedAsDoh(s, "Mozilla.Cloudflare-DNS.com") && ClosedAsDoh(s, "1.1.1.1"));
  CHECK(ClosedAsDoh(s, "use-application-dns.net"));
  CHECK(!ClosedAsDoh(s, "google.com") && !ClosedAsDoh(s, "notdns.google") && !ClosedAsDoh(s, "1.1.1.9"));
  s.closeDoh = false;
  CHECK(!ClosedAsDoh(s, "dns.google"));
  // "Only what's chosen through the VPN": by the sites, or by the programs once there are some.
  s = Bare();
  CHECK(!OnlyChosenThroughVpn(s));
  s.appsMode = AppsMode::Include;
  CHECK(!OnlyChosenThroughVpn(s));
  s.apps = {"chrome.exe"};
  CHECK(OnlyChosenThroughVpn(s));
  s.appsMode = AppsMode::Exclude;
  CHECK(!OnlyChosenThroughVpn(s));
  s.finalDirect = true;
  CHECK(OnlyChosenThroughVpn(s));
}

// A local network's addresses with a rule of the user's: the frame's "private directly" comes after.
void TestLocalRanges() {
  using enum RouteRule::Action;
  RoutingSettings s = Bare();
  s.rules = {Rule("192.168.7.0/24, 8.8.8.8", Proxy), Rule("192.168.7.1 10.0.0.0/8", Direct), Rule("fd00::/8", Block)};
  CHECK(RouteLines(Applied(s, "local-ranges")) ==
        Lines({"direct 192.168.7.1/32", "proxy 192.168.7.0/24", "direct 10.0.0.0/8", "reject fd00::/8", "direct private",
               "proxy 8.8.8.8/32"}));
  // All directly, as the frame has it; and a range that is more than local is no local one.
  s.rules = {Rule("192.168.7.0/24", Direct), Rule("0.0.0.0/0", Proxy), Rule("172.0.0.0/8", Block)};
  CHECK(RouteLines(Applied(s)) ==
        Lines({"direct private", "direct 192.168.7.0/24", "reject 172.0.0.0/8", "proxy 0.0.0.0/0"}));
}

// The services' names in the DNS go as their connections do: before Russia, in the routing's order.
void TestServiceDns() {
  using enum ServiceRoute::Way;
  const auto service = [](const char* id, ServiceRoute::Way way) { return ServiceRoute{.id = id, .way = way, .country = {}}; };
  const auto asked = [](const RoutingSettings& s, const std::string& name = {}) { return DnsLines(Applied(s, name)); };
  std::string with;  // what Gemini signs in through
  for (const std::string_view name : ServiceCompanions("gemini")) {
    with += (with.empty() ? "" : ",") + std::string(name);
  }
  CHECK(!with.empty());

  RoutingSettings s = Bare();
  s.russia = RouteRule::Action::Direct;
  s.services = {service("youtube", Proxy), service("netflix", Proxy), service("gemini", Proxy)};
  CHECK(asked(s, "service-dns") ==
        Lines({"remote sov-svc-youtube,sov-svc-netflix,sov-svc-gemini", "remote " + with, "sov-local russia"}));
  s.russia = RouteRule::Action::Block;
  s.services = {service("gemini", Proxy), service("youtube", Direct), service("netflix", Block)};
  CHECK(asked(s, "service-dns-mixed") == Lines({"remote sov-svc-gemini", "remote " + with, "sov-local sov-svc-youtube",
                                                "none sov-svc-netflix", "none russia"}));
  // Nothing after it goes otherwise: the config's own DNS, no rule of its own.
  s.russia.reset();
  s.services = {service("youtube", Direct), service("netflix", Proxy)};
  CHECK(asked(s) == Lines({"sov-local sov-svc-youtube"}));
  s.services = {service("netflix", Proxy), service("youtube", Direct)};
  CHECK(asked(s) == Lines({"remote sov-svc-netflix", "sov-local sov-svc-youtube"}));
  s.russia = RouteRule::Action::Proxy;
  s.services = {service("netflix", Proxy)};
  CHECK(asked(s).empty());
  // WARP: off, the service waits - its names go with everything else's; on, as through the VPN.
  s.russia = RouteRule::Action::Direct;
  s.services = {service("youtube", Warp)};
  CHECK(asked(s) == Lines({"sov-local russia"}));
  GiveWarp(s);
  CHECK(asked(s, "service-dns-warp") == Lines({"remote sov-svc-youtube", "sov-local russia"}));
  // Through a country: its own selector, the names asked for through the VPN.
  s = Bare();
  s.russia = RouteRule::Action::Direct;
  s.services = {{.id = "youtube", .way = Country, .country = "DE"}};
  CHECK(asked(s) == Lines({"remote sov-svc-youtube", "sov-local russia"}));
}

// QUIC over servers of TCP: refused for whatever goes through them, a site's own rule or a service's;
// what goes directly keeps it. Refused by the user: for every site.
void TestQuicOfSites() {
  const json quic{{"protocol", "quic"}};
  RoutingSettings s = Bare();
  s.quic = RoutingSettings::Quic::Auto;
  s.rules = {Rule("bank.test", RouteRule::Action::Direct), Rule("qwen.ai", RouteRule::Action::Proxy)};
  s.services = {{.id = "youtube", .way = ServiceRoute::Way::Proxy, .country = {}},
                {.id = "netflix", .way = ServiceRoute::Way::Direct, .country = {}}};
  const auto lines = [&](const json& config) {
    Lines out;
    for (const json& rule : config["route"]["rules"]) {
      if (rule.value("type", "") == "logical" && rule["rules"][0] == quic) {
        CHECK(rule.value("mode", "") == "and" && rule["rules"].size() == 2 && rule.value("action", "") == "reject");
        const json& what = rule["rules"][1];
        std::string of = "quic of";
        for (const json& one : what.value("type", "") == "logical" ? what["rules"] : json::array({what})) {
          CHECK(!one.contains("outbound"));
          of += " " + (one.contains("process_name") ? one["process_name"].dump() : Matched(one));
        }
        out.push_back(of);
      } else if (rule.value("protocol", "") == "quic") {
        out.push_back("quic " + rule.value("action", ""));
      } else if (const std::string what = Matched(rule); !what.empty() && what != "private") {
        out.push_back(rule.value("outbound", rule.value("action", "")) + " " + what);
      }
    }
    return out;
  };
  CHECK(lines(Applied(s, "quic-sites")) == Lines({"direct bank.test", "quic of qwen.ai sov-svc-youtube", "proxy qwen.ai",
                                                  "proxy sov-svc-youtube", "direct sov-svc-netflix", "quic reject"}));
  s.services.clear();
  CHECK(lines(Applied(s, "quic-site")) ==
        Lines({"direct bank.test", "quic of qwen.ai", "proxy qwen.ai", "quic reject"}));
  s.apps = {"chrome.exe"};
  s.appsMode = AppsMode::Include;
  CHECK(lines(Applied(s, "quic-apps")) ==
        Lines({"direct bank.test", "quic of qwen.ai [\"chrome.exe\"]", "proxy qwen.ai", "quic reject"}));
  s.apps.clear();
  s.quic = RoutingSettings::Quic::Block;
  CHECK(lines(Applied(s, "quic-block")) == Lines({"quic reject", "direct bank.test", "proxy qwen.ai"}));
  s.quic = RoutingSettings::Quic::Allow;
  CHECK(lines(Applied(s)) == Lines({"direct bank.test", "proxy qwen.ai"}));
}

// "В обход блокировок": a ping directly, last of the rules; the frame knows a name by its address.
void TestPingAndNames() {
  RoutingSettings s = Bare();
  const json all = Applied(s);
  CHECK(all["dns"].value("reverse_mapping", false));
  CHECK(all["route"]["rules"].dump().find("icmp") == std::string::npos);  // through the VPN with the rest
  s.finalDirect = true;
  s.smart = true;
  const json c = Applied(s);
  CHECK(c["route"]["rules"].back() == json({{"network", "icmp"}, {"outbound", "direct"}}));
  Checked().emplace_back("smart-as-selector", c.dump());
}

// One thing, one rule: what is added, typed or dragged leaves the rules that had it.
void TestMoves() {
  using enum RouteRule::Action;
  std::vector<RouteRule> rules = {Rule("a.test, b.test, Foo.exe", Proxy), Rule("c.test", Block)};
  AddRule(rules, Rule("b.test, foo.exe", Direct));
  CHECK(rules.size() == 3 && RuleText(rules[0]) == "a.test" && RuleText(rules[2]) == "b.test, foo.exe");
  AddRule(rules, Rule("c.test", Direct));  // left with nothing: gone
  CHECK(rules.size() == 3 && RuleText(rules[1]) == "b.test, foo.exe" && RuleText(rules[2]) == "c.test");

  // Typed into a rule: from the others; what it had already takes nothing.
  CHECK(EditRule(rules, 2, "c.test, a.test, b.test") && rules.size() == 2);
  CHECK(RuleText(rules[0]) == "foo.exe" && RuleText(rules[1]) == "c.test, a.test, b.test" && rules[1].action == Direct);
  rules = {Rule("a.test", Proxy), Rule("a.test, b.test", Direct)};
  CHECK(EditRule(rules, 1, "a.test, b.test, d.test") && rules.size() == 2);

  // A program put with a rule's sites leaves the other's.
  rules = {Rule("a.test", Proxy), Rule("Foo.exe, Bar.exe", Direct)};
  CHECK(AddProgramToRule(rules, 0, "foo.exe") && rules.size() == 2 && RuleText(rules[1]) == "Bar.exe");

  // One that only passes the lists takes nothing from the user's, and stays what it is.
  RouteRule pass = Rule("a.test", Proxy);
  pass.pass = true;
  rules = {Rule("a.test, b.test", Direct)};
  AddRule(rules, pass);
  CHECK(rules.size() == 2 && RuleText(rules[0]) == "a.test, b.test" && rules[1].pass);
  CHECK(EditRule(rules, 1, "a.test, b.test, e.test") && rules.size() == 2 && rules[1].pass &&
        RuleText(rules[0]) == "a.test, b.test");

  // A name in letters of its own, as it goes over the wire.
  CHECK(RuleText(Rule("почта.рф", Direct)) == "xn--80a1acny.xn--p1ai");
  CHECK(RuleText(Rule("https://Почта.РФ/tracking, a.test", Direct)) == "xn--80a1acny.xn--p1ai, a.test");
}

// Only the window's programs through the VPN: no service goes there by itself, smart or not.
void TestOnlyApps() {
  RoutingSettings s = Bare();
  s.finalDirect = true;
  s.smart = true;
  const ServiceRoute waits{.id = "telegram", .way = ServiceRoute::Way::Warp, .country = {}};
  CHECK(!SmartViaVpnServices(s).empty() && WaitsViaVpn(s, waits));
  s.apps = {"chrome.exe"};
  s.appsMode = AppsMode::Exclude;
  CHECK(!SmartViaVpnServices(s).empty() && WaitsViaVpn(s, waits));
  s.appsMode = AppsMode::Include;
  CHECK(SmartViaVpnServices(s).empty() && !WaitsViaVpn(s, waits));
}

// What the core says it learned: read in order, a wrong-shaped entry skipped.
void TestSmartAnswer() {
  CHECK(ParseSmartAnswer("not json").empty());
  CHECK(ParseSmartAnswer(R"({"cmd":"box_smart"})").empty());
  CHECK(ParseSmartAnswer(R"({"cmd":"box_smart","learned":[]})").empty());
  const auto seen = ParseSmartAnswer(
      R"({"cmd":"box_smart","learned":[{"name":"a.org","way":"direct","why":"","at":5},)"
      R"(7,{"way":"proxy"},{"name":"ip:1.2.3.4","way":"proxy","why":"cut","at":9}]})");
  CHECK(seen.size() == 2);
  if (seen.size() == 2) {
    CHECK(seen[0].name == "a.org");
    CHECK(seen[0].way == "direct");
    CHECK(seen[0].at == 5);
    CHECK(seen[1].name == "ip:1.2.3.4");
    CHECK(seen[1].why == "cut");
  }
}

// The lists' check: one a poll, each once a round - a failing one neither
// fetched again at once nor in the way of the next - over when all are tried.
// The box_blocked answer: the counts as they came; a wrong shape gives none.
void TestBlockedAnswer() {
  CHECK(ParseBlockedAnswer("not json").empty());
  CHECK(ParseBlockedAnswer(R"({"cmd":"box_smart","counts":{"ads":1}})").empty());
  CHECK(ParseBlockedAnswer(R"({"cmd":"box_blocked","counts":[]})").empty());
  const auto counts = ParseBlockedAnswer(R"({"cmd":"box_blocked","counts":{"ads":1204,"trackers":"x","malware":3}})");
  CHECK(counts.size() == 2 && counts.at("ads") == 1204 && counts.at("malware") == 3);

  // The other half: the programs and the CNAME count; an entry of the wrong shape is skipped.
  CHECK(ParseBlockedPrograms("not json").apps.empty());
  CHECK(ParseBlockedPrograms(R"({"cmd":"box_smart","cloaked":5,"apps":[{"app":"a.exe","count":1}]})").apps.empty());
  CHECK(ParseBlockedPrograms(R"({"cmd":"box_blocked","counts":{}})").cloaked == 0);
  const auto who = ParseBlockedPrograms(
      R"({"cmd":"box_blocked","counts":{},"cloaked":4,"apps":[{"app":"brave.exe","path":"C:\\B\\brave.exe","count":9},)"
      R"({"app":7,"count":1},{"app":"svchost.exe","count":"x"},{"app":"svchost.exe","count":2}]})");
  CHECK(who.cloaked == 4 && who.apps.size() == 2);
  CHECK(who.apps[0].app == "brave.exe" && who.apps[0].count == 9 && who.apps[0].path == "C:\\B\\brave.exe");
  CHECK(who.apps[1].app == "svchost.exe" && who.apps[1].path.empty() && who.apps[1].count == 2);
  CHECK(who.recent.empty());  // an answer from before "recent"
  const auto pathless =
      ParseBlockedPrograms(R"({"cmd":"box_blocked","apps":[{"app":"a.exe","path":7,"count":1},{"app":"b.exe","count":2}]})");
  CHECK(pathless.apps.size() == 2 && pathless.apps[0].path.empty());  const auto recent = ParseBlockedPrograms(R"({"cmd":"box_blocked","recent":["a.example.com",7,"","b.example.net"]})");
  CHECK(recent.recent == std::vector<std::string>({"a.example.com", "b.example.net"}));
  CHECK(recent.recentRussia.empty() && who.recentRussia.empty());  // an answer from before "recent_ru"
  const auto russian =
      ParseBlockedPrograms(R"({"cmd":"box_blocked","recent":["a.example.com"],"recent_ru":["funpay.com",3,"","vk.com"]})");
  CHECK(russian.recentRussia == std::vector<std::string>({"funpay.com", "vk.com"}));
  CHECK(russian.recent == std::vector<std::string>({"a.example.com"}));
  CHECK(who.apps[0].names.empty());  // an answer from before "names"
  const auto named =
      ParseBlockedPrograms(R"({"cmd":"box_blocked","apps":[{"app":"brave.exe","count":2,"names":["a.test",3,"","b.test"]}]})");
  CHECK(named.apps.size() == 1 && named.apps[0].names == std::vector<std::string>({"a.test", "b.test"}));
}

void TestRuleSetRound() {
  RuleSetRound round;
  CHECK(round.Over({}));
  std::vector<std::string> due = {"geosite-ru", "geosite-gov-ru", "geoip-ru"};
  CHECK(!round.Over(due));
  CHECK(round.Next(due) == "geosite-ru");
  due.erase(due.begin());  // downloaded: not due any more
  CHECK(round.Next(due) == "geosite-gov-ru");  // failed: still due
  CHECK(!round.Over(due));
  CHECK(round.Next(due) == "geoip-ru");
  CHECK(round.Over(due));
  CHECK(!round.Next(due));
  due.push_back("ads");  // the routing changed in the middle
  CHECK(!round.Over(due));
  CHECK(round.Next(due) == "ads");
  CHECK(round.Over(due));
  RuleSetRound next;  // ten minutes on: the failed one again
  CHECK(next.Next(due) == "geosite-gov-ru");
  // After a failure sooner, and never slower than with none.
  CHECK(RuleSetRest(0) == std::chrono::minutes(10));
  CHECK(RuleSetRest(1) == std::chrono::seconds(30));
  for (int failures = 1; failures < 8; ++failures) {
    CHECK(RuleSetRest(failures) <= RuleSetRest(failures + 1));
    CHECK(RuleSetRest(failures) <= RuleSetRest(0));
  }
}

// A list a start failed on: once more at once, then a day apart, and the very same one never again.
void TestBrokenLists() {
  using namespace std::chrono_literals;
  sovereign::tray::BrokenLists lists;
  const sovereign::tray::BrokenLists::Clock::time_point start{};
  CHECK(!lists.Shunned("ads") && !lists.Due("ads", start) && lists.Take("ads", "one", start));
  lists.Failed("ads", "one", start);
  CHECK(!lists.Shunned("ads"));             // the file's fault, maybe
  CHECK(lists.Take("ads", "one", start));   // the same one: the file was cut short, or the core choked on another
  lists.Failed("ads", "one", start + 1min);
  CHECK(lists.Shunned("ads") && !lists.Shunned("geoip-ru"));
  CHECK(!lists.Due("ads", start + 24h));
  CHECK(lists.Due("ads", start + 24h + 1min));
  CHECK(!lists.Take("ads", "one", start + 25h));  // the source hasn't put it right
  CHECK(lists.Shunned("ads") && !lists.Due("ads", start + 48h) && lists.Due("ads", start + 49h));
  CHECK(lists.Take("ads", "two", start + 49h));
  CHECK(!lists.Shunned("ads"));
  lists.Failed("ads", "two", start + 49h + 1min);  // no better: one start a day, not two
  CHECK(lists.Shunned("ads"));
  CHECK(lists.Take("ads", "three", start + 74h) && !lists.Shunned("ads"));
  // Months on: a failure of its own, not the second of a pair.
  lists.Failed("ads", "nine", start + 2000h);
  CHECK(!lists.Shunned("ads"));
}

// Whose lists are missing, as the user knows them.
void TestListUsers() {
  using Users = std::vector<std::string>;
  RoutingSettings s;
  s.russia.reset();
  s.blockAds = s.cookieWindows = s.trackers = s.malware = false;
  s.services = {{.id = "steam", .way = ServiceRoute::Way::Proxy}, {.id = "telegram", .way = ServiceRoute::Way::Proxy}};
  const auto all = [&] {
    std::vector<std::string> tags;
    for (const auto& source : NeededRuleSets(s)) {
      tags.push_back(source.tag);
    }
    return tags;
  };
  CHECK(ListUsers(s, {}).empty());
  CHECK(ListUsers(s, std::vector<std::string>{"sov-svc-steam"}) == Users({"Steam"}));
  CHECK(ListUsers(s, all()) == Users({"Steam", "Telegram"}));  // Telegram's two lists: once
  s.blockAds = s.trackers = true;
  s.russia = RouteRule::Action::Direct;
  CHECK(ListUsers(s, all()) == Users({"Steam", "Telegram", "фильтры", "российские сайты"}));
  s.russia.reset();  // off: a list of theirs is nobody's
  CHECK(ListUsers(s, std::vector<std::string>{"sov-geosite-ru"}).empty());
}

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  if (argc >= 5 && std::string_view(argv[1]) == "--try") {
    return TryReal(argc, argv);
  }
  try {
    // `--adguard <filter.txt>`: the rule-set a downloaded filter makes, to look at.
    if (argc == 3 && std::string_view(argv[1]) == "--adguard") {
      std::ifstream file(argv[2], std::ios::binary);
      const std::string filter{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
      std::cout << AdGuardRuleSet(filter).value_or("not a filter") << "\n";
      return 0;
    }
    const bool check = argc == 3 && std::string_view(argv[1]) == "--check";
    const auto dir = std::filesystem::temp_directory_path() / "sovereign-routing-check";
    if (check) {
      std::filesystem::create_directories(dir);
      if (!MakeLists(argv[2], dir)) {
        std::cerr << "sing-box rule-set compile failed\n";
        return 1;
      }
    }
    TestJsonAndParse();
    TestHostsRule();
    TestImport();
    TestOwn();
    TestSubscriptionRulesDropped();
    TestTypos();
    TestPassSites();
    TestServices();
    TestServiceCountry();
    TestServersOfGroups();
    TestSettingsCompared();
    TestAppsInRouting();
    TestFailedRuleSet();
    TestServiceApps();
    TestBoard();
    TestWarp();
    TestRussiaWays();
    TestNaiveInsecure();
    TestSmartAnswer();
  TestBlockedAnswer();
    TestLocalDnsFallback();
    TestCustomDns();
    TestDnsProbes();
    TestWarpWatch();
    TestRuleSetRound();
    TestBrokenLists();
    TestListUsers();
    TestQuic();
    TestOrder();
    TestAdGuard();
  TestBlockCategories();
  TestCloseDoh();
    TestCountryVia();
    TestHysteriaSpeed();
    TestSiteOrder();
    TestRuleOfSite();
    TestSiteLists();
    TestLocalRanges();
    TestServiceDns();
    TestQuicOfSites();
    TestPingAndNames();
    TestMoves();
    TestOnlyApps();
    if (check) {
      int failed = 0;
      for (const auto& [name, config] : Checked()) {
        const auto path = dir / (name + ".json");
        std::ofstream(path, std::ios::binary) << ForReference(config);
        const int code = Run(L"\"" + std::filesystem::path(argv[2]).wstring() + L"\" check -c \"" + path.wstring() + L"\"");
        std::cout << (code == 0 ? "ok     " : "FAILED ") << name << "\n";
        failed += code == 0 ? 0 : 1;
      }
      if (failed != 0) {
        return 1;
      }
    }
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
