// Several configurations on at once, servers switched off
// (src/tray/combine.h). With `--check <sing-box.exe>` the combined configs
// also go through the pinned sing-box's `check` (ctest
// combine-configs-singbox-check).

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "check.h"
#include "combine.h"
#include "share_links.h"

namespace {

using nlohmann::ordered_json;
using namespace sovereign::tray;
using json = nlohmann::json;

constexpr std::string_view kKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";

// A subscription's config the way panels write them: a selector with "auto",
// rules and DNS through particular servers, a rule set downloaded through one.
std::string Frame() {
  return std::string(R"({
  "log": {"level": "info"},
  "dns": {"servers": [
    {"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"},
    {"type": "https", "tag": "fi-dns", "server": "8.8.8.8", "detour": "FI"},
    {"type": "local", "tag": "local"}], "final": "remote"},
  "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true}],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["auto", "NL", "FI"], "default": "FI"},
    {"type": "urltest", "tag": "auto", "outbounds": ["NL", "FI"]},
    {"type": "vless", "tag": "NL", "server": "nl.example.com", "server_port": 443,
     "uuid": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision",
     "tls": {"enabled": true, "server_name": "www.microsoft.com", "utls": {"enabled": true, "fingerprint": "chrome"},
             "reality": {"enabled": true, "public_key": ")") +
         std::string(kKey) + R"(", "short_id": "6ba8"}}},
    {"type": "trojan", "tag": "FI", "server": "fi.example.com", "server_port": 443, "password": "p",
     "tls": {"enabled": true}, "transport": {"type": "ws", "path": "/t"}},
    {"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
              {"domain_suffix": ["example.fi"], "outbound": "FI"},
              {"rule_set": "ads", "outbound": "direct"}],
    "rule_set": [{"type": "remote", "tag": "ads", "format": "binary",
                  "url": "https://example.com/ads.srs", "download_detour": "FI"}],
    "final": "proxy", "auto_detect_interface": true, "default_domain_resolver": "local"}
})";
}

// Keys pasted by hand: our own config around them - one named NL, too.
std::string Keys() {
  const auto built = BuildConfigFromLinks({"trojan://pw@nl2.example.com:443#NL", "trojan://pw@de.example.com:443#DE",
                                           "ss://YWVzLTEyOC1nY206cA@1.2.3.4:8388#SS"});
  return built.config.value_or("{}");
}

ordered_json WireGuard(const std::string& tag) {
  const std::string key = EncodeBase64(std::string(32, 'k'));
  return {{"type", "wireguard"},
          {"tag", tag},
          {"address", {"10.0.0.2/32"}},
          {"private_key", key},
          {"listen_port", 51820},
          {"peers", {{{"address", "192.0.2.1"}, {"port", 51820}, {"public_key", key}, {"allowed_ips", {"0.0.0.0/0"}}}}}};
}

ordered_json Trojan(const std::string& tag, const std::string& through = {}) {
  ordered_json server = {{"type", "trojan"}, {"tag", tag},        {"server", "t.example.com"}, {"server_port", 443},
                         {"password", "p"},  {"tls", {{"enabled", true}}}};
  if (!through.empty()) {
    server["detour"] = through;
  }
  return server;
}

// A provider's whole config over these servers.
std::string Config(const std::vector<ordered_json>& servers) {
  ordered_json config = {{"inbounds", ordered_json::array({{{"type", "mixed"}, {"listen_port", 2080}}})},
                         {"outbounds", ordered_json::array()}};
  for (const ordered_json& server : servers) {
    config[server["type"] == "wireguard" ? "endpoints" : "outbounds"].push_back(server);
  }
  return config.dump();
}

json Parsed(const CombinedConfig& combined) {
  if (!combined.config) {
    std::cerr << "  no config: " << combined.error << "\n";
    return json::object();
  }
  return json::parse(*combined.config);
}

json Tagged(const json& config, std::string_view tag) {
  for (const char* list : {"outbounds", "endpoints"}) {
    for (const json& o : config.value(list, json::array())) {
      if (o.value("tag", "") == tag) {
        return o;
      }
    }
  }
  return json();
}

std::vector<std::string> Members(const json& config, std::string_view tag) {
  std::vector<std::string> members;
  const json group = Tagged(config, tag);
  if (group.is_object()) {
    for (const json& m : group.value("outbounds", json::array())) {
      members.push_back(m.get<std::string>());
    }
  }
  return members;
}

std::vector<std::pair<std::string, std::string>>& Checked() {
  static std::vector<std::pair<std::string, std::string>> checked;
  return checked;
}

void TestAlone() {
  const std::string frame = Frame();
  CHECK(CombineConfigs({{"A", frame, {}}}).config == std::optional<std::string>(frame));  // untouched
  CHECK(!CombineConfigs({}).config);
}

void TestServerOff() {
  const auto combined = CombineConfigs({{"A", Frame(), {"FI"}}});
  const json c = Parsed(combined);
  Checked().emplace_back("server-off", combined.config.value_or("{}"));
  CHECK(Tagged(c, "FI").is_null());
  CHECK(Members(c, "proxy") == std::vector<std::string>({"auto", "NL"}));
  CHECK(Members(c, "auto") == std::vector<std::string>({"NL"}));
  CHECK(!Tagged(c, "proxy").contains("default"));  // it was FI
  // What went through FI goes through the selector now.
  CHECK(c["route"]["rules"][2]["outbound"] == "proxy");
  CHECK(c["route"]["rules"][3]["outbound"] == "direct");
  CHECK(c["dns"]["servers"][1]["detour"] == "proxy");
  CHECK(c["route"]["rule_set"][0]["download_detour"] == "proxy");

  // Every server off: nothing to run, and it says so.
  const auto none = CombineConfigs({{"A", Frame(), {"FI", "NL"}}});
  CHECK(!none.config && !none.error.empty());
}

void TestChain() {
  ordered_json frame = ordered_json::parse(Frame());
  frame["outbounds"].push_back({{"type", "shadowtls"}, {"tag", "stls"}, {"server", "s.example.com"},
                                {"server_port", 443}, {"version", 3}, {"password", "p"},
                                {"tls", {{"enabled", true}, {"server_name", "www.microsoft.com"}}}});
  frame["outbounds"].push_back({{"type", "shadowsocks"}, {"tag", "SS-TLS"}, {"method", "2022-blake3-aes-128-gcm"},
                                {"password", "AAAAAAAAAAAAAAAAAAAAAA=="}, {"detour", "stls"}});
  frame["outbounds"][0]["outbounds"].push_back("SS-TLS");
  const auto combined = CombineConfigs({{"A", frame.dump(), {"stls"}}});
  const json c = Parsed(combined);
  CHECK(Tagged(c, "SS-TLS").is_null());  // chained through the one switched off
  CHECK(Members(c, "proxy") == std::vector<std::string>({"auto", "NL", "FI"}));

  // The ShadowTLS under the Shadowsocks isn't a server of its own: one entry for the pair.
  const auto labels = ListServers(frame.dump());
  CHECK(labels.size() == 3);
  if (labels.size() == 3) {
    CHECK(labels[0].tag == "NL" && labels[0].label == "VLESS · REALITY");
    CHECK(labels[1].label == "Trojan · WS");
    CHECK(labels[2].tag == "SS-TLS" && labels[2].label == "ShadowTLS");
  }
  CHECK(ListServers("not json").empty());

  // A server's address, for marking a config as the user's own server.
  const auto addressed = ListServers(
      R"({"outbounds":[{"type":"vless","tag":"home","server":"203.0.113.7","server_port":443},{"type":"direct","tag":"direct"}]})");
  CHECK(addressed.size() == 1 && addressed[0].address == "203.0.113.7");

  // A second configuration with the same pair: the link stays in the config,
  // out of the selector and the URL test.
  const auto both = CombineConfigs({{"A", Frame(), {}}, {"B", frame.dump(), {}}});
  const json b = Parsed(both);
  const auto members = Members(b, "proxy");
  CHECK(std::find(members.begin(), members.end(), "SS-TLS") != members.end());
  CHECK(std::find(members.begin(), members.end(), "stls") == members.end());
  CHECK(!Tagged(b, "stls").is_null() && Tagged(b, "SS-TLS")["detour"] == "stls");
  const auto autoMembers = Members(b, "auto");
  CHECK(std::find(autoMembers.begin(), autoMembers.end(), "stls") == autoMembers.end());

  // The Shadowsocks switched off takes its ShadowTLS along: alone the link
  // carries nothing, and was offered as a server "ShadowTLS" that never
  // answers (05.12.2026) - in the first configuration's frame and from a
  // configuration giving servers (the client's own frame does that).
  const auto ssOff = CombineConfigs({{"A", frame.dump(), {"SS-TLS"}}});
  const json s = Parsed(ssOff);
  Checked().emplace_back("chain-outer-off", ssOff.config.value_or("{}"));
  CHECK(Tagged(s, "SS-TLS").is_null() && Tagged(s, "stls").is_null());
  CHECK(Members(s, "proxy") == std::vector<std::string>({"auto", "NL", "FI"}));
  const auto partOff = CombineConfigs({{"A", Frame(), {}}, {"B", frame.dump(), {"SS-TLS"}}});
  const json p = Parsed(partOff);
  Checked().emplace_back("chain-outer-off-part", partOff.config.value_or("{}"));
  CHECK(Tagged(p, "SS-TLS").is_null() && Tagged(p, "stls").is_null());
  for (const char* group : {"proxy", "auto"}) {
    const auto offered = Members(p, group);
    CHECK(std::find(offered.begin(), offered.end(), "stls") == offered.end());
    CHECK(std::find(offered.begin(), offered.end(), "NL · B") != offered.end());
  }
  // Offered by a group as it is, the inner link stays when its outer is off.
  ordered_json offered = frame;
  offered["outbounds"][0]["outbounds"].push_back("stls");
  const json k = Parsed(CombineConfigs({{"A", offered.dump(), {"SS-TLS"}}}));
  CHECK(!Tagged(k, "stls").is_null());
  CHECK(Members(k, "proxy") == std::vector<std::string>({"auto", "NL", "FI", "stls"}));
}

// A configuration connecting through another (ProfileConfig::via): the other's
// servers as a URL test of their own, every server of this one through it -
// its server sees the other's address, not the user's. A chain that can't be
// made drops this one's servers: never directly instead.
void TestThrough() {
  const auto combined = CombineConfigs({{.name = "A", .config = Frame(), .disabled = {}, .id = "a", .via = {}},
                                        {.name = "Ключи", .config = Keys(), .disabled = {"SS"}, .id = "k", .via = "a"}});
  const json c = Parsed(combined);
  Checked().emplace_back("through", combined.config.value_or("{}"));
  CHECK(combined.notes.empty());
  CHECK(Tagged(c, "«A»")["type"] == "urltest");
  CHECK(Members(c, "«A»") == std::vector<std::string>({"NL", "FI"}));
  CHECK(Tagged(c, "NL · Ключи")["detour"] == "«A»" && Tagged(c, "DE")["detour"] == "«A»");
  CHECK(!Tagged(c, "NL").contains("detour") && !Tagged(c, "FI").contains("detour"));  // A's own: directly
  // The chained servers are offered as ever; the chain's own group isn't.
  CHECK(Members(c, "proxy") == std::vector<std::string>({"auto", "NL", "FI", "NL · Ключи", "DE"}));

  // Through one that isn't on (or doesn't exist): its servers dropped, a note.
  const auto off = CombineConfigs({{.name = "A", .config = Frame(), .disabled = {}, .id = "a", .via = {}},
                                   {.name = "Ключи", .config = Keys(), .disabled = {}, .id = "k", .via = "gone"}});
  const json o = Parsed(off);
  Checked().emplace_back("through-off", off.config.value_or("{}"));
  CHECK(Tagged(o, "DE").is_null() && Tagged(o, "NL · Ключи").is_null() && Tagged(o, "SS").is_null());
  CHECK(off.notes.size() == 1);
  CHECK(Members(o, "proxy") == std::vector<std::string>({"auto", "NL", "FI"}));

  // No chains of chains: C through B, which goes through A - C dropped, B kept.
  const auto twice = CombineConfigs({{.name = "A", .config = Frame(), .disabled = {}, .id = "a", .via = {}},
                                     {.name = "B", .config = Keys(), .disabled = {"SS", "DE"}, .id = "b", .via = "a"},
                                     {.name = "C", .config = Keys(), .disabled = {"SS", "NL"}, .id = "c", .via = "b"}});
  const json t = Parsed(twice);
  CHECK(Tagged(t, "NL · B")["detour"] == "«A»");
  CHECK(Tagged(t, "DE · C").is_null() && Tagged(t, "DE").is_null());
  CHECK(twice.notes.size() == 1);

  // Through itself: dropped too. Alone it would have nothing left.
  const auto self = CombineConfigs({{.name = "A", .config = Frame(), .disabled = {}, .id = "a", .via = "a"}});
  CHECK(!self.config.has_value());
}

void TestTwo() {
  const auto combined = CombineConfigs({{"A", Frame(), {}}, {"Ключи", Keys(), {"SS"}}});
  const json c = Parsed(combined);
  Checked().emplace_back("two", combined.config.value_or("{}"));
  CHECK(combined.notes.empty());
  // The frame's own outbounds first, then the others' servers; a clash renamed.
  CHECK(!Tagged(c, "NL · Ключи").is_null());
  CHECK(Tagged(c, "NL · Ключи")["server"] == "nl2.example.com");
  CHECK(!Tagged(c, "DE").is_null());
  CHECK(Tagged(c, "SS").is_null());  // switched off in its configuration
  CHECK(Members(c, "proxy") == std::vector<std::string>({"auto", "NL", "FI", "NL · Ключи", "DE"}));
  CHECK(Members(c, "auto") == std::vector<std::string>({"NL", "FI", "NL · Ключи", "DE"}));
  // Not their groups, their DNS or their routing: the frame's.
  CHECK(Tagged(c, "auto 2").is_null());
  std::size_t selectors = 0;
  for (const json& o : c["outbounds"]) {
    selectors += o["type"] == "selector" ? 1 : 0;
  }
  CHECK(selectors == 1);
  CHECK(c["route"]["final"] == "proxy");
  CHECK(c["dns"]["servers"].size() == 3);

  // The order decides the frame: the keys' config first.
  const json swapped = Parsed(CombineConfigs({{"Ключи", Keys(), {}}, {"A", Frame(), {}}}));
  CHECK(swapped["route"]["final"] == "proxy");
  CHECK(!Tagged(swapped, "NL · A").is_null());
  CHECK(Tagged(swapped, "stls").is_null());
}

// A configuration named after its only server (a key's is): a clash
// numbered - "NL 2", not "NL · NL"; and the tray finds a server again in
// any of the names a clash gives it.
void TestNamedAfterServer() {
  const json c = Parsed(CombineConfigs({{"A", Frame(), {}}, {"NL", Keys(), {"SS"}}}));
  CHECK(!Tagged(c, "NL 2").is_null() && Tagged(c, "NL 2")["server"] == "nl2.example.com");
  CHECK(Tagged(c, "NL · NL").is_null());

  CHECK(IsRenamedTag("NL", "NL", "Ключи"));
  CHECK(IsRenamedTag("NL · Ключи", "NL", "Ключи"));
  CHECK(IsRenamedTag("NL · Ключи 3", "NL", "Ключи"));
  CHECK(IsRenamedTag("NL 2", "NL", "NL"));
  CHECK(IsRenamedTag("NL 2", "NL", ""));
  CHECK(!IsRenamedTag("NL 2", "NL", "Ключи"));       // another configuration's
  CHECK(!IsRenamedTag("NL · Другие", "NL", "Ключи"));
  CHECK(!IsRenamedTag("NLX", "NL", "NL"));
  CHECK(!IsRenamedTag("NL 1", "NL", "NL"));
  CHECK(!IsRenamedTag("NL 2a", "NL", "NL"));
}

void TestProviderBalancers() {
  // By a word of the name, in either case and language; not inside another word.
  CHECK(IsProviderBalancer("🇫🇲  Локация АВТО") && IsProviderBalancer("🇫🇲  Белые списки АВТО"));
  CHECK(IsProviderBalancer("Auto | Best") && IsProviderBalancer("Балансировщик") && IsProviderBalancer("load-balancer"));
  CHECK(!IsProviderBalancer("🇩🇪 Германия | Germany") && !IsProviderBalancer("Автомобильный") &&
        !IsProviderBalancer("Autobahn") && !IsProviderBalancer(""));
  // Not listed, and given to be switched off - unless they're all there is.
  const std::string config =
      R"({"outbounds":[{"type":"shadowsocks","tag":"🇫🇲 Локация АВТО","server":"a","server_port":1,"method":"none","password":""},)"
      R"({"type":"vless","tag":"🇩🇪 Германия","server":"b","server_port":443,"uuid":"00000000-0000-0000-0000-000000000000"}]})";
  const auto servers = ListServers(config);
  CHECK(servers.size() == 1 && servers[0].tag == "🇩🇪 Германия");
  CHECK(ProviderBalancers(config) == std::vector<std::string>{"🇫🇲 Локация АВТО"});
  const std::string only =
      R"({"outbounds":[{"type":"shadowsocks","tag":"AUTO","server":"a","server_port":1,"method":"none","password":""}]})";
  CHECK(ProviderBalancers(only).empty() && ListServers(only).size() == 1);
}

void TestNoSelector() {
  // A hand-written config: one server and the route straight to it.
  const std::string single = R"({"dns":{"servers":[{"type":"local","tag":"own-dns"}]},)"
                             R"("inbounds":[{"type":"mixed","tag":"in","listen_port":2080}],)"
                             R"("outbounds":[{"type":"trojan","tag":"mine","server":"m.example.com","server_port":443,)"
                             R"("password":"p","tls":{"enabled":true},"domain_resolver":"own-dns"},)"
                             R"({"type":"direct","tag":"direct"}],"route":{"final":"mine"}})";
  const auto combined = CombineConfigs({{"Свой", single, {}}, {"Ключи", Keys(), {}}});
  const json c = Parsed(combined);
  Checked().emplace_back("no-selector", combined.config.value_or("{}"));
  CHECK(c["route"]["final"] == "proxy");
  CHECK(Tagged(c, "proxy")["default"] == "mine");
  CHECK(Members(c, "proxy") == std::vector<std::string>({"mine", "NL", "DE", "SS"}));

  // A server of another part that uses a DNS server the frame doesn't have:
  // the frame's resolver instead.
  const auto reversed = CombineConfigs({{"Ключи", Keys(), {}}, {"Свой", single, {}}});
  const json r = Parsed(reversed);
  Checked().emplace_back("resolver", reversed.config.value_or("{}"));
  CHECK(!Tagged(r, "mine").is_null() && !Tagged(r, "mine").contains("domain_resolver"));

  // A frame with no outbounds or route at all, and the other part with an
  // endpoint: keys added to the frame mustn't leave references dangling
  // (fuzz-tray-input found {"cmd":1} reading freed memory).
  const auto bare = CombineConfigs({{"x", R"({"cmd":1})", {}}, {"Ключи", Keys(), {}}});
  const json b = Parsed(bare);
  CHECK(b["route"]["final"] == "proxy");
  CHECK(Members(b, "proxy") == std::vector<std::string>({"NL", "DE", "SS"}));
  ordered_json withWg = ordered_json::parse(Keys());
  withWg["endpoints"] = ordered_json::array({WireGuard("wg")});
  const auto endpoint = CombineConfigs({{"x", R"({"cmd":1})", {}}, {"W", withWg.dump(), {}}});
  const json e = Parsed(endpoint);
  CHECK(!Tagged(e, "wg").is_null());
  CHECK(Members(e, "proxy").size() == 4);

  // A part that isn't JSON is left out, and said so.
  const auto broken = CombineConfigs({{"A", Frame(), {}}, {"B", "{oops", {}}});
  CHECK(broken.config.has_value() && broken.notes.size() == 1);
}

// The core checks a config whole: one server it refuses, and nothing starts.
// Left out, and said why; what's only spelled another way is put right.
void TestUnfit() {
  ordered_json badKey = Trojan("BAD");
  badKey["tls"]["reality"] = {{"enabled", true}, {"public_key", "short"}};
  badKey["tls"]["utls"] = {{"enabled", true}, {"fingerprint", "chrome"}};
  ordered_json oddPrint = Trojan("ODD");
  oddPrint["tls"]["utls"] = {{"enabled", true}, {"fingerprint", "hellochrome_120"}};
  ordered_json cipher = {{"type", "shadowsocks"}, {"tag", "RC4"},      {"server", "s.example.com"},
                         {"server_port", 8388},   {"method", "rc4-x"}, {"password", "p"}};
  const std::string own = Keys();

  const auto one = CombineConfigs({{"Подписка", Config({Trojan("OK"), badKey, oddPrint}), {}}}, own);
  const json c = Parsed(one);
  Checked().emplace_back("unfit-one", one.config.value_or("{}"));
  CHECK(Tagged(c, "BAD").is_null() && !Tagged(c, "OK").is_null() && !Tagged(c, "ODD").is_null());
  CHECK(Tagged(c, "ODD")["tls"]["utls"]["fingerprint"] == "chrome");
  CHECK(one.notes.size() == 1 && one.notes[0].starts_with("Подписка, сервер «BAD»: ") &&
        one.notes[0].find("REALITY") != std::string::npos);

  // Several: one note, not one for each of a hundred. Switched off ones say nothing.
  const auto two = CombineConfigs({{"П", Config({badKey, cipher, Trojan("OK")}), {}}}, own);
  CHECK(two.config && two.notes.size() == 1 && two.notes[0].starts_with("П, серверов: 2. «BAD»: "));
  CHECK(CombineConfigs({{"П", Config({badKey, cipher, Trojan("OK")}), {"BAD", "RC4"}}}, own).notes.empty());

  // As the frame, the way the first configuration was before the client's own.
  const auto frame = CombineConfigs({{"A", Config({Trojan("OK"), badKey}), {}}, {"Ключи", own, {}}});
  Checked().emplace_back("unfit-frame", frame.config.value_or("{}"));
  CHECK(Tagged(Parsed(frame), "BAD").is_null() && frame.notes.size() == 1);

  // What went through it goes with it.
  const auto chained = CombineConfigs({{"П", Config({Trojan("Q", "BAD"), badKey, Trojan("OK")}), {}}}, own);
  CHECK(Tagged(Parsed(chained), "Q").is_null() && !Tagged(Parsed(chained), "OK").is_null());
}

// The ones only the core could tell: by what they are, whatever they're called.
void TestRefused() {
  const std::string own = R"({"outbounds":[{"type":"selector","tag":"proxy","outbounds":[]}],"route":{"final":"proxy"}})";
  const std::vector<ProfileConfig> parts = {
      {.name = "A", .config = Config({Trojan("NL"), WireGuard("WG")}), .disabled = {}, .id = "a", .via = {}},
      {.name = "B", .config = Config({[] {
                      ordered_json other = Trojan("NL");
                      other["password"] = "other";
                      return other;
                    }(), WireGuard("W")}),
       .disabled = {}, .id = "b", .via = "a"}};
  const auto all = CombineConfigs(parts, own);
  const json c = Parsed(all);
  Checked().emplace_back("refused-before", all.config.value_or("{}"));
  CHECK(Tagged(c, "WG")["listen_port"] == 51820);
  // Through another there's no port to listen on: the core refuses the two together.
  CHECK(Tagged(c, "W")["detour"] == "«A»" && !Tagged(c, "W").contains("listen_port"));

  const std::string key = ServerKey(all.config.value_or("{}"), "NL · B");
  CHECK(!key.empty() && key != ServerKey(all.config.value_or("{}"), "NL"));
  CHECK(ServerKey(all.config.value_or("{}"), "proxy").empty() && ServerKey(all.config.value_or("{}"), "«A»").empty() &&
        ServerKey("{oops", "NL").empty());
  const auto without = CombineConfigs(parts, own, {{key, "ядро его не приняло"}});
  const json w = Parsed(without);
  CHECK(Tagged(w, "NL · B").is_null() && !Tagged(w, "NL").is_null() && !Tagged(w, "W").is_null());
  CHECK(without.notes.size() == 1 && without.notes[0] == "B, сервер «NL»: ядро его не приняло");

  // A chained one is known again by its key too: its way and its port aren't it.
  // (The same WireGuard in A is the same server, refused there as well.)
  const std::string chained = ServerKey(all.config.value_or("{}"), "W");
  const json n = Parsed(CombineConfigs(parts, own, {{chained, "нет"}}));
  CHECK(Tagged(n, "W").is_null() && Tagged(n, "WG").is_null() && !Tagged(n, "NL · B").is_null());

  // Nothing left: why, not "all switched off".
  const auto none = CombineConfigs({{"A", Config({Trojan("NL")}), {}}}, own,
                                   {{ServerKey(Config({Trojan("NL")}), "NL"), "ядро его не приняло"}});
  CHECK(!none.config && none.error.find("«NL»: ядро его не приняло") != std::string::npos);
  CHECK(CombineConfigs({{"A", Config({Trojan("NL")}), {"NL"}}}, own).error == "все серверы выключены");
}

// Chains within a configuration that lead nowhere, and a tag given twice.
void TestLooseChains() {
  const std::string own = Keys();
  ordered_json direct = {{"type", "direct"}, {"tag", "out"}};
  const auto combined = CombineConfigs(
      {{"П",
        Config({Trojan("gone", "nowhere"), Trojan("a", "b"), Trojan("b", "a"), Trojan("self", "self"), Trojan("to-a", "a"),
                Trojan("plain", "out"), Trojan("outer", "inner"), Trojan("inner"), Trojan("twice"), Trojan("twice"), direct}),
        {}}},
      own);
  const json c = Parsed(combined);
  Checked().emplace_back("loose-chains", combined.config.value_or("{}"));
  for (const char* tag : {"gone", "a", "b", "self", "to-a"}) {
    CHECK(Tagged(c, tag).is_null());
  }
  CHECK(combined.notes.size() == 1 && combined.notes[0].starts_with("П, серверов: 5. «gone»: ") &&
        combined.notes[0].find("«nowhere»") != std::string::npos);
  CHECK(!Tagged(c, "plain").is_null() && !Tagged(c, "plain").contains("detour"));
  CHECK(Tagged(c, "outer")["detour"] == "inner");
  std::vector<std::string> tags;
  for (const json& o : c["outbounds"]) {
    tags.push_back(o["tag"].get<std::string>());
  }
  std::ranges::sort(tags);
  CHECK(std::ranges::adjacent_find(tags) == tags.end());
  CHECK(!Tagged(c, "twice").is_null() && !Tagged(c, "twice · П").is_null());
}

int CheckWithSingBox(const std::string& singBox) {
  const auto dir = std::filesystem::temp_directory_path() / "sovereign-combine-check";
  std::filesystem::create_directories(dir);
  int failed = 0;
  for (const auto& [name, config] : Checked()) {
    const auto path = dir / (name + ".json");
    std::ofstream(path, std::ios::binary) << config;
    std::wstring command = L"\"" + std::filesystem::path(singBox).wstring() + L"\" check -c \"" + path.wstring() + L"\"";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    DWORD code = 1;
    if (CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process)) {
      WaitForSingleObject(process.hProcess, INFINITE);
      GetExitCodeProcess(process.hProcess, &code);
      CloseHandle(process.hThread);
      CloseHandle(process.hProcess);
    }
    std::cout << (code == 0 ? "ok     " : "FAILED ") << name << "\n";
    failed += code == 0 ? 0 : 1;
  }
  return failed;
}

}  // namespace

// `--try <sing-box.exe> <config.json>`: a real config as the frame, with the
// keys added, and with each of its servers switched off in turn - all through
// sing-box's check. Prints only names and results, not the config.
int TryReal(const std::string& singBox, const std::string& path) {
  std::ifstream in(std::filesystem::path(path), std::ios::binary);
  const std::string real((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  const auto add = [](const std::string& name, const CombinedConfig& combined) {
    if (!combined.config) {
      std::cout << "none   " << name << ": " << combined.error << "\n";
      return;
    }
    Checked().emplace_back(name, *combined.config);
  };
  add("real+keys", CombineConfigs({{"real", real, {}}, {"Ключи", Keys(), {}}}));
  add("keys+real", CombineConfigs({{"Ключи", Keys(), {}}, {"real", real, {}}}));
  int n = 0;
  for (const ServerInfo& server : ListServers(real)) {
    add(std::format("real-off-{}", ++n), CombineConfigs({{"real", real, {server.tag}}}));
  }
  return CheckWithSingBox(singBox);
}

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  if (argc == 4 && std::string_view(argv[1]) == "--try") {
    return TryReal(argv[2], argv[3]);
  }
  try {
    TestAlone();
    TestServerOff();
    TestChain();
    TestTwo();
    TestThrough();
    TestNoSelector();
    TestNamedAfterServer();
    TestProviderBalancers();
    TestUnfit();
    TestRefused();
    TestLooseChains();
    if (argc == 3 && std::string_view(argv[1]) == "--check" && CheckWithSingBox(argv[2]) != 0) {
      return 1;
    }
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
