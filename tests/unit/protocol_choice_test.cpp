// Picking the proxy protocol (src/tray/protocol_choice.h).

#include <nlohmann/json.hpp>

#include <exception>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "protocol_choice.h"

namespace {

using nlohmann::json;
using namespace sovereign::tray;

// packetlab's shape: a selector "proxy" in front of a urltest "auto".
constexpr std::string_view kSubscription = R"({
  "outbounds": [
    {"type":"selector","tag":"proxy","outbounds":["auto","AnyTLS-REALITY","TUIC"],"default":"auto"},
    {"type":"urltest","tag":"auto","outbounds":["AnyTLS-REALITY","TUIC"]},
    {"type":"anytls","tag":"AnyTLS-REALITY"},{"type":"tuic","tag":"TUIC"},{"type":"direct","tag":"direct"}],
  "route": {"final":"proxy"}
})";

void TestFindsTheSelector() {
  const ProtocolChoices c = FindProtocolChoices(kSubscription);
  CHECK(c.selector == "proxy");
  CHECK(c.options == std::vector<std::string>({"auto", "AnyTLS-REALITY", "TUIC"}));
  CHECK(c.configDefault == "auto");
  CHECK(c.groups.size() == 1 && c.groups.contains("auto") &&
        c.groups.at("auto") == std::vector<std::string>({"AnyTLS-REALITY", "TUIC"}));
}

// A URL test only counts as one of the selector's options, and only with the
// servers the selector offers as well.
void TestGroups() {
  constexpr std::string_view config = R"({"outbounds":[
    {"type":"selector","tag":"proxy","outbounds":["auto","a"]},
    {"type":"urltest","tag":"auto","outbounds":["a","hidden",5]},
    {"type":"urltest","tag":"other","outbounds":["a"]},
    {"type":"urltest","tag":7}]})";
  const ProtocolChoices c = FindProtocolChoices(config);
  CHECK(c.groups.size() == 1 && c.groups.contains("auto") && c.groups.at("auto") == std::vector<std::string>({"a"}));
}

void TestPickSetsDefault() {
  const json c = json::parse(ApplyProtocolChoice(kSubscription, "TUIC"));
  CHECK(c["outbounds"][0]["default"] == "TUIC");
  CHECK(c["outbounds"][1]["type"] == "urltest");  // nothing else touched
}

void TestUnknownOrEmptyPickChangesNothing() {
  CHECK(json::parse(ApplyProtocolChoice(kSubscription, "")) == json::parse(kSubscription));
  // The subscription dropped the protocol the user had picked.
  CHECK(json::parse(ApplyProtocolChoice(kSubscription, "Hysteria2")) == json::parse(kSubscription));
}

void TestSelectorByFinalAndFallbacks() {
  // route.final names the second selector; without final the first one counts.
  constexpr std::string_view two =
      R"({"outbounds":[{"type":"selector","tag":"a","outbounds":["x"]},{"type":"selector","tag":"b","outbounds":["y","z"]}],"route":{"final":"b"}})";
  CHECK(FindProtocolChoices(two).selector == "b");
  CHECK(FindProtocolChoices(two).configDefault == "y");  // no default: the first option
  CHECK(FindProtocolChoices(R"({"outbounds":[{"type":"selector","tag":"a","outbounds":["x"]}]})").selector == "a");
  CHECK(FindProtocolChoices(R"({"outbounds":[{"type":"direct","tag":"d"}]})").selector.empty());
  CHECK(FindProtocolChoices("not json").options.empty());
  CHECK(ApplyProtocolChoice("not json", "x") == "not json");
}

// Fields of the wrong type (found by tests/fuzz) are as good as absent - never an exception.
void TestHostileTypes() {
  CHECK(FindProtocolChoices(R"({"outbounds":[{"type":"selector","tag":5,"outbounds":[1,"a"]}],"route":{"final":7}})").options ==
        std::vector<std::string>({"a"}));
  CHECK(FindProtocolChoices(R"({"outbounds":[{"type":"selector","tag":"p","outbounds":["a"],"default":3}]})").configDefault == "a");
  CHECK(FindProtocolChoices(R"({"outbounds":[{"type":5}]})").selector.empty());
  (void)ApplyProtocolChoice(R"({"outbounds":[{"type":"selector","tag":5,"outbounds":["a"]}]})", "a");
}

}  // namespace

// A server's title from what it is, whatever it's named.
void TestServerTitles() {
  const auto titles = ServerTitles(R"({"outbounds":[
    {"type":"urltest","tag":"auto","outbounds":["a"]},
    {"type":"anytls","tag":"🇩🇪 Germany","server":"de.example.com","server_port":443,
     "tls":{"enabled":true,"reality":{"enabled":true}}},
    {"type":"anytls","tag":"x","server":"de.example.com","tls":{"enabled":true,"ech":{"enabled":true}}},
    {"type":"hysteria2","tag":"Hy2","server":"1.2.3.4","tls":{"enabled":true}},
    {"type":"tuic","tag":"tuic-5"},
    {"type":"vless","tag":"v1","flow":"xtls-rprx-vision","tls":{"enabled":true,"reality":{"enabled":true}}},
    {"type":"vless","tag":"v2","transport":{"type":"ws"},"tls":{"enabled":true}},
    {"type":"vmess","tag":"v3","transport":{"type":"grpc"}},
    {"type":"shadowsocks","tag":"s1","method":"2022-blake3-aes-128-gcm"},
    {"type":"shadowsocks","tag":"s2","method":"chacha20-ietf-poly1305"},
    {"type":"shadowtls","tag":"hop","server":"nl.example.com","server_port":443,"version":3},
    {"type":"shadowsocks","tag":"stls","server":"nl.example.com","server_port":443,
     "method":"2022-blake3-aes-128-gcm","detour":"hop"},
    {"type":"trojan","tag":"t","tls":{"enabled":true}},
    {"type":"http","tag":"h","tls":{"enabled":true}},
    {"type":"selector","tag":"proxy","outbounds":["auto"]},{"type":"direct","tag":"direct"},
    {"type":"somethingnew","tag":"n"}],
   "endpoints":[{"type":"wireguard","tag":"wg","peers":[{"address":"wg.example.com","port":51820}]}]})");
  const auto title = [&](const std::string& tag) { return titles.contains(tag) ? titles.at(tag).title : "-"; };
  CHECK(title("auto") == "Авто");
  CHECK(title("🇩🇪 Germany") == "AnyTLS + REALITY" && titles.at("🇩🇪 Germany").host == "de.example.com" &&
        titles.at("🇩🇪 Germany").port == 443);
  CHECK(title("x") == "AnyTLS + ECH");
  CHECK(title("Hy2") == "Hysteria 2" && title("tuic-5") == "TUIC" && title("t") == "Trojan");
  CHECK(title("v1") == "VLESS + Vision + REALITY" && title("v2") == "VLESS + WebSocket + TLS");
  CHECK(title("v3") == "VMess + gRPC");
  CHECK(title("s1") == "Shadowsocks 2022" && title("s2") == "Shadowsocks" && title("h") == "HTTPS");
  // Shadowsocks inside a ShadowTLS: named for both, as it's one server (04.11.2026).
  CHECK(title("stls") == "Shadowsocks 2022 + ShadowTLS" && titles.at("stls").host == "nl.example.com");
  CHECK(title("wg") == "WireGuard" && titles.at("wg").host == "wg.example.com");
  CHECK(title("proxy") == "-" && title("direct") == "-" && title("n") == "-");
  // What carries each and on which port (the servers page's "UDP 443", "TCP 2053").
  CHECK(titles.at("Hy2").udp && titles.at("tuic-5").udp && titles.at("wg").udp && titles.at("wg").port == 51820);
  CHECK(!titles.at("🇩🇪 Germany").udp && !titles.at("v2").udp && !titles.at("stls").udp && !titles.at("t").udp);
  CHECK(titles.at("🇩🇪 Germany").ports.empty() && titles.at("Hy2").ports.empty());
  CHECK(ServerTitles("not json").empty());
  const auto hops = ServerTitles(R"({"outbounds":[
    {"type":"hysteria2","tag":"range","server":"1.2.3.4","server_ports":["20000:20100","443"]},
    {"type":"hysteria2","tag":"one","server":"1.2.3.4","server_port":443,"server_ports":"8443"},
    {"type":"hysteria2","tag":"bad","server":"1.2.3.4","server_port":443,"server_ports":["20000-x"]},
    {"type":"vless","tag":"q","server":"1.2.3.4","transport":{"type":"quic"}},
    {"type":"naive","tag":"nq","server":"1.2.3.4","quic":true},
    {"type":"naive","tag":"nh","server":"1.2.3.4"}]})");
  CHECK(hops.at("range").ports == "20000\xE2\x80\x93" "20100, 443" && hops.at("range").port == 0);
  CHECK(hops.at("one").ports == "8443" && hops.at("one").port == 443);
  CHECK(hops.at("bad").ports.empty() && hops.at("bad").port == 443);  // the core would refuse it: the one port
  CHECK(hops.at("q").udp && hops.at("nq").udp && !hops.at("nh").udp);
  CHECK(NameIsTitle("AnyTLS-REALITY", "AnyTLS + REALITY") && NameIsTitle("hysteria2", "Hysteria 2"));
  CHECK(!NameIsTitle("🇪🇺 4G | Whitelist №2", "VLESS + Vision + REALITY") && !NameIsTitle("", ""));
  // Protocol words, a country code and numbers only: nothing the title doesn't say (29.10.2026, the servers page).
  CHECK(NameIsTitle("REALITY", "VLESS + Vision + REALITY") && NameIsTitle("NL-Naive", "NaïveProxy") &&
        NameIsTitle("AnyTLS-REALITY 2", "AnyTLS + REALITY") && NameIsTitle("🇳🇱 NL-TUIC", "TUIC"));
  CHECK(NameIsTitle("ShadowTLS-hop", "ShadowTLS") && NameIsTitle("hy2-hop", "Hysteria 2"));
  CHECK(!NameIsTitle("Германия", "Hysteria 2") && !NameIsTitle("DE Frankfurt Hysteria2", "Hysteria 2"));
  // The note beside the title: what the name says that the title doesn't (20.11.2026).
  CHECK(NoteWithoutTitle("Hysteria2 · порты 20000-20100", "Hysteria 2") == "порты 20000-20100");
  CHECK(NoteWithoutTitle("hy2-hop · порты 20000-20100", "Hysteria 2") == "порты 20000-20100");
  CHECK(NoteWithoutTitle("Hysteria 2 — резерв", "Hysteria 2") == "резерв");
  CHECK(NoteWithoutTitle("🇩🇪 DE-Hysteria2 | Frankfurt", "Hysteria 2") == "Frankfurt");
  CHECK(NoteWithoutTitle("WG-Germany", "WireGuard") == "Germany");
  CHECK(NoteWithoutTitle("REALITY 2 (резерв)", "VLESS + Vision + REALITY") == "2 (резерв)");
  CHECK(NoteWithoutTitle("VLESS (резерв)", "VLESS + Vision + REALITY") == "(резерв)");
  CHECK(NoteWithoutTitle("DE Frankfurt Hysteria2", "Hysteria 2") == "DE Frankfurt Hysteria2");
  CHECK(NoteWithoutTitle("🇪🇺 4G | Whitelist №2", "VLESS + Vision + REALITY") == "🇪🇺 4G | Whitelist №2");
  CHECK(NoteWithoutTitle("Германия", "Hysteria 2") == "Германия" && NoteWithoutTitle("hy2", "Hysteria 2").empty());
}

// A server's row on its configuration's page: the protocol once, the port on every one (22.12.2026).
void TestServerLines() {
  using sovereign::tray::NamedServer;
  using sovereign::tray::ServerLines;
  const auto titles = ServerTitles(R"({"outbounds":[
    {"type":"anytls","tag":"AnyTLS-REALITY","server_port":443,"tls":{"enabled":true,"reality":{"enabled":true}}},
    {"type":"anytls","tag":"AnyTLS-REALITY · порт 2053","server_port":2053,
     "tls":{"enabled":true,"reality":{"enabled":true}}},
    {"type":"hysteria2","tag":"Hysteria2","server_port":443},
    {"type":"hysteria2","tag":"Hysteria2 · порты 20000-20100","server_ports":["20000:20100"]},
    {"type":"vless","tag":"REALITY","server_port":443,"flow":"xtls-rprx-vision",
     "tls":{"enabled":true,"reality":{"enabled":true}}},
    {"type":"vless","tag":"REALITY 2","server_port":2053,"tls":{"enabled":true,"reality":{"enabled":true}}},
    {"type":"vless","tag":"REALITY · порт 8443","server_port":2053,"tls":{"enabled":true,"reality":{"enabled":true}}},
    {"type":"naive","tag":"NL-Naive","server_port":443},
    {"type":"tuic","tag":"🇳🇱 TUIC","server_port":443},
    {"type":"vless","tag":"Германия TCP","server_port":443},
    {"type":"trojan","tag":"trojan","server":"a.example.com","server_port":443},
    {"type":"trojan","tag":"Trojan","server":"b.example.com","server_port":443},
    {"type":"shadowtls","tag":"hop","server_port":8443,"version":3},
    {"type":"shadowsocks","tag":"ShadowTLS","method":"2022-blake3-aes-128-gcm","detour":"hop"},
    {"type":"tor","tag":"Tor"}]})");
  const auto line = [&](const std::string& tag) {
    const auto made = ServerLines({NamedServer{.tag = tag, .label = "label"}}, titles).front();
    return made.name + " | " + made.detail;
  };
  CHECK(line("AnyTLS-REALITY") == "AnyTLS + REALITY | TCP\xC2\xA0" "443");
  CHECK(line("AnyTLS-REALITY · порт 2053") == "AnyTLS + REALITY | TCP\xC2\xA0" "2053");
  CHECK(line("Hysteria2") == "Hysteria 2 | UDP\xC2\xA0" "443");
  CHECK(line("Hysteria2 · порты 20000-20100") == "Hysteria 2 | UDP\xC2\xA0" "20000\xE2\x80\x93" "20100");
  CHECK(line("REALITY") == "VLESS + Vision + REALITY | TCP\xC2\xA0" "443");
  CHECK(line("ShadowTLS") == "Shadowsocks 2022 + ShadowTLS | TCP\xC2\xA0" "8443");
  const auto behind = ServerLines({{.tag = "REALITY", .label = "VLESS · REALITY · через WARP"}}, titles);
  CHECK(behind.front().detail == "TCP\xC2\xA0" "443 · через WARP");
  // More than the protocol and the port it really has: its name stays.
  CHECK(line("REALITY 2") == "REALITY 2 | TCP\xC2\xA0" "2053");
  CHECK(line("REALITY · порт 8443") == "REALITY · порт 8443 | TCP\xC2\xA0" "2053");
  CHECK(line("NL-Naive") == "NL-Naive | TCP\xC2\xA0" "443" && line("🇳🇱 TUIC") == "🇳🇱 TUIC | UDP\xC2\xA0" "443");
  // No protocol in the name, no port, no title: the label beside it.
  CHECK(line("Германия TCP") == "Германия TCP | label" && line("Tor") == "Tor | label" && line("n") == "n | label");
  const auto twins = ServerLines({{.tag = "trojan", .label = "x"}, {.tag = "Trojan", .label = "x"}}, titles);
  CHECK(twins.size() == 2 && twins[0].name == "trojan" && twins[1].name == "Trojan");
}

// The core runs "auto" itself: the URL test becomes sov-auto over the same
// servers, with the host of each for "the same host first".
void TestCoreAuto() {
  constexpr std::string_view config = R"({"outbounds":[
    {"type":"selector","tag":"proxy","outbounds":["auto","a","b"],"default":"auto"},
    {"type":"urltest","tag":"auto","outbounds":["a","b"],"url":"http://x","interval":"3m","tolerance":50},
    {"type":"urltest","tag":"other","outbounds":["a"]},
    {"type":"anytls","tag":"a","server":"de1.example.com","server_port":443},
    {"type":"tuic","tag":"b","server":"de1.example.com","server_port":8443},{"type":"direct","tag":"direct"}],
    "route":{"final":"proxy"}})";
  const json c = json::parse(ApplyCoreAuto(config));
  CHECK(c["outbounds"][1]["type"] == "sov-auto" && c["outbounds"][1]["tag"] == "auto");
  CHECK(c["outbounds"][1]["outbounds"] == json::array({"a", "b"}));
  CHECK(c["outbounds"][1]["hosts"]["a"] == "de1.example.com" && c["outbounds"][1]["hosts"]["b"] == "de1.example.com");
  CHECK(!c["outbounds"][1].contains("url") && !c["outbounds"][1].contains("interval"));
  CHECK(c["outbounds"][2]["type"] == "urltest");  // not an option of the selector: left alone
  CHECK(c["outbounds"][0] == json::parse(config)["outbounds"][0]);
  // Nothing to do: handed back as it came.
  CHECK(ApplyCoreAuto("not json") == "not json");
  constexpr std::string_view plain = R"({"outbounds":[{"type":"selector","tag":"p","outbounds":["a"]},{"type":"direct","tag":"a"}]})";
  CHECK(ApplyCoreAuto(plain) == plain);
}

// Auto on one server: each host with two ways or more among auto's servers
// gets a URL test over them, an option of the selector as auto is, which the
// core runs as sov-auto too.
void TestHostAuto() {
  constexpr std::string_view config = R"({"outbounds":[
    {"type":"selector","tag":"proxy","outbounds":["auto","a","b","c","d","e"],"default":"auto"},
    {"type":"urltest","tag":"auto","outbounds":["a","b","c","d"]},
    {"type":"anytls","tag":"a","server":"us.example.com","server_port":443},
    {"type":"hysteria2","tag":"b","server":"nl.example.com","server_port":443},
    {"type":"vless","tag":"c","server":"us.example.com","server_port":2053},
    {"type":"tuic","tag":"d","server":"de.example.com","server_port":443},
    {"type":"tuic","tag":"e","server":"de.example.com","server_port":8443},{"type":"direct","tag":"direct"}],
    "route":{"final":"proxy"}})";
  const std::string added = AddHostAuto(config);
  const ProtocolChoices c = FindProtocolChoices(added);
  CHECK(c.options == std::vector<std::string>({"auto", "a", "b", "c", "d", "e", "sov-host:us.example.com"}));
  // "nl" has one way; of "de"'s two only one is auto's.
  CHECK(c.groups.size() == 2 && c.groups.at("sov-host:us.example.com") == std::vector<std::string>({"a", "c"}));
  CHECK(c.configDefault == "auto");
  CHECK(IsHostAuto("sov-host:us.example.com") && !IsHostAuto("auto") && !IsHostAuto("a"));
  CHECK(AddHostAuto(added) == added);  // made once: a refresh finds it there
  const json core = json::parse(ApplyCoreAuto(added));
  const json& host = core["outbounds"].back();
  CHECK(host["type"] == "sov-auto" && host["tag"] == "sov-host:us.example.com");
  CHECK(host["outbounds"] == json::array({"a", "c"}) && host["hosts"]["c"] == "us.example.com");
  // No auto of the config's own: none of these either, two servers of two ways though.
  constexpr std::string_view plain = R"({"outbounds":[{"type":"selector","tag":"p","outbounds":["a","c","b","d"]},)"
                                     R"({"type":"anytls","tag":"a","server":"h"},{"type":"vless","tag":"c","server":"h"},)"
                                     R"({"type":"anytls","tag":"b","server":"g"},{"type":"vless","tag":"d","server":"g"}]})";
  CHECK(AddHostAuto(plain) == plain);
  CHECK(AddHostAuto("not json") == "not json");
  // One server of many ways (his own box): auto is over its ways already - no copy of it.
  constexpr std::string_view one = R"({"outbounds":[
    {"type":"selector","tag":"proxy","outbounds":["auto","a","c"]},
    {"type":"urltest","tag":"auto","outbounds":["a","c"]},
    {"type":"anytls","tag":"a","server":"us.example.com"},{"type":"vless","tag":"c","server":"us.example.com"}]})";
  CHECK(AddHostAuto(one) == one);
  // The servers ⚡ counts are the ones the autos are made of: a host's ways out of auto aren't.
  CHECK(AutoHosts(c, ServerTitles(added)).size() == 3);
  CHECK(AutoHosts(FindProtocolChoices(one), ServerTitles(one)).size() == 1);
  // What's left of a server: its ways, not its group, not another host's, not a way out of auto.
  CHECK(HostWays(added, "us.example.com") == std::vector<std::string>({"a", "c"}));
  CHECK(HostWays(added, "nl.example.com") == std::vector<std::string>({"b"}));
  CHECK(HostWays(added, "de.example.com") == std::vector<std::string>({"d"}));
  CHECK(HostWays(added, "gone.example.com").empty() && HostWays(added, "").empty());
  CHECK(HostWays("not json", "us.example.com").empty());
  // Ways of no address (no server of their own) are no server: none made for them, none counted; an
  // IPv6 address is a host as any.
  constexpr std::string_view mixed = R"({"outbounds":[
    {"type":"selector","tag":"proxy","outbounds":["auto","a","c","b","d","x","y"]},
    {"type":"urltest","tag":"auto","outbounds":["a","c","b","d","x","y"]},
    {"type":"anytls","tag":"a","server":"2001:db8::1"},{"type":"vless","tag":"c","server":"2001:db8::1"},
    {"type":"anytls","tag":"b","server":"198.51.100.4"},{"type":"vless","tag":"d","server":"198.51.100.4"},
    {"type":"shadowsocks","tag":"x"},{"type":"shadowsocks","tag":"y"}]})";
  CHECK(AutoHosts(FindProtocolChoices(mixed), ServerTitles(mixed)).size() == 2);
  const std::string mixedAdded = AddHostAuto(mixed);
  const ProtocolChoices m = FindProtocolChoices(mixedAdded);
  CHECK(m.groups.size() == 3 && m.groups.at("sov-host:2001:db8::1") == std::vector<std::string>({"a", "c"}) &&
        m.groups.at("sov-host:198.51.100.4") == std::vector<std::string>({"b", "d"}));
  CHECK(HostWays(mixedAdded, "2001:db8::1") == std::vector<std::string>({"a", "c"}));
  // Without them, one server: Auto over all is its own already.
  constexpr std::string_view lone = R"({"outbounds":[
    {"type":"selector","tag":"proxy","outbounds":["auto","a","c","x","y"]},
    {"type":"urltest","tag":"auto","outbounds":["a","c","x","y"]},
    {"type":"anytls","tag":"a","server":"2001:db8::1"},{"type":"vless","tag":"c","server":"2001:db8::1"},
    {"type":"shadowsocks","tag":"x"},{"type":"shadowsocks","tag":"y"}]})";
  CHECK(AddHostAuto(lone) == lone);
}

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestFindsTheSelector();
    TestPickSetsDefault();
    TestGroups();
    TestUnknownOrEmptyPickChangesNothing();
    TestSelectorByFinalAndFallbacks();
    TestHostileTypes();
    TestServerTitles();
  TestServerLines();
    TestCoreAuto();
    TestHostAuto();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
