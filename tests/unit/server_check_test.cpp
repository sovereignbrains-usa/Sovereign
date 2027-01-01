// What sing-box refuses in a server and what is put right before it sees it
// (src/tray/server_check.h). One refused server is a config refused whole, and
// one dropped by mistake is a server lost, so the table is checked both ways:
// with `--check <sing-box.exe>` every line of it is asked of the pinned
// sing-box's `check` (ctest: server-check-singbox-check). The keys are made up.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <nlohmann/json.hpp>

#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "server_check.h"

namespace {

using Json = nlohmann::ordered_json;
using sovereign::tray::ChainTroubles;
using sovereign::tray::FailedServer;
using sovereign::tray::MendServer;
using sovereign::tray::ServerTrouble;

constexpr const char* kUrlKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
constexpr const char* kKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE=";
constexpr const char* kShortKey = "AAAAAAAAAAAAAAAAAAAAAA==";  // 16 bytes
constexpr const char* kUuid = "2dd61d93-75d8-4da4-ac0e-6aece7eac365";

Json With(Json server, const Json& more) {
  server.update(more);
  return server;
}

Json Server(const char* type, const Json& more = Json::object()) {
  return With(Json{{"type", type}, {"tag", "x"}, {"server", "192.0.2.1"}, {"server_port", 443}}, more);
}

Json Tls(const Json& more = Json::object()) { return With(Json{{"enabled", true}, {"server_name", "a.example"}}, more); }

Json Vless(const Json& more) { return With(Server("vless", {{"uuid", kUuid}}), more); }

Json Fp(const char* fingerprint) {
  return Vless({{"tls", Tls({{"utls", {{"enabled", true}, {"fingerprint", fingerprint}}}})}});
}

Json Reality(const char* key, const char* id) {
  return Vless({{"tls", Tls({{"utls", {{"enabled", true}, {"fingerprint", "chrome"}}},
                             {"reality", {{"enabled", true}, {"public_key", key}, {"short_id", id}}}})}});
}

Json Transport(const Json& transport) { return Vless({{"transport", transport}}); }

Json Vmess(const char* security) { return Server("vmess", {{"uuid", kUuid}, {"security", security}}); }

Json Ss(const char* method, const std::string& password, const Json& more = Json::object()) {
  return With(Server("shadowsocks", {{"method", method}, {"password", password}}), more);
}

Json Hy2(const Json& more) { return With(Server("hysteria2", {{"password", "p"}, {"tls", Tls()}}), more); }

Json Tuic(const char* uuid, const Json& more = Json::object()) {
  return With(Server("tuic", {{"uuid", uuid}, {"password", "p"}, {"tls", Tls()}}), more);
}

Json Peer(const Json& more = Json::object()) {
  return With(Json{{"address", "192.0.2.1"},
                   {"port", 51820},
                   {"public_key", kKey},
                   {"allowed_ips", Json::array({"0.0.0.0/0"})}},
              more);
}

Json WireGuard(const Json& peer, const Json& more = Json::object()) {
  return With(Json{{"type", "wireguard"},
                   {"tag", "x"},
                   {"address", Json::array({"10.0.0.2/32"})},
                   {"private_key", kKey},
                   {"peers", Json::array({peer})}},
              more);
}

// Taken as they are: nothing is said against them and nothing is changed.
std::vector<Json> Taken() {
  std::vector<Json> taken = {
      Vless({{"uuid", "not-a-uuid"}}),
      Vless({{"flow", "xtls-rprx-vision"}, {"tls", Tls()}}),
      Vless({{"tls", {{"enabled", false}, {"utls", {{"enabled", true}, {"fingerprint", "zz"}}}}}}),
      Vless({{"tls", Tls({{"utls", {{"enabled", false}, {"fingerprint", "zz"}}}})}}),
      Reality(kUrlKey, "ABCDEF"),
      Reality(kUrlKey, ""),
      Reality(kUrlKey, "0123456789abcdef"),
      Transport({{"type", "ws"}, {"path", "/a b?x=%2F"}}),
      Transport({{"type", "ws"}, {"path", "http://a:zz/x"}}),
      Transport({{"type", "http"}, {"path", "/%41"}}),
      Transport({{"type", "httpupgrade"}, {"path", "/x"}}),
      Transport({{"type", "grpc"}, {"service_name", "/a/%zz"}}),
      Transport(Json::object()),
      Vless({{"transport", {{"type", "quic"}}}, {"tls", Tls()}}),
      Server("vmess", {{"uuid", "a"}}),
      Server("trojan", {{"password", "p"}}),
      Ss("none", ""),
      Ss("2022-blake3-aes-128-gcm", kShortKey),
      Ss("2022-blake3-aes-256-gcm", std::string(kKey) + ":" + kKey),
      Ss("2022-blake3-chacha20-poly1305", kKey),
      Ss("aes-256-gcm", "p", {{"plugin", "obfs-local"}, {"plugin_opts", "obfs=http;obfs-host=a.example"}}),
      Ss("aes-256-gcm", "p", {{"plugin", "v2ray-plugin"}, {"plugin_opts", "tls;host=a.example"}}),
      Hy2({{"obfs", {{"type", "salamander"}, {"password", "p"}}}}),
      Hy2({{"server_ports", Json::array({"1000:2000", "443:443"})}}),
      Server("hysteria", {{"up_mbps", 1}, {"down_mbps", 1}, {"tls", Tls()}}),
      Server("hysteria", {{"up", "1 Mbps"}, {"down", "1 Mbps"}, {"tls", Tls()}}),
      Tuic(kUuid, {{"congestion_control", "bbr"}, {"udp_relay_mode", "native"}}),
      Tuic("2dd61d9375d84da4ac0e6aece7eac365"),
      Tuic("{2dd61d93-75d8-4da4-ac0e-6aece7eac365}"),
      Tuic("{2dd61d9375d84da4ac0e6aece7eac365}"),
      Tuic("urn:uuid:2dd61d93-75d8-4da4-ac0e-6aece7eac365"),
      Tuic("urn:uuid:2dd61d9375d84da4ac0e6aece7eac365"),
      Server("anytls", {{"password", "p"}, {"tls", Tls()}}),
      Server("shadowtls", {{"version", 3}, {"password", "p"}, {"tls", Tls()}}),
      Server("naive", {{"username", "u"}, {"password", "p"}, {"tls", Tls()}}),
      Server("socks", {{"version", "5"}}),
      Server("http"),
      Server("ssh", {{"user", "u"}, {"password", "p"}}),
      Server("snell", {{"version", 4}, {"psk", "k"}}),
      Server("snell", {{"version", 6}, {"psk", "k"}}),
      WireGuard(Peer()),
      WireGuard(Peer({{"address", "wg.example"}, {"pre_shared_key", kKey}, {"reserved", Json::array({1, 2, 3})}})),
      WireGuard(Peer(), {{"peers", Json::array()}}),
      WireGuard(Peer(), {{"listen_port", 51821}}),
  };
  for (const char* name : {"chrome", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq",
                           "chrome_pq_psk", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random",
                           "randomized", ""}) {
    taken.push_back(Fp(name));
  }
  for (const char* method : {"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                             "xchacha20-ietf-poly1305", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb",
                             "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20"}) {
    taken.push_back(Ss(method, "p"));
  }
  for (const char* security : {"auto", "none", "zero", "aes-128-cfb", "aes-128-gcm", "chacha20-poly1305", ""}) {
    taken.push_back(Vmess(security));
  }
  return taken;
}

struct Mended {
  Json before;
  Json after;
};

// Refused by sing-box as they came, taken once put right.
std::vector<Mended> ToMend() {
  Json noUtls = Reality(kUrlKey, "ab");
  noUtls["tls"].erase("utls");
  Json noUtlsAfter = noUtls;
  noUtlsAfter["tls"]["utls"] = {{"enabled", true}, {"fingerprint", "chrome"}};
  const std::string bareKey = std::string(kKey).substr(0, 43);
  const Json bothWays = {{"udp_relay_mode", "native"}, {"udp_over_stream", true}};
  return {
      {Vless({{"flow", "xtls-rprx-vision-udp443"}, {"tls", Tls()}}), Vless({{"flow", "xtls-rprx-vision"}, {"tls", Tls()}})},
      {Vless({{"flow", "none"}}), Vless(Json::object())},
      {Fp("Chrome"), Fp("chrome")},
      {Fp("hellochrome_120"), Fp("chrome")},
      {Fp("hellofirefox_auto"), Fp("firefox")},
      {Fp("randomizednoalpn"), Fp("randomized")},
      {Fp("HelloRandom"), Fp("random")},
      {Fp("unsafe"), Fp("chrome")},
      {Reality("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE=", "ab"), Reality(kUrlKey, "ab")},
      {noUtls, noUtlsAfter},
      {Transport({{"type", "ws"}, {"path", "/a%2"}}), Transport({{"type", "ws"}, {"path", "/a%252"}})},
      {Transport({{"type", "ws"}, {"path", "/100%"}}), Transport({{"type", "ws"}, {"path", "/100%25"}})},
      {Transport({{"type", "http"}, {"path", "/%zz%41"}}), Transport({{"type", "http"}, {"path", "/%25zz%41"}})},
      {Transport({{"type", "httpupgrade"}, {"path", "/%%41"}}), Transport({{"type", "httpupgrade"}, {"path", "/%25%41"}})},
      {Transport({{"type", "WS"}}), Transport({{"type", "ws"}})},
      {Transport({{"type", "websocket"}}), Transport({{"type", "ws"}})},
      {Transport({{"type", "h2"}}), Transport({{"type", "http"}})},
      {Transport({{"type", "tcp"}}), Vless(Json::object())},
      {Transport({{"type", ""}}), Vless(Json::object())},
      {Vmess("AUTO"), Vmess("auto")},
      {Vmess("chacha20-ietf-poly1305"), Vmess("chacha20-poly1305")},
      {Vmess("aes-256-gcm"), Vmess("auto")},
      {Ss("AES-256-GCM", "p"), Ss("aes-256-gcm", "p")},
      {Ss("chacha20-poly1305", "p"), Ss("chacha20-ietf-poly1305", "p")},
      {Ss("xchacha20-poly1305", "p"), Ss("xchacha20-ietf-poly1305", "p")},
      {Ss("AEAD_AES_128_GCM", "p"), Ss("aes-128-gcm", "p")},
      {Ss("AEAD_CHACHA20_POLY1305", "p"), Ss("chacha20-ietf-poly1305", "p")},
      {Ss("plain", "p"), Ss("none", "p")},
      {Ss("2022-blake3-aes-256-gcm", kUrlKey), Ss("2022-blake3-aes-256-gcm", kKey)},
      {Ss("2022-blake3-aes-256-gcm", bareKey + ":" + bareKey), Ss("2022-blake3-aes-256-gcm", std::string(kKey) + ":" + kKey)},
      {Ss("aes-256-gcm", "p", {{"plugin", "simple-obfs"}, {"plugin_opts", "obfs=tls"}}),
       Ss("aes-256-gcm", "p", {{"plugin", "obfs-local"}, {"plugin_opts", "obfs=tls"}})},
      {Hy2({{"obfs", {{"type", "Salamander"}, {"password", "p"}}}}), Hy2({{"obfs", {{"type", "salamander"}, {"password", "p"}}}})},
      {Hy2({{"obfs", {{"type", "none"}, {"password", ""}}}}), Hy2(Json::object())},
      {Hy2({{"server_ports", Json::array({"1000-2000", "443"})}}), Hy2({{"server_ports", Json::array({"1000:2000", "443:443"})}})},
      {Server("hysteria", {{"tls", Tls()}}), Server("hysteria", {{"tls", Tls()}, {"up_mbps", 10}, {"down_mbps", 50}})},
      {Server("hysteria", {{"tls", Tls()}, {"up_mbps", 0}, {"down_mbps", 7}}),
       Server("hysteria", {{"tls", Tls()}, {"up_mbps", 10}, {"down_mbps", 7}})},
      {Tuic(kUuid, {{"congestion_control", "BBR"}}), Tuic(kUuid, {{"congestion_control", "bbr"}})},
      {Tuic(kUuid, {{"congestion_control", "reno"}}), Tuic(kUuid, {{"congestion_control", "new_reno"}})},
      {Tuic(kUuid, {{"congestion_control", "brutal"}}), Tuic(kUuid, {{"congestion_control", "cubic"}})},
      {Tuic(kUuid, bothWays), Tuic(kUuid, {{"udp_over_stream", true}})},
      {WireGuard(Peer(), {{"address", Json::array({"10.0.0.2", "fd00::2"})}}),
       WireGuard(Peer(), {{"address", Json::array({"10.0.0.2/32", "fd00::2/128"})}})},
      {WireGuard(Peer(), {{"address", "10.0.0.2"}}), WireGuard(Peer(), {{"address", "10.0.0.2/32"}})},
      {WireGuard(Peer({{"public_key", bareKey}, {"pre_shared_key", kUrlKey}}), {{"private_key", bareKey}}),
       WireGuard(Peer({{"pre_shared_key", kKey}}))},
      {WireGuard(Peer({{"allowed_ips", Json::array({"10.0.0.1"})}})),
       WireGuard(Peer({{"allowed_ips", Json::array({"10.0.0.1/32"})}}))},
      // ("other" is in the config the check is given.)
      {WireGuard(Peer(), {{"listen_port", 51821}, {"detour", "other"}}), WireGuard(Peer(), {{"detour", "other"}})},
  };
}

struct Refused {
  Json server;
  std::string_view why;       // a part of what the user is told
  bool startOnly = false;     // `check` lets it through, the start itself fails
};

std::vector<Refused> ToRefuse() {
  std::vector<Refused> refused = {
      {Vless({{"flow", "xtls-rprx-direct"}, {"tls", Tls()}}), "xtls-rprx-direct"},
      {Reality("", "ab"), "нет ключа REALITY"},
      {Reality("AAAA", "ab"), "неверный ключ REALITY"},
      {Reality("не ключ", "ab"), "неверный ключ REALITY"},
      {Reality(kUrlKey, "abc"), "short ID"},
      {Reality(kUrlKey, "zz"), "short ID"},
      {Reality(kUrlKey, "0123456789abcdef01"), "short ID"},
      {Transport({{"type", "quic"}}), "quic"},
      {Ss("", "p"), "нет метода"},
      {Ss("bf-cfb", "p"), "bf-cfb"},
      {Ss("aes-256-gcm", ""), "нет пароля"},
      {Ss("2022-blake3-aes-128-gcm", "abc"), "16 байт"},
      {Ss("2022-blake3-aes-128-gcm", kKey), "16 байт"},
      {Ss("2022-blake3-aes-256-gcm", kShortKey), "32 байт"},
      {Ss("2022-blake3-aes-256-gcm", ""), "нет пароля"},
      {Ss("2022-blake3-chacha20-poly1305", std::string(kKey) + ":" + kKey), "несколько ключей"},
      {Ss("aes-256-gcm", "p", {{"plugin", "kcptun"}}), "kcptun"},
      {Hy2({{"obfs", {{"type", "zz"}, {"password", "p"}}}}), "zz"},
      {Hy2({{"obfs", {{"type", "salamander"}}}}), "обфускации"},
      {Tuic(""), "нет UUID"},
      {Tuic("a"), "неверный UUID"},
      {Tuic("2dd61d93-75d8-4da4-ac0e-6aece7eac36z"), "неверный UUID"},
      {Server("snell", {{"psk", "k"}}), "только 4 и 6"},
      {Server("snell", {{"psk", "k"}, {"version", 5}}), "только 4 и 6"},
      {Server("snell", {{"version", 4}}), "PSK"},
      {WireGuard(Peer(), {{"private_key", "zz"}}), "приватный ключ"},
      {WireGuard(Peer(), {{"private_key", "AAAA"}}), "приватный ключ", true},
      {WireGuard(Peer({{"public_key", "AAAA"}})), "публичный ключ", true},
      {WireGuard(Peer({{"public_key", ""}})), "публичный ключ", true},
      {WireGuard(Peer({{"pre_shared_key", "AAAA"}})), "общий ключ", true},
      {WireGuard(Peer({{"allowed_ips", Json::array()}})), "AllowedIPs"},
      {WireGuard(Peer({{"reserved", Json::array({1, 2})}})), "reserved"},
      {Server("wireguard", {{"local_address", "10.0.0.2/32"}, {"private_key", kKey}, {"peer_public_key", kKey}}),
       "по-старому"},
  };
  for (const char* type : {"hysteria2", "tuic", "anytls", "shadowtls", "naive"}) {
    refused.push_back({Server(type, {{"password", "p"}}), "TLS"});
    refused.push_back({Server(type, {{"password", "p"}, {"tls", {{"enabled", false}}}}), "TLS"});
  }
  refused.push_back({Server("hysteria", {{"up_mbps", 1}, {"down_mbps", 1}}), "TLS"});
  for (const char* type : {"shadowsocksr", "ssr", "mieru", "juicity", "awg", "amneziawg", "psiphon", "warp", "masque",
                           "xray", "brook", "sudoku", "trusttunnel"}) {
    refused.push_back({Server(type), type});
  }
  for (const char* type : {"xhttp", "splithttp", "kcp", "mkcp", "domainsocket", "ds", "meek", "hysteria"}) {
    refused.push_back({Transport({{"type", type}}), type});
  }
  return refused;
}

void TestTaken() {
  for (const Json& server : Taken()) {
    Json after = server;
    const bool same = !MendServer(after) && after == server && ServerTrouble(after).empty();
    CHECK(same);
    if (!same) {
      std::cerr << "  " << server.dump() << "\n  " << after.dump() << "\n  " << ServerTrouble(after) << "\n";
    }
  }
}

void TestMended() {
  for (const auto& [before, expected] : ToMend()) {
    Json after = before;
    const bool mended = MendServer(after) && nlohmann::json(after) == nlohmann::json(expected);
    CHECK(mended);
    CHECK(ServerTrouble(after).empty());
    CHECK(!MendServer(after));  // once is enough
    if (!mended) {
      std::cerr << "  " << before.dump() << "\n  " << after.dump() << "\n";
    }
  }
}

void TestRefused() {
  for (const Refused& refused : ToRefuse()) {
    Json server = refused.server;
    MendServer(server);
    const std::string trouble = ServerTrouble(server);
    const bool said = !trouble.empty() && trouble.find(refused.why) != std::string::npos;
    CHECK(said);
    if (!said) {
      std::cerr << "  " << server.dump() << ": \"" << trouble << "\"\n";
    }
  }
}

// Values of the wrong kind are the core's to refuse; here they only mustn't throw.
void TestOddShapes() {
  for (const char* text : {"null", "[]", "5", "{}", R"({"type":5})", R"({"type":"vless","tls":5,"transport":[],"flow":{}})",
                           R"({"type":"vless","tls":{"enabled":"yes"}})",
                           R"({"type":"vless","tls":{"enabled":true,"reality":[],"utls":5}})",
                           R"({"type":"vless","transport":{"type":5}})",
                           R"({"type":"vless","transport":{"type":"ws","path":[1,"/%"]}})",
                           R"({"type":"shadowsocks","method":["a"],"password":5,"plugin":{}})",
                           R"({"type":"hysteria2","server_ports":[1,null],"obfs":"salamander"})",
                           R"({"type":"hysteria2","server_ports":"","obfs":{}})",
                           R"({"type":"hysteria","up_mbps":"fast","down_mbps":-1})",
                           R"({"type":"tuic","uuid":[],"udp_over_stream":"true","udp_relay_mode":"native"})",
                           R"({"type":"snell","version":"4"})", R"({"type":"wireguard"})",
                           R"({"type":"wireguard","address":{},"private_key":1,"peers":[1,{},{"allowed_ips":5}]})",
                           R"({"type":"wireguard","peers":{}})"}) {
    Json server = Json::parse(text);
    MendServer(server);
    ServerTrouble(server);
    CHECK(!MendServer(server));
  }
  Json hysteria = Json::parse(R"({"type":"hysteria2","server_ports":[443,"zz","1-x",""]})");
  CHECK(!MendServer(hysteria));
}

// Chains: what leads out connects however long, what leads nowhere or in a
// circle doesn't - and neither does what goes through it.
void TestChains() {
  const std::vector<std::string> fine = ChainTroubles({{"c", "b"}, {"b", "a"}, {"a", ""}, {"alone", ""}});
  CHECK(fine == std::vector<std::string>(4));

  const std::vector<std::string> gone = ChainTroubles({{"a", "b"}, {"b", "group"}, {"c", ""}});
  CHECK(gone.size() == 3);
  CHECK(gone[0] == "подключается через «b», а тот не подключается");
  CHECK(gone[1] == "подключается через «group», а такого сервера в конфигурации нет");
  CHECK(gone[2].empty());

  // A circle, one that goes into it and one through itself.
  const std::vector<std::string> round = ChainTroubles({{"a", "b"}, {"b", "a"}, {"in", "a"}, {"self", "self"}, {"c", ""}});
  CHECK(round.size() == 5);
  for (std::size_t i = 0; i < 4; ++i) {
    CHECK(!round[i].empty());
  }
  CHECK(round[4].empty());

  // A tag twice: the first is the one gone through.
  const std::vector<std::string> twice = ChainTroubles({{"a", ""}, {"a", "nobody"}, {"b", "a"}});
  CHECK(twice[0].empty() && !twice[1].empty() && twice[2].empty());

  CHECK(ChainTroubles({}).empty());
}

void TestFailedServer() {
  const std::string config = R"({"outbounds":[{"type":"selector","tag":"proxy"},{"type":"vless","tag":"NL"},)"
                             R"({"type":"vless","tag":"NL [2]: x"},{"type":"direct"}],)"
                             R"("endpoints":[{"type":"wireguard","tag":"WG"}]})";
  const auto tag = [&config](std::string_view error) {
    const auto failed = FailedServer(error, config);
    return failed ? failed->tag : std::string();
  };
  const auto why = [&config](std::string_view error) {
    const auto failed = FailedServer(error, config);
    return failed ? failed->why : std::string();
  };
  CHECK(tag("create box: initialize outbound[1]: unknown protocol: zz") == "NL");
  CHECK(why("create box: initialize outbound[1]: unknown protocol: zz") == "unknown protocol: zz");
  CHECK(tag("create box: initialize endpoint[0]: missing allowed ips for peer 0") == "WG");
  CHECK(tag(R"(parse config: outbounds[2].foo: json: unknown field "foo")") == "NL [2]: x");
  CHECK(why(R"(parse config: outbounds[2].foo: json: unknown field "foo")") == R"(foo: json: unknown field "foo")");
  CHECK(tag("parse config: endpoints[0].address: no '/'") == "WG");
  CHECK(tag("start box: start service: start outbound/vless[NL [2]: x]: boom") == "NL [2]: x");
  // WireGuard's error carries the keys on the lines after.
  const std::string keys = "start box: post-start endpoint/wireguard[WG]: setup wireguard: \nprivate_key=0123\npeer";
  CHECK(tag(keys) == "WG");
  CHECK(why(keys) == "setup wireguard");
  // sing-box 1.14.13 starts endpoints along with outbounds: one more layer before the name.
  const std::string layered =
      "start box: start service: post-start outbound: post-start endpoint/wireguard[WG]: listen udp4 :51820: in use";
  CHECK(tag(layered) == "WG");
  CHECK(why(layered) == "listen udp4 :51820: in use");
  // Nobody's fault among the servers.
  for (const char* error : {"", "core didn't start", "create box: initialize inbound[0]: listen tcp: in use",
                            "create box: initialize outbound[9]: x", "create box: initialize outbound[3]: no tag",
                            "create box: initialize outbound[1: x", "create box: initialize outbound[]: x",
                            "create box: initialize outbound[99999999999999999999]: x",
                            "start box: outbound/vless[other]: x", "create box: initialize outbound["}) {
    CHECK(!FailedServer(error, config));
  }
  CHECK(!FailedServer("create box: initialize outbound[0]: x", ""));
  CHECK(!FailedServer("create box: initialize outbound[0]: x", "[1]"));
  CHECK(!FailedServer("create box: initialize outbound[0]: x", R"({"outbounds":5})"));
  CHECK(!FailedServer("create box: initialize outbound[0]: x", std::string(100'000, '[')));
  // Long, and cut between letters.
  std::string longer;
  for (int i = 0; i < 300; ++i) {
    longer += "ж";
  }
  for (const std::string& lead : {std::string(), std::string("a")}) {
    const std::string cut = why(std::format("create box: initialize outbound[1]: {}{}", lead, longer));
    CHECK(cut.size() < 180 && cut.ends_with("ж…"));
  }
}

int RunSingBox(const std::string& singBox, const std::wstring& arguments) {
  std::wstring command = L"\"" + std::filesystem::path(singBox).wstring() + L"\" " + arguments;
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  DWORD code = 1000;
  if (CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                     &process)) {
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
  }
  return static_cast<int>(code);
}

// What sing-box itself says of the table: 0 is "taken", 1 "refused", 2 a panic.
int AskSingBox(const std::string& singBox, const std::vector<Json>& servers) {
  Json outbounds = Json::array({{{"type", "direct"}, {"tag", "other"}, {"tcp_fast_open", true}}});
  Json endpoints = Json::array();
  for (std::size_t i = 0; i < servers.size(); ++i) {
    Json server = servers[i];
    server["tag"] = "x" + std::to_string(i);
    (server["type"] == "wireguard" && server.contains("peers") ? endpoints : outbounds).push_back(server);
  }
  const auto path = std::filesystem::temp_directory_path() / "sovereign-server-check.json";
  std::ofstream(path, std::ios::binary) << Json{{"outbounds", outbounds}, {"endpoints", endpoints}}.dump();
  return RunSingBox(singBox, L"check -c \"" + path.wstring() + L"\"");
}

void CheckWithSingBox(const std::string& singBox) {
  std::vector<Json> good = Taken();
  for (const auto& [before, after] : ToMend()) {
    good.push_back(after);
    // As it came it's refused: else there's nothing to put right.
    const bool needed = AskSingBox(singBox, {before}) == 1;
    CHECK(needed);
    if (!needed) {
      std::cerr << "  sing-box takes it as it is: " << before.dump() << "\n";
    }
  }
  if (AskSingBox(singBox, good) != 0) {
    for (const Json& server : good) {
      const bool taken = AskSingBox(singBox, {server}) == 0;
      CHECK(taken);
      if (!taken) {
        std::cerr << "  sing-box refuses " << server.dump() << "\n";
      }
    }
    CHECK(false);
  }
  for (const Refused& refused : ToRefuse()) {
    const int code = AskSingBox(singBox, {refused.server});
    const bool same = (code == 0) == refused.startOnly && code != 1000;
    CHECK(same);
    if (!same) {
      std::cerr << "  sing-box " << (code == 0 ? "takes " : "refuses ") << refused.server.dump() << "\n";
    }
  }
}

}  // namespace

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestTaken();
    TestMended();
    TestRefused();
    TestOddShapes();
    TestChains();
    TestFailedServer();
    if (argc == 3 && std::string_view(argv[1]) == "--check") {
      CheckWithSingBox(argv[2]);
    }
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
