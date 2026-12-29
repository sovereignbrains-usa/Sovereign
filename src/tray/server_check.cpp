#include "server_check.h"

#include "config_sync.h"
#include "share_links.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <initializer_list>
#include <map>
#include <utility>
#include <vector>

namespace sovereign::tray {

namespace {

using Json = nlohmann::ordered_json;

std::string Str(const Json& object, const char* key) {
  if (!object.is_object()) {
    return {};
  }
  const auto it = object.find(key);
  return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

// A block of `object` that's switched on ("tls", "reality", "utls").
template <typename J>
J* Enabled(J& object, const char* key) {
  if (!object.is_object()) {
    return nullptr;
  }
  const auto it = object.find(key);
  if (it == object.end() || !it->is_object()) {
    return nullptr;
  }
  const auto on = it->find("enabled");
  return on != it->end() && on->is_boolean() && on->template get<bool>() ? &*it : nullptr;
}

// The one or the several a field holds (sing-box's lists take a lone item bare).
std::vector<std::string> Listed(const Json& object, const char* key) {
  std::vector<std::string> out;
  if (!object.is_object()) {
    return out;
  }
  const auto it = object.find(key);
  if (it == object.end()) {
    return out;
  }
  if (it->is_string()) {
    out.push_back(it->get<std::string>());
  } else if (it->is_array()) {
    for (const Json& item : *it) {
      if (item.is_string()) {
        out.push_back(item.get<std::string>());
      }
    }
  }
  return out;
}

bool OneOf(std::string_view text, std::initializer_list<std::string_view> names) {
  return std::find(names.begin(), names.end(), text) != names.end();
}

std::string LowerCopy(std::string_view text) {
  std::string out(text);
  std::ranges::transform(out, out.begin(),
                         [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; });
  return out;
}

bool IsDigit(char c) { return c >= '0' && c <= '9'; }

bool IsHex(char c) { return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

// `text` in place of a field that's there and says something else.
bool Put(Json& object, const char* key, const std::string& text) {
  if (Str(object, key) == text) {
    return false;
  }
  object[key] = text;
  return true;
}

// Every string of a field (one, or a list) through `mend`.
template <typename Mend>
bool PutEach(Json& object, const char* key, const Mend& mend) {
  if (!object.is_object()) {
    return false;
  }
  const auto it = object.find(key);
  if (it == object.end()) {
    return false;
  }
  bool mended = false;
  const auto one = [&](Json& item) {
    if (!item.is_string()) {
      return;
    }
    const std::string was = item.get<std::string>();
    if (std::string now = mend(was); now != was) {
      item = std::move(now);
      mended = true;
    }
  };
  if (it->is_array()) {
    std::ranges::for_each(*it, one);
  } else {
    one(*it);
  }
  return mended;
}

bool IsBase64Space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

// Base64 without its padding and spaces, in the URL alphabet: REALITY's key.
std::string UrlBase64(std::string text) {
  std::erase_if(text, [](char c) { return c == '=' || IsBase64Space(c); });
  std::ranges::replace(text, '+', '-');
  std::ranges::replace(text, '/', '_');
  return text;
}

// Base64 the usual way, padded: WireGuard's keys, Shadowsocks 2022's.
std::string PlainBase64(std::string text) {
  std::erase_if(text, [](char c) { return c == '=' || IsBase64Space(c); });
  std::ranges::replace(text, '-', '+');
  std::ranges::replace(text, '_', '/');
  text.append((4 - text.size() % 4) % 4, '=');
  return text;
}

// Whether `text` is a key of so many bytes, as sing-box reads it.
bool IsPlainKey(const std::string& text, std::size_t bytes) {
  const auto decoded = DecodeBase64(text);
  return decoded && decoded->size() == bytes && PlainBase64(text) == text;
}

bool IsUrlKey(const std::string& text, std::size_t bytes) {
  const auto decoded = DecodeBase64(text);
  return decoded && decoded->size() == bytes && UrlBase64(text) == text;
}

// uTLS's names as sing-box has them (common/tls/utls_client.go).
bool KnownFingerprint(std::string_view name) {
  return OneOf(name, {"", "chrome", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq",
                      "chrome_pq_psk", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random",
                      "randomized"});
}

// Xray's longer list ("hellofirefox_120", "randomizednoalpn") by the browser it
// names; any other is Chrome: what the server gets is a ClientHello either way.
std::string Fingerprint(const std::string& name) {
  std::string lower = LowerCopy(name);
  if (KnownFingerprint(lower)) {
    return lower;
  }
  if (lower.starts_with("hello")) {
    lower.erase(0, 5);
  }
  for (const std::string_view known : {"firefox", "edge", "safari", "360", "qq", "ios", "android", "randomized", "random"}) {
    if (lower.starts_with(known)) {
      return std::string(known);
    }
  }
  return "chrome";
}

bool MendTls(Json& server) {
  Json* tls = Enabled(server, "tls");
  if (tls == nullptr) {
    return false;
  }
  bool mended = false;
  if (Json* reality = Enabled(*tls, "reality")) {
    if (const std::string key = Str(*reality, "public_key"); !key.empty()) {
      mended |= Put(*reality, "public_key", UrlBase64(key));
    }
    if (Enabled(*tls, "utls") == nullptr) {  // REALITY runs over uTLS in sing-box
      (*tls)["utls"] = Json{{"enabled", true}, {"fingerprint", "chrome"}};
      mended = true;
    }
  }
  if (Json* utls = Enabled(*tls, "utls")) {
    if (const std::string name = Str(*utls, "fingerprint"); !name.empty()) {
      mended |= Put(*utls, "fingerprint", Fingerprint(name));
    }
  }
  return mended;
}

// A '%' that starts no %XX: Go's url.Parse refuses the path, other clients send it.
std::string WholePercents(const std::string& path) {
  std::string out;
  for (std::size_t i = 0; i < path.size(); ++i) {
    out.push_back(path[i]);
    if (path[i] == '%' && !(i + 2 < path.size() && IsHex(path[i + 1]) && IsHex(path[i + 2]))) {
      out += "25";
    }
  }
  return out;
}

bool MendTransport(Json& server) {
  const auto it = server.find("transport");
  if (it == server.end() || !it->is_object()) {
    return false;
  }
  const auto type = it->find("type");
  if (type == it->end() || !type->is_string()) {
    return false;
  }
  std::string name = LowerCopy(type->get<std::string>());
  if (OneOf(name, {"", "tcp", "raw", "none"})) {  // plain TCP is no transport at all in sing-box
    server.erase(it);
    return true;
  }
  if (name == "websocket") {
    name = "ws";
  } else if (name == "h2") {
    name = "http";
  }
  bool mended = Put(*it, "type", name);
  if (OneOf(name, {"ws", "http", "httpupgrade"})) {
    mended |= PutEach(*it, "path", WholePercents);
  }
  return mended;
}

bool MendVless(Json& server) {
  const std::string flow = Str(server, "flow");
  if (flow == "none") {
    server.erase("flow");
    return true;
  }
  // Xray's Vision that lets QUIC through: the same Vision to the server.
  return flow == "xtls-rprx-vision-udp443" && Put(server, "flow", "xtls-rprx-vision");
}

bool KnownVmessSecurity(std::string_view name) {
  return OneOf(name, {"", "auto", "none", "zero", "aes-128-cfb", "aes-128-gcm", "chacha20-poly1305"});
}

bool MendVmess(Json& server) {
  const std::string security = Str(server, "security");
  std::string name = LowerCopy(security);
  if (name == "chacha20-ietf-poly1305") {
    name = "chacha20-poly1305";
  }
  // The client picks the cipher and names it to the server: Xray takes a name it doesn't know for "auto" too.
  return !security.empty() && Put(server, "security", KnownVmessSecurity(name) ? name : "auto");
}

bool KnownShadowsocksMethod(std::string_view method) {
  return OneOf(method, {"none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                        "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                        "2022-blake3-chacha20-poly1305", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb",
                        "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20"});
}

std::vector<std::string> Keys(std::string_view password) {
  std::vector<std::string> keys;
  while (true) {
    const std::size_t colon = password.find(':');
    keys.emplace_back(password.substr(0, colon));
    if (colon == std::string_view::npos) {
      return keys;
    }
    password.remove_prefix(colon + 1);
  }
}

bool MendShadowsocks(Json& server) {
  bool mended = false;
  if (server.contains("method") && server["method"].is_string()) {
    using Names = std::pair<std::string_view, std::string_view>;
    static constexpr std::array<Names, 8> kNames = {{
        {"chacha20-poly1305", "chacha20-ietf-poly1305"},
        {"xchacha20-poly1305", "xchacha20-ietf-poly1305"},
        {"aead_aes_128_gcm", "aes-128-gcm"},
        {"aead_aes_192_gcm", "aes-192-gcm"},
        {"aead_aes_256_gcm", "aes-256-gcm"},
        {"aead_chacha20_poly1305", "chacha20-ietf-poly1305"},
        {"plain", "none"},
        {"dummy", "none"},
    }};
    std::string method = LowerCopy(Str(server, "method"));
    for (const auto& [other, ours] : kNames) {
      if (method == other) {
        method = ours;
        break;
      }
    }
    mended |= Put(server, "method", method);
    if (method.starts_with("2022-")) {
      std::string keys;
      for (const std::string& key : Keys(Str(server, "password"))) {
        keys += PlainBase64(key) + ":";
      }
      keys.pop_back();
      mended |= !keys.empty() && Put(server, "password", keys);
    }
  }
  if (OneOf(Str(server, "plugin"), {"simple-obfs", "obfs"})) {
    mended |= Put(server, "plugin", "obfs-local");
  }
  return mended;
}

bool MendTuic(Json& server) {
  bool mended = false;
  if (const std::string control = Str(server, "congestion_control"); !control.empty()) {
    std::string name = LowerCopy(control);
    if (OneOf(name, {"reno", "newreno", "new-reno"})) {
      name = "new_reno";
    }
    // This side's own pace: one sing-box hasn't got is its default.
    mended |= Put(server, "congestion_control", OneOf(name, {"cubic", "new_reno", "bbr"}) ? name : "cubic");
  }
  if (!Str(server, "udp_relay_mode").empty() && server.contains("udp_over_stream") &&
      server["udp_over_stream"] == true) {
    server.erase("udp_relay_mode");  // over the stream there's no relay mode: the two are a conflict
    mended = true;
  }
  return mended;
}

// "443" and "1000-2000", as other clients write them: "443:443", "1000:2000".
std::string PortRange(const std::string& text) {
  std::string range = text;
  std::ranges::replace(range, '-', ':');
  if (range.empty() || !std::ranges::all_of(range, [](char c) { return IsDigit(c) || c == ':'; })) {
    return text;
  }
  return range.find(':') != std::string::npos ? range : range + ":" + range;
}

bool MendHysteria2(Json& server) {
  bool mended = PutEach(server, "server_ports", PortRange);
  const auto obfs = server.find("obfs");
  if (obfs == server.end() || !obfs->is_object()) {
    return mended;
  }
  const std::string type = LowerCopy(Str(*obfs, "type"));
  if (type == "none" || (type.empty() && Str(*obfs, "password").empty())) {
    server.erase(obfs);
    return true;
  }
  return Put(*obfs, "type", type) || mended;
}

bool MendHysteria(Json& server) {
  bool mended = PutEach(server, "server_ports", PortRange);
  // How fast Hysteria sends can't be left out: the same modest pace a link without it gets.
  const auto lacks = [&server](const char* bytes, const char* mbps) {
    const auto speed = server.find(mbps);
    return Str(server, bytes).empty() &&
           (speed == server.end() || (speed->is_number_integer() && speed->get<std::int64_t>() <= 0));
  };
  if (lacks("up", "up_mbps")) {
    server["up_mbps"] = 10;
    mended = true;
  }
  if (lacks("down", "down_mbps")) {
    server["down_mbps"] = 50;
    mended = true;
  }
  return mended;
}

// "10.0.0.2" -> "10.0.0.2/32": a bare address is a host.
std::string Prefix(const std::string& address) {
  if (address.empty() || address.find('/') != std::string::npos) {
    return address;
  }
  return address + (address.find(':') != std::string::npos ? "/128" : "/32");
}

bool MendWireGuard(Json& server) {
  bool mended = PutEach(server, "address", Prefix);
  if (const std::string key = Str(server, "private_key"); !key.empty()) {
    mended |= Put(server, "private_key", PlainBase64(key));
  }
  if (const auto peers = server.find("peers"); peers != server.end() && peers->is_array()) {
    for (Json& peer : *peers) {
      if (!peer.is_object()) {
        continue;
      }
      for (const char* name : {"public_key", "pre_shared_key"}) {
        if (const std::string key = Str(peer, name); !key.empty()) {
          mended |= Put(peer, name, PlainBase64(key));
        }
      }
      mended |= PutEach(peer, "allowed_ips", Prefix);
    }
  }
  if (!Str(server, "detour").empty() && server.contains("listen_port")) {
    server.erase("listen_port");  // through another server there's no port to listen on
    mended = true;
  }
  return mended;
}

std::string RealityTrouble(const Json& reality) {
  if (!IsUrlKey(Str(reality, "public_key"), 32)) {
    return Str(reality, "public_key").empty() ? "нет ключа REALITY (pbk)" : "неверный ключ REALITY (pbk)";
  }
  const std::string id = Str(reality, "short_id");
  // (Longer than 16 the core doesn't even refuse: it panics.)
  if (id.size() > 16 || id.size() % 2 != 0 || !std::ranges::all_of(id, IsHex)) {
    return "неверный short ID REALITY (sid): " + id;
  }
  return {};
}

std::string TlsTrouble(const Json& server, const std::string& type) {
  const Json* tls = Enabled(server, "tls");
  if (tls == nullptr) {
    return OneOf(type, {"hysteria2", "hysteria", "tuic", "anytls", "shadowtls", "naive"}) ? "нужен TLS, а он не включён"
                                                                                          : std::string();
  }
  if (const Json* reality = Enabled(*tls, "reality")) {
    if (std::string trouble = RealityTrouble(*reality); !trouble.empty()) {
      return trouble;
    }
  }
  if (const Json* utls = Enabled(*tls, "utls"); utls != nullptr && !KnownFingerprint(Str(*utls, "fingerprint"))) {
    return "неизвестный отпечаток TLS (fp): " + Str(*utls, "fingerprint");
  }
  return {};
}

std::string TransportTrouble(const Json& server) {
  const auto it = server.find("transport");
  if (it == server.end() || !it->is_object()) {
    return {};
  }
  const std::string type = Str(*it, "type");
  if (OneOf(type, {"xhttp", "splithttp", "kcp", "mkcp", "domainsocket", "ds", "meek", "hysteria"})) {
    return "транспорт " + type + " sing-box не поддерживает";
  }
  if (type == "quic" && Enabled(server, "tls") == nullptr) {
    return "транспорт quic не работает без TLS";
  }
  return {};
}

std::string ShadowsocksTrouble(const Json& server) {
  const std::string method = Str(server, "method");
  const std::string password = Str(server, "password");
  if (!KnownShadowsocksMethod(method)) {
    return method.empty() ? "нет метода шифрования" : "метод шифрования " + method + " sing-box не поддерживает";
  }
  if (method != "none" && password.empty()) {
    return "нет пароля";
  }
  if (method.starts_with("2022-")) {
    const std::size_t bytes = method.find("aes-128") != std::string::npos ? 16 : 32;
    const std::vector<std::string> keys = Keys(password);
    if (keys.size() > 1 && method.find("chacha20") != std::string::npos) {
      return "метод " + method + " не поддерживает несколько ключей";
    }
    if (!std::ranges::all_of(keys, [bytes](const std::string& key) { return IsPlainKey(key, bytes); })) {
      return std::format("пароль не подходит методу {}: нужен ключ в {} байт (base64)", method, bytes);
    }
  }
  if (const std::string plugin = Str(server, "plugin"); !OneOf(plugin, {"", "obfs-local", "v2ray-plugin"})) {
    return "плагин " + plugin + " sing-box не поддерживает";
  }
  return {};
}

// The forms Go's uuid.FromString takes: with dashes or without, bare, in braces or a URN.
bool IsUuid(std::string_view text) {
  if (text.starts_with("urn:uuid:")) {
    text.remove_prefix(9);
  } else if (text.size() > 2 && text.front() == '{' && text.back() == '}') {
    text = text.substr(1, text.size() - 2);
  }
  if (text.size() == 32) {
    return std::ranges::all_of(text, IsHex);
  }
  if (text.size() != 36) {
    return false;
  }
  for (std::size_t i = 0; i < text.size(); ++i) {
    const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
    if (dash ? text[i] != '-' : !IsHex(text[i])) {
      return false;
    }
  }
  return true;
}

std::string TuicTrouble(const Json& server) {
  if (!IsUuid(Str(server, "uuid"))) {
    return Str(server, "uuid").empty() ? "нет UUID" : "неверный UUID";
  }
  if (const std::string control = Str(server, "congestion_control"); !OneOf(control, {"", "cubic", "new_reno", "bbr"})) {
    return "неизвестный congestion_control: " + control;
  }
  return {};
}

std::string Hysteria2Trouble(const Json& server) {
  const auto obfs = server.find("obfs");
  if (obfs == server.end() || !obfs->is_object()) {
    return {};
  }
  if (const std::string type = Str(*obfs, "type"); !OneOf(type, {"salamander", "gecko"})) {
    return "обфускацию " + type + " sing-box не поддерживает";
  }
  return Str(*obfs, "password").empty() ? "нет пароля обфускации (obfs-password)" : std::string();
}

std::string SnellTrouble(const Json& server) {
  const auto version = server.find("version");
  const std::int64_t number =
      version != server.end() && version->is_number_integer() ? version->get<std::int64_t>() : 0;
  if (number != 4 && number != 6) {
    return std::format("Snell v{} sing-box не поддерживает (только 4 и 6)", number);
  }
  return Str(server, "psk").empty() ? "нет PSK" : std::string();
}

std::string WireGuardTrouble(const Json& server) {
  // The outbound WireGuard was before sing-box 1.11, gone since 1.13.
  if (server.contains("local_address") || server.contains("peer_public_key") || server.contains("server")) {
    return "WireGuard записан по-старому (outbound), sing-box его больше не читает";
  }
  // A wrong length passes sing-box's check and fails the start itself, with the keys in the error.
  if (!IsPlainKey(Str(server, "private_key"), 32)) {
    return "неверный приватный ключ WireGuard";
  }
  const auto peers = server.find("peers");
  if (peers == server.end() || !peers->is_array()) {
    return {};
  }
  for (const Json& peer : *peers) {
    if (!peer.is_object()) {
      continue;
    }
    if (!IsPlainKey(Str(peer, "public_key"), 32)) {
      return "неверный публичный ключ WireGuard";
    }
    if (const std::string psk = Str(peer, "pre_shared_key"); !psk.empty() && !IsPlainKey(psk, 32)) {
      return "неверный общий ключ WireGuard (PresharedKey)";
    }
    if (Listed(peer, "allowed_ips").empty()) {
      return "у WireGuard нет AllowedIPs";
    }
    if (const auto reserved = peer.find("reserved");
        reserved != peer.end() && reserved->is_array() && !reserved->empty() && reserved->size() != 3) {
      return "в reserved WireGuard должно быть 3 байта";
    }
  }
  return {};
}

}  // namespace

bool MendServer(Json& server) {
  if (!server.is_object()) {
    return false;
  }
  const std::string type = Str(server, "type");
  if (type == "wireguard") {
    return MendWireGuard(server);
  }
  bool mended = MendTls(server);
  mended |= MendTransport(server);
  if (type == "vless") {
    mended |= MendVless(server);
  } else if (type == "vmess") {
    mended |= MendVmess(server);
  } else if (type == "shadowsocks") {
    mended |= MendShadowsocks(server);
  } else if (type == "tuic") {
    mended |= MendTuic(server);
  } else if (type == "hysteria2") {
    mended |= MendHysteria2(server);
  } else if (type == "hysteria") {
    mended |= MendHysteria(server);
  }
  return mended;
}

std::string ServerTrouble(const Json& server) {
  if (!server.is_object()) {
    return "не сервер, а что-то другое";
  }
  const std::string type = Str(server, "type");
  // What other cores and forks add. Not "whatever isn't known here": a type the next sing-box brings, and
  // the client's own, must not be lost.
  if (OneOf(type, {"shadowsocksr", "ssr", "mieru", "juicity", "awg", "amneziawg", "psiphon", "warp", "masque", "xray",
                   "brook", "sudoku", "trusttunnel"})) {
    return "протокол " + type + " sing-box не поддерживает";
  }
  if (type == "wireguard") {
    return WireGuardTrouble(server);
  }
  if (std::string trouble = TlsTrouble(server, type); !trouble.empty()) {
    return trouble;
  }
  if (std::string trouble = TransportTrouble(server); !trouble.empty()) {
    return trouble;
  }
  if (type == "vless") {
    const std::string flow = Str(server, "flow");
    return OneOf(flow, {"", "xtls-rprx-vision"}) ? std::string() : "режим (flow) " + flow + " sing-box не поддерживает";
  }
  if (type == "vmess") {
    const std::string security = Str(server, "security");
    return KnownVmessSecurity(security) ? std::string() : "шифр " + security + " sing-box не поддерживает";
  }
  if (type == "shadowsocks") {
    return ShadowsocksTrouble(server);
  }
  if (type == "tuic") {
    return TuicTrouble(server);
  }
  if (type == "hysteria2") {
    return Hysteria2Trouble(server);
  }
  if (type == "snell") {
    return SnellTrouble(server);
  }
  return {};
}

std::vector<std::string> ChainTroubles(const std::vector<ChainLink>& servers) {
  std::map<std::string_view, std::size_t> places;
  for (std::size_t i = 0; i < servers.size(); ++i) {
    places.emplace(servers[i].tag, i);  // a tag twice: the first, as the core would have it
  }
  enum class State : std::uint8_t { Unknown, Walking, Connects, Fails };
  std::vector<State> states(servers.size(), State::Unknown);
  for (std::size_t i = 0; i < servers.size(); ++i) {
    std::vector<std::size_t> path;
    std::size_t at = i;
    State end = State::Unknown;
    while (end == State::Unknown) {
      if (states[at] != State::Unknown) {
        end = states[at] == State::Connects ? State::Connects : State::Fails;  // Walking: round in a circle
        break;
      }
      states[at] = State::Walking;
      path.push_back(at);
      if (servers[at].through.empty()) {
        end = State::Connects;
      } else if (const auto next = places.find(servers[at].through); next != places.end()) {
        at = next->second;
      } else {
        end = State::Fails;
      }
    }
    for (const std::size_t step : path) {
      states[step] = end;
    }
  }
  std::vector<std::string> troubles(servers.size());
  for (std::size_t i = 0; i < servers.size(); ++i) {
    if (states[i] == State::Fails) {
      troubles[i] = "подключается через «" + servers[i].through +
                    (places.contains(servers[i].through) ? "», а тот не подключается" : "», а такого сервера в конфигурации нет");
    }
  }
  return troubles;
}

namespace {

// "[12]" at `at` of the core's error: the number, and where it ends.
std::optional<std::pair<std::size_t, std::size_t>> IndexAt(std::string_view error, std::size_t at) {
  std::size_t end = at;
  std::size_t value = 0;
  while (end < error.size() && IsDigit(error[end]) && end - at < 6) {
    value = value * 10 + static_cast<std::size_t>(error[end] - '0');
    ++end;
  }
  if (end == at || end >= error.size() || error[end] != ']') {
    return std::nullopt;
  }
  return std::pair(value, end + 1);
}

// The rest of the core's error as a line for the user. Only its first line:
// WireGuard's puts the keys on the ones after.
std::string Rest(std::string_view error, std::size_t at) {
  std::string_view rest = error.substr(at);
  rest = rest.substr(0, rest.find_first_of("\r\n"));
  while (!rest.empty() && (rest.front() == ':' || rest.front() == '.' || rest.front() == ' ')) {
    rest.remove_prefix(1);
  }
  while (!rest.empty() && (rest.back() == ':' || rest.back() == ' ')) {
    rest.remove_suffix(1);
  }
  constexpr std::size_t kLongest = 160;
  if (rest.size() <= kLongest) {
    return std::string(rest);
  }
  std::size_t cut = kLongest;
  while (cut > 0 && (static_cast<unsigned char>(rest[cut]) & 0xC0U) == 0x80U) {  // not in the middle of a letter
    --cut;
  }
  return std::string(rest.substr(0, cut)) + "…";
}

}  // namespace

std::optional<FailedStart> FailedServer(std::string_view error, std::string_view config) {
  if (error.empty() || NestingDepth(config) > kMaxConfigDepth) {
    return std::nullopt;
  }
  const Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    return std::nullopt;
  }
  // By its place in the list: "initialize outbound[3]: ...", "parse config: outbounds[3].flow: ...". The first
  // one is the core's; whatever comes after may be the config's own words.
  struct Place {
    const char* list;
    std::string_view mark;
  };
  static constexpr std::array<Place, 4> kPlaces = {{{"outbounds", "initialize outbound["},
                                                    {"endpoints", "initialize endpoint["},
                                                    {"outbounds", "parse config: outbounds["},
                                                    {"endpoints", "parse config: endpoints["}}};
  for (const Place& place : kPlaces) {
    const std::size_t at = error.find(place.mark);
    const auto list = json.find(place.list);
    if (at == std::string_view::npos || list == json.end() || !list->is_array()) {
      continue;
    }
    const auto index = IndexAt(error, at + place.mark.size());
    if (!index || index->first >= list->size()) {
      continue;
    }
    if (std::string tag = Str((*list)[index->first], "tag"); !tag.empty()) {
      return FailedStart{.tag = std::move(tag), .why = Rest(error, index->second)};
    }
  }
  // By its name: "post-start endpoint/wireguard[NL]: ...".
  std::optional<FailedStart> found;
  std::size_t first = std::string_view::npos;
  for (const auto& [name, kind] : {std::pair("outbounds", "outbound"), std::pair("endpoints", "endpoint")}) {
    const auto list = json.find(name);
    if (list == json.end() || !list->is_array()) {
      continue;
    }
    for (const Json& o : *list) {
      const std::string tag = Str(o, "tag");
      if (tag.empty()) {
        continue;
      }
      const std::string mark = std::format("{}/{}[{}]:", kind, Str(o, "type"), tag);
      if (const std::size_t at = error.find(mark); at < first) {
        first = at;
        found = FailedStart{.tag = tag, .why = Rest(error, at + mark.size())};
      }
    }
  }
  return found;
}

}  // namespace sovereign::tray
