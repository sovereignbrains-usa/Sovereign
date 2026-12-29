#include "warp.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <string>
#include <utility>
#include <vector>

#include "outbounds.gen.h"
#include "share_links.h"
#include "web_address.h"

namespace sovereign::tray {

namespace {

using Json = nlohmann::json;

std::string Text(const Json& object, const char* key) {
  const auto it = object.find(key);
  return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

const Json& Object(const Json& object, const char* key) {
  static const Json kNone = Json::object();
  const auto it = object.find(key);
  return it != object.end() && it->is_object() ? *it : kNone;
}

// 32 bytes in base64: a WireGuard key.
bool IsKey(std::string_view base64) {
  const auto bytes = DecodeBase64(base64);
  return bytes && bytes->size() == 32;
}

// A host as the endpoint takes it: a name or an address, an IPv6 one without
// its brackets. Empty: it's neither.
std::string EndpointHost(std::string_view text) {
  std::string host = HostName(WideText(text));
  return host.contains(':') && !IsIpv6(host) ? std::string() : host;
}

// "engage.cloudflareclient.com:2408", "[2606:4700:d0::a29f:c002]:2408" -> host
// and port. Anything else: false, the two as they were.
bool SplitHostPort(std::string_view text, std::string& host, int& port) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  int value = 0;
  for (const char c : text.substr(colon + 1)) {
    if (c < '0' || c > '9' || value > 65535) {
      return false;
    }
    value = value * 10 + (c - '0');
  }
  const std::string_view before = text.substr(0, colon);
  std::string name = EndpointHost(before);
  if (value <= 0 || value > 65535 || name.empty() || (name.contains(':') && !before.starts_with('['))) {
    return false;
  }
  host = std::move(name);
  port = value;
  return true;
}

// The answer is the device - in some API versions under "result". Not an
// object: there's none in it.
Json DeviceIn(std::string_view response) {
  Json answer = Json::parse(response, nullptr, /*allow_exceptions=*/false);
  if (answer.is_object()) {
    if (const Json& result = Object(answer, "result"); !result.empty()) {
      return result;
    }
  }
  return answer;
}

}  // namespace

std::string WarpRegisterBody(std::string_view publicKey, std::string_view tos) {
  return Json{{"key", publicKey},       {"install_id", ""}, {"fcm_token", ""}, {"tos", tos},
              {"model", "PC"},          {"serial_number", ""}, {"locale", "en_US"}}
      .dump();
}

std::optional<WarpAccount> ParseWarpRegistration(std::string_view response, std::string privateKey) {
  // The device, its config inside: {"config": {"peers": [...], "interface":
  // {"addresses": {...}}, "client_id": "..."}}.
  const Json root = DeviceIn(response);
  if (!root.is_object() || !IsKey(privateKey)) {
    return std::nullopt;
  }
  const Json& config = Object(root, "config");
  WarpAccount account;
  account.privateKey = std::move(privateKey);
  account.id = Text(root, "id");
  account.token = Text(root, "token");
  const Json& addresses = Object(Object(config, "interface"), "addresses");
  account.address4 = Text(addresses, "v4");
  // What isn't an address stops the box from starting, the whole VPN with it
  // (sing-box's parser). WARP does without the IPv6 one, not without this:
  if (const std::string v6 = Text(addresses, "v6"); IsIpv6(v6)) {
    account.address6 = v6;
  }
  const auto peers = config.find("peers");
  if (peers == config.end() || !peers->is_array() || peers->empty() || !(*peers)[0].is_object()) {
    return std::nullopt;
  }
  const Json& peer = (*peers)[0];
  account.peerKey = Text(peer, "public_key");
  // Not one we can read: the one every device has always been given.
  SplitHostPort(Text(Object(peer, "endpoint"), "host"), account.host, account.port);
  // client_id: 3 bytes, base64 - WireGuard's "reserved" field.
  if (const auto id = DecodeBase64(Text(config, "client_id")); id && id->size() == 3) {
    for (std::size_t i = 0; i < 3; ++i) {
      account.reserved[i] = static_cast<unsigned char>((*id)[i]);
    }
  }
  if (!IsIpv4(account.address4) || !IsKey(account.peerKey)) {
    return std::nullopt;
  }
  return account;
}

std::optional<WarpAccount> WarpDeviceIn(std::string_view response) {
  const Json root = DeviceIn(response);
  if (!root.is_object()) {
    return std::nullopt;
  }
  WarpAccount account;
  account.id = Text(root, "id");
  account.token = Text(root, "token");
  return account.id.empty() || account.token.empty() ? std::nullopt : std::optional(std::move(account));
}

bool WarpDeviceGone(int status) { return status == 401 || status == 404; }

std::string WarpRefusal(int status) {
  if (status == 0) {
    return "Cloudflare не ответил через VPN";
  }
  if (status >= 200 && status <= 299) {
    return "Cloudflare ответил не так, как раньше";
  }
  if (status == 429) {
    return "Cloudflare просит подождать (429)";
  }
  return status >= 500 ? std::format("у Cloudflare сбой ({})", status) : std::format("Cloudflare отказал ({})", status);
}

int WarpRetryMinutes(int failures) {
  static constexpr std::array<int, 4> kMinutes = {1, 5, 15, 30};
  return kMinutes.at(static_cast<std::size_t>(std::clamp(failures, 1, 4)) - 1);
}

nlohmann::json WarpToJson(const WarpAccount& account) {
  return Json{{"privateKey", account.privateKey}, {"id", account.id},           {"token", account.token},
              {"address4", account.address4},     {"address6", account.address6}, {"peerKey", account.peerKey},
              {"host", account.host},             {"port", account.port},         {"reserved", account.reserved}};
}

std::optional<WarpAccount> WarpFromJson(const nlohmann::json& json) {
  if (!json.is_object()) {
    return std::nullopt;
  }
  WarpAccount account;
  account.privateKey = Text(json, "privateKey");
  account.id = Text(json, "id");
  account.token = Text(json, "token");
  account.address4 = Text(json, "address4");
  if (const std::string v6 = Text(json, "address6"); IsIpv6(v6)) {
    account.address6 = v6;
  }
  account.peerKey = Text(json, "peerKey");
  if (std::string host = EndpointHost(Text(json, "host")); !host.empty()) {
    account.host = std::move(host);
  }
  if (const auto port = json.find("port"); port != json.end() && port->is_number_integer()) {
    account.port = std::clamp(port->get<int>(), 1, 65535);
  }
  if (const auto reserved = json.find("reserved"); reserved != json.end() && reserved->is_array() &&
                                                   reserved->size() == 3) {
    for (std::size_t i = 0; i < 3; ++i) {
      const Json& value = (*reserved)[i];
      account.reserved[i] = value.is_number_integer() ? std::clamp(value.get<int>(), 0, 255) : 0;
    }
  }
  if (!IsKey(account.privateKey) || !IsKey(account.peerKey) || !IsIpv4(account.address4)) {
    return std::nullopt;
  }
  return account;
}

// sing-box's own WireGuard endpoint options, generated from its sources
// (src/generated/outbounds.gen.h): written the way sing-box writes them.
nlohmann::ordered_json WarpEndpoint(const WarpAccount& account, std::string_view tag, std::string_view detour) {
  sovereign::codegen::option::WireGuardEndpointOptions wg;
  wg.detour = detour;
  wg.mtu = 1280;
  wg.address.values = {account.address4 + "/32"};
  if (!account.address6.empty()) {
    wg.address.values.push_back(account.address6 + "/128");
  }
  wg.privateKey = account.privateKey;
  sovereign::codegen::option::WireGuardPeer peer;
  peer.address = account.host;
  peer.port = static_cast<std::uint16_t>(account.port);
  peer.publicKey = account.peerKey;
  peer.allowedIPs = std::vector<std::string>{"0.0.0.0/0", "::/0"};
  std::string reserved;
  for (const int byte : account.reserved) {
    reserved.push_back(static_cast<char>(byte));
  }
  peer.reserved = EncodeBase64(reserved);  // []uint8: base64 in Go's JSON
  // Over the proxy its UDP is a session on the server, closed after 5 min
  // idle (sing-box's udp_timeout): the tunnel broke and reconnected every 5 min
  // (seen 03.10.2026). WireGuard's usual keepalive behind NAT keeps it open.
  peer.persistentKeepaliveInterval = kWarpKeepaliveSeconds;
  wg.peers.push_back(std::move(peer));
  nlohmann::ordered_json endpoint = {{"type", "wireguard"}, {"tag", tag}};
  const Json fields = wg;
  for (auto it = fields.begin(); it != fields.end(); ++it) {
    endpoint[it.key()] = nlohmann::ordered_json(it.value());
  }
  return endpoint;
}

}  // namespace sovereign::tray
