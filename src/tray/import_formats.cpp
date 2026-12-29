#include "import_formats.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cstddef>
#include <deque>
#include <exception>
#include <initializer_list>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace sovereign::tray::detail {

namespace {

// YAML turned into JSON: deep enough for any Clash file, and an anchor
// referred to over and over (a "billion laughs") stops at the budget. A map's
// keys are looked for one by one, so there's an end to them too.
constexpr int kMaxYamlDepth = 64;
constexpr std::size_t kMaxYamlNodes = 500'000;
constexpr std::size_t kMaxYamlFields = 4096;

std::string Lower(std::string text) {
  std::transform(text.begin(), text.end(), text.begin(),
                 [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; });
  return text;
}

const Json& Null() {
  static const Json null;
  return null;
}

const Json& Member(const Json& object, const char* key) {
  if (!object.is_object()) {
    return Null();
  }
  const auto it = object.find(key);
  return it == object.end() ? Null() : *it;
}

// A value as text, whatever JSON type it came as (YAML gives strings only).
std::string Text(const Json& value) {
  if (value.is_string()) {
    return value.get<std::string>();
  }
  if (value.is_number_integer() || value.is_number_unsigned() || value.is_boolean()) {
    return value.dump();
  }
  return {};
}

std::string Str(const Json& object, const char* key) { return Text(Member(object, key)); }

bool Bool(const Json& object, const char* key) {
  const Json& value = Member(object, key);
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  const std::string text = Lower(Text(value));
  return text == "true" || text == "1" || text == "yes";
}

// A list of scalars, or one scalar.
std::vector<std::string> Texts(const Json& value) {
  std::vector<std::string> out;
  if (value.is_array()) {
    for (const Json& item : value) {
      if (std::string text = Text(item); !text.empty()) {
        out.push_back(std::move(text));
      }
    }
  } else if (std::string text = Text(value); !text.empty()) {
    out.push_back(std::move(text));
  }
  return out;
}

std::vector<std::string> List(const Json& object, const char* key) { return Texts(Member(object, key)); }

// The Host among HTTP headers, whose names have no case.
std::vector<std::string> HostHeader(const Json& headers) {
  if (headers.is_object()) {
    for (const auto& header : headers.items()) {
      if (Lower(header.key()) == "host") {
        return Texts(header.value());
      }
    }
  }
  return {};
}

std::string FirstText(const std::vector<std::string>& items) { return items.empty() ? std::string() : items.front(); }

std::string Join(const std::vector<std::string>& items) {
  std::string out;
  for (const std::string& item : items) {
    out += (out.empty() ? "" : ",") + item;
  }
  return out;
}

// A member that's a list: its first item; not a list: the member itself.
const Json& FirstOf(const Json& object, const char* key) {
  const Json& value = Member(object, key);
  return value.is_array() && !value.empty() ? value.front() : value;
}

// A share link put together from its parts, each encoded as a link needs.
struct LinkParts {
  std::string scheme;  // empty: not a server (Clash's direct, Xray's freedom)
  std::string userinfo;
  std::string host;
  std::string port;
  std::vector<std::pair<std::string, std::string>> query;
  std::string name;

  void Add(std::string key, std::string value) {
    if (!value.empty()) {
      query.emplace_back(std::move(key), std::move(value));
    }
  }
};

std::string Encode(std::string_view text) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  for (const char c : text) {
    const bool plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                       c == '.' || c == '_' || c == '~';
    if (plain) {
      out.push_back(c);
    } else {
      const auto byte = static_cast<unsigned char>(c);
      out += {'%', kHex[byte >> 4], kHex[byte & 15]};
    }
  }
  return out;
}

std::string MakeLink(const LinkParts& parts) {
  std::string link = parts.scheme + "://";
  if (!parts.userinfo.empty()) {
    link += Encode(parts.userinfo) + "@";
  }
  link += parts.host.find(':') != std::string::npos ? "[" + parts.host + "]" : parts.host;
  if (!parts.port.empty()) {
    link += ":" + parts.port;
  }
  for (std::size_t i = 0; i < parts.query.size(); ++i) {
    link += (i == 0 ? "?" : "&") + parts.query[i].first + "=" + Encode(parts.query[i].second);
  }
  if (!parts.name.empty()) {
    link += "#" + Encode(parts.name);
  }
  return link;
}

// Where a server goes: a link, or a reason on the skipped list.
void Deliver(const LinkParts& parts, const std::string& error, ImportItems& items) {
  if (!error.empty()) {
    items.skipped.push_back((parts.name.empty() ? parts.host : parts.name) + ": " + error);
  } else if (!parts.scheme.empty()) {
    items.links.push_back(MakeLink(parts));
  }
}

// "host:port", "[2001:db8::1]:port".
void SetEndpoint(const std::string& endpoint, LinkParts& link) {
  const std::size_t colon = endpoint.rfind(':');
  link.host = endpoint.substr(0, colon);
  if (link.host.size() > 2 && link.host.front() == '[' && link.host.back() == ']') {
    link.host = link.host.substr(1, link.host.size() - 2);
  }
  link.port = colon == std::string::npos ? std::string() : endpoint.substr(colon + 1);
}

// AmneziaWG, by its parameters (`get`, by their lower-case names): padding
// and message headers of its own make another protocol of it. The junk it
// sends before the handshake is nothing to a plain WireGuard.
template <typename Get>
std::string AmneziaTrouble(const Get& get) {
  bool own = false;
  for (const std::string i : {"1", "2", "3", "4"}) {
    const std::string padding = get("s" + i);
    const std::string header = get("h" + i);
    own = own || (!padding.empty() && padding != "0") || (!header.empty() && header != "0" && header != i);
  }
  return own ? "это AmneziaWG со своими заголовками пакетов: sing-box его не поддерживает" : std::string();
}

std::string ChainTrouble(const std::string& through) {
  return "подключается через «" + through + "»: такую цепочку Sovereign не импортирует";
}

// ---- Clash / Mihomo ----

// The hash of a certificate to hold the server to. "fingerprint: chrome" is
// an old way to ask for uTLS.
std::string ClashPin(const Json& p) {
  std::string hash = Str(p, "fingerprint");
  std::erase(hash, ':');
  const bool pin = hash.size() == 64 && hash.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
  return pin ? hash : std::string();
}

void ClashTls(const Json& p, LinkParts& link, bool tlsByDefault) {
  const Json& reality = Member(p, "reality-opts");
  const bool tls = tlsByDefault || Bool(p, "tls");
  link.Add("security", reality.is_object() ? "reality" : tls ? "tls" : "none");
  std::string sni = Str(p, "servername");
  if (sni.empty()) {
    sni = Str(p, "sni");
  }
  link.Add("sni", sni);
  link.Add("fp", Str(p, "client-fingerprint"));
  link.Add("pinSHA256", ClashPin(p));
  link.Add("alpn", Join(List(p, "alpn")));
  if (Bool(p, "skip-cert-verify")) {
    link.Add("allowInsecure", "1");
  }
  link.Add("pbk", Str(reality, "public-key"));
  link.Add("sid", Str(reality, "short-id"));
}

void ClashTransport(const Json& p, LinkParts& link) {
  const std::string network = Lower(Str(p, "network"));
  if (network == "ws") {
    const Json& ws = Member(p, "ws-opts");
    std::string path = Str(ws, "path");
    const std::string early = Str(ws, "max-early-data");
    if (!early.empty() && early != "0" && path.find("?ed=") == std::string::npos) {
      path += "?ed=" + early;
    }
    link.Add("type", Bool(ws, "v2ray-http-upgrade") ? "httpupgrade" : "ws");
    link.Add("path", path);
    link.Add("host", FirstText(HostHeader(Member(ws, "headers"))));
  } else if (network == "grpc") {
    link.Add("type", "grpc");
    link.Add("serviceName", Str(Member(p, "grpc-opts"), "grpc-service-name"));
  } else if (network == "h2") {
    const Json& h2 = Member(p, "h2-opts");
    link.Add("type", "http");
    link.Add("host", Join(List(h2, "host")));
    link.Add("path", Str(h2, "path"));
  } else if (network == "http") {
    // Clash's "http" network is the HTTP header over TCP.
    const Json& http = Member(p, "http-opts");
    link.Add("type", "tcp");
    link.Add("headerType", "http");
    link.Add("path", FirstText(List(http, "path")));
    link.Add("host", Join(HostHeader(Member(http, "headers"))));
  } else if (!network.empty() && network != "tcp") {
    link.Add("type", network);  // xhttp and the like: the parser says sing-box has none
  }
}

std::string ClashShadowsocksPlugin(const Json& p, LinkParts& link) {
  const std::string plugin = Lower(Str(p, "plugin"));
  if (plugin.empty()) {
    return {};
  }
  const Json& opts = Member(p, "plugin-opts");
  if (plugin == "obfs") {
    std::string value = "obfs-local;obfs=" + Str(opts, "mode");
    if (const std::string host = Str(opts, "host"); !host.empty()) {
      value += ";obfs-host=" + host;
    }
    link.Add("plugin", value);
    return {};
  }
  if (plugin == "v2ray-plugin") {
    std::string value = "v2ray-plugin;mode=" + (Str(opts, "mode").empty() ? std::string("websocket") : Str(opts, "mode"));
    if (Bool(opts, "tls")) {
      value += ";tls";
    }
    if (const std::string host = Str(opts, "host"); !host.empty()) {
      value += ";host=" + host;
    }
    if (const std::string path = Str(opts, "path"); !path.empty()) {
      value += ";path=" + path;
    }
    if (Bool(opts, "mux")) {
      value += ";mux=4";
    }
    link.Add("plugin", value);
    return {};
  }
  if (plugin == "shadow-tls") {
    return "Shadowsocks внутри shadow-tls Sovereign не импортирует";
  }
  return "плагин " + plugin + " sing-box не поддерживает";
}

// Clash's WireGuard: the peer on the proxy itself, or the first of `peers`.
std::string ClashWireGuard(const Json& p, LinkParts& link) {
  link.scheme = "wireguard";
  link.userinfo = Str(p, "private-key");
  const Json& peers = Member(p, "peers");
  const Json& peer = peers.is_array() && !peers.empty() ? peers.front() : p;
  if (&peer != &p) {
    link.host = Str(peer, "server");
    link.port = Str(peer, "port");
  }
  link.Add("publickey", Str(peer, "public-key"));
  link.Add("presharedkey", Str(peer, "pre-shared-key"));
  std::vector<std::string> address;
  for (const char* key : {"ip", "ipv6"}) {
    if (std::string ip = Str(p, key); !ip.empty()) {
      address.push_back(std::move(ip));
    }
  }
  link.Add("address", Join(address));
  link.Add("mtu", Str(p, "mtu"));
  const Json& reserved = Member(peer, "reserved");
  link.Add("reserved", reserved.is_array() ? Join(List(peer, "reserved")) : Text(reserved));
  link.Add("allowedips", Join(List(peer, "allowed-ips")));
  link.Add("keepalive", Str(p, "persistent-keepalive"));
  const Json& amnezia = Member(p, "amnezia-wg-option");
  return AmneziaTrouble([&](const std::string& key) { return Str(amnezia, key.c_str()); });
}

std::string ClashProxy(const Json& p, LinkParts& link) {
  const std::string type = Lower(Str(p, "type"));
  link.name = Str(p, "name");
  link.host = Str(p, "server");
  link.port = Str(p, "port");
  const std::string password = Str(p, "password");
  if (type == "vless" || type == "vmess") {
    link.scheme = type;
    link.userinfo = Str(p, "uuid");
    if (type == "vless") {
      link.Add("flow", Str(p, "flow"));
      link.Add("encryption", Str(p, "encryption"));
    } else {
      link.Add("encryption", Str(p, "cipher"));
      link.Add("aid", Str(p, "alterId"));
    }
    ClashTls(p, link, false);
    ClashTransport(p, link);
    return {};
  }
  if (type == "trojan") {
    link.scheme = "trojan";
    link.userinfo = password;
    ClashTls(p, link, true);
    ClashTransport(p, link);
    return {};
  }
  if (type == "ss") {
    link.scheme = "ss";
    link.userinfo = Str(p, "cipher") + ":" + password;
    return ClashShadowsocksPlugin(p, link);
  }
  if (type == "hysteria2" || type == "hy2" || type == "hysteria") {
    link.scheme = type == "hysteria" ? "hysteria" : "hysteria2";
    if (type == "hysteria") {
      link.Add("auth", Str(p, "auth-str").empty() ? Str(p, "auth") : Str(p, "auth-str"));
      link.Add("upmbps", Str(p, "up"));
      link.Add("downmbps", Str(p, "down"));
      link.Add("protocol", Str(p, "protocol"));
      link.Add("obfsParam", Str(p, "obfs"));
    } else {
      link.userinfo = password.empty() ? Str(p, "auth") : password;
      link.Add("obfs", Str(p, "obfs"));
      link.Add("obfs-password", Str(p, "obfs-password"));
    }
    link.Add("mport", Str(p, "ports"));
    link.Add("pinSHA256", ClashPin(p));
    link.Add("sni", Str(p, "sni"));
    link.Add("alpn", Join(List(p, "alpn")));
    if (Bool(p, "skip-cert-verify")) {
      link.Add("insecure", "1");
    }
    return {};
  }
  if (type == "tuic") {
    if (Str(p, "uuid").empty() && !Str(p, "token").empty()) {
      return "TUIC v4 sing-box не поддерживает";
    }
    link.scheme = "tuic";
    link.userinfo = Str(p, "uuid") + ":" + password;
    link.Add("congestion_control", Str(p, "congestion-controller"));
    link.Add("udp_relay_mode", Str(p, "udp-relay-mode"));
    link.Add("pinSHA256", ClashPin(p));
    link.Add("sni", Str(p, "sni"));
    link.Add("alpn", Join(List(p, "alpn")));
    if (Bool(p, "disable-sni")) {
      link.Add("disable_sni", "1");
    }
    if (Bool(p, "skip-cert-verify")) {
      link.Add("insecure", "1");
    }
    return {};
  }
  if (type == "anytls") {
    link.scheme = "anytls";
    link.userinfo = password;
    ClashTls(p, link, true);
    return {};
  }
  if (type == "socks5" || type == "http") {
    const std::string user = Str(p, "username");
    link.userinfo = user.empty() && password.empty() ? std::string() : user + ":" + password;
    if (type == "socks5") {
      if (Bool(p, "tls")) {
        return "SOCKS через TLS sing-box не поддерживает";
      }
      link.scheme = "socks5";
      return {};
    }
    link.scheme = Bool(p, "tls") ? "https" : "http";
    link.Add("sni", Str(p, "sni"));
    link.Add("pinSHA256", ClashPin(p));
    if (Bool(p, "skip-cert-verify")) {
      link.Add("insecure", "1");
    }
    return {};
  }
  if (type == "wireguard") {
    return ClashWireGuard(p, link);
  }
  if (type == "ssh") {
    link.scheme = "ssh";
    link.userinfo = Str(p, "username") + ":" + password;
    link.Add("pk", Str(p, "private-key"));
    link.Add("hk", Join(List(p, "host-key")));
    return {};
  }
  if (type == "snell") {
    link.scheme = "snell";
    link.userinfo = Str(p, "psk");
    link.Add("version", Str(p, "version"));
    const Json& obfs = Member(p, "obfs-opts");
    link.Add("obfs", Str(obfs, "mode"));
    link.Add("obfs-host", Str(obfs, "host"));
    return {};
  }
  if (type == "ssr") {
    return "ShadowsocksR sing-box больше не поддерживает";
  }
  if (type == "direct" || type == "dns" || type == "reject" || type == "pass" || type.empty()) {
    return {};  // not a server
  }
  return "тип " + type + " sing-box не поддерживает";
}

void ImportClash(const Json& document, ImportItems& items) {
  const std::size_t before = items.links.size();
  const Json& proxies = Member(document, "proxies");
  if (proxies.is_array()) {
    for (const Json& proxy : proxies) {
      if (proxy.is_object()) {
        LinkParts link;
        std::string error = ClashProxy(proxy, link);
        if (const std::string through = Str(proxy, "dialer-proxy");
            error.empty() && !link.scheme.empty() && !through.empty() && through != "DIRECT") {
          error = ChainTrouble(through);
        }
        Deliver(link, error, items);
      }
    }
  }
  // A provider is another subscription: its link. Beside servers it can't be
  // one configuration with them, and is said - without the link, a secret.
  const Json& providers = Member(document, "proxy-providers");
  if (providers.is_object()) {
    for (const auto& provider : providers.items()) {
      const std::string url = Str(provider.value(), "url");
      if (!url.starts_with("http")) {
        continue;
      }
      if (items.links.size() == before) {
        items.urls.push_back(url);
      } else {
        items.skipped.push_back(provider.key() + ": это отдельная подписка, добавь её по ссылке из этого конфига");
      }
    }
  }
}

// ---- Xray / V2Ray ----

// The first of the names that says anything: Xray renamed much of its config
// and goes by the newer one when both are there.
std::string Newest(const Json& object, std::initializer_list<const char*> keys) {
  for (const char* key : keys) {
    if (std::string text = Str(object, key); !text.empty()) {
      return text;
    }
  }
  return {};
}

std::string XrayNetwork(const Json& outbound) {
  return Lower(Newest(Member(outbound, "streamSettings"), {"method", "network"}));
}

bool PlainTcp(const std::string& network) { return network.empty() || network == "tcp" || network == "raw"; }

bool IsIp(const std::string& host) {
  return host.find(':') != std::string::npos || host.find_first_not_of("0123456789.") == std::string::npos;
}

void XrayTls(const Json& tls, LinkParts& link) {
  // Unnamed, it's the server's own - whatever Host the transport says.
  const std::string name = Str(tls, "serverName");
  link.Add("sni", name.empty() && !IsIp(link.host) ? link.host : name);
  link.Add("fp", Str(tls, "fingerprint"));
  link.Add("alpn", Join(List(tls, "alpn")));
  if (Bool(tls, "allowInsecure")) {
    link.Add("allowInsecure", "1");
  }
  link.Add("pinSHA256", Str(tls, "pinnedPeerCertSha256"));
}

std::string MaskTrouble(const std::string& type) { return "маскировку " + type + " sing-box не поддерживает"; }

std::string XrayStream(const Json& outbound, LinkParts& link) {
  const Json& stream = Member(outbound, "streamSettings");
  const std::string security = Lower(Str(stream, "security"));
  if (security == "reality") {
    const Json& reality = Member(stream, "realitySettings");
    link.Add("security", security);
    link.Add("sni", Str(reality, "serverName"));
    link.Add("fp", Str(reality, "fingerprint"));
    link.Add("pbk", Newest(reality, {"password", "publicKey"}));
    link.Add("sid", Str(reality, "shortId"));
  } else if (security == "tls" || security == "xtls") {
    link.Add("security", "tls");
    XrayTls(Member(stream, "tlsSettings"), link);
  } else {
    link.Add("security", "none");
  }
  // What the server takes off its connections before anything else; only
  // fragments are nothing to it.
  for (const Json& mask : Member(Member(stream, "finalmask"), "tcp")) {
    if (const std::string type = Lower(Str(mask, "type")); !type.empty() && type != "fragment") {
      return MaskTrouble(type);
    }
  }
  const std::string network = XrayNetwork(outbound);
  if (network == "ws" || network == "websocket") {
    const Json& ws = Member(stream, "wsSettings");
    link.Add("type", "ws");
    link.Add("path", Str(ws, "path"));
    const std::string host = Str(ws, "host");
    link.Add("host", host.empty() ? FirstText(HostHeader(Member(ws, "headers"))) : host);
  } else if (network == "grpc" || network == "gun") {
    link.Add("type", "grpc");
    link.Add("serviceName", Str(Member(stream, "grpcSettings"), "serviceName"));
  } else if (network == "h2" || network == "http") {
    const Json& http = Member(stream, "httpSettings");
    link.Add("type", "http");
    link.Add("host", Join(List(http, "host")));
    link.Add("path", Str(http, "path"));
  } else if (network == "httpupgrade") {
    const Json& upgrade = Member(stream, "httpupgradeSettings");
    link.Add("type", "httpupgrade");
    link.Add("path", Str(upgrade, "path"));
    const std::string host = Str(upgrade, "host");
    link.Add("host", host.empty() ? FirstText(HostHeader(Member(upgrade, "headers"))) : host);
  } else if (PlainTcp(network)) {
    const Json& raw = Member(stream, "rawSettings");
    const Json& header = Member(raw.is_object() ? raw : Member(stream, "tcpSettings"), "header");
    if (Lower(Str(header, "type")) == "http") {
      const Json& request = Member(header, "request");
      link.Add("headerType", "http");
      link.Add("path", FirstText(List(request, "path")));
      link.Add("host", Join(HostHeader(Member(request, "headers"))));
    }
  } else {
    link.Add("type", network);  // kcp, xhttp: the parser says sing-box has none
  }
  return {};
}

// SOCKS and HTTP: sing-box has them over TCP, HTTP over TLS too.
std::string XrayPlain(const Json& outbound, LinkParts& link, bool socks) {
  const Json& stream = Member(outbound, "streamSettings");
  const std::string what = socks ? "SOCKS" : "HTTP";
  if (const std::string network = XrayNetwork(outbound); !PlainTcp(network)) {
    return what + " через " + network + " sing-box не поддерживает";
  }
  link.scheme = socks ? "socks5" : "http";
  const std::string security = Lower(Str(stream, "security"));
  if (security.empty() || security == "none") {
    return {};
  }
  if (socks || security == "reality") {
    return what + " через " + (security == "reality" ? "REALITY" : "TLS") + " sing-box не поддерживает";
  }
  link.scheme = "https";
  XrayTls(Member(stream, "tlsSettings"), link);
  return {};
}

// Hysteria 2: its password and its masks are the transport's.
std::string XrayHysteria(const Json& outbound, LinkParts& link) {
  const Json& stream = Member(outbound, "streamSettings");
  link.scheme = "hysteria2";
  link.userinfo = Str(Member(stream, "hysteriaSettings"), "auth");
  XrayTls(Member(stream, "tlsSettings"), link);
  for (const Json& mask : Member(Member(stream, "finalmask"), "udp")) {
    const Json& settings = Member(mask, "settings");
    const std::string type = Lower(Str(mask, "type"));
    if (type == "salamander") {
      link.Add("obfs", type);
      link.Add("obfs-password", Str(settings, "password"));
    } else if (type == "udphop") {
      link.Add("mport", Join(List(settings, "remotePorts")));
    } else if (!type.empty()) {
      return MaskTrouble(type);
    }
  }
  return {};
}

// What Xray does with traffic itself, no server behind it.
bool XrayLocal(const std::string& protocol) {
  return protocol.empty() || protocol == "freedom" || protocol == "direct" || protocol == "blackhole" ||
         protocol == "block" || protocol == "dns" || protocol == "loopback";
}

std::string XrayOutbound(const Json& outbound, const std::string& remarks, LinkParts& link) {
  const std::string protocol = Lower(Str(outbound, "protocol"));
  const Json& settings = Member(outbound, "settings");
  const std::string tag = Str(outbound, "tag");
  link.name = !remarks.empty() ? remarks : tag;
  if (protocol == "vless" || protocol == "vmess") {
    const Json& server = settings.contains("vnext") ? FirstOf(settings, "vnext") : settings;
    const Json& user = server.contains("users") ? FirstOf(server, "users") : server;
    link.scheme = protocol;
    link.host = Str(server, "address");
    link.port = Str(server, "port");
    link.userinfo = Str(user, "id");
    if (protocol == "vless") {
      link.Add("flow", Str(user, "flow"));
      link.Add("encryption", Str(user, "encryption"));
    } else {
      link.Add("encryption", Str(user, "security"));
      link.Add("aid", Str(user, "alterId"));
    }
    return XrayStream(outbound, link);
  }
  const Json& server = settings.contains("servers") ? FirstOf(settings, "servers") : settings;
  link.host = Str(server, "address");
  link.port = Str(server, "port");
  if (protocol == "trojan") {
    link.scheme = "trojan";
    link.userinfo = Str(server, "password");
    return XrayStream(outbound, link);
  }
  if (protocol == "shadowsocks") {
    link.scheme = "ss";
    link.userinfo = Str(server, "method") + ":" + Str(server, "password");
    return XrayStream(outbound, link);  // a transport it can't have here: the parser says so
  }
  if (protocol == "socks" || protocol == "http") {
    const Json& user = server.contains("users") ? FirstOf(server, "users") : server;
    const std::string name = Str(user, "user");
    const std::string pass = Str(user, "pass");
    link.userinfo = name.empty() && pass.empty() ? std::string() : name + ":" + pass;
    return XrayPlain(outbound, link, protocol == "socks");
  }
  if (protocol == "hysteria") {
    return XrayHysteria(outbound, link);
  }
  if (protocol == "wireguard") {
    const Json& peer = FirstOf(settings, "peers");
    link.scheme = "wireguard";
    SetEndpoint(Str(peer, "endpoint"), link);
    link.userinfo = Str(settings, "secretKey");
    link.Add("publickey", Str(peer, "publicKey"));
    link.Add("presharedkey", Str(peer, "preSharedKey"));
    link.Add("address", Join(List(settings, "address")));
    link.Add("mtu", Str(settings, "mtu"));
    link.Add("reserved", Join(List(settings, "reserved")));
    link.Add("allowedips", Join(List(peer, "allowedIPs")));
    link.Add("keepalive", Str(peer, "keepAlive"));
    return {};
  }
  return XrayLocal(protocol) ? std::string() : "протокол " + protocol + " sing-box не поддерживает";
}

void ImportXray(const Json& config, ImportItems& items) {
  const std::string remarks = Str(config, "remarks");
  // The servers' tags: an outbound may go through one. Through any other
  // (a "fragment" freedom, as half the configs have it) it goes by itself.
  std::unordered_set<std::string> tags;
  for (const Json& outbound : Member(config, "outbounds")) {
    if (!XrayLocal(Lower(Str(outbound, "protocol")))) {
      tags.insert(Str(outbound, "tag"));
    }
  }
  std::size_t servers = 0;
  for (const Json& outbound : Member(config, "outbounds")) {
    LinkParts link;
    std::string error = XrayOutbound(outbound, remarks, link);
    std::string through = Str(Member(Member(outbound, "streamSettings"), "sockopt"), "dialerProxy");
    if (through.empty()) {
      through = Str(Member(outbound, "proxySettings"), "tag");
    }
    if (error.empty() && !link.scheme.empty() && !through.empty() && tags.contains(through)) {
      error = ChainTrouble(through);
    }
    if (!link.scheme.empty() || !error.empty()) {
      ++servers;
    }
    // Several servers in one config under one "remarks": their tags tell them apart.
    if (servers > 1 && !remarks.empty() && !Str(outbound, "tag").empty()) {
      link.name = remarks + " " + Str(outbound, "tag");
    }
    Deliver(link, error, items);
  }
}

// ---- sing-box and SIP008 ----

void ImportSingBoxOutbound(const Json& outbound, ImportItems& items) {
  const std::string type = Str(outbound, "type");
  if (type.empty() || type == "selector" || type == "urltest" || type == "direct" || type == "block" ||
      type == "dns") {
    return;  // groups and the local ones: the config made around the servers has its own
  }
  items.outbounds.push_back(outbound.dump(-1, ' ', false, Json::error_handler_t::replace));
}

void ImportSip008(const Json& servers, ImportItems& items) {
  for (const Json& server : servers) {
    LinkParts link;
    link.scheme = "ss";
    link.host = Str(server, "server");
    link.port = Str(server, "server_port");
    link.userinfo = Str(server, "method") + ":" + Str(server, "password");
    link.name = Str(server, "remarks");
    if (std::string plugin = Str(server, "plugin"); !plugin.empty()) {
      if (const std::string opts = Str(server, "plugin_opts"); !opts.empty()) {
        plugin.append(";").append(opts);
      }
      link.Add("plugin", std::move(plugin));
    }
    Deliver(link, {}, items);
  }
}

bool HasMember(const Json& value, const char* key) { return value.is_object() && value.contains(key); }

void ImportValue(const Json& value, ImportItems& items, int depth) {
  if (depth > 2) {
    return;
  }
  if (value.is_array()) {
    for (const Json& item : value) {
      ImportValue(item, items, depth + 1);
    }
    return;
  }
  if (!value.is_object()) {
    return;
  }
  if (Member(value, "proxies").is_array() || Member(value, "proxy-providers").is_object()) {
    ImportClash(value, items);
    return;
  }
  if (const Json& outbounds = Member(value, "outbounds"); outbounds.is_array()) {
    const bool xray = std::any_of(outbounds.begin(), outbounds.end(),
                                  [](const Json& o) { return Member(o, "protocol").is_string(); });
    if (xray) {
      ImportXray(value, items);
      return;
    }
    // A sing-box config: whole (with inbounds) it's taken as it is; only
    // its servers, they get a config around them.
    const Json& inbounds = Member(value, "inbounds");
    if (!inbounds.is_array() || inbounds.empty()) {
      for (const Json& outbound : outbounds) {
        ImportSingBoxOutbound(outbound, items);
      }
      for (const Json& endpoint : Member(value, "endpoints")) {
        ImportSingBoxOutbound(endpoint, items);
      }
    }
    return;
  }
  if (const Json& servers = Member(value, "servers");
      servers.is_array() && !servers.empty() && HasMember(servers.front(), "method")) {
    ImportSip008(servers, items);
    return;
  }
  if (Member(value, "protocol").is_string() && HasMember(value, "settings")) {
    LinkParts link;
    const std::string error = XrayOutbound(value, Str(value, "remarks"), link);
    Deliver(link, error, items);
    return;
  }
  if (Member(value, "type").is_string() && (HasMember(value, "server") || HasMember(value, "peers"))) {
    ImportSingBoxOutbound(value, items);
  }
}

std::size_t Count(const ImportItems& items) {
  return items.links.size() + items.outbounds.size() + items.skipped.size() + items.urls.size();
}

// "<<: *base", "<<: [*one, *two]": what `out` doesn't say itself, the first of
// a list winning.
void Merge(const Json& base, Json& out) {
  if (base.is_array()) {
    for (const Json& one : base) {
      if (one.is_object()) {
        Merge(one, out);
      }
    }
  } else if (base.is_object()) {
    for (const auto& field : base.items()) {
      if (out.size() < kMaxYamlFields && !out.contains(field.key())) {
        out[field.key()] = field.value();
      }
    }
  }
}

// yaml-cpp's tree as JSON: scalars as strings, keys that aren't scalars dropped.
bool YamlToJson(const YAML::Node& node, Json& out, int depth, std::size_t& budget) {
  if (depth > kMaxYamlDepth || budget == 0) {
    return false;
  }
  --budget;
  switch (node.Type()) {
    case YAML::NodeType::Scalar:
      out = node.Scalar();
      return true;
    case YAML::NodeType::Sequence:
      out = Json::array();
      for (const YAML::Node& item : node) {
        Json converted;
        if (!YamlToJson(item, converted, depth + 1, budget)) {
          return false;
        }
        out.push_back(std::move(converted));
      }
      return true;
    case YAML::NodeType::Map: {
      out = Json::object();
      std::vector<Json> bases;
      for (const auto& entry : node) {
        if (!entry.first.IsScalar()) {
          continue;
        }
        Json converted;
        if (out.size() >= kMaxYamlFields || !YamlToJson(entry.second, converted, depth + 1, budget)) {
          return false;
        }
        if (entry.first.Scalar() == "<<") {
          bases.push_back(std::move(converted));
        } else {
          out[entry.first.Scalar()] = std::move(converted);
        }
      }
      for (const Json& base : bases) {
        Merge(base, out);
      }
      return true;
    }
    case YAML::NodeType::Null:
    case YAML::NodeType::Undefined:
      out = nullptr;
      return true;
  }
  return false;
}

std::string_view Trimmed(std::string_view text) {
  constexpr std::string_view kSpace = " \t\r\n\f\v";
  const std::size_t first = text.find_first_not_of(kSpace);
  return first == std::string_view::npos ? std::string_view()
                                         : text.substr(first, text.find_last_not_of(kSpace) - first + 1);
}

// A section of a WireGuard .conf: its names in lower case; a name repeated,
// as "Address" may be, has its values joined.
using WgSection = std::map<std::string, std::string>;

std::string Value(const WgSection& section, const std::string& name) {
  const auto it = section.find(name);
  return it == section.end() ? std::string() : it->second;
}

void ImportWireGuard(const WgSection& self, const std::vector<WgSection>& peers, ImportItems& items) {
  LinkParts link;
  const auto peer = std::ranges::find_if(peers, [](const WgSection& p) { return p.contains("endpoint"); });
  if (peer == peers.end()) {
    link.name = "WireGuard";
    Deliver(link, "в конфиге нет адреса сервера (Endpoint)", items);
    return;
  }
  link.scheme = "wireguard";
  SetEndpoint(Value(*peer, "endpoint"), link);
  link.userinfo = Value(self, "privatekey");
  link.Add("publickey", Value(*peer, "publickey"));
  link.Add("presharedkey", Value(*peer, "presharedkey"));
  link.Add("address", Value(self, "address"));
  link.Add("mtu", Value(self, "mtu"));
  link.Add("allowedips", Value(*peer, "allowedips"));
  link.Add("keepalive", Value(*peer, "persistentkeepalive"));
  Deliver(link, AmneziaTrouble([&](const std::string& key) { return Value(self, key); }), items);
}

}  // namespace

bool ImportWireGuardConf(std::string_view text, ImportItems& items) {
  struct Conf {
    WgSection self;
    std::vector<WgSection> peers;
  };
  std::deque<Conf> confs;
  WgSection* section = nullptr;
  while (!text.empty()) {
    const std::size_t end = std::min(text.find('\n'), text.size());
    std::string_view line = text.substr(0, end);
    text.remove_prefix(std::min(end + 1, text.size()));
    line = Trimmed(line.substr(0, line.find_first_of("#;")));
    if (line.starts_with('[')) {
      const std::string name = Lower(std::string(line));
      section = nullptr;
      if (name == "[interface]") {
        section = &confs.emplace_back().self;
      } else if (name == "[peer]" && !confs.empty()) {
        section = &confs.back().peers.emplace_back();
      }
    } else if (const std::size_t equals = line.find('=');
               section != nullptr && equals != std::string_view::npos) {
      std::string& value = (*section)[Lower(std::string(Trimmed(line.substr(0, equals))))];
      value.append(value.empty() ? "" : ",").append(Trimmed(line.substr(equals + 1)));
    }
  }
  bool found = false;
  for (const Conf& conf : confs) {
    if (conf.self.contains("privatekey")) {
      ImportWireGuard(conf.self, conf.peers, items);
      found = true;
    }
  }
  return found;
}

bool ImportJson(const Json& document, ImportItems& items) {
  ImportItems found;
  ImportValue(document, found, 0);
  if (Count(found) == 0) {
    return false;
  }
  const auto append = [](std::vector<std::string>& into, std::vector<std::string>& from) {
    into.insert(into.end(), std::make_move_iterator(from.begin()), std::make_move_iterator(from.end()));
  };
  append(items.links, found.links);
  append(items.outbounds, found.outbounds);
  append(items.skipped, found.skipped);
  std::unordered_set<std::string> seen;
  std::erase_if(found.urls, [&](const std::string& url) { return !seen.insert(url).second; });
  append(items.urls, found.urls);
  return true;
}

bool LooksLikeClashYaml(std::string_view text) {
  std::size_t line = 0;
  while (line < text.size()) {
    const std::string_view rest = text.substr(line);
    if (rest.starts_with("proxies:") || rest.starts_with("proxy-providers:")) {
      return true;
    }
    const std::size_t next = rest.find('\n');
    if (next == std::string_view::npos) {
      break;
    }
    line += next + 1;
  }
  return false;
}

bool ImportYaml(std::string_view text, ImportItems& items) {
  Json document = Json::object();
  try {
    const YAML::Node root = YAML::Load(std::string(text));
    if (!root.IsMap()) {
      return false;
    }
    std::size_t budget = kMaxYamlNodes;
    // The rest - rules, a hundred thousand of them at times - has no servers.
    for (const char* key : {"proxies", "proxy-providers"}) {
      if (const YAML::Node member = root[key];
          member.IsDefined() && !YamlToJson(member, document[key], 1, budget)) {
        return false;
      }
    }
  } catch (const std::exception&) {
    return false;  // not YAML after all (YAML::Exception), or too big for memory
  }
  return ImportJson(document, items);
}

}  // namespace sovereign::tray::detail
