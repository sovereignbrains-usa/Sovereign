#include "routing.h"

#include "config_sync.h"
#include "web_address.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <format>
#include <initializer_list>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace sovereign::tray {

namespace {

using Json = nlohmann::ordered_json;

// Russia's domain zones, in the form sing-box matches (punycode): ru, su, рф,
// рус, москва, moscow, tatar, дети, онлайн, сайт, орг.
constexpr std::array<std::string_view, 11> kRussianZones = {
    "ru", "su", "xn--p1ai", "xn--p1acf", "xn--80adxhks", "moscow", "tatar", "xn--d1acj3b", "xn--80asehdb",
    "xn--80aswg", "xn--c1avg"};

constexpr const char* kGeositeRu = "sov-geosite-ru";
constexpr const char* kGeositeGovRu = "sov-geosite-gov-ru";
constexpr const char* kGeoipRu = "sov-geoip-ru";
constexpr const char* kAds = "sov-ads";
// AdGuard DNS filter (~180 000 names: ads, trackers, Russian ones too) - the
// ads list beside sing-geosite's small one, made a rule-set here.
constexpr const char* kAdsAdGuard = "sov-ads-adguard";
constexpr std::string_view kAdGuardFilter = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt";
// AdGuard Cookie Notices filter, a browser's: its ~190 whole names are the
// consent windows' scripts. "sov-ads" in the tag: gocore/blocked.go says what
// it blocked the way it does for the ads lists.
constexpr const char* kCookieWindows = "sov-ads-cookies";
constexpr std::string_view kCookieFilter = "https://filters.adtidy.org/extension/ublock/filters/18.txt";

// The trackers: ShadowWhisperer's (~118 000 names of analytics, telemetry and
// fingerprinting, no ads) and Peter Lowe's classic one, from AdGuard's registry.
constexpr const char* kTrackersA = "sov-ads-trackers";
constexpr std::string_view kTrackersAFilter = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_69.txt";
constexpr const char* kTrackersB = "sov-ads-trackers-lowe";
constexpr std::string_view kTrackersBFilter = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_3.txt";
// The malware and the phishing: URLHaus' malicious hosts, Dandelion Sprout's
// anti-malware list, PhishTank and OpenPhish, DurableNapkin's scams (~37 000
// names in all). What a person never wants to open, so a site's break by it is
// rare and the switch is on.
constexpr const char* kMalwareA = "sov-ads-malware";
constexpr std::string_view kMalwareAFilter = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt";
constexpr const char* kMalwareB = "sov-ads-malware-dandelion";
constexpr std::string_view kMalwareBFilter = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_12.txt";
constexpr const char* kPhishing = "sov-ads-phishing";
constexpr std::string_view kPhishingFilter = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt";
constexpr const char* kScams = "sov-ads-scams";
constexpr std::string_view kScamsFilter = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_10.txt";


constexpr const char* kLocalDns = "sov-local";
constexpr std::string_view kServicePrefix = "sov-svc-";  // a service's list: sov-svc-<id>

// A service's addresses' list (ServiceInfo::geoip): sov-svc-<id>-ip.
std::string ServiceIpsTag(std::string_view id) { return std::string(kServicePrefix) + std::string(id) + "-ip"; }

// The names a service signs in through, sent its way with it: its own list leaves them out
// (geosite-google-gemini has gemini.google.com, not accounts.google.com), and a session seen
// from two addresses is shut.
constexpr std::array<std::string_view, 4> kGeminiCompanions = {"google.com", "googleapis.com", "gstatic.com",
                                                               "googleusercontent.com"};

// In Russia's zones, yet not Russian sites: Google signs a Russian account in through
// accounts.google.ru/accounts/SetSID - with the Russian sites blocked the sign-in to Google, and
// GitHub's "Sign in with Google", broke there (14.11.2026); sent apart from google.com it'd be one
// session from two addresses. Left out of the Russian sites' rules, they go where google.com goes.
constexpr std::array<std::string_view, 1> kNotRussian = {"google.ru"};

// A Russian sites' rule's match, but for kNotRussian.
Json ButNotRussian(Json match) {
  const Json foreign{{"domain_suffix", std::vector<std::string>(kNotRussian.begin(), kNotRussian.end())},
                     {"invert", true}};
  return Json{{"type", "logical"}, {"mode", "and"}, {"rules", Json::array({std::move(match), foreign})}};
}

// What people want sent elsewhere: shut to a VPS's country (video, AI) or
// wanted apart, or wanted directly (games, the system's updates). Each list
// checked to exist in sing-geosite (06.10.2026, the second half 08.10.2026).
// Telegram's addresses: its app dials them, not names (MTProto, no name to
// sniff) - sing-geoip has no such list, MetaCubeX's meta-rules-dat has.
constexpr std::string_view kTelegramIps = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/telegram.srs";

// Where Steam and the Epic Games launcher put games: Steam in every library's
// steamapps\common, on any drive; Epic in an "Epic Games" folder (its default -
// moved when installing, a game isn't found).
constexpr std::string_view kSteamGames = R"((?i)\\steamapps\\common\\)";
constexpr std::string_view kEpicGames = R"((?i)\\Epic Games\\)";

constexpr std::array<ServiceInfo, 31> kServices = {{
    {"yandex", "Яндекс", "yandex", {}, {}, {}},  // 30.10.2026, his: the only one he uses
    {"netflix", "Netflix", "netflix", {}, {}, {}},
    {"youtube", "YouTube", "youtube", {}, {}, {}},
    {"chatgpt", "ChatGPT", "openai", "ChatGPT.exe", {}, {}},
    {"gemini", "Gemini", "google-gemini", {}, {}, {}},
    {"claude", "Claude", "anthropic", {}, {}, {}},
    {"spotify", "Spotify", "spotify", "Spotify.exe", {}, {}},
    {"disney", "Disney+", "disney", {}, {}, {}},
    {"hbo", "HBO Max", "hbo", {}, {}, {}},
    {"primevideo", "Prime Video", "primevideo", {}, {}, {}},
    {"twitch", "Twitch", "twitch", {}, {}, {}},
    {"tiktok", "TikTok", "tiktok", {}, {}, {}},
    {"instagram", "Instagram", "instagram", {}, {}, {}},
    {"facebook", "Facebook", "facebook", {}, {}, {}},
    {"x", "X (Twitter)", "twitter", {}, {}, {}},
    {"discord", "Discord", "discord", "Discord.exe", {}, {}},
    {"telegram", "Telegram", "telegram", "Telegram.exe", kTelegramIps, {}},
    {"whatsapp", "WhatsApp", "whatsapp", "WhatsApp.exe,WhatsApp.Root.exe", {}, {}},
    {"google", "Google", "google", {}, {}, {}},
    {"perplexity", "Perplexity", "perplexity", "Perplexity.exe", {}, {}},
    {"grok", "Grok", "xai", {}, {}, {}},
    // Groq's API (groq.com), not xAI's Grok: it answers 403 to a Russian address while its hello
    // goes through, so a race keeps it directly (20.11.2026, his: «грок идёт напрямую»).
    {"groq", "Groq", "groq", {}, {}, {}},
    {"github", "GitHub", "github", "GitHubDesktop.exe", {}, {}},
    {"reddit", "Reddit", "reddit", {}, {}, {}},
    {"linkedin", "LinkedIn", "linkedin", {}, {}, {}},
    {"soundcloud", "SoundCloud", "soundcloud", {}, {}, {}},
    {"steam", "Steam", "steam", "steam.exe,steamwebhelper.exe", {}, kSteamGames},
    {"epicgames", "Epic Games", "epicgames", "EpicGamesLauncher.exe,EpicWebHelper.exe", {}, kEpicGames},
    {"microsoft", "Microsoft", "microsoft", {}, {}, {}},
    {"apple", "Apple", "apple", {}, {}, {}},
    // Not a site: the torrent clients (04.11.2026, his: if a provider forbids torrents, let the
    // client send them past it). No list, only the programs - sent "Напрямую" in a click.
    {"torrents", "Торрент-клиенты", {},
     "qbittorrent.exe,uTorrent.exe,utorrent.exe,BitTorrent.exe,transmission-qt.exe,deluge.exe,tixati.exe,BiglyBT.exe,"
     "Vuze.exe,Azureus.exe,FrostWire.exe,WebTorrent.exe",
     {}, {}},
}};

// The public resolvers a browser or a program talks DoH to on its own
// (RoutingSettings::closeDoh): their names, each with its subdomains
// (mozilla.cloudflare-dns.com, chrome.cloudflare-dns.com...), and the
// addresses Windows' own DoH and the apps dial without a name. The client's
// own DNS isn't routed (sing-box dials it itself), so it isn't hit by these.
constexpr std::array kDohNames = {
    "dns.google",          "dns.google.com",        "cloudflare-dns.com",   "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",             "dns.quad9.net",        "dns9.quad9.net",
    "dns10.quad9.net",     "dns11.quad9.net",       "doh.opendns.com",      "doh.familyshield.opendns.com",
    "dns.adguard.com",     "dns.adguard-dns.com",   "unfiltered.adguard-dns.com", "family.adguard-dns.com",
    "dns.nextdns.io",      "doh.cleanbrowsing.org", "dns.mullvad.net",      "doh.mullvad.net",
    "dns.controld.com",    "freedns.controld.com",  "doh.dns.sb",           "dns.alidns.com",
    "doh.pub",             "dns.twnic.tw",          "doh.libredns.gr",      "common.dot.dns.yandex.net",
    "safe.dot.dns.yandex.net", "family.dot.dns.yandex.net",                 "dns.comss.one",
    "router.comss.one",    "dns.malw.link",         "xbox-dns.ru",          "dns.dnswarden.com",
};
// Firefox asks it before turning DoH on by itself: no addresses - "this network filters, no DoH".
constexpr std::string_view kFirefoxCanary = "use-application-dns.net";
constexpr std::array kDohAddresses = {
    "1.1.1.1/32",         "1.0.0.1/32",         "1.1.1.2/32",          "1.0.0.2/32",         "1.1.1.3/32",
    "1.0.0.3/32",         "8.8.8.8/32",         "8.8.4.4/32",          "9.9.9.9/32",         "149.112.112.112/32",
    "9.9.9.10/32",        "9.9.9.11/32",        "94.140.14.14/32",     "94.140.15.15/32",    "94.140.14.140/32",
    "208.67.222.222/32",  "208.67.220.220/32",  "185.228.168.9/32",    "194.242.2.2/32",     "76.76.2.0/32",
    "2606:4700:4700::1111/128", "2606:4700:4700::1001/128", "2001:4860:4860::8888/128",
    "2001:4860:4860::8844/128", "2620:fe::fe/128",          "2620:fe::9/128",
};
constexpr int kDotPort = 853;  // DNS over TLS, and over QUIC on UDP

constexpr std::string_view kGeositeBase = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/";
constexpr std::string_view kGeoipBase = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/";

// A blocked name answered "no addresses" (NOERROR, no records). Not REFUSED,
// not NXDOMAIN: Windows asks every adapter's DNS at once and, on a negative
// answer from the tunnel's, waits for the Wi-Fi's - which strict routing
// blocks - for ~11 s (measured 03.10.2026, both rcodes alike); an answer with
// no addresses it takes at once. Every blocked ad host used to stall
// whatever waited for it.
void SetNoAddress(Json& rule) {
  rule["action"] = "predefined";
  rule["rcode"] = "NOERROR";
}
std::string Lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; });
  return out;
}

std::string Str(const Json& object, const char* key) {
  if (!object.is_object()) {
    return {};
  }
  const auto it = object.find(key);
  return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

std::vector<std::string> Strings(const Json& value) {
  std::vector<std::string> out;
  if (value.is_string()) {
    out.push_back(value.get<std::string>());
  } else if (value.is_array()) {
    for (const Json& item : value) {
      if (item.is_string()) {
        out.push_back(item.get<std::string>());
      }
    }
  }
  return out;
}

// The own frame's DNS strategy: IPv4 only, or nothing when IPv6 is allowed.
const char* DnsStrategy(const RoutingSettings& s) { return s.ipv4Only ? "ipv4_only" : nullptr; }

// A DNS rule for a name that goes out directly: the local DNS answers, and
// with no IPv6 on the computer only with IPv4 addresses - the whole dns block
// stays as the user set it (05.11.2026: ya.ru over IPv6 reset at once).
void ToLocalDns(Json& rule, const RoutingSettings& s) {
  rule["server"] = kLocalDns;
  if (s.directIpv4Only && !s.ipv4Only) {
    rule["strategy"] = "ipv4_only";
  }
}

const char* ActionName(RouteRule::Action action) {
  switch (action) {
    case RouteRule::Action::Direct: return "direct";
    case RouteRule::Action::Proxy: return "proxy";
    case RouteRule::Action::Block: return "block";
    case RouteRule::Action::Warp: return "warp";
  }
  return "direct";
}

// ActionName's way back; nullopt: none of them.
std::optional<RouteRule::Action> ActionNamed(std::string_view name) {
  for (const RouteRule::Action action :
       {RouteRule::Action::Direct, RouteRule::Action::Proxy, RouteRule::Action::Block, RouteRule::Action::Warp}) {
    if (name == ActionName(action)) {
      return action;
    }
  }
  return std::nullopt;
}

const char* WayName(ServiceRoute::Way way) {
  switch (way) {
    case ServiceRoute::Way::Warp: return "warp";
    case ServiceRoute::Way::Country: return "country";
    case ServiceRoute::Way::Direct: return "direct";
    case ServiceRoute::Way::Proxy: return "proxy";
    case ServiceRoute::Way::Block: return "block";
  }
  return "warp";
}

bool IsDigit(char c) { return c >= '0' && c <= '9'; }
bool IsHexDigit(char c) { return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

// A decimal number of at most `most`, no leading zero (Go's netip takes none).
bool IsNumberUpTo(std::string_view s, int most) {
  if (s.empty() || s.size() > 5 || (s.size() > 1 && s.front() == '0') || !std::all_of(s.begin(), s.end(), IsDigit)) {
    return false;
  }
  int n = 0;
  for (const char c : s) {
    n = n * 10 + (c - '0');
  }
  return n <= most;
}


bool IsTrue(const Json& object, const char* key) {
  if (!object.is_object()) {
    return false;
  }
  const auto it = object.find(key);
  return it != object.end() && it->is_boolean() && it->get<bool>();
}

// The name an outbound's transport asks the server for: WebSocket's Host header, HTTP Upgrade's
// and HTTP's host; "" with none, or with an address there. A port after the name is cut.
std::string TransportHost(const Json& outbound) {
  const auto it = outbound.find("transport");
  if (it == outbound.end() || !it->is_object()) {
    return {};
  }
  const Json& transport = *it;
  const std::string type = Str(transport, "type");
  std::vector<std::string> hosts;
  if (type == "ws") {
    if (const auto headers = transport.find("headers"); headers != transport.end() && headers->is_object()) {
      for (const auto& [name, value] : headers->items()) {
        if (name.size() == 4 && std::equal(name.begin(), name.end(), "host", [](char a, char b) {
              return std::tolower(static_cast<unsigned char>(a)) == b;
            })) {
          hosts = Strings(value);
          break;
        }
      }
    }
  } else if (type == "httpupgrade" || type == "http") {
    if (const auto host = transport.find("host"); host != transport.end()) {
      hosts = Strings(*host);
    }
  }
  if (hosts.empty()) {
    return {};
  }
  std::string host = hosts.front();
  if (const std::size_t colon = host.rfind(':'); colon != std::string::npos && host.find(':') == colon) {
    host.resize(colon);
  }
  if (host.empty() || IsIpv4(host) || IsIpv6(host) || host.front() == '[') {
    return {};
  }
  return host;
}

// A rule's token as an address: the ip_cidr value sing-box takes ("1.2.3.4/32", "2001:db8::/32") -
// one alone gets its /32 or /128, "1.2.3.4:443" and "[2001:db8::1]:443" lose the port (a rule has
// none); "" when it looks like one but isn't ("999.1.1.1", "10.0.0.0/33", "1::2::3"): sing-box
// refused the whole config over one (11.11.2026, review); nullopt: not an address - a name, maybe
// with a port ("cafe.de:443").
std::optional<std::string> IpCidr(std::string_view token) {
  std::string_view address = token;
  std::string_view bits;
  bool hadPort = false;
  if (address.starts_with('[')) {
    const std::size_t close = address.find(']');
    if (close == std::string_view::npos) {
      return std::nullopt;
    }
    const std::string_view rest = address.substr(close + 1);
    if (!rest.empty() && !(rest.starts_with(':') && IsNumberUpTo(rest.substr(1), 65535))) {
      return std::string();
    }
    address = address.substr(1, close - 1);
    return IsIpv6(address) ? std::optional<std::string>(std::string(address) + "/128") : std::string();
  }
  if (!std::all_of(address.begin(), address.end(), [](char c) { return IsHexDigit(c) || c == ':' || c == '.' || c == '/'; })) {
    return std::nullopt;
  }
  if (const std::size_t slash = address.find('/'); slash != std::string_view::npos) {
    bits = address.substr(slash + 1);
    address = address.substr(0, slash);
    if (bits.empty()) {
      bits = "-";  // "1.2.3.4/": no length - not one
    }
  }
  // "v4:port": the address.
  if (const std::size_t colon = address.find(':');
      bits.empty() && colon != std::string_view::npos && address.find(':', colon + 1) == std::string_view::npos &&
      std::count(address.begin(), address.begin() + static_cast<std::ptrdiff_t>(colon), '.') == 3) {
    if (!IsNumberUpTo(address.substr(colon + 1), 65535)) {
      return std::string();
    }
    address = address.substr(0, colon);
    hadPort = true;
  }
  const bool v4Like = std::all_of(address.begin(), address.end(), [](char c) { return IsDigit(c) || c == '.'; }) &&
                      std::count(address.begin(), address.end(), '.') == 3;
  if (IsIpv4(address)) {
    if (!bits.empty() && !IsNumberUpTo(bits, 32)) {
      return std::string();
    }
    return std::string(address) + "/" + std::string(bits.empty() ? "32" : bits);
  }
  if (!hadPort && address.find(':') != std::string_view::npos && IsIpv6(address)) {
    if (!bits.empty() && !IsNumberUpTo(bits, 128)) {
      return std::string();
    }
    return std::string(address) + "/" + std::string(bits.empty() ? "128" : bits);
  }
  // Four numbers, a port or a length, two colons and more: an address gone wrong. The rest -
  // "cafe.de", "ad:443" - a name.
  if (v4Like || hadPort || !bits.empty() || std::count(address.begin(), address.end(), ':') > 1) {
    return std::string();
  }
  return std::nullopt;
}

bool IsDomainChar(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'; }

// The selector traffic goes through: the one route.final names, else the first.
std::string MainSelector(const Json& config) {
  std::string final = config.contains("route") ? Str(config["route"], "final") : std::string();
  std::string first;
  if (config.contains("outbounds") && config["outbounds"].is_array()) {
    for (const Json& o : config["outbounds"]) {
      if (Str(o, "type") != "selector") {
        continue;
      }
      if (!final.empty() && Str(o, "tag") == final) {
        return final;
      }
      if (first.empty()) {
        first = Str(o, "tag");
      }
    }
  }
  return first;
}

// The servers' own host names (not addresses), and the names their ECH
// configs are fetched under: sing-box asks the DNS router for both, and
// through the proxy a server's name would need that very server.
std::vector<std::string> ServerNames(const Json& config) {
  std::set<std::string> names;
  const auto add = [&](const std::string& host) {
    const bool letters = std::any_of(host.begin(), host.end(), [](char ch) { return std::isalpha(static_cast<unsigned char>(ch)) != 0; });
    if (letters && host.find(':') == std::string::npos) {
      names.insert(Lower(host));
    }
  };
  for (const char* list : {"outbounds", "endpoints"}) {
    if (!config.contains(list) || !config[list].is_array()) {
      continue;
    }
    for (const Json& o : config[list]) {
      if (!o.is_object()) {
        continue;
      }
      add(Str(o, "server"));
      if (const auto tls = o.find("tls"); tls != o.end() && tls->is_object()) {
        if (const auto ech = tls->find("ech"); ech != tls->end() && ech->is_object()) {
          add(Str(*ech, "query_server_name"));
        }
      }
      if (const auto peers = o.find("peers"); peers != o.end() && peers->is_array()) {
        for (const Json& peer : *peers) {
          add(Str(peer, "address"));
        }
      }
    }
  }
  return {names.begin(), names.end()};
}

// The outbounds by their tag; of two by one tag (sing-box takes no such config) the first.
using ByTag = std::unordered_map<std::string, const Json*>;

ByTag TagsOf(const Json& outbounds) {
  ByTag tags;
  tags.reserve(outbounds.size());
  for (const Json& o : outbounds) {
    tags.try_emplace(Str(o, "tag"), &o);
  }
  return tags;
}

void AddGroupServers(const ByTag& tags, const std::string& tag, std::vector<std::string>& out,
                     std::unordered_set<std::string>& listed, int depth) {
  const auto found = tags.find(tag);
  if (found == tags.end()) {
    return;
  }
  const Json& o = *found->second;
  const std::string type = Str(o, "type");
  if (type != "selector" && type != "urltest") {
    if (type != "direct" && type != "block" && listed.insert(tag).second) {
      out.push_back(tag);
    }
    return;
  }
  if (depth < 4 && o.contains("outbounds")) {
    for (const std::string& member : Strings(o["outbounds"])) {
      AddGroupServers(tags, member, out, listed, depth + 1);
    }
  }
}

// The servers behind a group, groups inside it expanded, in order, each once:
// the selector "proxy" -> "auto" and the servers -> the servers. By an index of
// the tags: looked for among all the outbounds, each member of each group, a
// subscription of 1500 servers took 200 ms (30.12.2026).
std::vector<std::string> GroupServers(const ByTag& tags, const std::string& group) {
  std::vector<std::string> out;
  std::unordered_set<std::string> listed;
  AddGroupServers(tags, group, out, listed, 0);
  return out;
}

// Whether every server behind `proxy` carries UDP as UDP - Hysteria, TUIC:
// QUIC goes through them as well as anything. Through any other (VLESS,
// Trojan, AnyTLS, Shadowsocks over TCP...) it'd be UDP packed in TCP.
bool ServersCarryQuic(const Json& outbounds, const std::string& proxy) {
  const ByTag tags = TagsOf(outbounds);
  const std::vector<std::string> servers = proxy.empty() ? std::vector<std::string>() : GroupServers(tags, proxy);
  return !servers.empty() && std::all_of(servers.begin(), servers.end(), [&](const std::string& tag) {
    const std::string type = Str(*tags.at(tag), "type");
    return type == "hysteria" || type == "hysteria2" || type == "tuic";
  });
}

bool BlockQuic(const RoutingSettings& s, const Json& config) {
  if (s.quic != RoutingSettings::Quic::Auto) {
    return s.quic == RoutingSettings::Quic::Block;
  }
  return !config.contains("outbounds") || !config["outbounds"].is_array() ||
         !ServersCarryQuic(config["outbounds"], MainSelector(config));
}

// Only the window's programs go through the VPN, the rest directly.
bool OnlyApps(const RoutingSettings& s) { return s.appsMode == AppsMode::Include && !s.apps.empty(); }

bool IsEmpty(const RouteRule& r) {
  return r.domains.empty() && r.keywords.empty() && r.ips.empty() && r.processes.empty();
}

// Each thing of `taken` out of every rule but the one at `keep`; a rule left with nothing goes.
// Where the rule at `keep` is now.
std::size_t TakeOut(std::vector<RouteRule>& rules, const RouteRule& taken, std::size_t keep) {
  const auto without = [](std::vector<std::string>& from, const std::vector<std::string>& these) {
    std::erase_if(from, [&](const std::string& s) { return std::find(these.begin(), these.end(), s) != these.end(); });
  };
  for (std::size_t i = rules.size(); i-- > 0;) {
    if (i == keep) {
      continue;
    }
    RouteRule& r = rules[i];
    without(r.domains, taken.domains);
    without(r.keywords, taken.keywords);
    without(r.ips, taken.ips);
    std::erase_if(r.processes, [&](const std::string& p) {
      return std::any_of(taken.processes.begin(), taken.processes.end(),
                         [&](const std::string& t) { return Lower(p) == Lower(t); });
    });
    if (IsEmpty(r)) {
      rules.erase(rules.begin() + static_cast<std::ptrdiff_t>(i));
      keep -= i < keep ? 1 : 0;
    }
  }
  return keep;
}

std::set<std::string> Tags(const Json& list) {
  std::set<std::string> tags;
  if (list.is_array()) {
    for (const Json& item : list) {
      if (const std::string tag = Str(item, "tag"); !tag.empty()) {
        tags.insert(tag);
      }
    }
  }
  return tags;
}

// The system's resolver, for the name of a DNS server the user typed by name.
constexpr const char* kBootstrapDns = "sov-bootstrap";

// A typed DNS server as sing-box takes it, tagged `tag`.
Json CustomDnsServer(const CustomDns& dns, const std::string& tag) {
  Json server{{"type", dns.type}, {"tag", tag}, {"server", dns.host}, {"server_port", dns.port}};
  if (dns.type == "https") {
    server["path"] = dns.path;
  }
  if (dns.named) {
    server["domain_resolver"] = kBootstrapDns;
  }
  return server;
}

// The server through the VPN, by the outbound `detour`: an encrypted one by
// its address, or the user's own (one that doesn't parse: Cloudflare's).
Json RemoteDnsServer(RoutingSettings::RemoteDns dns, const std::string& custom, const std::string& detour) {
  const char* address = dns == RoutingSettings::RemoteDns::Google  ? "8.8.8.8"
                        : dns == RoutingSettings::RemoteDns::Quad9 ? "9.9.9.9"
                                                                    : "1.1.1.1";
  Json server{{"type", "https"}, {"tag", "remote"}, {"server", address}};
  if (dns == RoutingSettings::RemoteDns::Custom) {
    if (const auto own = ParseCustomDns(custom)) {
      server = CustomDnsServer(*own, "remote");
    }
  }
  server["detour"] = detour;
  return server;
}

// The local server: an encrypted one by its address, the system's, or the
// user's own (one that doesn't parse: Cloudflare's, as Auto). The local
// network closed, not the system's: its resolver is mostly the router, shut
// out (RoutingSettings::lanClosed) - Auto's instead.
Json LocalDnsServer(RoutingSettings::LocalDns local, const std::string& custom, bool lanClosed) {
  if (lanClosed && local == RoutingSettings::LocalDns::System) {
    local = RoutingSettings::LocalDns::Auto;
  }
  if (local == RoutingSettings::LocalDns::Custom) {
    if (const auto dns = ParseCustomDns(custom)) {
      return CustomDnsServer(*dns, kLocalDns);
    }
    local = RoutingSettings::LocalDns::Auto;
  }
  if (const std::string_view address = LocalDnsAddress(local); !address.empty()) {
    return Json{{"type", "https"}, {"tag", kLocalDns}, {"server", std::string(address)}};
  }
  return Json{{"type", "local"}, {"tag", kLocalDns}};
}

// The servers a name of which is resolved first get the system's resolver
// to do it - with the local network closed, Auto's encrypted one (as
// LocalDnsServer).
void AddBootstrapDns(Json& servers, bool lanClosed) {
  const bool wanted = std::any_of(servers.begin(), servers.end(), [](const Json& s) {
    return s.is_object() && Str(s, "domain_resolver") == kBootstrapDns;
  });
  if (wanted && !Tags(servers).contains(kBootstrapDns)) {
    servers.push_back(lanClosed ? Json{{"type", "https"},
                                       {"tag", kBootstrapDns},
                                       {"server", std::string(LocalDnsAddress(RoutingSettings::LocalDns::Auto))}}
                                : Json{{"type", "local"}, {"tag", kBootstrapDns}});
  }
}

// `items` into `list` at `at`.
void Prepend(Json& list, std::vector<Json> items, std::size_t at) {
  Json out = Json::array();
  for (std::size_t i = 0; i < at && i < list.size(); ++i) {
    out.push_back(std::move(list[i]));
  }
  for (Json& item : items) {
    out.push_back(std::move(item));
  }
  for (std::size_t i = at; i < list.size(); ++i) {
    out.push_back(std::move(list[i]));
  }
  list = std::move(out);
}

// A DNS rule sing-box reads the old way (an address filter, a strategy) - it
// can't sit next to evaluate; nor one already using answers. A rule set can't
// be told from here (one of addresses is a filter too): the core decides, and
// the tray builds the config again without the layout if it's refused.
bool OldStyleDnsRule(const Json& rule) {
  static constexpr std::array kKeys = {"ip_cidr",        "ip_is_private",   "ip_accept_any", "rule_set_ip_cidr_accept_empty",
                                       "rule_set_ipcidr_accept_empty", "match_response", "response_rcode",
                                       "response_answer", "response_ns",     "response_extra", "race", "strategy"};
  if (!rule.is_object()) {
    return true;
  }
  for (const char* key : kKeys) {
    if (rule.contains(key)) {
      return true;
    }
  }
  if (const std::string action = Str(rule, "action"); action == "evaluate" || action == "respond") {
    return true;
  }
  if (rule.contains("rules")) {
    for (const Json& sub : rule.at("rules")) {
      if (OldStyleDnsRule(sub)) {
        return true;
      }
    }
  }
  return false;
}

// Typos answered "no addresses" too: their NXDOMAIN kept Windows waiting
// ~11 s just as a blocked name's did (see SetNoAddress). Only the answer tells
// a typo, so a rule sending names to a server becomes three: ask it
// (evaluate), NXDOMAIN -> no addresses, else its answer (respond under the
// same condition: a failed query fails, as the route's did, instead of falling
// to later rules). The final server gets the three at the end. Fakeip routes
// stay - evaluate can't use them, and they never answer NXDOMAIN.
void AnswerTyposAtOnce(Json& dns) {
  static constexpr std::array kActionKeys = {"action",        "server",  "disable_cache", "disable_optimistic_cache",
                                             "rewrite_ttl",   "timeout", "client_subnet", "remove_client_subnet",
                                             "speculative"};
  Json& rules = dns["rules"];
  std::set<std::string> fakeip;
  std::string final = Str(dns, "final");
  for (const Json& server : dns["servers"]) {
    if (Str(server, "type") == "fakeip") {
      fakeip.insert(Str(server, "tag"));
    }
    if (final.empty()) {
      final = Str(server, "tag");
    }
  }
  if (final.empty() || fakeip.contains(final) || std::ranges::any_of(rules, OldStyleDnsRule)) {
    return;
  }
  Json out = Json::array();
  const auto ask = [&out](Json evaluate) {
    Json respond = evaluate;
    for (const char* key : kActionKeys) {
      respond.erase(key);
    }
    respond["action"] = "respond";
    evaluate["action"] = "evaluate";
    Json typo{{"match_response", true}, {"response_rcode", "NXDOMAIN"}};
    SetNoAddress(typo);
    out.push_back(std::move(evaluate));
    out.push_back(std::move(typo));
    out.push_back(std::move(respond));
  };
  for (Json& rule : rules) {
    if (const std::string action = Str(rule, "action");
        (action.empty() || action == "route") && !fakeip.contains(Str(rule, "server"))) {
      ask(std::move(rule));
    } else {
      out.push_back(std::move(rule));
    }
  }
  ask(Json{{"server", final}});
  rules = std::move(out);
}

// Before each run of the rules that send elsewhere than directly, a refusal of the QUIC they'd
// take: the general one stands after them, and a site or a service sent through the servers had
// its QUIC packed in their TCP all the same (before 0.6.114).
void RefuseQuic(std::vector<Json>& rules, const std::string& direct) {
  const Json quic{{"protocol", "quic"}};
  std::vector<Json> out;
  bool in = false;  // in a run: it has its refusal
  for (std::size_t i = 0; i < rules.size(); ++i) {
    const auto away = [&](const Json& r) { return r.contains("outbound") && Str(r, "outbound") != direct; };
    if (!away(rules[i])) {
      in = false;
    } else if (!in) {
      in = true;
      Json taken = Json::array();
      for (std::size_t k = i; k < rules.size() && away(rules[k]); ++k) {
        Json match = rules[k];
        match.erase("outbound");
        taken.push_back(std::move(match));
      }
      Json either = taken.size() == 1 ? taken[0] : Json{{"type", "logical"}, {"mode", "or"}, {"rules", taken}};
      out.push_back(Json{{"type", "logical"},
                         {"mode", "and"},
                         {"rules", Json::array({quic, std::move(either)})},
                         {"action", "reject"}});
    }
    out.push_back(std::move(rules[i]));
  }
  rules = std::move(out);
}

// The bytes of an address IsIpv4 takes: four.
std::string Ipv4Bytes(std::string_view s) {
  std::string out;
  for (;;) {
    const std::size_t dot = s.find('.');
    const std::string_view part = s.substr(0, dot);
    unsigned n = 0;
    std::from_chars(part.data(), part.data() + part.size(), n);
    out += static_cast<char>(n);
    if (dot == std::string_view::npos) {
      return out;
    }
    s.remove_prefix(dot + 1);
  }
}

// The bytes of one side of an IPv6 address' "::", or of a whole one.
std::string Ipv6Bytes(std::string_view s) {
  std::string out;
  while (!s.empty()) {
    const std::size_t colon = s.find(':');
    const std::string_view group = s.substr(0, colon);
    if (group.find('.') != std::string_view::npos) {
      out += Ipv4Bytes(group);
    } else {
      unsigned n = 0;
      std::from_chars(group.data(), group.data() + group.size(), n, 16);
      out += static_cast<char>(n >> 8U);
      out += static_cast<char>(n & 0xFFU);
    }
    s.remove_prefix(colon == std::string_view::npos ? s.size() : colon + 1);
  }
  return out;
}

// `bytes` with what's past the first `bits` bits cleared.
std::string Network(std::string bytes, unsigned bits) {
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    const auto before = static_cast<unsigned>(i * 8);
    const unsigned kept = bits > before ? (std::min)(bits - before, 8U) : 0U;
    bytes[i] = static_cast<char>(static_cast<unsigned char>(bytes[i]) & (0xFF00U >> kept));
  }
  return bytes;
}

// A range of addresses by its bytes: four of them in an IPv4 one, sixteen in an IPv6 one.
struct IpRange {
  std::string bytes;
  unsigned bits = 0;
};

// Of an address or a range as rules keep them (IpCidr); nullopt: neither.
std::optional<IpRange> RangeOf(std::string_view text) {
  const std::size_t slash = text.find('/');
  const std::string_view address = text.substr(0, slash);
  IpRange range;
  if (IsIpv4(address)) {
    range.bytes = Ipv4Bytes(address);
  } else if (IsIpv6(address)) {
    const std::size_t gap = address.find("::");
    range.bytes = Ipv6Bytes(address.substr(0, gap));
    if (gap != std::string_view::npos) {
      const std::string tail = Ipv6Bytes(address.substr(gap + 2));
      range.bytes.resize(16 - tail.size());
      range.bytes += tail;
    }
  } else {
    return std::nullopt;
  }
  range.bits = static_cast<unsigned>(range.bytes.size() * 8);
  if (slash != std::string_view::npos) {
    const std::string_view length = text.substr(slash + 1);
    unsigned bits = 0;
    const auto read = std::from_chars(length.data(), length.data() + length.size(), bits);
    if (read.ec != std::errc() || read.ptr != length.data() + length.size() || bits > range.bits) {
      return std::nullopt;
    }
    range.bits = bits;
  }
  range.bytes = Network(std::move(range.bytes), range.bits);
  return range;
}

// Whether all of a range is what sing-box's ip_is_private takes: the frame sends that directly,
// ahead of the user's rules.
bool IsLocalRange(const std::string& text) {
  static const std::vector<IpRange> kLocal = [] {
    std::vector<IpRange> out;
    for (const char* range : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                              "224.0.0.0/4", "0.0.0.0/32", "fc00::/7", "fe80::/10", "ff00::/8", "::1/128", "::/128"}) {
      if (auto parsed = RangeOf(range)) {
        out.push_back(std::move(*parsed));
      }
    }
    return out;
  }();
  const std::optional<IpRange> range = RangeOf(text);
  return range && std::any_of(kLocal.begin(), kLocal.end(), [&](const IpRange& local) {
    return local.bytes.size() == range->bytes.size() && local.bits <= range->bits &&
           Network(range->bytes, local.bits) == local.bytes;
  });
}

// The sites of the user's rules (their programs left out) in the order they act. As they were
// added, but for one thing: what is narrower goes ahead of the broader that goes another way -
// "mail.google.com directly" added after "google.com through the VPN" never acted, and nothing
// said so (29.12.2026, review). Narrower: a name under a name, a name or a word that holds a word,
// a range within a range. Nothing of the kind: the rules as they are.
std::vector<RouteRule> SitesInOrder(const std::vector<RouteRule>& rules) {
  enum class Kind : std::uint8_t { Name, Word, Range };
  struct Thing {
    Kind kind = Kind::Name;
    std::string text;
    std::size_t rule = 0;                // the first one that has it: the others never act on it
    std::vector<std::size_t> broader;    // the things that take all this one does
    std::vector<std::size_t> narrower;   // the other way round
    std::size_t moved = 0;               // the round it was put ahead in, from 1
    bool placed = false;
  };
  std::vector<Thing> things;
  std::vector<std::vector<std::size_t>> own(rules.size());
  std::vector<std::size_t> words;
  std::map<std::string, std::size_t> known;  // by the kind's letter and the thing
  const auto rangeKey = [](const std::string& bytes, unsigned bits) { return "r" + bytes + static_cast<char>(bits); };
  const auto take = [&](Kind kind, const std::string& text, std::string key, std::size_t rule) {
    if (!known.emplace(std::move(key), things.size()).second) {
      return;
    }
    if (kind == Kind::Word) {
      words.push_back(things.size());
    }
    own[rule].push_back(things.size());
    Thing thing{};
    thing.kind = kind;
    thing.text = text;
    thing.rule = rule;
    things.push_back(std::move(thing));
  };
  for (std::size_t i = 0; i < rules.size(); ++i) {
    for (const std::string& name : rules[i].domains) {
      take(Kind::Name, name, "n" + name, i);
    }
    for (const std::string& word : rules[i].keywords) {
      take(Kind::Word, word, "w" + word, i);
    }
    for (const std::string& ip : rules[i].ips) {
      const std::optional<IpRange> range = RangeOf(ip);
      take(Kind::Range, ip, range ? rangeKey(range->bytes, range->bits) : "r" + ip, i);
    }
  }
  for (std::size_t i = 0; i < things.size(); ++i) {
    const auto under = [&](std::size_t broader) {
      things[i].broader.push_back(broader);
      things[broader].narrower.push_back(i);
    };
    const std::string& text = things[i].text;
    if (things[i].kind == Kind::Range) {
      if (const std::optional<IpRange> range = RangeOf(text)) {
        for (unsigned bits = range->bits; bits-- > 0;) {
          if (const auto it = known.find(rangeKey(Network(range->bytes, bits), bits)); it != known.end()) {
            under(it->second);
          }
        }
      }
      continue;
    }
    if (things[i].kind == Kind::Name) {
      for (std::size_t dot = text.find('.'); dot != std::string::npos; dot = text.find('.', dot + 1)) {
        if (const auto it = known.find("n" + text.substr(dot + 1)); it != known.end()) {
          under(it->second);
        }
      }
    }
    for (const std::size_t word : words) {
      if (word != i && text.find(things[word].text) != std::string::npos) {
        under(word);
      }
    }
  }

  std::vector<RouteRule> out;
  const auto put = [](RouteRule& into, const Thing& thing) {
    (thing.kind == Kind::Name ? into.domains : thing.kind == Kind::Word ? into.keywords : into.ips).push_back(thing.text);
  };
  for (std::size_t i = 0; i < rules.size(); ++i) {
    // What goes ahead of this rule: all under its things that goes another way, and all under that.
    std::vector<std::size_t> ahead;
    const auto pull = [&](std::size_t broader, bool all) {
      for (const std::size_t n : things[broader].narrower) {
        if (!things[n].placed && (all || rules[things[n].rule].action != rules[i].action)) {
          things[n].placed = true;
          things[n].moved = i + 1;
          ahead.push_back(n);
        }
      }
    };
    for (const std::size_t t : own[i]) {
      pull(t, false);
    }
    for (std::size_t k = 0, first = ahead.size(); k < first; ++k) {
      pull(ahead[k], true);
    }
    // The narrowest first; those of one way together.
    std::vector<std::pair<std::size_t, std::size_t>> order;  // how many of `ahead` it is under, itself
    order.reserve(ahead.size());
    for (const std::size_t n : ahead) {
      order.emplace_back(static_cast<std::size_t>(std::count_if(things[n].broader.begin(), things[n].broader.end(),
                                                                [&](std::size_t b) { return things[b].moved == i + 1; })),
                         n);
    }
    std::sort(order.begin(), order.end(), [&](const auto& a, const auto& b) {
      const auto way = [&](std::size_t n) { return rules[things[n].rule].action; };
      return a.first != b.first             ? a.first > b.first
             : way(a.second) != way(b.second) ? way(a.second) < way(b.second)
                                              : a.second < b.second;
    });
    std::size_t from = out.size();
    for (const auto& [deep, n] : order) {
      const RouteRule::Action action = rules[things[n].rule].action;
      if (out.size() == from || out.back().action != action) {
        out.emplace_back();
        out.back().action = action;
      }
      put(out.back(), things[n]);
    }
    RouteRule rest;
    rest.action = rules[i].action;
    for (const std::size_t t : own[i]) {
      if (!things[t].placed) {
        things[t].placed = true;
        put(rest, things[t]);
      }
    }
    if (!IsEmpty(rest)) {
      out.push_back(std::move(rest));
    }
  }
  return out;
}

}  // namespace

bool SameThings(const RouteRule& a, const RouteRule& b) {
  return a.domains == b.domains && a.keywords == b.keywords && a.ips == b.ips &&
         std::equal(a.processes.begin(), a.processes.end(), b.processes.begin(), b.processes.end(),
                    [](const std::string& x, const std::string& y) { return Lower(x) == Lower(y); });
}

nlohmann::json RoutingToJson(const RoutingSettings& s) {
  nlohmann::json rules = nlohmann::json::array();
  for (const RouteRule& r : s.rules) {
    nlohmann::json rule = {{"domains", r.domains},
                           {"keywords", r.keywords},
                           {"ips", r.ips},
                           {"processes", r.processes},
                           {"action", ActionName(r.action)}};
    if (!r.name.empty()) {
      rule["name"] = r.name;
    }
    if (r.pass) {
      rule["pass"] = true;
    }
    rules.push_back(std::move(rule));
  }
  nlohmann::json services = nlohmann::json::array();
  for (const ServiceRoute& r : s.services) {
    nlohmann::json service = {{"id", r.id}, {"way", WayName(r.way)}};
    if (r.way == ServiceRoute::Way::Country) {
      service["country"] = r.country;
    }
    services.push_back(std::move(service));
  }
  return {{"russia", s.russia ? ActionName(*s.russia) : "off"},
          {"blockAds", s.blockAds},
          {"cookieWindows", s.cookieWindows},
          {"trackers", s.trackers},
          {"malware", s.malware},
          {"closeDoh", s.closeDoh},
          {"quic", s.quic == RoutingSettings::Quic::Block   ? "block"
                   : s.quic == RoutingSettings::Quic::Allow ? "allow"
                                                            : "auto"},
          {"hysteriaMbps", s.hysteriaMbps},
          {"finalDirect", s.finalDirect},
          {"smart", s.smart},
          {"remoteDns", s.remoteDns == RoutingSettings::RemoteDns::Google     ? "google"
                        : s.remoteDns == RoutingSettings::RemoteDns::Quad9    ? "quad9"
                        : s.remoteDns == RoutingSettings::RemoteDns::Auto     ? "auto"
                        : s.remoteDns == RoutingSettings::RemoteDns::Custom   ? "custom"
                                                                               : "cloudflare"},
          {"remoteDnsCustom", s.remoteDnsCustom},
          {"localDns", s.localDns == RoutingSettings::LocalDns::Google   ? "google"
                       : s.localDns == RoutingSettings::LocalDns::System ? "system"
                       : s.localDns == RoutingSettings::LocalDns::Quad9  ? "quad9"
                       : s.localDns == RoutingSettings::LocalDns::Yandex ? "yandex"
                       : s.localDns == RoutingSettings::LocalDns::Auto   ? "auto"
                       : s.localDns == RoutingSettings::LocalDns::Custom ? "custom"
                                                                          : "cloudflare"},
          {"localDnsCustom", s.localDnsCustom},
          {"ipv4Only", s.ipv4Only},
          {"rules", std::move(rules)},
          {"passMarked", true},  // the rules carry "pass" (0.6.14): none to guess at reading
          {"services", std::move(services)},
          {"warp", s.warp},
              {"warpAccount", s.warpAccount ? WarpToJson(*s.warpAccount) : nlohmann::json()}};
}

RoutingSettings RoutingFromJson(const nlohmann::json& json) {
  RoutingSettings s;
  if (!json.is_object()) {
    return s;
  }
  const auto flag = [&](const char* key, bool& into) {
    if (const auto it = json.find(key); it != json.end() && it->is_boolean()) {
      into = it->get<bool>();
    }
  };
  const auto text = [&](const char* key) {
    const auto it = json.find(key);
    return it != json.end() && it->is_string() ? it->get<std::string>() : std::string();
  };
  // "russiaDirect" before 0.5.36: on is directly, off no way of their own.
  bool russiaDirect = true;
  flag("russiaDirect", russiaDirect);
  s.russia = russiaDirect ? std::optional(RouteRule::Action::Direct) : std::nullopt;
  if (const std::string russia = text("russia"); russia == "off") {
    s.russia.reset();
  } else if (const auto action = ActionNamed(russia)) {
    s.russia = action;
  }
  flag("blockAds", s.blockAds);
  flag("cookieWindows", s.cookieWindows);
  flag("trackers", s.trackers);
  flag("malware", s.malware);
  flag("closeDoh", s.closeDoh);
  // "blockQuic" before 0.4.56: off stays off; on, the default, is auto now.
  bool blockQuic = true;
  flag("blockQuic", blockQuic);
  s.quic = blockQuic ? RoutingSettings::Quic::Auto : RoutingSettings::Quic::Allow;
  if (const std::string quic = text("quic"); quic == "auto" || quic == "block" || quic == "allow") {
    s.quic = quic == "block"   ? RoutingSettings::Quic::Block
             : quic == "allow" ? RoutingSettings::Quic::Allow
                               : RoutingSettings::Quic::Auto;
  }
  if (const auto it = json.find("hysteriaMbps"); it != json.end() && it->is_number_integer()) {
    s.hysteriaMbps = static_cast<int>(std::clamp<std::int64_t>(it->get<std::int64_t>(), 0, 10000));
  }
  flag("finalDirect", s.finalDirect);
  // ("smart" is still written, for an older version to read back.) "Напрямую" alone (only the list «Через VPN» through it) is gone since 0.6.19: it's
  // «в обход блокировок» - the same lists, directly what opens so, the rest through the VPN.
  s.smart = s.finalDirect;
  flag("ipv4Only", s.ipv4Only);
  if (const auto it = json.find("services"); it != json.end() && it->is_array()) {
    for (const nlohmann::json& item : *it) {
      const std::string id = Str(item, "id");
      const bool known = FindService(id) != nullptr;
      const bool twice = std::any_of(s.services.begin(), s.services.end(), [&](const ServiceRoute& r) { return r.id == id; });
      if (known && !twice) {
        const std::string way = Str(item, "way");
        const std::string country = Str(item, "country");
        if (way == "country" && IsCountryCode(country)) {
          s.services.push_back({.id = id, .way = ServiceRoute::Way::Country, .country = country});
        } else {
          // "country" without one, or a way unknown: through WARP, as before 0.4.50.
          const ServiceRoute::Way parsed = way == "direct"  ? ServiceRoute::Way::Direct
                                           : way == "proxy" ? ServiceRoute::Way::Proxy
                                           : way == "block" ? ServiceRoute::Way::Block
                                                            : ServiceRoute::Way::Warp;
          s.services.push_back({.id = id, .way = parsed, .country = {}});
        }
      }
    }
  }
  flag("warp", s.warp);
  if (const auto it = json.find("warpAccount"); it != json.end()) {
    s.warpAccount = WarpFromJson(*it);
  }
  // A typed address kept only while it parses (300: a URL, not a page).
  const auto custom = [&](const char* key) {
    std::string value = text(key).substr(0, 300);
    return ParseCustomDns(value) ? value : std::string();
  };
  s.remoteDnsCustom = custom("remoteDnsCustom");
  s.localDnsCustom = custom("localDnsCustom");
  // Nothing said (before 0.4.84, or a new install): auto.
  const std::string remote = text("remoteDns");
  s.remoteDns = remote == "google"       ? RoutingSettings::RemoteDns::Google
                : remote == "quad9"      ? RoutingSettings::RemoteDns::Quad9
                : remote == "cloudflare" ? RoutingSettings::RemoteDns::Cloudflare
                : remote == "custom" && !s.remoteDnsCustom.empty() ? RoutingSettings::RemoteDns::Custom
                                                                    : RoutingSettings::RemoteDns::Auto;
  const std::string local = text("localDns");
  s.localDns = local == "google"       ? RoutingSettings::LocalDns::Google
               : local == "system"     ? RoutingSettings::LocalDns::System
               : local == "quad9"      ? RoutingSettings::LocalDns::Quad9
               : local == "yandex"     ? RoutingSettings::LocalDns::Yandex
               : local == "cloudflare" ? RoutingSettings::LocalDns::Cloudflare
               : local == "custom" && !s.localDnsCustom.empty() ? RoutingSettings::LocalDns::Custom
                                                                 : RoutingSettings::LocalDns::Auto;
  if (const auto it = json.find("rules"); it != json.end() && it->is_array()) {
    for (const auto& entry : *it) {
      if (!entry.is_object()) {
        continue;
      }
      // Names, keywords and addresses through the text (it cleans them);
      // programs as they are, in quotes - a name with a space in it
      // ("SSH Client.exe") came back as a site and a program before 0.4.68.
      std::string line;
      for (const char* key : {"domains", "keywords", "ips", "processes"}) {
        if (const auto values = entry.find(key); values != entry.end() && values->is_array()) {
          for (const auto& v : *values) {
            if (!v.is_string()) {
              continue;
            }
            const std::string value = v.get<std::string>();
            if (std::string_view(key) == "processes") {
              if (value.find('"') == std::string::npos) {
                line += "\"" + value + "\" ";
              }
            } else {
              // Keywords keep their kind through the text: "~word".
              line += (std::string_view(key) == "keywords" ? "~" : "") + value + " ";
            }
          }
        }
      }
      const std::string action = entry.contains("action") && entry["action"].is_string() ? entry["action"].get<std::string>() : "";
      auto rule = ParseRule(line, ActionNamed(action).value_or(RouteRule::Action::Direct));
      // One the same as an earlier one (in two buckets, before 0.4.57): only
      // the first ever worked - the rest dropped.
      if (rule && std::none_of(s.rules.begin(), s.rules.end(), [&](const RouteRule& r) { return SameThings(r, *rule); })) {
        if (const auto name = entry.find("name"); name != entry.end() && name->is_string()) {
          rule->name = CleanRuleName(name->get<std::string>());
        }
        if (const auto pass = entry.find("pass"); pass != entry.end() && pass->is_boolean()) {
          rule->pass = pass->get<bool>();
        }
        s.rules.push_back(*rule);
      }
    }
  }
  // Kept before 0.6.14, the sites let through the blocks had no mark: a rule with no name, of sites
  // alone, where everything else goes, each a host under a domain ("usage-ping.brave.com") - what
  // "Пропустить" made; a site the user sent there is a domain ("youtube.com"), or named.
  if (const auto marked = json.find("passMarked"); marked == json.end() || !marked->is_boolean() || !marked->get<bool>()) {
    const RouteRule::Action rest = s.finalDirect ? RouteRule::Action::Direct : RouteRule::Action::Proxy;
    for (RouteRule& rule : s.rules) {
      const bool hosts = std::all_of(rule.domains.begin(), rule.domains.end(), [](const std::string& d) {
        return std::count(d.begin(), d.end(), '.') >= 2;
      });
      rule.pass = rule.action == rest && rule.name.empty() && !rule.domains.empty() && hosts && rule.keywords.empty() &&
                  rule.ips.empty() && rule.processes.empty();
    }
  }
  return s;
}

namespace {

// An exe's name, a space in it or not - no path, nothing a file name can't hold.
bool IsProgramName(std::string_view t) {
  return t.size() > 4 && Lower(t).ends_with(".exe") && t.find_first_of("\\/:*?\"<>|") == std::string_view::npos &&
         t.front() != ' ';
}

}  // namespace

std::optional<RouteRule> ProgramRule(std::string_view exe, RouteRule::Action action) {
  if (!IsProgramName(exe) || exe.size() > 260) {
    return std::nullopt;
  }
  RouteRule rule;
  rule.action = action;
  rule.processes.emplace_back(exe);
  return rule;
}

std::optional<RouteRule> ParseRule(std::string_view text, RouteRule::Action action) {
  RouteRule rule;
  rule.action = action;
  std::string token;
  const auto take = [&] {
    if (token.empty()) {
      return;
    }
    std::string t = std::move(token);
    token.clear();
    const auto add = [](std::vector<std::string>& into, std::string value) {
      if (!value.empty() && std::find(into.begin(), into.end(), value) == into.end() && into.size() < 512) {
        into.push_back(std::move(value));
      }
    };
    if (t.size() > 1 && t.front() == '~') {
      std::string keyword = Lower(t.substr(1));
      if (std::all_of(keyword.begin(), keyword.end(), IsDomainChar)) {
        add(rule.keywords, std::move(keyword));
      }
      return;
    }
    if (IsProgramName(t)) {
      add(rule.processes, std::move(t));
      return;
    }
    // An address sing-box would refuse ("999.1.1.1") is dropped, not passed on (IpCidr).
    if (const auto ip = IpCidr(t)) {
      add(rule.ips, *ip);
      return;
    }
    // A name: "https://www.example.com/path", "*.example.com", ".example.com".
    std::string name = Lower(t);
    if (const std::size_t scheme = name.find("://"); scheme != std::string::npos) {
      name = name.substr(scheme + 3);
    }
    name = name.substr(0, name.find_first_of("/?#:"));
    while (name.starts_with("*.") || name.starts_with(".")) {
      name.erase(0, name.starts_with("*.") ? 2 : 1);
    }
    while (name.ends_with(".")) {
      name.pop_back();
    }
    // In letters of its own ("почта.рф"): as it goes over the wire. Dropped before 0.6.114.
    if (std::any_of(name.begin(), name.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; })) {
      name = HostName(WideText(name));
    }
    if (!name.empty() && name.size() <= 253 && std::all_of(name.begin(), name.end(), IsDomainChar)) {
      add(rule.domains, std::move(name));
    }
  };
  // In quotes a space is part of the token: "SSH Client.exe".
  bool quoted = false;
  for (const char c : text) {
    if (c == '"') {
      quoted = !quoted;
    } else if (!quoted && (c == ',' || c == ';' || c == ' ' || c == '\t' || c == '\r' || c == '\n')) {
      take();
    } else if (c != '\r' && c != '\n' && token.size() < 300) {
      token.push_back(c);
    }
  }
  take();
  if (IsEmpty(rule)) {
    return std::nullopt;
  }
  return rule;
}

std::optional<RouteRule> HostsRule(std::vector<std::string>& hosts, RouteRule::Action action) {
  RouteRule rule;
  rule.action = action;
  std::erase_if(hosts, [&rule](const std::string& host) {
    if (const auto ip = IpCidr(host)) {
      if (!ip->empty()) {
        rule.ips.push_back(*ip);
      }
      return ip->empty();  // an address sing-box would refuse
    }
    if (host.empty() || host.size() > 253 || !std::all_of(host.begin(), host.end(), IsDomainChar)) {
      return true;
    }
    rule.domains.push_back(host);
    return false;
  });
  return hosts.empty() ? std::nullopt : std::optional(std::move(rule));
}

bool HostsCover(const std::vector<std::string>& hosts, std::string_view host) {
  return std::any_of(hosts.begin(), hosts.end(), [host](const std::string& covered) {
    if (host == covered) {
      return true;
    }
    return host.size() > covered.size() && host.ends_with(covered) && host[host.size() - covered.size() - 1] == '.' &&
           !IpCidr(host) && !IpCidr(covered);
  });
}

std::string RuleText(const RouteRule& rule) {
  std::string text;
  const auto add = [&](const std::vector<std::string>& values, std::string_view prefix) {
    for (const std::string& v : values) {
      text += (text.empty() ? "" : ", ") + std::string(prefix) + v;
    }
  };
  add(rule.domains, "");
  add(rule.keywords, "~");
  add(rule.ips, "");
  add(rule.processes, "");
  return text;
}

std::string RuleLabel(const RouteRule& rule) {
  RouteRule rest = rule;
  rest.keywords.clear();
  std::string text = RuleText(rest);
  for (std::size_t i = 0; i < rule.keywords.size(); ++i) {
    text += (i > 0 ? ", " : text.empty() ? "в имени: " : ", в имени: ") + rule.keywords[i];
  }
  return text;
}

std::optional<std::string> FailedRuleSet(std::string_view error, std::string_view config) {
  constexpr std::string_view kMark = "initialize rule-set[";
  const std::size_t mark = error.find(kMark);
  if (mark == std::string_view::npos) {
    return std::nullopt;
  }
  std::size_t at = mark + kMark.size();
  const std::size_t digits = at;
  std::size_t index = 0;
  for (; at < error.size() && IsDigit(error[at]) && at - digits < 6; ++at) {
    index = index * 10 + static_cast<std::size_t>(error[at] - '0');
  }
  if (at == digits || at >= error.size() || error[at] != ']' || NestingDepth(config) > kMaxConfigDepth) {
    return std::nullopt;
  }
  const Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("route") || !json["route"].is_object() ||
      !json["route"].contains("rule_set") || !json["route"]["rule_set"].is_array() ||
      index >= json["route"]["rule_set"].size()) {
    return std::nullopt;
  }
  if (std::string tag = Str(json["route"]["rule_set"][index], "tag"); !tag.empty()) {
    return tag;
  }
  return std::nullopt;
}

std::vector<RouteRule> ImportRules(std::string_view config) {
  std::vector<RouteRule> rules;
  if (NestingDepth(config) > kMaxConfigDepth) {
    return rules;
  }
  const Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("route") || !json["route"].is_object() ||
      !json["route"].contains("rules") || !json["route"]["rules"].is_array()) {
    return rules;
  }
  std::set<std::string> direct;
  std::set<std::string> proxies;
  if (json.contains("outbounds") && json["outbounds"].is_array()) {
    for (const Json& o : json["outbounds"]) {
      (Str(o, "type") == "direct" ? direct : proxies).insert(Str(o, "tag"));
    }
  }
  static const std::set<std::string> kKnown = {"domain", "domain_suffix", "domain_keyword", "ip_cidr",
                                               "process_name", "outbound", "action"};
  for (const Json& r : json["route"]["rules"]) {
    if (!r.is_object()) {
      continue;
    }
    bool simple = true;
    for (auto it = r.begin(); it != r.end(); ++it) {
      simple = simple && kKnown.contains(it.key());
    }
    // A program and sites together match both at once there; here a rule
    // matches either - not the same rule, left out.
    const bool sitesToo = r.contains("domain") || r.contains("domain_suffix") || r.contains("domain_keyword") ||
                          r.contains("ip_cidr");
    if (!simple || (r.contains("process_name") && sitesToo)) {
      continue;
    }
    const std::string action = Str(r, "action");
    const std::string outbound = Str(r, "outbound");
    RouteRule::Action kind{};
    if (action == "reject") {
      kind = RouteRule::Action::Block;
    } else if ((action.empty() || action == "route") && direct.contains(outbound)) {
      kind = RouteRule::Action::Direct;
    } else if ((action.empty() || action == "route") && proxies.contains(outbound)) {
      kind = RouteRule::Action::Proxy;
    } else {
      continue;
    }
    std::string line;
    for (const char* key : {"domain", "domain_suffix", "ip_cidr", "process_name"}) {
      if (r.contains(key)) {
        for (const std::string& v : Strings(r[key])) {
          line += v + " ";
        }
      }
    }
    if (r.contains("domain_keyword")) {
      for (const std::string& v : Strings(r["domain_keyword"])) {
        line += "~" + v + " ";
      }
    }
    if (auto rule = ParseRule(line, kind)) {
      rules.push_back(std::move(*rule));
    }
  }
  return rules;
}

void MergeRules(std::vector<RouteRule>& into, const std::vector<RouteRule>& more) {
  for (const RouteRule& rule : more) {
    const bool known = std::any_of(into.begin(), into.end(), [&](const RouteRule& r) {
      return r.action == rule.action && r.domains == rule.domains && r.keywords == rule.keywords && r.ips == rule.ips &&
             r.processes == rule.processes;
    });
    if (!known) {
      into.push_back(rule);
    }
  }
}

void AddRule(std::vector<RouteRule>& rules, const RouteRule& rule) {
  if (rule.pass) {
    std::erase_if(rules, [&](const RouteRule& r) { return SameThings(r, rule); });
  } else {
    TakeOut(rules, rule, rules.size());
  }
  rules.push_back(rule);
}

void GiveRuleIds(std::vector<RouteRule>& rules, unsigned& last) {
  for (RouteRule& rule : rules) {
    if (rule.id == 0) {
      rule.id = ++last;
    }
  }
}

std::optional<std::size_t> FindRule(const std::vector<RouteRule>& rules, unsigned id) {
  const auto it = std::find_if(rules.begin(), rules.end(), [&](const RouteRule& rule) { return rule.id == id; });
  if (id == 0 || it == rules.end()) {
    return std::nullopt;
  }
  return static_cast<std::size_t>(it - rules.begin());
}

std::string RuleInput(const RouteRule& rule) {
  RouteRule quoted = rule;
  for (std::string& p : quoted.processes) {
    if (p.find(' ') != std::string::npos) {
      p.insert(p.begin(), '"');
      p += '"';
    }
  }
  return RuleText(quoted);
}

bool EditRule(std::vector<RouteRule>& rules, std::size_t index, std::string_view text) {
  if (index >= rules.size()) {
    return false;
  }
  auto parsed = ParseRule(text, rules[index].action);
  if (!parsed) {
    return false;
  }
  parsed->name = rules[index].name;
  parsed->id = rules[index].id;
  parsed->pass = rules[index].pass;
  // What was typed now moves here from the other rules; what the rule had already stays as it was.
  RouteRule typed = *parsed;
  const auto had = [](const std::vector<std::string>& old) {
    return [&old](const std::string& s) { return std::find(old.begin(), old.end(), s) != old.end(); };
  };
  std::erase_if(typed.domains, had(rules[index].domains));
  std::erase_if(typed.keywords, had(rules[index].keywords));
  std::erase_if(typed.ips, had(rules[index].ips));
  std::erase_if(typed.processes, had(rules[index].processes));
  rules[index] = *parsed;
  if (!parsed->pass) {
    index = TakeOut(rules, typed, index);
  }
  const RouteRule& edited = *parsed;  // not rules[index]: the ones before it may go
  for (std::size_t i = rules.size(); i-- > 0;) {
    if (i != index && SameThings(rules[i], edited)) {
      rules.erase(rules.begin() + static_cast<std::ptrdiff_t>(i));
      index -= i < index ? 1 : 0;
    }
  }
  return true;
}

bool AddProgramToRule(std::vector<RouteRule>& rules, std::size_t index, std::string_view exe) {
  const auto alone = ProgramRule(exe, RouteRule::Action::Direct);
  if (!alone || index >= rules.size()) {
    return false;
  }
  std::vector<std::string>& processes = rules[index].processes;
  if (std::none_of(processes.begin(), processes.end(), [&](const std::string& p) { return Lower(p) == Lower(exe); })) {
    processes.emplace_back(exe);
  }
  TakeOut(rules, *alone, index);
  return true;
}

std::string CleanRuleName(std::string_view name) {
  std::string out;
  std::size_t characters = 0;
  for (const char c : name) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x20 || byte == 0x7F) {
      continue;  // one line
    }
    const bool starts = (byte & 0xC0) != 0x80;  // not a UTF-8 continuation byte
    if (starts && ++characters > 40) {
      break;
    }
    out += c;
  }
  const std::size_t first = out.find_first_not_of(' ');
  if (first == std::string::npos) {
    return {};
  }
  return out.substr(first, out.find_last_not_of(' ') - first + 1);
}

std::span<const ServiceInfo> ServiceCatalog() { return kServices; }

std::span<const std::string_view> ServiceCompanions(std::string_view id) {
  if (id == "gemini") {
    return kGeminiCompanions;
  }
  return {};
}

std::span<const std::string_view> NotRussian() { return kNotRussian; }

std::string ServiceOutboundTag(std::string_view id) { return "sov-out-" + std::string(id); }

bool IsCountryCode(std::string_view code) {
  return code.size() == 2 && std::all_of(code.begin(), code.end(), [](char c) { return c >= 'A' && c <= 'Z'; });
}

std::string PickCountryServer(std::string_view country, const std::vector<std::string>& servers,
                              const std::map<std::string, std::string>& exitCountry,
                              const std::map<std::string, int>& delayMs) {
  std::string best;
  int bestDelay = 0;
  for (const std::string& server : servers) {
    const auto exit = exitCountry.find(server);
    if (exit == exitCountry.end() || exit->second != country) {
      continue;
    }
    const auto delay = delayMs.find(server);
    const int ms = delay != delayMs.end() && delay->second > 0 ? delay->second : 0;
    // Measured beats not measured; among measured, the faster; else the first.
    if (best.empty() || (ms > 0 && (bestDelay == 0 || ms < bestDelay))) {
      best = server;
      bestDelay = ms;
    }
  }
  return best;
}

std::string CountryName(std::string_view code) {
  static constexpr std::array<std::pair<std::string_view, std::string_view>, 78> kNames = {{
      {"US", "США"},          {"NL", "Нидерланды"},  {"DE", "Германия"},   {"GB", "Великобритания"},
      {"FR", "Франция"},      {"FI", "Финляндия"},   {"SE", "Швеция"},     {"NO", "Норвегия"},
      {"DK", "Дания"},        {"PL", "Польша"},      {"LV", "Латвия"},     {"LT", "Литва"},
      {"EE", "Эстония"},      {"CH", "Швейцария"},   {"AT", "Австрия"},    {"IT", "Италия"},
      {"ES", "Испания"},      {"PT", "Португалия"},  {"IE", "Ирландия"},   {"BE", "Бельгия"},
      {"CZ", "Чехия"},        {"RO", "Румыния"},     {"BG", "Болгария"},   {"HU", "Венгрия"},
      {"GR", "Греция"},       {"CY", "Кипр"},        {"MD", "Молдова"},    {"RS", "Сербия"},
      {"AL", "Албания"},      {"TR", "Турция"},      {"GE", "Грузия"},     {"AM", "Армения"},
      {"KZ", "Казахстан"},    {"AE", "ОАЭ"},         {"IL", "Израиль"},    {"JP", "Япония"},
      {"KR", "Корея"},        {"SG", "Сингапур"},    {"HK", "Гонконг"},    {"IN", "Индия"},
      {"CA", "Канада"},       {"AU", "Австралия"},   {"BR", "Бразилия"},   {"RU", "Россия"},
      // The window says a country in Russian from here first, beside a Russian city (05.12.2026):
      // one word each, so that CountryNameVia's -я/-а turn is right.
      {"LU", "Люксембург"},   {"IS", "Исландия"},    {"UA", "Украина"},    {"SK", "Словакия"},
      {"HR", "Хорватия"},     {"SI", "Словения"},    {"MT", "Мальта"},     {"TW", "Тайвань"},
      {"MY", "Малайзия"},     {"MX", "Мексика"},     {"ZA", "ЮАР"},        {"AR", "Аргентина"},
      {"CL", "Чили"},         {"TH", "Таиланд"},     {"VN", "Вьетнам"},    {"ID", "Индонезия"},
      {"PH", "Филиппины"},    {"BY", "Беларусь"},    {"AZ", "Азербайджан"}, {"UZ", "Узбекистан"},
      {"KG", "Киргизия"},     {"MN", "Монголия"},    {"CN", "Китай"},      {"QA", "Катар"},
      {"EG", "Египет"},       {"KE", "Кения"},       {"NG", "Нигерия"},    {"MA", "Марокко"},
      {"CO", "Колумбия"},     {"PE", "Перу"},        {"ME", "Черногория"}, {"AD", "Андорра"},
      {"LI", "Лихтенштейн"},  {"MC", "Монако"},
  }};
  for (const auto& [c, name] : kNames) {
    if (c == code) {
      return std::string(name);
    }
  }
  return std::string(code);
}

std::string CountryNameVia(std::string_view code) {
  std::string name = CountryName(code);
  // The feminine names end in -я or -а, and take -ю or -у; the rest - США,
  // Нидерланды, Кипр, Казахстан - stay.
  for (const auto& [from, to] : {std::pair<std::string_view, std::string_view>{"я", "ю"}, {"а", "у"}}) {
    if (name.ends_with(from)) {
      name.replace(name.size() - from.size(), from.size(), to);
      break;
    }
  }
  return name;
}

const ServiceInfo* FindService(std::string_view id) {
  const auto it = std::find_if(kServices.begin(), kServices.end(), [&](const ServiceInfo& s) { return s.id == id; });
  return it == kServices.end() ? nullptr : &*it;
}

std::vector<std::string> ServiceApps(const ServiceInfo& service) {
  std::vector<std::string> apps;
  for (std::string_view rest = service.apps; !rest.empty();) {
    const std::size_t comma = std::min(rest.find(','), rest.size());
    if (comma > 0) {
      apps.emplace_back(rest.substr(0, comma));
    }
    rest.remove_prefix(std::min(comma + 1, rest.size()));
  }
  return apps;
}

bool IsGameOf(const ServiceInfo& service, std::string_view path) {
  // The expression is "any case" and a piece of a path, its backslashes doubled: read as that.
  constexpr std::string_view kAnyCase = "(?i)";
  if (path.empty() || !service.games.starts_with(kAnyCase)) {
    return false;
  }
  std::string piece;
  for (std::size_t i = kAnyCase.size(); i < service.games.size(); ++i) {
    if (service.games[i] == '\\' && i + 1 < service.games.size()) {
      ++i;
    }
    piece += service.games[i];
  }
  return Lower(path).find(Lower(piece)) != std::string::npos;
}

const ServiceInfo* ServiceOfProgram(std::string_view exe) {
  std::string name = Lower(exe);
  if (!name.ends_with(".exe")) {
    return nullptr;
  }
  for (const ServiceInfo& s : kServices) {
    for (const std::string& app : ServiceApps(s)) {
      if (Lower(app) == name) {
        return &s;
      }
    }
  }
  name.resize(name.size() - 4);
  // The name's letters and digits alone: "Epic Games" would be epicgames.exe.
  const auto plain = [](std::string_view text) {
    std::string out;
    for (const char c : Lower(text)) {
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
        out += c;
      }
    }
    return out;
  };
  const auto it = std::find_if(kServices.begin(), kServices.end(),
                               [&](const ServiceInfo& s) { return name == s.id || name == plain(s.name); });
  return it == kServices.end() ? nullptr : &*it;
}

namespace {

// A name's registered label: "cdn.brave.com" - "brave", "a.example.co.uk" - "example" (a zone of
// two parts, co.uk or com.ru, counts as one). Empty: an address, or no dot in it.
std::string RegisteredLabel(std::string_view domain) {
  std::string name = Lower(domain);
  while (!name.empty() && name.back() == '.') {
    name.pop_back();
  }
  std::vector<std::string> labels;
  for (std::string_view rest = name; !rest.empty();) {
    const std::size_t dot = std::min(rest.find('.'), rest.size());
    labels.emplace_back(rest.substr(0, dot));
    rest.remove_prefix(std::min(dot + 1, rest.size()));
  }
  const bool address = !labels.empty() && std::all_of(labels.back().begin(), labels.back().end(),
                                                      [](char c) { return c >= '0' && c <= '9'; });
  if (labels.size() < 2 || address || name.find(':') != std::string::npos) {
    return {};
  }
  static constexpr std::array<std::string_view, 9> kZones = {"co", "com", "net", "org", "gov", "edu", "ac", "msk", "spb"};
  std::size_t at = labels.size() - 2;
  if (at > 0 && labels.back().size() == 2 && std::find(kZones.begin(), kZones.end(), labels[at]) != kZones.end()) {
    --at;
  }
  return labels[at];
}

// The services' other registered names - their CDNs, their ads and their own other sites.
constexpr std::array<std::pair<std::string_view, std::string_view>, 60> kSiteServices = {{
    {"live", "microsoft"},          {"bing", "microsoft"},           {"msn", "microsoft"},
    {"skype", "microsoft"},         {"office", "microsoft"},         {"office365", "microsoft"},
    {"windows", "microsoft"},       {"windowsupdate", "microsoft"},  {"azure", "microsoft"},
    {"microsoftonline", "microsoft"}, {"msftconnecttest", "microsoft"}, {"xbox", "microsoft"},
    {"onedrive", "microsoft"},      {"sharepoint", "microsoft"},     {"clarity", "microsoft"},
    {"visualstudio", "microsoft"},  {"msedge", "microsoft"},         {"googleapis", "google"},
    {"gstatic", "google"},          {"doubleclick", "google"},       {"googlesyndication", "google"},
    {"google-analytics", "google"}, {"googletagmanager", "google"},  {"googleadservices", "google"},
    {"googleusercontent", "google"}, {"gvt1", "google"},             {"gvt2", "google"},
    {"app-measurement", "google"},  {"ytimg", "youtube"},            {"googlevideo", "youtube"},
    {"youtu", "youtube"},           {"ya", "yandex"},                {"yastatic", "yandex"},
    {"yandexadexchange", "yandex"}, {"adfox", "yandex"},             {"fbcdn", "facebook"},
    {"fb", "facebook"},             {"cdninstagram", "instagram"},   {"twimg", "x"},
    {"twitter", "x"},               {"openai", "chatgpt"},           {"oaistatic", "chatgpt"},
    {"oaiusercontent", "chatgpt"},  {"anthropic", "claude"},         {"discordapp", "discord"},
    {"spotifycdn", "spotify"},      {"scdn", "spotify"},             {"githubusercontent", "github"},
    {"githubassets", "github"},     {"redd", "reddit"},              {"redditstatic", "reddit"},
    {"licdn", "linkedin"},          {"steampowered", "steam"},       {"steamcommunity", "steam"},
    {"steamstatic", "steam"},       {"icloud", "apple"},             {"mzstatic", "apple"},
    {"nflxvideo", "netflix"},       {"ttvnw", "twitch"},             {"sndcdn", "soundcloud"},
}};

}  // namespace

const ServiceInfo* ServiceOfSite(std::string_view domain) {
  const std::string label = RegisteredLabel(domain);
  if (label.empty()) {
    return nullptr;
  }
  for (const auto& [name, id] : kSiteServices) {
    if (name == label) {
      return FindService(id);
    }
  }
  const auto it = std::find_if(kServices.begin(), kServices.end(), [&](const ServiceInfo& s) {
    return !s.geosite.empty() && (s.id == label || s.geosite == label);
  });
  return it == kServices.end() ? nullptr : &*it;
}

std::string PassName(std::string_view domain) {
  if (const ServiceInfo* service = ServiceOfSite(domain)) {
    return std::string(service->name);
  }
  std::string label = RegisteredLabel(domain);
  if (label.empty()) {
    return std::string(domain);
  }
  if (label.starts_with("xn--")) {
    return ReadableHosts(domain);  // whole: the zone tells a name in letters from one that only looks like another
  }
  if (label.front() >= 'a' && label.front() <= 'z') {
    label.front() = static_cast<char>(label.front() - 'a' + 'A');
  }
  return label;
}

std::optional<std::string> AdGuardRuleSet(std::string_view filter) {
  std::vector<std::string> blocked;
  std::vector<std::string> allowed;
  while (!filter.empty()) {
    const std::size_t end = filter.find('\n');
    std::string_view line = filter.substr(0, end);
    filter = end == std::string_view::npos ? std::string_view() : filter.substr(end + 1);
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
      line.remove_suffix(1);
    }
    const bool allow = line.starts_with("@@");
    if (allow) {
      line.remove_prefix(2);
    }
    if (!line.starts_with("||")) {
      continue;
    }
    line.remove_prefix(2);
    for (const std::string_view modifier : {"$important", "$third-party", "$3p"}) {
      if (line.ends_with(modifier)) {
        line.remove_suffix(modifier.size());
        break;
      }
    }
    if (line.ends_with('|')) {
      line.remove_suffix(1);
    }
    if (!line.ends_with('^')) {
      continue;  // other modifiers ($badfilter...), a path
    }
    line.remove_suffix(1);
    const std::string name = Lower(line);
    const bool plain = !name.empty() && name.front() != '.' && name.back() != '.' &&
                       name.find("..") == std::string::npos && std::all_of(name.begin(), name.end(), IsDomainChar);
    if (plain) {
      (allow ? allowed : blocked).push_back(name);
    }
  }
  if (blocked.empty()) {
    return std::nullopt;
  }
  const Json names{{"domain_suffix", blocked}};
  const Json rule = allowed.empty() ? names
                                    : Json{{"type", "logical"},
                                           {"mode", "and"},
                                           {"rules", Json::array({names, Json{{"domain_suffix", allowed}, {"invert", true}}})}};
  return Json{{"version", 3}, {"rules", Json::array({rule})}}.dump();
}

namespace {

// What «в обход блокировок» knows without a race: services shut by address
// (Telegram's app dials IPs over its own protocol - no hello to race, the
// IPs dropped directly), shut to Russia by the service itself (TikTok, the
// AIs, the streamings - a race sees them answer), or slowed down rather than
// cut (YouTube). Through the VPN unless the user sent them a way of their
// own (04.11.2026, his: «тг не работает тик ток тоже»).
// (The board names the first two: Telegram and YouTube are the ones known.)
constexpr std::array<std::string_view, 18> kSmartViaVpn = {
    "telegram", "youtube", "whatsapp", "tiktok", "instagram",  "facebook", "x",       "discord", "linkedin",
    "chatgpt",  "gemini",  "claude",   "grok",   "groq",       "perplexity", "netflix", "spotify", "disney"};

// The settings the config is built from: the user's, and in the smart mode
// the services above through the VPN where the user chose nothing, or chose
// WARP and it isn't up.
RoutingSettings Effective(const RoutingSettings& settings) {
  RoutingSettings out = settings;
  for (ServiceRoute& service : out.services) {
    if (WaitsViaVpn(settings, service)) {
      service.way = ServiceRoute::Way::Proxy;
    }
  }
  for (const std::string_view id : SmartViaVpnServices(settings)) {
    out.services.push_back(ServiceRoute{.id = std::string(id), .way = ServiceRoute::Way::Proxy});
  }
  return out;
}

}  // namespace

std::vector<std::string_view> SmartViaVpnServices(const RoutingSettings& settings) {
  std::vector<std::string_view> out;
  if (!settings.finalDirect || !settings.smart || OnlyApps(settings)) {
    return out;
  }
  for (const std::string_view id : kSmartViaVpn) {
    const bool chosen = std::any_of(settings.services.begin(), settings.services.end(),
                                    [&](const ServiceRoute& r) { return r.id == id; });
    if (!chosen && FindService(id) != nullptr) {
      out.push_back(id);
    }
  }
  return out;
}

bool WaitsViaVpn(const RoutingSettings& settings, const ServiceRoute& service) {
  return settings.finalDirect && settings.smart && !OnlyApps(settings) && service.way == ServiceRoute::Way::Warp &&
         !WarpReady(settings) &&
         std::find(kSmartViaVpn.begin(), kSmartViaVpn.end(), service.id) != kSmartViaVpn.end();
}

std::vector<SmartSeen> ParseSmartAnswer(std::string_view response) {
  std::vector<SmartSeen> out;
  const Json json = Json::parse(response, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || json.value("cmd", Json()) != "box_smart" || !json.contains("learned") ||
      !json["learned"].is_array()) {
    return out;
  }
  for (const Json& line : json["learned"]) {
    if (!line.is_object()) {
      continue;
    }
    SmartSeen seen{.name = Str(line, "name"), .way = Str(line, "way"), .why = Str(line, "why")};
    if (const auto at = line.find("at"); at != line.end() && at->is_number_integer()) {
      seen.at = at->get<std::int64_t>();
    }
    if (!seen.name.empty() && !seen.way.empty()) {
      out.push_back(std::move(seen));
    }
  }
  return out;
}

std::map<std::string, std::uint64_t> ParseBlockedAnswer(std::string_view response) {
  std::map<std::string, std::uint64_t> out;
  const Json json = Json::parse(response, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || json.value("cmd", Json()) != "box_blocked" || !json.contains("counts") ||
      !json["counts"].is_object()) {
    return out;
  }
  for (const auto& [category, count] : json["counts"].items()) {
    if (count.is_number_unsigned()) {
      out[category] = count.get<std::uint64_t>();
    }
  }
  return out;
}

BlockedPrograms ParseBlockedPrograms(std::string_view response) {
  BlockedPrograms out;
  const Json json = Json::parse(response, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || json.value("cmd", Json()) != "box_blocked") {
    return out;
  }
  if (const auto it = json.find("cloaked"); it != json.end() && it->is_number_unsigned()) {
    out.cloaked = it->get<std::uint64_t>();
  }
  if (const auto it = json.find("apps"); it != json.end() && it->is_array()) {
    for (const auto& entry : *it) {
      if (!entry.is_object() || !entry.value("app", Json()).is_string() ||
          !entry.value("count", Json()).is_number_unsigned()) {
        continue;
      }
      BlockedProgram& program = out.apps.emplace_back(BlockedProgram{.app = entry["app"].get<std::string>(),
                                                                     .path = Str(entry, "path"),
                                                                     .count = entry["count"].get<std::uint64_t>(),
                                                                     .names = {}});
      if (const auto names = entry.find("names"); names != entry.end() && names->is_array()) {
        for (const auto& name : *names) {
          if (name.is_string() && !name.get_ref<const std::string&>().empty()) {
            program.names.push_back(name.get<std::string>());
          }
        }
      }
    }
  }
  const auto names = [&json](const char* key, std::vector<std::string>& list) {
    if (const auto it = json.find(key); it != json.end() && it->is_array()) {
      for (const auto& name : *it) {
        if (name.is_string() && !name.get_ref<const std::string&>().empty()) {
          list.push_back(name.get<std::string>());
        }
      }
    }
  };
  names("recent", out.recent);
  names("recent_ru", out.recentRussia);
  return out;
}

namespace {

// What "Блок" blocks by name, a category a switch: its lists, one rule
// each that rejects (and gives no addresses). Every tag starts with "sov-ads":
// gocore/blocked.go says what it blocked the way it does for the ads.
struct BlockCategory {
  bool RoutingSettings::* on;
  std::vector<RuleSetSource> lists;  // sing-geosite's binary one, then AdGuard-format texts
};
const std::vector<BlockCategory>& BlockCategories() {
  static const std::vector<BlockCategory> categories = {
      {&RoutingSettings::blockAds,
       {{std::string(kAds), std::string(kGeositeBase) + "geosite-category-ads-all.srs", false, false},
        {std::string(kAdsAdGuard), std::string(kAdGuardFilter), false, true}}},
      {&RoutingSettings::cookieWindows, {{std::string(kCookieWindows), std::string(kCookieFilter), false, true}}},
      {&RoutingSettings::trackers,
       {{std::string(kTrackersA), std::string(kTrackersAFilter), false, true},
        {std::string(kTrackersB), std::string(kTrackersBFilter), false, true}}},
      {&RoutingSettings::malware,
       {{std::string(kMalwareA), std::string(kMalwareAFilter), false, true},
        {std::string(kMalwareB), std::string(kMalwareBFilter), false, true},
        {std::string(kPhishing), std::string(kPhishingFilter), false, true},
        {std::string(kScams), std::string(kScamsFilter), false, true}}},
  };
  return categories;
}

// RoutingSettings::closeDoh: only while something of "Блок" is on - with
// nothing filtered the browser's own DNS hides nothing from it.
bool ClosesDoh(const RoutingSettings& s) {
  return s.closeDoh && (s.blockAds || s.cookieWindows || s.trackers || s.malware);
}

// The resolvers to close: all of them, the client's own DNS among them (a
// route rule never meets it: sing-box dials a DNS server through its detour
// or the default outbound, not the router). Before 11.11.2026 the ones our
// DNS named were spared - found as a piece of the text, so our
// security.cloudflare-dns.com opened all cloudflare-dns.com to the browsers,
// Firefox's mozilla.cloudflare-dns.com with it (review). Their names are
// resolved instead (OurDohHosts).
std::vector<std::string> DohNames() {
  return {kDohNames.begin(), kDohNames.end()};
}
// The names of the client's own DNS servers (`ours`: the user's DNS and the
// config's servers, lower case) one of the resolvers above covers - itself or
// under it. The DNS rules resolve them first, through the local DNS: the
// resolvers' "no address" would starve a server's own name of its lookup.
std::vector<std::string> OurDohHosts(std::string_view ours) {
  std::vector<std::string> hosts;
  for (std::size_t at = 0; at < ours.size();) {
    const auto end = std::find_if_not(ours.begin() + static_cast<std::ptrdiff_t>(at), ours.end(), IsDomainChar);
    const auto stop = static_cast<std::size_t>(end - ours.begin());
    const std::string_view host = ours.substr(at, stop - at);
    at = stop + 1;
    const bool covered = std::any_of(kDohNames.begin(), kDohNames.end(), [&](std::string_view name) {
      return host == name || (host.size() > name.size() && host.ends_with(name) && host[host.size() - name.size() - 1] == '.');
    });
    if (covered && std::find(hosts.begin(), hosts.end(), host) == hosts.end()) {
      hosts.emplace_back(host);
    }
  }
  return hosts;
}
// The addresses are all closed too: sparing ours only left 1.1.1.1 open to a
// browser's DoH (seen live 05.11.2026).
std::vector<std::string> DohAddresses() {
  return {kDohAddresses.begin(), kDohAddresses.end()};
}

// Whether `host` is `name` or under it, as a domain_suffix takes it.
bool IsUnder(std::string_view host, std::string_view name) {
  return host == name ||
         (host.size() > name.size() && host.ends_with(name) && host[host.size() - name.size() - 1] == '.');
}

// Whether a range, as rules keep them, has the address in it.
bool HasAddress(std::string_view range, std::string_view address) {
  const std::optional<IpRange> all = RangeOf(range);
  const std::optional<IpRange> one = RangeOf(address);
  return all && one && all->bytes.size() == one->bytes.size() && Network(one->bytes, all->bits) == all->bytes;
}

}  // namespace

std::optional<SiteRule> RuleOfSite(const RoutingSettings& settings, std::string_view host,
                                   std::span<const std::string> addresses) {
  std::vector<RouteRule> acting;
  std::copy_if(settings.rules.begin(), settings.rules.end(), std::back_inserter(acting), [&](const RouteRule& r) {
    return r.action != RouteRule::Action::Warp || WarpReady(settings);
  });
  const std::vector<RouteRule> ordered = SitesInOrder(acting);
  const std::string name = Lower(host);
  std::vector<std::string> at(addresses.begin(), addresses.end());
  const bool literal = IsIpv4(name) || IsIpv6(name);
  if (literal) {
    at.push_back(name);
  }
  // The first range of a rule's that has one of the addresses, of the local network's only or of any.
  const auto byRange = [&](const RouteRule& r, bool local) -> std::optional<SiteRule> {
    const auto range = std::find_if(r.ips.begin(), r.ips.end(), [&](const std::string& ip) {
      return (!local || IsLocalRange(ip)) &&
             std::any_of(at.begin(), at.end(), [&](const std::string& a) { return HasAddress(ip, a); });
    });
    if (range == r.ips.end()) {
      return std::nullopt;
    }
    std::string entry = *range;
    if (entry.ends_with(entry.contains(':') ? "/128" : "/32")) {  // one address: as it was typed
      entry.erase(entry.find('/'));
    }
    return SiteRule{.entry = std::move(entry), .word = false, .action = r.action};
  };
  // The local network's addresses: the ranges of them the user sent anywhere but directly, then directly.
  if (std::any_of(at.begin(), at.end(), IsLocalRange)) {
    const bool sent = std::any_of(ordered.begin(), ordered.end(), [](const RouteRule& r) {
      return r.action != RouteRule::Action::Direct && std::any_of(r.ips.begin(), r.ips.end(), IsLocalRange);
    });
    for (std::size_t i = 0; sent && i < ordered.size(); ++i) {
      if (auto rule = byRange(ordered[i], true)) {
        return rule;
      }
    }
    if (std::all_of(at.begin(), at.end(), IsLocalRange)) {
      return std::nullopt;
    }
  }
  for (const RouteRule& r : ordered) {
    if (!literal) {
      if (const auto d = std::find_if(r.domains.begin(), r.domains.end(),
                                      [&](const std::string& domain) { return IsUnder(name, domain); });
          d != r.domains.end()) {
        return SiteRule{.entry = *d, .word = false, .action = r.action};
      }
      if (const auto k = std::find_if(r.keywords.begin(), r.keywords.end(),
                                      [&](const std::string& word) { return name.find(word) != std::string::npos; });
          k != r.keywords.end()) {
        return SiteRule{.entry = *k, .word = true, .action = r.action};
      }
    }
    if (auto rule = byRange(r, false)) {
      return rule;
    }
  }
  return std::nullopt;
}

bool OnlyChosenThroughVpn(const RoutingSettings& settings) { return settings.finalDirect || OnlyApps(settings); }

std::string_view RussianZoneOf(std::string_view host) {
  const std::string name = Lower(host);
  if (std::any_of(kNotRussian.begin(), kNotRussian.end(), [&](std::string_view n) { return IsUnder(name, n); })) {
    return {};
  }
  const auto zone = std::find_if(kRussianZones.begin(), kRussianZones.end(),
                                 [&](std::string_view z) { return IsUnder(name, z); });
  return zone == kRussianZones.end() ? std::string_view() : *zone;
}

bool ClosedAsDoh(const RoutingSettings& settings, std::string_view host) {
  if (!ClosesDoh(settings)) {
    return false;
  }
  const std::string name = Lower(host);
  return IsUnder(name, kFirefoxCanary) ||
         std::any_of(kDohNames.begin(), kDohNames.end(), [&](std::string_view n) { return IsUnder(name, n); }) ||
         std::any_of(kDohAddresses.begin(), kDohAddresses.end(), [&](std::string_view a) { return HasAddress(a, name); });
}

std::vector<RuleSetSource> NeededRuleSets(const RoutingSettings& settingsIn) {
  const RoutingSettings settings = Effective(settingsIn);
  std::vector<RuleSetSource> sets;
  if (settings.russia) {
    sets.push_back({std::string(kGeositeRu), std::string(kGeositeBase) + "geosite-category-ru.srs", false});
    sets.push_back({std::string(kGeositeGovRu), std::string(kGeositeBase) + "geosite-category-gov-ru.srs", false});
    sets.push_back({std::string(kGeoipRu), std::string(kGeoipBase) + "geoip-ru.srs", true});
  }
  for (const BlockCategory& category : BlockCategories()) {
    if (settings.*category.on) {
      sets.insert(sets.end(), category.lists.begin(), category.lists.end());
    }
  }
  for (const ServiceRoute& r : settings.services) {
    if (const ServiceInfo* info = FindService(r.id)) {
      if (!info->geosite.empty()) {  // the torrent clients have none: programs only
        sets.push_back({std::string(kServicePrefix) + r.id,
                        std::string(kGeositeBase) + "geosite-" + std::string(info->geosite) + ".srs", false});
      }
      if (!info->geoip.empty()) {
        sets.push_back({ServiceIpsTag(r.id), std::string(info->geoip), true});
      }
    }
  }
  return sets;
}

std::vector<std::string> ListUsers(const RoutingSettings& settingsIn, std::span<const std::string> missing) {
  const RoutingSettings settings = Effective(settingsIn);
  const auto misses = [&](std::string_view tag) { return std::find(missing.begin(), missing.end(), tag) != missing.end(); };
  std::vector<std::string> users;
  for (const ServiceRoute& r : settings.services) {
    const ServiceInfo* info = FindService(r.id);
    if (info != nullptr && (misses(std::string(kServicePrefix) + r.id) || misses(ServiceIpsTag(r.id)))) {
      users.emplace_back(info->name);
    }
  }
  const auto& categories = BlockCategories();
  if (std::any_of(categories.begin(), categories.end(), [&](const BlockCategory& category) {
        return settings.*category.on && std::any_of(category.lists.begin(), category.lists.end(),
                                                    [&](const RuleSetSource& list) { return misses(list.tag); });
      })) {
    users.emplace_back("фильтры");
  }
  if (settings.russia && (misses(kGeositeRu) || misses(kGeositeGovRu) || misses(kGeoipRu))) {
    users.emplace_back("российские сайты");
  }
  return users;
}

std::chrono::seconds RuleSetRest(int failures) {
  switch (failures) {
    case 1: return std::chrono::seconds(30);
    case 2: return std::chrono::minutes(1);
    case 3: return std::chrono::minutes(2);
    case 4: return std::chrono::minutes(5);
    default: return std::chrono::minutes(10);
  }
}

void BrokenLists::Failed(const std::string& tag, std::string sha256, Clock::time_point now) {
  Broken& broken = lists_[tag];
  if (broken.failures > 0 && now - broken.at >= kRest) {
    broken.failures = 0;  // another day's, of another list
  }
  ++broken.failures;
  broken.sha256 = std::move(sha256);
  broken.at = now;
}

bool BrokenLists::Shunned(const std::string& tag) const {
  const auto broken = lists_.find(tag);
  return broken != lists_.end() && broken->second.failures > 1;
}

bool BrokenLists::Due(const std::string& tag, Clock::time_point now) const {
  return Shunned(tag) && now - lists_.at(tag).at >= kRest;
}

bool BrokenLists::Take(const std::string& tag, std::string_view sha256, Clock::time_point now) {
  if (!Shunned(tag)) {
    return true;
  }
  Broken& broken = lists_.at(tag);
  broken.at = now;
  if (broken.sha256 == sha256) {
    return false;
  }
  broken.failures = 1;  // tried once: failing too, it's left out at once
  return true;
}

std::optional<std::string> RuleSetRound::Next(std::span<const std::string> due) {
  for (const std::string& tag : due) {
    if (tried_.insert(tag).second) {
      return tag;
    }
  }
  return std::nullopt;
}

bool RuleSetRound::Over(std::span<const std::string> due) const {
  return std::all_of(due.begin(), due.end(), [&](const std::string& tag) { return tried_.contains(tag); });
}

std::string RemoteDnsId(RoutingSettings::RemoteDns dns) {
  switch (dns) {
    case RoutingSettings::RemoteDns::Google: return "remote:google";
    case RoutingSettings::RemoteDns::Quad9: return "remote:quad9";
    case RoutingSettings::RemoteDns::Custom: return "remote:custom";
    case RoutingSettings::RemoteDns::Auto:
    case RoutingSettings::RemoteDns::Cloudflare: break;
  }
  return "remote:cloudflare";
}

std::string LocalDnsId(RoutingSettings::LocalDns dns) {
  switch (dns) {
    case RoutingSettings::LocalDns::Google: return "local:google";
    case RoutingSettings::LocalDns::Quad9: return "local:quad9";
    case RoutingSettings::LocalDns::Yandex: return "local:yandex";
    case RoutingSettings::LocalDns::System: return "local:system";
    case RoutingSettings::LocalDns::Custom: return "local:custom";
    case RoutingSettings::LocalDns::Auto:
    case RoutingSettings::LocalDns::Cloudflare: break;
  }
  return "local:cloudflare";
}

std::string DnsProbes(const RoutingSettings& settings, const std::string& selector) {
  using RemoteDns = RoutingSettings::RemoteDns;
  using LocalDns = RoutingSettings::LocalDns;
  const auto remoteOwn = ParseCustomDns(settings.remoteDnsCustom);
  const auto localOwn = ParseCustomDns(settings.localDnsCustom);
  // The box has the resolver of typed names only while a typed one is picked (AddBootstrapDns).
  const bool bootstrap = (settings.remoteDns == RemoteDns::Custom && remoteOwn && remoteOwn->named) ||
                         (settings.localDns == LocalDns::Custom && localOwn && localOwn->named);
  Json probes = Json::array();
  const auto add = [&](std::string id, Json server) {
    if (server.contains("domain_resolver") && !bootstrap) {
      server["domain_resolver"] = kLocalDns;
    }
    probes.push_back(Json{{"id", std::move(id)}, {"server", std::move(server)}});
  };
  if (!selector.empty()) {
    for (const RemoteDns dns : {RemoteDns::Cloudflare, RemoteDns::Google, RemoteDns::Quad9, RemoteDns::Custom}) {
      if (dns != RemoteDns::Custom || remoteOwn) {
        add(RemoteDnsId(dns), RemoteDnsServer(dns, settings.remoteDnsCustom, selector));
      }
    }
  }
  for (const LocalDns dns : {LocalDns::Cloudflare, LocalDns::Google, LocalDns::Quad9, LocalDns::Yandex, LocalDns::System,
                             LocalDns::Custom}) {
    if ((dns != LocalDns::System || !settings.lanClosed) && (dns != LocalDns::Custom || localOwn)) {
      add(LocalDnsId(dns), LocalDnsServer(dns, settings.localDnsCustom, settings.lanClosed));
    }
  }
  return probes.dump();
}

std::string OwnFrame(const RoutingSettings& settings) {
  Json remote = RemoteDnsServer(settings.remoteDns, settings.remoteDnsCustom, "proxy");
  Json dns = {{"servers", Json::array({std::move(remote), LocalDnsServer(settings.localDns, settings.localDnsCustom,
                                                                          settings.lanClosed)})},
              {"final", "remote"},
              // What names nothing on the wire (SSH, a game, mail) is known by the name its address
              // was just asked for: a site's rule takes it too, before 0.6.114 only its TLS and HTTP.
              {"reverse_mapping", true}};
  AddBootstrapDns(dns["servers"], settings.lanClosed);
  if (const char* strategy = DnsStrategy(settings)) {
    dns["strategy"] = strategy;
  }
  Json config = Json::object();
  config["log"] = {{"level", "info"}, {"timestamp", true}};
  config["dns"] = std::move(dns);
  config["inbounds"] = Json::array({Json{{"type", "tun"},
                                         {"tag", "tun-in"},
                                         {"address", Json::array({"172.19.0.1/30", "fdfe:dcba:9876::1/126"})},
                                         {"auto_route", true},
                                         {"strict_route", true},
                                         {"stack", "mixed"}}});
  config["outbounds"] = Json::array({Json{{"type", "selector"}, {"tag", "proxy"}, {"outbounds", {"auto"}}, {"default", "auto"}},
                                     Json{{"type", "urltest"}, {"tag", "auto"}, {"outbounds", Json::array()}},
                                     Json{{"type", "direct"}, {"tag", "direct"}}});
  config["route"] = {{"rules", Json::array({Json{{"action", "sniff"}}, Json{{"protocol", "dns"}, {"action", "hijack-dns"}},
                                            Json{{"ip_is_private", true}, {"outbound", "direct"}}})},
                     {"final", "proxy"},
                     {"auto_detect_interface", true},
                     {"default_domain_resolver", kLocalDns}};
  return config.dump(2);
}

std::string ApplyRouting(std::string_view text, const RoutingSettings& settingsIn,
                         const std::map<std::string, std::string>& files) {
  const RoutingSettings settings = Effective(settingsIn);
  if (NestingDepth(text) > kMaxConfigDepth) {
    return std::string(text);
  }
  Json config = Json::parse(text, nullptr, /*allow_exceptions=*/false);
  if (!config.is_object()) {
    return std::string(text);
  }
  // Every top-level key first (an ordered_json object keeps its values in a
  // vector: adding one moves the others), references after.
  for (const char* key : {"outbounds", "dns", "route"}) {
    const bool list = std::string_view(key) == "outbounds";
    if (!config.contains(key) || (list ? !config[key].is_array() : !config[key].is_object())) {
      config[key] = list ? Json::array() : Json::object();
    }
  }
  if (WarpReady(settings) && (!config.contains("endpoints") || !config["endpoints"].is_array())) {
    config["endpoints"] = Json::array();
  }
  Json& outbounds = config["outbounds"];
  Json& dns = config["dns"];
  Json& route = config["route"];
  // Naive with "insecure": what a fork's export (Karing) writes - the official
  // core refuses the whole config for it ("insecure is not supported on naive
  // outbound"). Without it the server's certificate is checked, as Naive's is.
  for (Json& o : outbounds) {
    if (o.is_object() && Str(o, "type") == "naive" && o.contains("tls") && o["tls"].is_object()) {
      o["tls"].erase("insecure");
    }
  }
  // Naive carries no UDP of its own: without UDP over TCP the core refuses
  // every UDP connection ("UDP is not supported unless UDP over TCP is
  // enabled") - WARP's WireGuard, QUIC, DNS over UDP - and with Naive as the
  // only way they failed by the hundred. A sing-box server's naive inbound
  // takes UoT as it is; a server that does not just refuses it, where the core
  // refused before. What a configuration says of it itself stays.
  for (Json& o : outbounds) {
    if (o.is_object() && Str(o, "type") == "naive" && !o.contains("udp_over_tcp")) {
      o["udp_over_tcp"] = Json{{"enabled", true}};
    }
  }
  // TLS to an address with no server_name: the core sends no SNI, gets the server's default
  // certificate and checks it against the address - "cannot validate certificate for <ip> because
  // it doesn't contain any IP SANs", "certificate signed by unknown authority" (11.12.2026: his
  // subscription's "Whitelist … IP" ways; the server has Let's Encrypt's for a name). v2rayN and
  // v2rayNG ask for the transport's Host then; so does this. The certificate is still checked,
  // against that name; one that checks nothing (insecure) and REALITY stay as they are.
  for (Json& o : outbounds) {
    if (!o.is_object() || !o.contains("tls") || !o["tls"].is_object()) {
      continue;
    }
    Json& tls = o["tls"];
    const std::string server = Str(o, "server");
    if (!IsTrue(tls, "enabled") || IsTrue(tls, "insecure") || !Str(tls, "server_name").empty() ||
        (tls.contains("reality") && IsTrue(tls["reality"], "enabled")) || (!IsIpv4(server) && !IsIpv6(server))) {
      continue;
    }
    if (std::string host = TransportHost(o); !host.empty()) {
      tls["server_name"] = std::move(host);
    }
  }
  // Hysteria 2 at the line's speed (RoutingSettings::hysteriaMbps): Brutal.
  if (settings.hysteriaMbps > 0) {
    for (Json& o : outbounds) {
      if (o.is_object() && Str(o, "type") == "hysteria2" && !o.contains("up_mbps") && !o.contains("down_mbps")) {
        o["up_mbps"] = settings.hysteriaMbps;
        o["down_mbps"] = settings.hysteriaMbps;
      }
    }
  }
  for (const char* key : {"rules", "rule_set"}) {
    if (!route.contains(key) || !route[key].is_array()) {
      route[key] = Json::array();
    }
  }
  for (const char* key : {"servers", "rules"}) {
    if (!dns.contains(key) || !dns[key].is_array()) {
      dns[key] = Json::array();
    }
  }

  // Where "directly" and "through the proxy" go in this config.
  std::string direct;
  for (const Json& o : outbounds) {
    if (Str(o, "type") == "direct") {
      direct = Str(o, "tag");
      break;
    }
  }
  if (direct.empty()) {
    const std::set<std::string> taken = Tags(outbounds);
    direct = "direct";
    for (int n = 2; taken.contains(direct); ++n) {
      direct = std::format("direct {}", n);
    }
    outbounds.push_back(Json{{"type", "direct"}, {"tag", direct}});
  }
  const std::string proxy = MainSelector(config);

  // WARP: its endpoint, over the proxy.
  std::string warp;
  if (WarpReady(settings)) {
    std::set<std::string> taken = Tags(outbounds);
    taken.merge(Tags(config["endpoints"]));
    warp = std::string(kWarpTag);
    for (int n = 2; taken.contains(warp); ++n) {
      warp = std::format("{} {}", kWarpTag, n);
    }
    // Over the proxy: a selector of its own, not the proxy's. A switch of the
    // proxy's selector (the tray picks its server a second after every start)
    // moved WireGuard's UDP to another server, and Cloudflare took nothing from
    // the new address until WireGuard's next handshake - 15-25 s without WARP
    // (06.10.2026). Its server is the tray's to pick (warp_watch.h), by
    // WARP answering through it - not by the server's own speed: one can carry
    // TCP well and drop WireGuard's UDP (07.10.2026). Directly is its last
    // member: tried, and gone to, without the box restarted (24.12.2026).
    // Of a type of its own (gocore/via.go): switched, it drops the connection
    // still opening through the server that says nothing, where a selector
    // kept WARP waiting for it - 14-20 s, over SOCKS for good (29.12.2026).
    std::string via;
    if (!proxy.empty()) {
      std::vector<std::string> servers = GroupServers(TagsOf(outbounds), proxy);
      std::erase(servers, direct);
      if (!servers.empty()) {
        servers.push_back(direct);
        via = std::string(kWarpViaTag);
        for (int n = 2; taken.contains(via); ++n) {
          via = std::format("{} {}", kWarpViaTag, n);
        }
        outbounds.push_back(Json{{"type", "sov-via"}, {"tag", via}, {"outbounds", servers}});
      }
    }
    config["endpoints"].push_back(WarpEndpoint(*settings.warpAccount, warp, via));
  }

  // The lists that are there, as local files.
  std::set<std::string> lists;
  const std::set<std::string> haveSets = Tags(route["rule_set"]);
  for (const RuleSetSource& source : NeededRuleSets(settings)) {
    const auto file = files.find(source.tag);
    if (file == files.end()) {
      continue;
    }
    lists.insert(source.tag);
    if (!haveSets.contains(source.tag)) {
      route["rule_set"].push_back(Json{{"type", "local"},
                                       {"tag", source.tag},
                                       {"format", source.adguard ? "source" : "binary"},
                                       {"path", file->second}});
    }
  }
  if (route["rule_set"].empty()) {
    route.erase("rule_set");
  }
  // The block lists there are, one rule a category: sing-box says in its log which rule
  // matched, by its lists - so gocore/blocked.go counts what each category blocked.
  std::vector<Json> blockSets;
  for (const BlockCategory& category : BlockCategories()) {
    Json tags = Json::array();
    for (const RuleSetSource& list : category.lists) {
      if (settings.*category.on && lists.contains(list.tag)) {
        tags.push_back(list.tag);
      }
    }
    if (tags.size() == 1) {
      blockSets.emplace_back(tags[0]);
    } else if (!tags.empty()) {
      blockSets.push_back(std::move(tags));
    }
  }
  const std::vector<std::string> russianNames = [&] {
    std::vector<std::string> names;
    for (const std::string_view tag : {kGeositeRu, kGeositeGovRu}) {
      if (lists.contains(std::string(tag))) {
        names.emplace_back(tag);
      }
    }
    return names;
  }();
  const std::vector<std::string> zones(kRussianZones.begin(), kRussianZones.end());

  // The local resolver for Russian and direct names.
  if (!Tags(dns["servers"]).contains(std::string(kLocalDns))) {
    dns["servers"].push_back(LocalDnsServer(settings.localDns, settings.localDnsCustom, settings.lanClosed));
    AddBootstrapDns(dns["servers"], settings.lanClosed);
  }

  // Routing: the client's rules first, after sniffing and DNS hijacking.
  std::vector<Json> rules;
  // A rule's sites (names, keywords, addresses) and its programs match
  // apart, each part in its place below: in one sing-box rule they'd have to
  // match together - only that program, only to those sites - where the
  // user means either (before 0.4.78 "qwen.ai, Qwen.exe" missed the site in
  // a browser).
  const auto sites = [](const RouteRule& r) {
    Json m = Json::object();
    if (!r.domains.empty()) {
      m["domain_suffix"] = r.domains;
    }
    if (!r.keywords.empty()) {
      m["domain_keyword"] = r.keywords;
    }
    if (!r.ips.empty()) {
      m["ip_cidr"] = r.ips;
    }
    return m;
  };
  const auto programs = [](const RouteRule& r) {
    Json m = Json::object();
    if (!r.processes.empty()) {
      m["process_name"] = r.processes;
    }
    return m;
  };
  // The user's rules that have somewhere to go: with WARP off its ones wait.
  std::vector<RouteRule> acting;
  std::copy_if(settings.rules.begin(), settings.rules.end(), std::back_inserter(acting), [&](const RouteRule& r) {
    return !(r.action == RouteRule::Action::Proxy && proxy.empty()) && !(r.action == RouteRule::Action::Warp && warp.empty());
  });
  // `match` of a rule `r`, sent where the rule sends it.
  const auto sent = [&](Json match, const RouteRule& r) {
    switch (r.action) {
      case RouteRule::Action::Block: match["action"] = "reject"; break;
      case RouteRule::Action::Proxy: match["outbound"] = proxy; break;
      case RouteRule::Action::Warp: match["outbound"] = warp; break;
      case RouteRule::Action::Direct: match["outbound"] = direct; break;
    }
    return match;
  };
  // The part `match` makes of the user's rules `pick` takes, in their order.
  const auto add = [&](const auto& pick, const auto& match) {
    for (const RouteRule& r : acting) {
      if (!pick(r)) {
        continue;
      }
      if (Json rule = match(r); !rule.empty()) {  // empty: nothing of that kind in it
        rules.push_back(sent(std::move(rule), r));
      }
    }
  };
  // A blocked program first of all, before even the frame's private addresses
  // directly (put in apart, below): no network, whatever it asks for - the LAN
  // too, as far as it comes through the TUN (before 10.11.2026 a blocked one
  // reached 10/8, 192.168/16 and the like past its rule).
  add([](const RouteRule& r) { return r.action == RouteRule::Action::Block; }, programs);
  std::vector<Json> beforeLocal = std::exchange(rules, {});
  // Then the sites, and the lists - ads, services, Russia, QUIC - before the
  // other programs: a site goes where it was sent from every program (the
  // bank directly even from a browser sent through WARP), and a browser sent
  // through the proxy has its ads cut too (before 0.4.58 it went past them).
  std::vector<RouteRule> ordered = SitesInOrder(acting);
  // A local network's addresses the user sent through the VPN or blocked: before the frame's
  // "private addresses directly" as well, or the rule never acted (before 0.6.114).
  const bool localSent = std::any_of(ordered.begin(), ordered.end(), [](const RouteRule& r) {
    return r.action != RouteRule::Action::Direct && std::any_of(r.ips.begin(), r.ips.end(), IsLocalRange);
  });
  for (const RouteRule& r : ordered) {
    RouteRule rest = r;
    if (localSent) {
      RouteRule local;
      std::copy_if(r.ips.begin(), r.ips.end(), std::back_inserter(local.ips), IsLocalRange);
      std::erase_if(rest.ips, IsLocalRange);
      if (Json rule = sites(local); !rule.empty()) {
        beforeLocal.push_back(sent(std::move(rule), r));
      }
    }
    if (Json rule = sites(rest); !rule.empty()) {
      rules.push_back(sent(std::move(rule), r));
    }
  }
  // The ads (and the cookie windows) before the services: blocked is blocked
  // through any of them - YouTube's or Google's ad names, in their lists too,
  // went where the service went before 0.4.86. A site of the user's still wins.
  for (const Json& sets : blockSets) {
    rules.push_back(Json{{"rule_set", sets}, {"action", "reject"}});
  }
  // "Кто обращается" names the program a refused name was asked by, and
  // sing-box looks a connection's program up only when some rule needs one:
  // with no service of programs chosen the list stayed empty (05.11.2026).
  if (settings.blockAds || settings.cookieWindows || settings.trackers || settings.malware) {
    route["find_process"] = true;
  }
  // A browser's own secure DNS would ask past the lists above: its resolvers
  // refused, by name and by address on 443, and DNS over TLS/QUIC on 853 -
  // the browser falls back to the system's DNS, which is ours (05.11.2026).
  // A site of the user's (above) still wins; the client's own DNS isn't routed.
  const bool closeDoh = ClosesDoh(settings);
  const std::string ourDns =
      Lower(settings.remoteDnsCustom + " " + settings.localDnsCustom + " " + dns["servers"].dump());
  if (closeDoh) {
    if (const std::vector<std::string> names = DohNames(); !names.empty()) {
      rules.push_back(Json{{"domain_suffix", names}, {"action", "reject"}});
    }
    if (const std::vector<std::string> addresses = DohAddresses(); !addresses.empty()) {
      rules.push_back(Json{{"ip_cidr", addresses}, {"port", 443}, {"action", "reject"}});
    }
    rules.push_back(Json{{"port", kDotPort}, {"action", "reject"}});
  }
  // The window's "Приложения" (RoutingSettings::apps): past the blocks above, ahead of the
  // services and the programs - excluded ones directly, included ones through the proxy
  // itself (not sov-smart: in the smart mode route.final raced them past the VPN).
  const bool onlyApps = OnlyApps(settings);
  if (!settings.apps.empty() && (!onlyApps || !proxy.empty())) {
    rules.push_back(Json{{"process_name", settings.apps}, {"outbound", onlyApps ? proxy : direct}});
  }
  // A service's app the user sent its own way (Telegram.exe while Telegram
  // goes elsewhere - "the app apart"): before the services, or the service's
  // names and addresses would take the app's traffic first.
  std::vector<std::string> serviceApps;  // of the services there are, lower case
  for (const ServiceRoute& s : settings.services) {
    if (const ServiceInfo* info = FindService(s.id)) {
      for (const std::string& app : ServiceApps(*info)) {
        serviceApps.push_back(Lower(app));
      }
    }
  }
  const auto appApart = [&](const RouteRule& r) {
    return std::any_of(r.processes.begin(), r.processes.end(), [&](const std::string& p) {
      return std::find(serviceApps.begin(), serviceApps.end(), Lower(p)) != serviceApps.end();
    });
  };
  add([&](const RouteRule& r) { return r.action != RouteRule::Action::Block && appApart(r); }, programs);
  // Services: each by its names and addresses, and its app - but one the
  // user has a rule of their own for - after the user's sites.
  std::set<std::string> ruled;  // programs with a rule of the user's, lower case
  for (const RouteRule& r : settings.rules) {
    for (const std::string& p : r.processes) {
      ruled.insert(Lower(p));
    }
  }
  std::vector<Json> games;  // the services' games: after the user's programs (below)
  std::vector<std::pair<ServiceRoute::Way, Json>> serviceNames;  // for the DNS (below), in this order
  for (const ServiceRoute& s : settings.services) {
    const ServiceInfo* info = FindService(s.id);
    if (info == nullptr) {
      continue;
    }
    Json sets = Json::array();
    for (const std::string& tag : {std::string(kServicePrefix) + s.id, ServiceIpsTag(s.id)}) {
      if (lists.contains(tag)) {
        sets.push_back(tag);
      }
    }
    std::vector<std::string> apps;
    for (const std::string& app : ServiceApps(*info)) {
      if (!ruled.contains(Lower(app))) {
        apps.push_back(app);
      }
    }
    if (sets.empty() && apps.empty() && info->games.empty()) {
      continue;
    }
    // Where it goes, as a rule's ending: an outbound or a refusal.
    Json to = Json::object();
    if (s.way == ServiceRoute::Way::Warp && !warp.empty()) {
      to["outbound"] = warp;
    } else if (s.way == ServiceRoute::Way::Direct) {
      to["outbound"] = direct;
    } else if (s.way == ServiceRoute::Way::Proxy && !proxy.empty()) {
      to["outbound"] = proxy;
    } else if (s.way == ServiceRoute::Way::Block) {
      to["action"] = "reject";
    } else if (s.way == ServiceRoute::Way::Country && !proxy.empty()) {
      // A selector of its own: the main group first (its default - as usual
      // until the tray knows which server is in that country), then the
      // servers; the tray switches it (box_select) as exits are measured.
      std::vector<std::string> members = GroupServers(TagsOf(outbounds), proxy);
      members.insert(members.begin(), proxy);
      const std::string out = ServiceOutboundTag(s.id);
      if (members.size() > 1 && !Tags(outbounds).contains(out)) {
        outbounds.push_back(Json{{"type", "selector"}, {"tag", out}, {"outbounds", members}, {"default", proxy}});
        to["outbound"] = out;
      }
    }
    if (to.empty()) {
      continue;
    }
    if (!sets.empty()) {
      Json rule = Json::object();
      rule["rule_set"] = sets.size() == 1 ? sets[0] : sets;
      rule.update(to);
      rules.push_back(std::move(rule));
      if (const std::string tag = std::string(kServicePrefix) + s.id; lists.contains(tag)) {
        serviceNames.emplace_back(s.way, Json{{"rule_set", tag}});
      }
    }
    // What it signs in through goes with it: Gemini through WARP and google.com through the VPN
    // were one session from two addresses, and Google shut it ("подозрительный трафик",
    // 13.11.2026). Not when blocked (closing Gemini isn't closing Google), nor when Google
    // itself is sent a way of its own.
    const std::span<const std::string_view> with = ServiceCompanions(s.id);
    const bool googleApart = std::any_of(settings.services.begin(), settings.services.end(),
                                         [](const ServiceRoute& o) { return o.id == "google"; });
    if (!with.empty() && s.way != ServiceRoute::Way::Block && !googleApart) {
      Json rule = Json::object();
      rule["domain_suffix"] = std::vector<std::string>(with.begin(), with.end());
      serviceNames.emplace_back(s.way, rule);
      rule.update(to);
      rules.push_back(std::move(rule));
    }
    if (!apps.empty()) {
      Json rule = Json::object();
      rule["process_name"] = apps;
      rule.update(to);
      rules.push_back(std::move(rule));
    }
    if (!info->games.empty()) {
      Json rule = Json::object();
      rule["process_path_regex"] = Json::array({std::string(info->games)});
      rule.update(to);
      games.push_back(std::move(rule));
    }
  }
  // Russia after the services: one sent its own way takes its Russian names
  // too (google.ru with Google) - the user's pick over the general list.
  // Through WARP while it's off: left out, as a rule is.
  Json russia = Json::object();  // where they go, as a rule's ending
  if (settings.russia == RouteRule::Action::Direct) {
    russia["outbound"] = direct;
  } else if (settings.russia == RouteRule::Action::Proxy && !proxy.empty()) {
    russia["outbound"] = proxy;
  } else if (settings.russia == RouteRule::Action::Warp && !warp.empty()) {
    russia["outbound"] = warp;
  } else if (settings.russia == RouteRule::Action::Block) {
    russia["action"] = "reject";
  }
  if (!russia.empty()) {
    const auto to = [&](Json match) {
      Json rule = ButNotRussian(std::move(match));
      rule.update(russia);
      rules.push_back(std::move(rule));
    };
    to(Json{{"domain_suffix", zones}});
    if (!russianNames.empty()) {
      to(Json{{"rule_set", russianNames}});
    }
    if (lists.contains(std::string(kGeoipRu))) {
      to(Json{{"rule_set", kGeoipRu}});
    }
  }
  if (BlockQuic(settings, config)) {
    // Refused on its own (auto) for the servers' sake - through one over TCP
    // QUIC would be UDP packed in TCP: a program the user sent directly keeps
    // it, as a site sent directly does above (before 10.11.2026 it fell back to
    // TCP). Unless a rule of the user's before sent the program elsewhere; and
    // refused by the user's choice, refused for every one.
    if (settings.quic == RoutingSettings::Quic::Block) {
      rules.insert(rules.begin(), Json{{"protocol", "quic"}, {"action", "reject"}});
    } else {
      RefuseQuic(rules, direct);  // what the rules above send through the servers
      std::vector<std::string> directly;
      std::set<std::string> taken;  // programs a rule below sends, lower case
      for (const RouteRule& r : acting) {
        if (r.action == RouteRule::Action::Block || appApart(r)) {
          continue;  // put before this
        }
        for (const std::string& p : r.processes) {
          if (taken.insert(Lower(p)).second && r.action == RouteRule::Action::Direct) {
            directly.push_back(p);
          }
        }
      }
      if (!directly.empty()) {
        rules.push_back(Json{{"process_name", directly}, {"protocol", "quic"}, {"outbound", direct}});
      }
      rules.push_back(Json{{"protocol", "quic"}, {"action", "reject"}});
    }
  }
  add([&](const RouteRule& r) { return r.action != RouteRule::Action::Block && !appApart(r); }, programs);
  // The services' games after the user's programs: one sent its own way
  // (cs2.exe) goes there; the rest where their service goes - a game's own
  // traffic, to its servers' addresses, nothing before took.
  rules.insert(rules.end(), std::make_move_iterator(games.begin()), std::make_move_iterator(games.end()));
  std::size_t at = 0;
  std::optional<std::size_t> privateAt;  // the frame's private addresses directly, where
  for (const Json& r : route["rules"]) {
    const std::string action = Str(r, "action");
    if (action != "sniff" && action != "hijack-dns" && action != "resolve" && !r.contains("ip_is_private")) {
      break;
    }
    if (r.contains("ip_is_private") && !privateAt) {
      privateAt = at;
    }
    ++at;
  }
  Prepend(route["rules"], std::move(rules), at);
  Prepend(route["rules"], std::move(beforeLocal), privateAt.value_or(at));  // at or before `at`: ahead of the others
  route["final"] = settings.finalDirect || proxy.empty() || onlyApps ? direct : proxy;
  // "В обход блокировок": directly, and through the proxy what's cut there -
  // sov-smart races a site's TLS hello both ways (gocore/smart.go). It reads
  // the name and the protocol off the sniff: one is made sure of first. Not
  // with only some apps through the VPN: the rest goes directly, as it says.
  if (settings.finalDirect && settings.smart && !proxy.empty() && !onlyApps) {
    const std::set<std::string> taken = Tags(outbounds);
    std::string smart(kSmartTag);
    for (int n = 2; taken.contains(smart); ++n) {
      smart = std::format("{} {}", kSmartTag, n);
    }
    outbounds.push_back(Json{{"type", "sov-smart"}, {"tag", smart}, {"outbounds", Json::array({direct, proxy})}});
    route["final"] = smart;
    const bool sniffed = std::any_of(route["rules"].begin(), route["rules"].end(),
                                     [](const Json& r) { return Str(r, "action") == "sniff" && r.size() == 1; });
    if (!sniffed) {
      route["rules"].insert(route["rules"].begin(), Json{{"action", "sniff"}});
    }
    // A ping has no two ways to race: directly, as everything here first is. Left to sov-smart the
    // TUN answered it itself - "0 ms" from any address, a dead one too (before 0.6.114).
    route["rules"].push_back(Json{{"network", "icmp"}, {"outbound", direct}});
  }

  // DNS: Russian and direct names resolved locally, blocked ones not at all.
  std::vector<Json> dnsRules;
  // The servers' names directly, first of all: through the proxy the selected
  // AnyTLS-ECH's own ECH config fetch looped ("DNS query loopback") and its
  // connections failed for a minute after every start.
  // Our DNS servers' names the closed resolvers cover with them (OurDohHosts).
  std::vector<std::string> servers = ServerNames(config);
  if (closeDoh) {
    for (std::string& host : OurDohHosts(ourDns)) {
      if (std::find(servers.begin(), servers.end(), host) == servers.end()) {
        servers.push_back(std::move(host));
      }
    }
  }
  if (!servers.empty()) {
    dnsRules.push_back(Json{{"domain", servers}, {"server", kLocalDns}});
  }
  const std::string remote = Str(dns, "final");
  for (const RouteRule& r : ordered) {
    if (r.domains.empty() && r.keywords.empty()) {
      continue;
    }
    Json rule = Json::object();
    if (!r.domains.empty()) {
      rule["domain_suffix"] = r.domains;
    }
    if (!r.keywords.empty()) {
      rule["domain_keyword"] = r.keywords;
    }
    if (r.action == RouteRule::Action::Block) {
      SetNoAddress(rule);
    } else if (r.action == RouteRule::Action::Direct) {
      ToLocalDns(rule, settings);
    } else if (!remote.empty()) {
      // Through the proxy or WARP: the config's own DNS - said here, ahead of
      // the ads lists' "no addresses", so an ad name sent there gets through.
      rule["server"] = remote;
    } else {
      continue;
    }
    dnsRules.push_back(std::move(rule));
  }
  // The ads before the services, as in the routing.
  for (const Json& sets : blockSets) {
    Json ads{{"rule_set", sets}};
    SetNoAddress(ads);
    dnsRules.push_back(std::move(ads));
  }
  // The resolvers closed in the routing: no addresses for their names, and
  // Firefox's canary - "this network filters" - keeps its DoH off.
  if (closeDoh) {
    std::vector<std::string> names = DohNames();
    names.emplace_back(kFirefoxCanary);
    Json doh{{"domain_suffix", names}};
    SetNoAddress(doh);
    dnsRules.push_back(std::move(doh));
  }
  // The services in the routing's order. One sent directly: its names here
  // too (through the proxy's DNS they'd get the proxy country's addresses);
  // blocked: no addresses; through the VPN or WARP: the config's own DNS, said
  // here - or its Russian names (google.ru), and those a service after it has
  // too, were asked for directly, or not at all, for a connection that goes
  // through the VPN (before 0.6.114).
  const bool russiaApart = settings.russia == RouteRule::Action::Direct || settings.russia == RouteRule::Action::Block;
  const auto viaVpn = [](ServiceRoute::Way way) {
    return way != ServiceRoute::Way::Direct && way != ServiceRoute::Way::Block;
  };
  if (!russiaApart && dns["rules"].empty()) {
    while (!serviceNames.empty() && viaVpn(serviceNames.back().first)) {
      serviceNames.pop_back();  // nothing after it: the config's own DNS as it is
    }
  }
  bool together = false;  // the last rule is lists asked for through the VPN: the next joins it
  for (auto& [way, names] : serviceNames) {
    const bool list = names.contains("rule_set");
    if (viaVpn(way)) {
      if (remote.empty()) {
        continue;
      }
      if (together && list) {
        Json& tags = dnsRules.back()["rule_set"];
        if (!tags.is_array()) {
          tags = Json::array({tags});
        }
        tags.push_back(names["rule_set"]);
        continue;
      }
      names["server"] = remote;
    } else if (way == ServiceRoute::Way::Direct) {
      ToLocalDns(names, settings);
    } else {
      SetNoAddress(names);
    }
    together = list && viaVpn(way);
    dnsRules.push_back(std::move(names));
  }
  // The Russian names: directly resolved here, blocked given no addresses;
  // through the proxy or WARP the config's own DNS, as everything else's.
  if (russiaApart) {
    const auto to = [&](Json match) {
      Json rule = ButNotRussian(std::move(match));
      if (settings.russia == RouteRule::Action::Block) {
        SetNoAddress(rule);
      } else {
        ToLocalDns(rule, settings);
      }
      dnsRules.push_back(std::move(rule));
    };
    to(Json{{"domain_suffix", zones}});
    if (!russianNames.empty()) {
      to(Json{{"rule_set", russianNames}});
    }
  }
  Prepend(dns["rules"], std::move(dnsRules), 0);
  AnswerTyposAtOnce(dns);
  if (dns["rules"].empty()) {
    dns.erase("rules");
  }
  if (const char* strategy = DnsStrategy(settings)) {
    dns["strategy"] = strategy;
  } else {
    dns.erase("strategy");
  }
  return config.dump(2, ' ', false, Json::error_handler_t::replace);
}

std::string DirectOutboundTag(std::string_view config) {
  const Json c =
      NestingDepth(config) > kMaxConfigDepth ? Json() : Json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!c.is_object() || !c.contains("outbounds") || !c["outbounds"].is_array()) {
    return {};
  }
  for (const Json& o : c["outbounds"]) {
    if (Str(o, "type") == "direct") {
      return Str(o, "tag");
    }
  }
  return {};
}

bool QuicBlocked(const RoutingSettings& settings, std::string_view config) {
  const Json c =
      NestingDepth(config) > kMaxConfigDepth ? Json() : Json::parse(config, nullptr, /*allow_exceptions=*/false);
  return c.is_object() ? BlockQuic(settings, c) : settings.quic != RoutingSettings::Quic::Allow;
}

std::vector<RoutingSettings::LocalDns> LocalDnsOrder(RoutingSettings::LocalDns pick, bool lanClosed) {
  using LocalDns = RoutingSettings::LocalDns;
  if (pick == LocalDns::Auto || (lanClosed && pick == LocalDns::System)) {
    pick = LocalDns::Cloudflare;  // auto: the encrypted ones from Cloudflare, the system's last
  }
  std::vector<LocalDns> order{pick};
  for (const LocalDns dns : {LocalDns::Cloudflare, LocalDns::Google, LocalDns::Quad9, LocalDns::Yandex, LocalDns::System}) {
    if (dns != pick && dns != LocalDns::System) {
      order.push_back(dns);
    }
  }
  if (pick != LocalDns::System && !lanClosed) {
    order.push_back(LocalDns::System);
  }
  return order;
}

std::string_view LocalDnsAddress(RoutingSettings::LocalDns dns) {
  switch (dns) {
    case RoutingSettings::LocalDns::Auto:
    case RoutingSettings::LocalDns::Cloudflare: return "1.1.1.1";
    case RoutingSettings::LocalDns::Google: return "8.8.8.8";
    case RoutingSettings::LocalDns::Quad9: return "9.9.9.9";
    case RoutingSettings::LocalDns::Yandex: return "77.88.8.8";  // its certificate names the address; HTTP/2 only
    case RoutingSettings::LocalDns::System:
    case RoutingSettings::LocalDns::Custom: break;
  }
  return {};
}

std::string_view LocalDnsName(RoutingSettings::LocalDns dns) {
  switch (dns) {
    case RoutingSettings::LocalDns::Cloudflare: return "Cloudflare";
    case RoutingSettings::LocalDns::Google: return "Google";
    case RoutingSettings::LocalDns::Quad9: return "Quad9";
    case RoutingSettings::LocalDns::Yandex: return "Яндекс";
    case RoutingSettings::LocalDns::Auto: return "авто";
    case RoutingSettings::LocalDns::Custom: return "свой";
    case RoutingSettings::LocalDns::System: break;
  }
  return "системный";
}

bool LocalDnsUnreachable(std::string_view line, std::string_view address, int port) {
  if (address.empty()) {
    return false;
  }
  // As Go writes an address with its port: an IPv6 one in brackets.
  const std::string at = (address.find(':') != std::string_view::npos ? "[" + std::string(address) + "]"
                                                                        : std::string(address)) +
                         ":" + std::to_string(port);
  const std::size_t found = line.find(at);
  // The address itself, not the tail of a longer one ("11.1.1.1:443").
  if (found == std::string_view::npos || (found > 0 && (std::isdigit(static_cast<unsigned char>(line[found - 1])) != 0 ||
                                                        line[found - 1] == '.'))) {
    return false;
  }
  // Not sing-box's own "no route to internet": the box hasn't seen a network
  // yet (its first second after a start, every dial at once) - nothing about
  // the server; counted, it moved the DNS on at every start (08.10.2026).
  if (line.find("no route to internet") != std::string_view::npos) {
    return false;
  }
  return std::ranges::any_of(std::initializer_list<std::string_view>{"i/o timeout", "connection refused",
                                                                      "actively refused", "connection reset",
                                                                      "forcibly closed", "no route to host",
                                                                      "unreachable network", "unreachable host",
                                                                      "did not properly respond", "deadline exceeded"},
                             [&](std::string_view why) { return line.find(why) != std::string_view::npos; });
}

std::optional<CustomDns> ParseCustomDns(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '/')) {
    text.remove_suffix(1);
  }
  if (text.empty() || text.size() > 300) {
    return std::nullopt;
  }
  CustomDns dns;
  dns.type = "udp";
  if (const std::size_t scheme = text.find("://"); scheme != std::string_view::npos) {
    static constexpr std::array<std::pair<std::string_view, std::pair<std::string_view, int>>, 5> kSchemes = {{
        {"udp", {"udp", 53}}, {"tcp", {"tcp", 53}}, {"tls", {"tls", 853}}, {"https", {"https", 443}},
        {"quic", {"quic", 853}},
    }};
    const std::string name = Lower(text.substr(0, scheme));
    const auto known = std::find_if(kSchemes.begin(), kSchemes.end(), [&](const auto& s) { return s.first == name; });
    if (known == kSchemes.end()) {
      return std::nullopt;
    }
    dns.type = std::string(known->second.first);
    dns.port = known->second.second;
    text.remove_prefix(scheme + 3);
  }
  // A path: DoH's only.
  if (const std::size_t slash = text.find('/'); slash != std::string_view::npos) {
    if (dns.type != "https") {
      return std::nullopt;
    }
    dns.path = std::string(text.substr(slash));
    text = text.substr(0, slash);
  } else if (dns.type == "https") {
    dns.path = "/dns-query";
  }
  if (dns.path.find_first_of(" \t\"\\") != std::string::npos) {
    return std::nullopt;
  }
  // The host, and a port after it: "[v6]:port", "v4:port", "name:port".
  std::string_view port;
  if (text.starts_with('[')) {
    const std::size_t close = text.find(']');
    if (close == std::string_view::npos) {
      return std::nullopt;
    }
    dns.host = std::string(text.substr(1, close - 1));
    const std::string_view rest = text.substr(close + 1);
    if (!rest.empty() && !rest.starts_with(':')) {
      return std::nullopt;
    }
    port = rest.empty() ? rest : rest.substr(1);
    if (dns.host.find(':') == std::string::npos ||
        !std::all_of(dns.host.begin(), dns.host.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0 || c == ':' || c == '.'; })) {
      return std::nullopt;
    }
  } else {
    const std::size_t colon = text.rfind(':');
    if (colon != std::string_view::npos && text.find(':') != colon) {
      return std::nullopt;  // a bare IPv6 address: in brackets, to tell its port apart
    }
    dns.host = Lower(text.substr(0, colon == std::string_view::npos ? text.size() : colon));
    port = colon == std::string_view::npos ? std::string_view() : text.substr(colon + 1);
    const bool dotted = std::all_of(dns.host.begin(), dns.host.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0 || c == '.'; });
    if (dotted) {
      int parts = 0;
      for (std::string_view rest = dns.host; ; ++parts) {
        const std::size_t dot = std::min(rest.find('.'), rest.size());
        const std::string_view part = rest.substr(0, dot);
        if (part.empty() || part.size() > 3 || std::stoi(std::string(part)) > 255) {
          return std::nullopt;
        }
        if (dot == rest.size()) {
          break;
        }
        rest.remove_prefix(dot + 1);
      }
      if (parts != 3) {
        return std::nullopt;
      }
    } else {
      // A name: letters, digits, hyphens, at least one dot, not at its ends.
      dns.named = true;
      if (dns.host.size() > 253 || dns.host.find('.') == std::string::npos || dns.host.front() == '.' ||
          dns.host.back() == '.' || dns.host.front() == '-' ||
          !std::all_of(dns.host.begin(), dns.host.end(), [](char c) { return IsDomainChar(c); })) {
        return std::nullopt;
      }
    }
  }
  if (!port.empty()) {
    if (port.size() > 5 || !std::all_of(port.begin(), port.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; })) {
      return std::nullopt;
    }
    dns.port = std::stoi(std::string(port));
    if (dns.port < 1 || dns.port > 65535) {
      return std::nullopt;
    }
  }
  return dns;
}

std::optional<WarpTunnel> FindWarp(std::string_view config, std::string_view privateKey) {
  const Json c = Json::parse(config, nullptr, false);
  if (privateKey.empty() || !c.is_object() || !c.contains("endpoints") || !c["endpoints"].is_array()) {
    return std::nullopt;
  }
  std::optional<WarpTunnel> found;
  for (const Json& e : c["endpoints"]) {
    if (e.is_object() && Str(e, "type") == "wireguard" && Str(e, "private_key") == privateKey) {
      found = WarpTunnel{.tag = Str(e, "tag"), .via = Str(e, "detour"), .servers = {}, .direct = {}};
    }
  }
  if (!found || found->via.empty() || !c.contains("outbounds") || !c["outbounds"].is_array()) {
    return found;
  }
  std::vector<std::string> members;
  std::set<std::string> directs;
  for (const Json& o : c["outbounds"]) {
    if (!o.is_object()) {
      continue;
    }
    if (Str(o, "type") == "direct") {
      directs.insert(Str(o, "tag"));
    }
    if (Str(o, "tag") == found->via && o.contains("outbounds") && o["outbounds"].is_array()) {
      for (const Json& member : o["outbounds"]) {
        if (member.is_string()) {
          members.push_back(member.get<std::string>());
        }
      }
    }
  }
  for (std::string& member : members) {
    if (directs.contains(member)) {
      found->direct = std::move(member);
    } else {
      found->servers.push_back(std::move(member));
    }
  }
  return found;
}

bool WarpStalled(std::string_view line, std::string_view tag) {
  // "wireguard[warp]: connect tcp 140.82.121.3:443: operation timed out",
  // "... - failed to send handshake initiation: no known endpoint for peer",
  // "... connect to server: failed to create session: dial tcp ..." (07.10.2026).
  // "canceled" is a box being closed (gocore/warpstart.go gives up what it sends).
  if (tag.empty() || line.find(std::format("wireguard[{}]", tag)) == std::string_view::npos ||
      line.find("canceled") != std::string_view::npos) {
    return false;
  }
  return std::ranges::any_of(std::initializer_list<std::string_view>{"timed out", "i/o timeout", "deadline exceeded",
                                                                      "failed to send handshake",
                                                                      "failed to create session"},
                             [&](std::string_view why) { return line.find(why) != std::string_view::npos; });
}

}  // namespace sovereign::tray
