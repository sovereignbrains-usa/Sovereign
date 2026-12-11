#include "sni_scan.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <format>
#include <iterator>
#include <limits>
#include <map>
#include <tuple>
#include <utility>

namespace sovereign::tray {

namespace {

constexpr std::size_t kMostNames = 64;   // asked by name in one go
constexpr std::size_t kNamesPerSite = 4;  // a shared certificate's hundred names: the first few

// HelloRetryRequest's random (RFC 8446, 4.1.3).
constexpr std::array<std::uint8_t, 32> kRetryRandom = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

constexpr std::uint8_t kHandshakeRecord = 0x16;
constexpr std::uint8_t kClientHello = 1;
constexpr std::uint8_t kServerHello = 2;
constexpr std::uint16_t kServerName = 0x0000;
constexpr std::uint16_t kSupportedGroups = 0x000a;
constexpr std::uint16_t kAlpn = 0x0010;
constexpr std::uint16_t kSupportedVersions = 0x002b;
constexpr std::uint16_t kKeyShare = 0x0033;
constexpr std::size_t kMostRecord = 16384 + 2048;  // TLSCiphertext's limit

// Reads a TLS structure front to back; a read past the end marks it bad and gives nothing.
struct Cursor {
  std::span<const std::uint8_t> rest;
  bool bad = false;

  std::span<const std::uint8_t> Take(std::size_t n) {
    if (bad || rest.size() < n) {
      bad = true;
      return {};
    }
    const std::span<const std::uint8_t> out = rest.first(n);
    rest = rest.subspan(n);
    return out;
  }
  std::uint32_t Number(std::size_t bytes) {
    std::uint32_t value = 0;
    for (const std::uint8_t b : Take(bytes)) {
      value = value << 8 | b;
    }
    return value;
  }
  // A vector<..> with a `lengthBytes`-long length in front.
  Cursor Vector(std::size_t lengthBytes) {
    const std::uint32_t length = Number(lengthBytes);
    return Cursor{.rest = Take(length), .bad = bad};
  }
  [[nodiscard]] bool Done() const { return rest.empty(); }
};

// The first handshake message of the records in `bytes`, if it's a `type`: its body.
struct Message {
  ServerHello::State state = ServerHello::State::Incomplete;
  std::vector<std::uint8_t> body;
};
Message FirstMessage(std::span<const std::uint8_t> bytes, std::uint8_t type) {
  Message message;
  std::vector<std::uint8_t> handshake;  // the records' fragments, joined
  Cursor records{.rest = bytes};
  while (records.rest.size() >= 5) {
    const std::uint32_t recordType = records.Number(1);
    const std::uint32_t version = records.Number(2);
    const std::uint32_t length = records.Number(2);
    if (recordType != kHandshakeRecord || version >> 8 != 3 || length == 0 || length > kMostRecord) {
      message.state = ServerHello::State::NotHello;
      return message;
    }
    if (records.rest.size() < length) {
      return message;  // the record isn't all here
    }
    const std::span<const std::uint8_t> fragment = records.Take(length);
    handshake.insert(handshake.end(), fragment.begin(), fragment.end());
    if (handshake.size() >= 4) {
      if (handshake[0] != type) {
        message.state = ServerHello::State::NotHello;
        return message;
      }
      const std::size_t size = std::size_t{handshake[1]} << 16 | std::size_t{handshake[2]} << 8 | handshake[3];
      if (handshake.size() >= 4 + size) {
        message.state = ServerHello::State::Ok;
        message.body.assign(handshake.begin() + 4, handshake.begin() + 4 + static_cast<std::ptrdiff_t>(size));
        return message;
      }
    }
  }
  if (!records.rest.empty() && records.rest.front() != kHandshakeRecord) {
    message.state = ServerHello::State::NotHello;  // an alert's first byte is enough to tell
  }
  return message;
}

bool Grease(std::uint16_t value) { return (value & 0x0F0F) == 0x0A0A && value >> 8 == (value & 0xFF); }

// Every value but GREASE is `only`, and there's one.
bool Only(const std::vector<std::uint16_t>& values, std::uint16_t only) {
  bool any = false;
  for (const std::uint16_t value : values) {
    if (Grease(value)) {
      continue;
    }
    if (value != only) {
      return false;
    }
    any = true;
  }
  return any;
}

std::string Lower(std::string_view text) {
  std::string out(text);
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return out;
}

bool Digits(std::string_view text) {
  return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

std::uint32_t Mask(int prefix) { return prefix <= 0 ? 0 : prefix >= 32 ? 0xFFFFFFFFU : ~((1U << (32 - prefix)) - 1); }

bool Inside(std::uint32_t ip, std::uint32_t network, int prefix) { return (ip & Mask(prefix)) == (network & Mask(prefix)); }

std::size_t Labels(std::string_view name) {
  if (name.starts_with("www.")) {
    name.remove_prefix(4);
  }
  return static_cast<std::size_t>(std::count(name.begin(), name.end(), '.')) + 1;
}

std::string Join(const std::vector<std::string>& parts, std::string_view separator) {
  std::string out;
  for (const std::string& part : parts) {
    if (!out.empty()) {
      out += separator;
    }
    out += part;
  }
  return out;
}

}  // namespace

ServerHello ReadServerHello(std::span<const std::uint8_t> bytes) {
  ServerHello hello;
  const Message message = FirstMessage(bytes, kServerHello);
  hello.state = message.state;
  if (message.state != ServerHello::State::Ok) {
    return hello;
  }
  Cursor body{.rest = message.body};
  hello.version = static_cast<std::uint16_t>(body.Number(2));
  const std::span<const std::uint8_t> random = body.Take(32);
  hello.retry = std::equal(random.begin(), random.end(), kRetryRandom.begin(), kRetryRandom.end());
  body.Vector(1);  // legacy_session_id_echo
  body.Take(2);    // cipher_suite
  body.Take(1);    // legacy_compression_method
  if (!body.Done()) {
    Cursor extensions = body.Vector(2);
    while (!extensions.bad && !extensions.Done()) {
      const std::uint32_t type = extensions.Number(2);
      Cursor data = extensions.Vector(2);
      if (type == kSupportedVersions) {
        hello.version = static_cast<std::uint16_t>(data.Number(2));
      } else if (type == kKeyShare) {
        hello.group = static_cast<std::uint16_t>(data.Number(2));  // the share itself, or HRR's group alone
      }
      extensions.bad = extensions.bad || data.bad;
    }
    body.bad = body.bad || extensions.bad;
  }
  if (body.bad || !body.Done()) {
    return ServerHello{.state = ServerHello::State::NotHello};
  }
  return hello;
}

ClientOffer ReadClientHello(std::span<const std::uint8_t> bytes) {
  ClientOffer offer;
  const Message message = FirstMessage(bytes, kClientHello);
  if (message.state != ServerHello::State::Ok) {
    return offer;
  }
  Cursor body{.rest = message.body};
  body.Take(2 + 32);  // legacy_version, random
  body.Vector(1);     // legacy_session_id
  body.Vector(2);     // cipher_suites
  body.Vector(1);     // legacy_compression_methods
  Cursor extensions = body.Vector(2);
  while (!extensions.bad && !extensions.Done()) {
    const std::uint32_t type = extensions.Number(2);
    Cursor data = extensions.Vector(2);
    if (type == kSupportedVersions) {
      Cursor list = data.Vector(1);
      while (!list.bad && !list.Done()) {
        offer.versions.push_back(static_cast<std::uint16_t>(list.Number(2)));
      }
      data.bad = data.bad || list.bad;
    } else if (type == kSupportedGroups) {
      Cursor list = data.Vector(2);
      while (!list.bad && !list.Done()) {
        offer.groups.push_back(static_cast<std::uint16_t>(list.Number(2)));
      }
      data.bad = data.bad || list.bad;
    } else if (type == kKeyShare) {
      Cursor list = data.Vector(2);
      while (!list.bad && !list.Done()) {
        offer.shares.push_back(static_cast<std::uint16_t>(list.Number(2)));
        list.Vector(2);  // the key
      }
      data.bad = data.bad || list.bad;
    } else if (type == kAlpn) {
      Cursor list = data.Vector(2);
      while (!list.bad && !list.Done()) {
        const Cursor protocol = list.Vector(1);
        offer.alpn.emplace_back(protocol.rest.begin(), protocol.rest.end());
      }
      data.bad = data.bad || list.bad;
    } else if (type == kServerName) {
      offer.sni = true;
    }
    extensions.bad = extensions.bad || data.bad;
  }
  offer.ok = !body.bad && !extensions.bad && body.Done();
  return offer;
}

bool OffersOnlyTls13X25519(const ClientOffer& offer) {
  return offer.ok && Only(offer.versions, kTls13) && Only(offer.groups, kX25519) && Only(offer.shares, kX25519) &&
         std::find(offer.alpn.begin(), offer.alpn.end(), "h2") != offer.alpn.end();
}

std::optional<std::uint32_t> ParseIpv4(std::string_view text) {
  std::uint32_t ip = 0;
  for (int part = 0; part < 4; ++part) {
    const std::size_t dot = text.find('.');
    const std::string_view octet = text.substr(0, dot);
    if ((part < 3) == (dot == std::string_view::npos) || octet.empty() || octet.size() > 3 || !Digits(octet)) {
      return std::nullopt;
    }
    unsigned value = 0;
    std::from_chars(octet.data(), octet.data() + octet.size(), value);
    if (value > 255) {
      return std::nullopt;
    }
    ip = ip << 8 | value;
    text = dot == std::string_view::npos ? std::string_view() : text.substr(dot + 1);
  }
  return ip;
}

std::string Ipv4Text(std::uint32_t ip) {
  return std::format("{}.{}.{}.{}", ip >> 24, ip >> 16 & 0xFF, ip >> 8 & 0xFF, ip & 0xFF);
}

bool PublicIpv4(std::uint32_t ip) {
  struct Block {
    std::uint32_t network;
    int prefix;
  };
  constexpr std::array<Block, 14> kNotPublic{{
      {0x00000000U, 8},   // 0.0.0.0/8
      {0x0A000000U, 8},   // 10.0.0.0/8
      {0x64400000U, 10},  // 100.64.0.0/10, CGNAT
      {0x7F000000U, 8},   // 127.0.0.0/8
      {0xA9FE0000U, 16},  // 169.254.0.0/16
      {0xAC100000U, 12},  // 172.16.0.0/12
      {0xC0000000U, 24},  // 192.0.0.0/24
      {0xC0000200U, 24},  // 192.0.2.0/24, documentation
      {0xC0A80000U, 16},  // 192.168.0.0/16
      {0xC6120000U, 15},  // 198.18.0.0/15, benchmarking - a VPN's fakeip
      {0xC6336400U, 24},  // 198.51.100.0/24, documentation
      {0xCB007100U, 24},  // 203.0.113.0/24, documentation
      {0xE0000000U, 4},   // multicast
      {0xF0000000U, 4},   // reserved, broadcast
  }};
  return std::none_of(kNotPublic.begin(), kNotPublic.end(),
                      [ip](const Block& block) { return Inside(ip, block.network, block.prefix); });
}

bool FakeIpv4(std::uint32_t ip) { return Inside(ip, 0xC6120000U, 15); }  // 198.18.0.0/15

std::string RangeText(std::uint32_t server, int prefix) {
  return std::format("{}/{}", Ipv4Text(server & Mask(prefix)), prefix);
}

std::vector<std::string> ScanRanges(std::uint32_t server, bool wide) {
  const std::uint32_t own = server & Mask(24);
  if (!wide) {
    return {RangeText(own, 24)};
  }
  std::vector<std::string> ranges;
  const std::uint32_t first = server & Mask(22);
  for (std::uint32_t block = 0; block < 4; ++block) {
    const std::uint32_t network = first + block * 256;
    if (network != own) {
      ranges.push_back(RangeText(network, 24));
    }
  }
  return ranges;
}

std::vector<std::uint32_t> RangeAddresses(std::string_view range) {
  const std::size_t slash = range.find('/');
  const std::optional<std::uint32_t> network = ParseIpv4(range.substr(0, slash));
  int prefix = -1;
  if (slash != std::string_view::npos) {
    const std::string_view bits = range.substr(slash + 1);
    if (Digits(bits) && bits.size() <= 2) {
      std::from_chars(bits.data(), bits.data() + bits.size(), prefix);
    }
  }
  if (!network || prefix < 16 || prefix > 32) {  // a /16 at most: 65536 addresses
    return {};
  }
  const std::uint32_t first = *network & Mask(prefix);
  const std::uint32_t count = prefix == 32 ? 1U : 1U << (32 - prefix);
  std::vector<std::uint32_t> addresses;
  addresses.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    addresses.push_back(first + i);
  }
  return addresses;
}

bool UsableName(std::string_view name) {
  if (name.size() < 4 || name.size() > 253 || name.find('.') == std::string_view::npos) {
    return false;
  }
  std::string_view last;
  while (!name.empty()) {
    const std::size_t dot = name.find('.');
    const std::string_view label = name.substr(0, dot);
    if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') {
      return false;
    }
    for (const char c : label) {
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
        return false;
      }
    }
    last = label;
    if (dot == std::string_view::npos) {
      break;
    }
    name.remove_prefix(dot + 1);
    if (name.empty()) {
      return false;  // a dot at the end
    }
  }
  return !Digits(last);  // "1.2.3.4" is an address
}

bool CertCovers(std::string_view cert, std::string_view name) {
  const std::string certName = Lower(cert);
  const std::string host = Lower(name);
  if (certName == host) {
    return true;
  }
  if (!certName.starts_with("*.")) {
    return false;
  }
  const std::size_t dot = host.find('.');
  return dot != std::string::npos && dot > 0 && std::string_view(host).substr(dot + 1) == std::string_view(certName).substr(2);
}

bool LooksOdd(std::string_view name) {
  constexpr std::array<std::string_view, 22> kProxyWords = {
      "vpn",     "proxy",     "xray",   "v2ray",       "vless",   "vmess",     "trojan", "reality",
      "hysteria", "hy2",      "tuic",   "hiddify",     "marzban", "x-ui",      "singbox", "sing-box",
      "shadowsocks", "amnezia", "wireguard", "anytls", "remnawave", "warp"};
  if (std::any_of(kProxyWords.begin(), kProxyWords.end(),
                  [name](std::string_view word) { return name.find(word) != std::string_view::npos; })) {
    return true;
  }
  // Three numbers in a row, by dots or hyphens: an address ("ip-203-0-113-7", "203.0.113.7.nip.io").
  int run = 0;
  std::size_t at = 0;
  while (at <= name.size()) {
    std::size_t end = at;
    while (end < name.size() && name[end] != '.' && name[end] != '-') {
      ++end;
    }
    const std::string_view token = name.substr(at, end - at);
    run = Digits(token) && token.size() <= 3 ? run + 1 : 0;
    if (run >= 3) {
      return true;
    }
    at = end + 1;
  }
  return false;
}

std::optional<std::uint32_t> AddressToAsk(const std::vector<std::uint32_t>& resolved, std::uint32_t server,
                                          std::uint32_t found) {
  std::optional<std::uint32_t> real;
  std::optional<std::uint32_t> fake;
  for (const std::uint32_t ip : resolved) {
    if (FakeIpv4(ip)) {
      fake = fake.value_or(ip);
      continue;
    }
    if (ip == server || !Inside(ip, server, 22)) {
      return std::nullopt;
    }
    if (!real || ip == found) {
      real = ip;
    }
  }
  return real ? real : fake;
}

std::vector<NameToAsk> NamesToCheck(const std::vector<Probe>& found, std::uint32_t server) {
  std::vector<NameToAsk> names;
  for (const Probe& probe : found) {
    const std::optional<std::uint32_t> ip = ParseIpv4(probe.ip);
    if (probe.reached != Reached::Trusted || !ip || *ip == server) {
      continue;
    }
    std::size_t fromHere = 0;
    for (const std::string& certName : probe.names) {
      std::string name = Lower(certName);
      if (!UsableName(name) || std::any_of(names.begin(), names.end(),
                                           [&name](const NameToAsk& asked) { return asked.name == name; })) {
        continue;
      }
      names.push_back(NameToAsk{.name = std::move(name), .found = *ip});
      if (names.size() >= kMostNames) {
        return names;
      }
      if (++fromHere >= kNamesPerSite) {
        break;
      }
    }
  }
  return names;
}

std::vector<SniPick> PickSni(const std::vector<Probe>& checked, std::uint32_t server, int prefix, std::size_t most) {
  struct Candidate {
    SniPick pick;
    bool ownBlock = false;
    std::size_t labels = 0;
    std::uint32_t distance = 0;
  };
  std::map<std::string, Candidate> best;
  const auto order = [](const Candidate& c) {
    return std::make_tuple(c.pick.odd, !c.pick.sure, !c.ownBlock, c.labels, c.distance);
  };
  for (const Probe& probe : checked) {
    const std::string name = Lower(probe.origin);
    const std::optional<std::uint32_t> ip = ParseIpv4(probe.ip);
    if (probe.reached != Reached::Trusted || !ip || !UsableName(name) ||
        std::none_of(probe.names.begin(), probe.names.end(),
                     [&name](const std::string& certName) { return CertCovers(certName, name); })) {
      continue;
    }
    // Where the name points: every address of it in the network, none the server. A fake one says
    // nothing either way.
    std::vector<std::uint32_t> addresses;
    for (const std::string& text : probe.resolved) {
      if (const std::optional<std::uint32_t> address = ParseIpv4(text)) {
        addresses.push_back(*address);
      }
    }
    if (addresses.empty()) {
      addresses.push_back(*ip);
    }
    const bool elsewhere = std::any_of(addresses.begin(), addresses.end(), [server, prefix](std::uint32_t address) {
      return !FakeIpv4(address) && (address == server || !Inside(address, server, prefix));
    });
    if (elsewhere) {
      continue;  // a CDN's name, or a big site's met on a neighbour
    }
    Candidate candidate;
    candidate.pick.name = name;
    candidate.pick.ip = probe.ip;
    candidate.pick.odd = LooksOdd(name);
    if (FakeIpv4(*ip)) {
      candidate.distance = std::numeric_limits<std::uint32_t>::max();
    } else {
      candidate.pick.sure = true;
      candidate.ownBlock = Inside(*ip, server, 24);
      candidate.distance = *ip > server ? *ip - server : server - *ip;
    }
    candidate.labels = Labels(name);
    const auto it = best.find(name);
    if (it == best.end() || order(candidate) < order(it->second)) {
      best[name] = std::move(candidate);
    }
  }
  std::vector<Candidate> all;
  all.reserve(best.size());
  for (auto& [name, candidate] : best) {
    all.push_back(std::move(candidate));
  }
  std::stable_sort(all.begin(), all.end(),
                   [&order](const Candidate& a, const Candidate& b) { return order(a) < order(b); });
  // One name of each site first: a site the server turns down won't do by another of its names.
  std::vector<SniPick> picks;
  std::vector<SniPick> more;
  std::vector<std::string> sites;
  for (Candidate& candidate : all) {
    if (std::find(sites.begin(), sites.end(), candidate.pick.ip) == sites.end()) {
      sites.push_back(candidate.pick.ip);
      picks.push_back(std::move(candidate.pick));
    } else {
      more.push_back(std::move(candidate.pick));
    }
  }
  picks.insert(picks.end(), std::make_move_iterator(more.begin()), std::make_move_iterator(more.end()));
  if (picks.size() > most) {
    picks.resize(most);
  }
  return picks;
}

std::string ProgressText(const SniProgress& progress) {
  if (progress.byName) {
    return std::format("сверка имён: {} из {}", progress.checked, progress.total);
  }
  return std::format("адресов {} из {} · подходят: {}", progress.checked, progress.total, progress.seen);
}

std::string ScanSummary(const SniScan& scan) {
  constexpr std::string_view kDefault = ": будет сайт packetlab по умолчанию";
  if (!scan.domains.empty()) {
    const std::vector<std::string> first(
        scan.domains.begin(), scan.domains.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(2, scan.domains.size())));
    // "из 1 подходящего сайта", "из 21 подходящего сайта", "из 25 подходящих сайтов".
    const bool one = scan.seen % 10 == 1 && scan.seen % 100 != 11;
    return std::format("из {} {} в {}: {}", scan.seen, one ? "подходящего сайта" : "подходящих сайтов", scan.range,
                       Join(first, ", "));
  }
  if (!scan.problem.empty()) {
    return scan.problem + std::string(kDefault);
  }
  return std::format("в {} нет подходящего сайта, чьё имя ведёт туда же{}", scan.range, kDefault);
}

}  // namespace sovereign::tray
