#include "sni_scan.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <format>
#include <limits>
#include <map>
#include <tuple>
#include <utility>

namespace sovereign::tray {

namespace {

constexpr std::size_t kMostNames = 64;  // asked by name in one go

// The log line's key=value pairs: a bare value runs to the next space, a quoted one is Go's
// strconv.Quote (\" and \\ undone; anything rarer left as it is - no name has it).
std::vector<std::pair<std::string_view, std::string>> Fields(std::string_view line) {
  std::vector<std::pair<std::string_view, std::string>> fields;
  std::size_t at = 0;
  while (at < line.size()) {
    while (at < line.size() && line[at] == ' ') {
      ++at;
    }
    const std::size_t equals = line.find('=', at);
    const std::size_t space = line.find(' ', at);
    if (equals == std::string_view::npos) {
      break;
    }
    if (space < equals) {  // a word without '=': skipped
      at = space;
      continue;
    }
    const std::string_view key = line.substr(at, equals - at);
    at = equals + 1;
    std::string value;
    if (at < line.size() && line[at] == '"') {
      ++at;
      while (at < line.size() && line[at] != '"') {
        if (line[at] == '\\' && at + 1 < line.size()) {
          ++at;
        }
        value.push_back(line[at]);
        ++at;
      }
      ++at;  // the closing quote
    } else {
      const std::size_t end = line.find(' ', at);
      value = std::string(line.substr(at, end == std::string_view::npos ? std::string_view::npos : end - at));
      at = end == std::string_view::npos ? line.size() : end;
    }
    fields.emplace_back(key, std::move(value));
  }
  return fields;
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

// A VPN's fake addresses (sing-box's fakeip, Clash's): the name went through a DNS that hands them out.
bool FakeIp(std::uint32_t ip) { return Inside(ip, 0xC6120000U, 15); }  // 198.18.0.0/15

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

ScanLine ReadScanLine(std::string_view line) {
  ScanLine read;
  std::string message;
  for (auto& [key, value] : Fields(line)) {
    if (key == "msg") {
      message = std::move(value);
    } else if (key == "feasible") {
      read.feasible = value == "true";
    } else if (key == "ip") {
      read.ip = std::move(value);
    } else if (key == "origin") {
      read.origin = std::move(value);
    } else if (key == "cert-domain") {
      read.domain = std::move(value);
    }
  }
  read.target = message == "Connected to target" || message == "TLS handshake failed" || message == "Cannot dial" ||
                message == "Failed to get IP from the origin";
  if (message != "Connected to target") {
    read.feasible = false;
  }
  return read;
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

std::vector<std::string> NamesToCheck(const std::vector<ScanLine>& found, std::uint32_t server) {
  std::vector<std::string> names;
  for (const ScanLine& line : found) {
    if (!line.feasible) {
      continue;
    }
    const std::optional<std::uint32_t> ip = ParseIpv4(line.ip);
    std::string name = Lower(line.domain);
    if (!ip || *ip == server || !UsableName(name) ||
        std::find(names.begin(), names.end(), name) != names.end()) {
      continue;
    }
    names.push_back(std::move(name));
    if (names.size() >= kMostNames) {
      break;
    }
  }
  return names;
}

std::vector<SniPick> PickSni(const std::vector<ScanLine>& checked, std::uint32_t server, int prefix,
                             std::size_t most) {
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
  for (const ScanLine& line : checked) {
    const std::string name = Lower(line.origin);
    const std::optional<std::uint32_t> ip = ParseIpv4(line.ip);
    if (!line.feasible || !ip || !UsableName(name) || !CertCovers(line.domain, name)) {
      continue;
    }
    Candidate candidate;
    candidate.pick.name = name;
    candidate.pick.ip = line.ip;
    candidate.pick.odd = LooksOdd(name);
    if (FakeIp(*ip)) {
      candidate.ownBlock = false;
      candidate.distance = std::numeric_limits<std::uint32_t>::max();
    } else if (Inside(*ip, server, prefix) && *ip != server) {
      candidate.pick.sure = true;
      candidate.ownBlock = Inside(*ip, server, 24);
      candidate.distance = *ip > server ? *ip - server : server - *ip;
    } else {
      continue;  // the name points elsewhere: a CDN's, or a big site's met on a neighbour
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
  std::vector<SniPick> picks;
  for (Candidate& candidate : all) {
    if (picks.size() >= most) {
      break;
    }
    picks.push_back(std::move(candidate.pick));
  }
  return picks;
}

std::string ProgressText(const SniProgress& progress) {
  if (progress.byName) {
    return std::format("сверка имён: {} из {}", progress.checked, progress.total);
  }
  return std::format("адресов {} из {} · с TLS 1.3 и h2: {}", progress.checked, progress.total, progress.seen);
}

std::string ScanSummary(const SniScan& scan) {
  constexpr std::string_view kDefault = ": будет сайт packetlab по умолчанию";
  if (!scan.domains.empty()) {
    const std::vector<std::string> first(
        scan.domains.begin(), scan.domains.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(2, scan.domains.size())));
    // "из 1 сайта", "из 21 сайта", "из 25 сайтов".
    const bool one = scan.seen % 10 == 1 && scan.seen % 100 != 11;
    return std::format("из {} {} с TLS 1.3 и h2 в {}: {}", scan.seen, one ? "сайта" : "сайтов", scan.range,
                       Join(first, ", "));
  }
  if (!scan.problem.empty()) {
    return scan.problem + std::string(kDefault);
  }
  return std::format("в {} нет сайта с TLS 1.3 и h2, чьё имя ведёт туда же{}", scan.range, kDefault);
}

}  // namespace sovereign::tray
