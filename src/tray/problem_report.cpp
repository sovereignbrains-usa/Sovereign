#include "problem_report.h"

#include <algorithm>
#include <array>
#include <format>
#include <functional>
#include <regex>
#include <utility>

namespace sovereign::tray {

namespace {

// Every match of `pattern` in `text` replaced by what `with` makes of it.
std::string ReplaceEach(const std::string& text, const std::regex& pattern,
                        const std::function<std::string(const std::smatch&)>& with) {
  std::string out;
  auto from = text.cbegin();
  for (std::sregex_iterator it(text.cbegin(), text.cend(), pattern), end; it != end; ++it) {
    out.append(from, (*it)[0].first);
    out += with(*it);
    from = (*it)[0].second;
  }
  out.append(from, text.cend());
  return out;
}

std::string Replace(const std::string& text, const std::regex& pattern, const std::string& with) {
  return ReplaceEach(text, pattern, [&](const std::smatch&) { return with; });
}

bool IsWordByte(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// A name that is a word of the core's own tells nothing of anybody, and the
// line would lose its sense with it.
bool CoreWord(std::string_view name) {
  static constexpr std::array<std::string_view, 21> kWords{
      "anytls", "auto",     "block", "direct",      "dns", "hysteria",  "hysteria2", "proxy", "reality", "selector",
      "server", "shadowtls", "socks", "shadowsocks", "tls", "trojan",    "tuic",      "vless", "vmess",   "warp",
      "wireguard"};
  return std::ranges::any_of(kWords, [&](std::string_view word) {
    return std::ranges::equal(name, word, [](char a, char b) { return (a >= 'A' && a <= 'Z' ? a - 'A' + 'a' : a) == b; });
  });
}

// The names the user knows their servers and configurations by. The longest
// first: "NL" is a part of "NL · work".
std::string CutNames(std::string text, std::vector<std::string> names) {
  std::erase_if(names, [](const std::string& name) { return name.size() < 2 || CoreWord(name); });
  std::ranges::sort(names, [](const std::string& a, const std::string& b) { return a.size() > b.size(); });
  constexpr std::string_view kCut = "<имя>";
  for (const std::string& name : names) {
    for (std::size_t at = 0; (at = text.find(name, at)) != std::string::npos;) {
      // A short one is a name only as a word of its own: "us" is in "used".
      const std::size_t end = at + name.size();
      const bool inside = (at > 0 && IsWordByte(text[at - 1]) && IsWordByte(name.front())) ||
                          (end < text.size() && IsWordByte(text[end]) && IsWordByte(name.back()));
      if (name.size() < 5 && inside) {
        ++at;
        continue;
      }
      text.replace(at, name.size(), kCut);
      at += kCut.size();
    }
  }
  return text;
}

// The tag at the start of `text`, which follows its "[": how long it is with
// its "]". A tag may have brackets of its own ("[RU] Mine", "a] b"): the core
// puts a colon after the one that ends it; without a colon the brackets are
// counted, and one that never ends (a line cut short) goes to the line's end.
std::size_t TagLength(std::string_view text) {
  if (const std::size_t end = text.find("]: "); end != std::string_view::npos) {
    return end + 1;
  }
  int depth = 1;
  for (std::size_t i = 0; i < text.size(); ++i) {
    depth += text[i] == '[' ? 1 : text[i] == ']' ? -1 : 0;
    if (depth == 0) {
      return i + 1;
    }
  }
  return text.size();
}

// A server's tag in the core's words, "outbound/vless[🇩🇪 Mine]": the name is
// the user's or the provider's.
std::string CutTags(const std::string& text) {
  static const std::regex kTag(R"((?:outbound|inbound|endpoint)/[A-Za-z0-9_-]+\[)");
  std::string out;
  std::size_t from = 0;
  std::smatch found;
  while (std::regex_search(text.cbegin() + static_cast<std::ptrdiff_t>(from), text.cend(), found, kTag)) {
    const auto tag = static_cast<std::size_t>(found[0].second - text.cbegin());
    out.append(text, from, tag - from);
    out += "…]";
    from = tag + TagLength(std::string_view(text).substr(tag));
  }
  return out.append(text, from);
}

bool IsHexLetter(char c) { return (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

std::string Percent(std::string_view text) {
  std::string out;
  for (const char c : text) {
    const auto byte = static_cast<unsigned char>(c);
    if ((byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') || byte == '-' ||
        byte == '_' || byte == '.' || byte == '~') {
      out += c;
    } else {
      out += std::format("%{:02X}", byte);
    }
  }
  return out;
}

// At most `bytes` of a text, never half a letter.
std::string Shorten(const std::string& text, std::size_t bytes) {
  if (text.size() <= bytes) {
    return text;
  }
  while (bytes > 0 && (static_cast<unsigned char>(text[bytes]) & 0xC0U) == 0x80U) {
    --bytes;
  }
  return text.substr(0, bytes) + "…";
}

std::string CutPlaces(std::string_view text) {
  static const std::regex kLink(R"([A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+)");
  static const std::regex kUuid(R"([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})");
  // The account's name in a path: "C:\Users\ivan\AppData\...".
  static const std::regex kHome(R"(([\\/]Users[\\/])[^\\/"\r\n]+)", std::regex::ECMAScript | std::regex::icase);
  // With the interface a link-local one is on: "[fe80::1%Ethernet]:53".
  static const std::regex kIpv6Bracketed(R"(\[[0-9A-Fa-f.:]*:[0-9A-Fa-f.:]*(?:%[^\]]*)?\](?::\d+)?)");
  // Bare: groups of hex with colons - a clock ("13:42:02") is digits alone and no "::", so it's kept.
  // An IPv4 address may end it: "::ffff:198.51.100.7".
  static const std::regex kIpv6(R"((?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4}))");
  static const std::regex kIpv4(R"(\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b)");
  // Its zone may be a coded one ("xn--p1ai", which is .рф), a label may have an underscore ("_dns.example.com").
  // The labels are counted: std::regex goes a call deeper with each, and "a.a.a..." ended a debug build's stack.
  static const std::regex kDomain(
      R"(\b(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.){1,30}(?:xn--[A-Za-z0-9-]*[A-Za-z0-9]|[A-Za-z]{2,})(?::\d+)?\b)");
  static const std::regex kToken(R"([A-Za-z0-9+/_-]{32,}={0,2})");

  std::string out(text);
  out = Replace(out, kLink, "<ссылка>");
  out = Replace(out, kUuid, "<uuid>");
  out = CutTags(out);
  out = ReplaceEach(out, kHome, [](const std::smatch& m) { return m[1].str() + "<имя>"; });
  out = Replace(out, kIpv6Bracketed, "<ip>");
  out = ReplaceEach(out, kIpv6, [](const std::smatch& m) {
    const std::string s = m[0].str();
    const bool address = s.find("::") != std::string::npos || std::any_of(s.begin(), s.end(), IsHexLetter);
    return address ? std::string("<ip>") : s;
  });
  out = Replace(out, kIpv4, "<ip>");
  out = Replace(out, kDomain, "<домен>");
  out = Replace(out, kToken, "<ключ>");
  return out;
}

// The report of parts already clean. `cut`: made for a link that doesn't
// carry the whole of it, so it says where the rest is.
std::string Compose(const ProblemInput& input, const std::string& state, const std::vector<std::string>& lines,
                    bool cut) {
  std::string report = std::format("Sovereign {} · {}\n", input.version, input.windows);
  report += std::format("Состояние: {}\n", state);
  report += std::format("Маршруты: {} · Kill switch: {} · Локальная сеть: {} · WARP: {}\n",
                        input.selective ? "через VPN только выбранное" : "через VPN всё",
                        input.killSwitch ? "вкл" : "выкл",
                        !input.lanClosed        ? "открыта"
                        : input.lanClosedAlways ? "закрыта и без VPN"
                                                : "закрыта",
                        input.warp ? "вкл" : "выкл");
  // The protocols in their order, each once with how many servers use it.
  std::vector<std::pair<std::string, int>> protocols;
  for (const std::string& protocol : input.protocols) {
    const auto it = std::find_if(protocols.begin(), protocols.end(), [&](const auto& p) { return p.first == protocol; });
    if (it == protocols.end()) {
      protocols.emplace_back(protocol, 1);
    } else {
      ++it->second;
    }
  }
  std::string servers;
  for (const auto& [protocol, count] : protocols) {
    servers += std::format("{}{}{}", servers.empty() ? "" : ", ", protocol, count > 1 ? std::format(" ×{}", count) : "");
  }
  report += std::format("Серверы: {}\n", servers.empty() ? std::string("нет") : servers);
  if (input.logLines.empty()) {
    report += "Предупреждений и ошибок ядра нет.\n";
  } else {
    report += "Последние предупреждения и ошибки ядра:\n";
    if (cut) {
      report += "… (всё не влезло в ссылку — весь отчёт в буфере обмена, вставь его сюда)\n";
    }
    for (const std::string& line : lines) {
      report += line + "\n";
    }
  }
  return report;
}

std::vector<std::string> CleanLines(const ProblemInput& input) {
  std::vector<std::string> lines;
  lines.reserve(input.logLines.size());
  for (const std::string& line : input.logLines) {
    lines.push_back(Anonymize(line, input.names));
  }
  return lines;
}

}  // namespace

std::string Anonymize(std::string_view text, const std::vector<std::string>& names) {
  try {
    return CutPlaces(CutNames(std::string(text), names));
  } catch (const std::regex_error&) {
    // A line the expressions give up on (they count their steps): nobody has
    // looked at what is in it.
    return "<строка не разобрана>";
  }
}

std::string BuildProblemReport(const ProblemInput& input) {
  return Compose(input, Anonymize(input.state, input.names), CleanLines(input), /*cut=*/false);
}

std::string IssueUrl(const ProblemInput& input, std::size_t maxUrl) {
  std::string state = Anonymize(input.state, input.names);
  std::vector<std::string> lines = CleanLines(input);
  const auto url = [&](bool cut) {
    return std::format(
        "https://github.com/sovereignbrains-usa/Sovereign/issues/new?template=bug_report.yml&version={}&report={}",
        Percent(input.version), Percent(Compose(input, state, lines, cut)));
  };
  std::string made = url(false);
  // The oldest lines go first: the trouble is in the newest. The last one is
  // shortened before it goes, and shortened clean: half an address is still
  // a part of one.
  constexpr std::size_t kShortLine = 120;
  while (made.size() > maxUrl && !lines.empty()) {
    if (lines.size() > 1 || lines.front().size() <= kShortLine) {
      lines.erase(lines.begin());
    } else {
      lines.front() = Shorten(lines.front(), lines.front().size() / 2);
    }
    made = url(true);
  }
  if (made.size() > maxUrl) {
    state = Shorten(state, kShortLine);
    made = url(true);
  }
  return made;
}

}  // namespace sovereign::tray
