#include "subscription.h"

#include "config_sync.h"
#include "json_field.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cwctype>
#include <string>
#include <vector>

namespace sovereign::tray {
namespace {

// Latin and Russian capitals as small ones, the rest as it is: enough to look for a word in a server's name.
std::string Small(std::string_view utf8) {
  std::string out(utf8);
  for (std::size_t i = 0; i < out.size(); ++i) {
    const auto c = static_cast<unsigned char>(out[i]);
    if (c >= 'A' && c <= 'Z') {
      out[i] = static_cast<char>(c - 'A' + 'a');
    } else if (c == 0xD0 && i + 1 < out.size()) {
      const auto next = static_cast<unsigned char>(out[++i]);
      if (next >= 0x90 && next <= 0x9F) {  // А-П
        out[i] = static_cast<char>(next + 0x20);
      } else if (next >= 0xA0 && next <= 0xAF) {  // Р-Я
        out[i - 1] = static_cast<char>(0xD1);
        out[i] = static_cast<char>(next - 0x20);
      } else if (next == 0x81) {  // Ё
        out[i - 1] = static_cast<char>(0xD1);
        out[i] = static_cast<char>(0x91);
      }
    }
  }
  return out;
}

// A server nothing can be reached at: what a panel puts its message on.
bool GoesNowhere(const nlohmann::json& outbound) {
  const std::string address = Field<std::string>(outbound, "server", "?");
  return address.empty() || address == "0.0.0.0" || address == "::" || Field<std::int64_t>(outbound, "server_port", 443) <= 1;
}

}  // namespace

bool IsHttpsUrl(std::wstring_view url) {
  constexpr std::wstring_view kScheme = L"https://";
  if (url.size() <= kScheme.size()) {
    return false;
  }
  for (std::size_t i = 0; i < kScheme.size(); ++i) {
    if (std::towlower(url[i]) != kScheme[i]) {
      return false;
    }
  }
  // A host must follow, and nothing that could split the request line.
  return url[kScheme.size()] != L'/' &&
         std::none_of(url.begin(), url.end(), [](wchar_t c) { return c <= L' ' || c == 0x7F; });
}

std::wstring UrlHost(std::wstring_view url) {
  const auto scheme = url.find(L"://");
  if (scheme == std::wstring_view::npos) {
    return {};
  }
  std::wstring_view authority = url.substr(scheme + 3);
  authority = authority.substr(0, authority.find_first_of(L"/?#"));
  if (const auto at = authority.rfind(L'@'); at != std::wstring_view::npos) {
    authority.remove_prefix(at + 1);
  }
  return std::wstring(authority);
}

ConfigCheck CheckSubscriptionConfig(std::string_view body) {
  if (body.size() > kMaxSubscriptionBytes) {
    return {.error = "ответ больше 4 МБ — это не конфиг"};
  }
  if (NestingDepth(body) > kMaxConfigDepth) {
    return {.error = "вложенность больше " + std::to_string(kMaxConfigDepth) + " уровней — это не конфиг sing-box"};
  }
  const auto json = nlohmann::json::parse(body, nullptr, /*allow_exceptions=*/false);
  if (json.is_discarded()) {
    const std::size_t first = body.find_first_not_of(" \t\r\n\xEF\xBB\xBF");  // and a BOM's bytes
    if (first == std::string_view::npos) {
      return {.error = "ответ пустой"};
    }
    if (body[first] == '<') {
      return {.error = "по ссылке открывается веб-страница, а не подписка"};
    }
    return {.error = "в ответе ни конфига, ни ключей"};
  }
  if (!json.is_object()) {
    return {.error = "ответ — не объект конфига sing-box"};
  }
  // A WireGuard server is an endpoint: a config of nothing else has no outbounds.
  std::size_t ways = 0;
  for (const char* list : {"outbounds", "endpoints"}) {
    if (const auto it = json.find(list); it != json.end()) {
      if (!it->is_array()) {
        return {.error = std::string("в конфиге ") + list + " — не список"};
      }
      ways += it->size();
    }
  }
  if (ways == 0) {
    return {.error = "в конфиге нет outbounds"};
  }
  return {.ok = true, .outbounds = ways, .error = {}};
}

std::string ProviderNotice(std::string_view config) {
  const auto json = nlohmann::json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("outbounds") || !json["outbounds"].is_array()) {
    return {};
  }
  std::vector<std::string> servers;
  bool nowhere = true;
  for (const auto& o : json["outbounds"]) {
    const std::string type = Field<std::string>(o, "type", {});
    if (!type.empty() && type != "selector" && type != "urltest" && type != "direct" && type != "block" &&
        type != "dns") {
      servers.push_back(Field<std::string>(o, "tag", {}));
      nowhere = nowhere && GoesNowhere(o);
    }
  }
  if (servers.empty()) {
    return {};
  }
  // A message of several lines is a server for each of them, none with an address of its own.
  if (nowhere) {
    constexpr std::size_t kMaxLines = 4;
    std::string notice;
    for (std::size_t i = 0; i < std::min(servers.size(), kMaxLines); ++i) {
      if (!servers[i].empty()) {
        notice += (notice.empty() ? "" : " · ") + servers[i];
      }
    }
    return notice.empty() ? "у серверов подписки нет адреса" : notice;
  }
  if (servers.size() != 1) {
    return {};
  }
  // Panels' stubs (08.10.2026, SPACE VPN: "🔴 Приложение не поддерживает
  // HWID"): a warning sign, or the words such messages are made of.
  static constexpr std::array<std::string_view, 15> kMarks = {
      "\xF0\x9F\x94\xB4" /* 🔴 */, "\xE2\x9A\xA0" /* ⚠ */, "\xE2\x9D\x8C" /* ❌ */, "\xE2\x9B\x94" /* ⛔ */,
      "\xF0\x9F\x9A\xAB" /* 🚫 */, "hwid",                  "не поддерж",            "лимит",
      "истек",                     "истёк",                 "обновите",              "продлите",
      "оплатите",                  "заблокир",              "expired"};
  std::string name = Small(servers.front());
  if (const std::size_t unlimited = name.find("безлимит"); unlimited != std::string::npos) {
    name.erase(unlimited, std::string_view("безлимит").size());  // a plan's name, not a message
  }
  const bool notice = std::any_of(kMarks.begin(), kMarks.end(),
                                  [&](std::string_view mark) { return name.find(mark) != std::string::npos; });
  return notice ? servers.front() : std::string();
}

std::optional<std::chrono::hours> ParseUpdateInterval(std::string_view header) {
  while (!header.empty() && header.front() == ' ') {
    header.remove_prefix(1);
  }
  while (!header.empty() && header.back() == ' ') {
    header.remove_suffix(1);
  }
  int hours = 0;
  const auto [end, ec] = std::from_chars(header.data(), header.data() + header.size(), hours);
  if (header.empty() || ec != std::errc{} || end != header.data() + header.size() || hours <= 0) {
    return std::nullopt;
  }
  return std::chrono::hours(std::clamp(hours, 1, 24 * 7));
}

std::optional<SubscriptionUsage> ParseSubscriptionUserinfo(std::string_view header) {
  SubscriptionUsage usage;
  bool any = false;
  while (!header.empty()) {
    const std::size_t semi = header.find(';');
    std::string_view part = header.substr(0, semi);
    header = semi == std::string_view::npos ? std::string_view() : header.substr(semi + 1);
    while (!part.empty() && part.front() == ' ') {
      part.remove_prefix(1);
    }
    while (!part.empty() && part.back() == ' ') {
      part.remove_suffix(1);
    }
    const std::size_t eq = part.find('=');
    if (eq == std::string_view::npos) {
      continue;
    }
    std::string_view key = part.substr(0, eq);
    std::string_view value = part.substr(eq + 1);
    while (!key.empty() && key.back() == ' ') {
      key.remove_suffix(1);
    }
    while (!value.empty() && value.front() == ' ') {
      value.remove_prefix(1);
    }
    std::uint64_t n = 0;
    const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
    // Some panels send a float: "1.073741824e+10" is ten gigabytes, not the one byte before its point.
    double real = 0;
    const auto [realEnd, realEc] = std::from_chars(value.data(), value.data() + value.size(), real);
    if (realEc == std::errc{} && realEnd > end && real >= 0 && real < 1e19) {
      n = static_cast<std::uint64_t>(real);
    } else if (ec != std::errc{} || end == value.data()) {
      continue;
    }
    if (key == "upload") {
      usage.upload = n;
    } else if (key == "download") {
      usage.download = n;
    } else if (key == "total") {
      usage.total = n;
    } else if (key == "expire") {
      usage.expire = static_cast<std::int64_t>(std::min<std::uint64_t>(n, std::uint64_t{1} << 40U));
    } else {
      continue;
    }
    any = true;
  }
  return any ? std::optional(usage) : std::nullopt;
}

std::optional<std::string> ParseLinkHeader(std::string_view header) {
  while (!header.empty() && header.front() == ' ') {
    header.remove_prefix(1);
  }
  while (!header.empty() && header.back() == ' ') {
    header.remove_suffix(1);
  }
  if (header.empty() || header.size() > kMaxLinkHeader) {
    return std::nullopt;
  }
  if (!header.starts_with("https://") && !header.starts_with("http://") && !header.starts_with("tg://")) {
    return std::nullopt;
  }
  if (std::any_of(header.begin(), header.end(), [](char c) { return c <= ' ' || c > '~'; })) {
    return std::nullopt;
  }
  return std::string(header);
}

bool ConfigHasTun(std::string_view config) {
  const auto json = nlohmann::json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    return false;
  }
  const auto inbounds = json.find("inbounds");
  if (inbounds == json.end() || !inbounds->is_array()) {
    return false;
  }
  return std::any_of(inbounds->begin(), inbounds->end(), [](const nlohmann::json& inbound) {
    return Field<std::string>(inbound, "type", {}) == "tun";
  });
}

}  // namespace sovereign::tray
