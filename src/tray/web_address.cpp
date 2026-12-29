#include "web_address.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <iterator>
#include <system_error>
#include <vector>

#include "subscription.h"

namespace sovereign::tray {
namespace {

bool IsNameChar(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

bool IsDigit(char c) { return c >= '0' && c <= '9'; }

// The last label is a number: an IPv4 address, or something Windows would take for one ("127.1", "0x7f.1").
bool LooksLikeIpv4(std::string_view name) {
  const std::size_t dot = name.rfind('.');
  const std::string_view last = dot == std::string_view::npos ? name : name.substr(dot + 1);
  return !last.empty() && (std::all_of(last.begin(), last.end(), IsDigit) || last.starts_with("0x"));
}

bool IsHexDigit(char c) { return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

// The authority of "scheme://authority/path", user info off; empty: there's none.
std::wstring_view Authority(std::wstring_view url) {
  const std::size_t scheme = url.find(L"://");
  if (scheme == std::wstring_view::npos) {
    return {};
  }
  url.remove_prefix(scheme + 3);
  url = url.substr(0, url.find_first_of(L"/?#"));
  if (const std::size_t at = url.rfind(L'@'); at != std::wstring_view::npos) {
    url.remove_prefix(at + 1);
  }
  return url;
}

// "/a/b/../c/./d" as "/a/c/d": what a relative address is once it's put after the base's folder.
std::wstring WithoutDots(std::wstring_view path) {
  std::vector<std::wstring_view> parts;
  bool folder = false;  // it ends in one: a "/" at the end
  while (!path.empty()) {
    path.remove_prefix(1);  // the "/"
    const std::size_t slash = path.find(L'/');
    const std::wstring_view part = path.substr(0, slash);
    folder = part.empty() || part == L"." || part == L"..";
    if (part == L"..") {
      if (!parts.empty()) {
        parts.pop_back();
      }
    } else if (part != L"." && !(part.empty() && slash == std::wstring_view::npos)) {
      parts.push_back(part);
    }
    path = slash == std::wstring_view::npos ? std::wstring_view() : path.substr(slash);
  }
  std::wstring out;
  for (const std::wstring_view part : parts) {
    out += L'/';
    out += part;
  }
  if (folder || out.empty()) {
    out += L'/';
  }
  return out;
}

// "scheme:" at the start, lowercase and without the colon; empty: a relative address.
std::wstring Scheme(std::wstring_view address) {
  const std::size_t colon = address.find(L':');
  if (colon == std::wstring_view::npos || colon == 0) {
    return {};
  }
  std::wstring scheme(address.substr(0, colon));
  for (wchar_t& c : scheme) {
    c = c >= L'A' && c <= L'Z' ? static_cast<wchar_t>(c - L'A' + L'a') : c;
  }
  const bool letters = scheme.front() >= L'a' && scheme.front() <= L'z' &&
                       std::all_of(scheme.begin(), scheme.end(), [](wchar_t c) {
                         return (c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'+' || c == L'-' || c == L'.';
                       });
  return letters ? scheme : std::wstring();
}

}  // namespace

bool IsIpv4(std::string_view text) {
  int parts = 0;
  while (true) {
    const std::size_t dot = text.find('.');
    const std::string_view part = text.substr(0, dot);
    int number = 0;
    const auto [end, error] = std::from_chars(part.data(), part.data() + part.size(), number);
    if (part.empty() || part.size() > 3 || error != std::errc{} || end != part.data() + part.size() || number < 0 ||
        number > 255 || (part.size() > 1 && part.front() == '0')) {
      return false;
    }
    ++parts;
    if (dot == std::string_view::npos) {
      return parts == 4;
    }
    text.remove_prefix(dot + 1);
  }
}

bool IsIpv6(std::string_view text) {
  const std::size_t gap = text.find("::");
  if (gap != std::string_view::npos && text.find("::", gap + 1) != std::string_view::npos) {
    return false;
  }
  int groups = 0;
  // One side of the "::" (or all of it): groups of 1-4 hex digits, an IPv4 address last.
  const auto side = [&](std::string_view part, bool last) {
    if (part.empty()) {
      return true;
    }
    for (;;) {
      const std::size_t colon = part.find(':');
      const std::string_view group = part.substr(0, colon);
      if (colon == std::string_view::npos && last && group.find('.') != std::string_view::npos) {
        groups += 2;
        return IsIpv4(group);
      }
      if (group.empty() || group.size() > 4 || !std::all_of(group.begin(), group.end(), IsHexDigit)) {
        return false;
      }
      ++groups;
      if (colon == std::string_view::npos) {
        return true;
      }
      part.remove_prefix(colon + 1);
    }
  };
  if (gap == std::string_view::npos) {
    return side(text, true) && groups == 8;
  }
  return side(text.substr(0, gap), false) && side(text.substr(gap + 2), true) && groups < 8;
}

std::wstring WideText(std::string_view utf8) {
  if (utf8.empty()) {
    return {};
  }
  const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  std::wstring wide(static_cast<std::size_t>(std::max(n, 0)), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), n);
  return wide;
}

std::string HostName(std::wstring_view host) {
  const bool bracketed = host.starts_with(L'[') && host.ends_with(L']') && host.size() > 2;
  if (bracketed) {
    host = host.substr(1, host.size() - 2);
  }
  if (host.empty() || host.size() > 253) {
    return {};
  }
  std::string name;
  if (std::all_of(host.begin(), host.end(), [](wchar_t c) { return c < 0x80; })) {
    std::transform(host.begin(), host.end(), std::back_inserter(name), [](wchar_t c) { return static_cast<char>(c); });
  } else {
    std::array<wchar_t, 256> ascii{};
    const int size = IdnToAscii(0, host.data(), static_cast<int>(host.size()), ascii.data(), static_cast<int>(ascii.size()));
    std::transform(ascii.begin(), ascii.begin() + std::clamp<std::ptrdiff_t>(size, 0, 256), std::back_inserter(name),
                   [](wchar_t c) { return c < 0x80 ? static_cast<char>(c) : '?'; });
  }
  for (char& c : name) {
    c = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
  }
  if (name.find(':') != std::string::npos) {  // IPv6; the rule checks the rest of it (HostsRule)
    return std::all_of(name.begin(), name.end(),
                       [](char c) { return IsDigit(c) || (c >= 'a' && c <= 'f') || c == ':' || c == '.'; })
               ? name
               : std::string();
  }
  while (name.ends_with('.')) {
    name.pop_back();
  }
  if (bracketed || name.empty() || name.front() == '.' || !std::all_of(name.begin(), name.end(), IsNameChar) ||
      (LooksLikeIpv4(name) && !IsIpv4(name))) {
    return {};
  }
  return name;
}

std::string ReadableHosts(std::string_view text) {
  std::string out;
  while (!text.empty()) {
    const auto end = std::find_if_not(text.begin(), text.end(), IsNameChar);
    std::string_view host = text.substr(0, static_cast<std::size_t>(end - text.begin()));
    while (host.ends_with('.')) {  // a sentence's, not the name's
      host.remove_suffix(1);
    }
    if (host.empty()) {
      out += text.front();
      text.remove_prefix(1);
      continue;
    }
    text.remove_prefix(host.size());
    const std::size_t dot = host.rfind('.');
    std::string readable;
    if (host.substr(dot == std::string_view::npos ? 0 : dot + 1).starts_with("xn--") && host.size() <= 253) {
      const std::wstring ascii = WideText(host);
      std::array<wchar_t, 256> letters{};
      const int size = IdnToUnicode(0, ascii.data(), static_cast<int>(ascii.size()), letters.data(), static_cast<int>(letters.size()));
      const std::wstring_view name(letters.data(), static_cast<std::size_t>(std::clamp(size, 0, 256)));
      if (!name.empty() && HostName(name) == host) {  // what it says is that very host
        readable.resize(name.size() * 3);
        readable.resize(static_cast<std::size_t>(std::max(
            WideCharToMultiByte(CP_UTF8, 0, name.data(), static_cast<int>(name.size()), readable.data(),
                                static_cast<int>(readable.size()), nullptr, nullptr),
            0)));
      }
    }
    out += readable.empty() ? host : std::string_view(readable);
  }
  return out;
}

std::string UrlHostName(std::wstring_view url) {
  const std::wstring_view authority = Authority(url);
  if (authority.starts_with(L'[')) {  // an IPv6 literal: [::1]:443
    const std::size_t close = authority.find(L']');
    return close == std::wstring_view::npos ? std::string() : HostName(authority.substr(0, close + 1));
  }
  return HostName(authority.substr(0, authority.find(L':')));
}

std::wstring_view WithoutFragment(std::wstring_view url) { return url.substr(0, url.find(L'#')); }

std::expected<std::wstring, std::string> RedirectTarget(std::wstring_view from, std::string_view location) {
  constexpr const char* kNowhere = "сервер перенаправил на адрес, который не разбирается";
  from = WithoutFragment(from);
  const std::wstring said = WideText(location);
  std::wstring_view to = said;
  while (!to.empty() && (to.front() == L' ' || to.front() == L'\t')) {
    to.remove_prefix(1);
  }
  while (!to.empty() && (to.back() == L' ' || to.back() == L'\t')) {
    to.remove_suffix(1);
  }
  to = WithoutFragment(to);
  if (to.empty() || !IsHttpsUrl(from)) {
    return std::unexpected(std::string(kNowhere));
  }
  const std::wstring scheme = Scheme(to);
  if (!scheme.empty() && scheme != L"https") {
    return std::unexpected(std::string(
        scheme == L"http" ? "сервер перенаправил на адрес без шифрования (http)"
                          : kNowhere));
  }

  constexpr std::wstring_view kHttps = L"https:";
  const std::size_t pathAt = std::min(from.find_first_of(L"/?", kHttps.size() + 2), from.size());
  const std::wstring_view origin = from.substr(0, pathAt);
  const std::wstring_view query = from.substr(std::min(from.find(L'?', pathAt), from.size()));
  const std::wstring_view path = from.substr(pathAt, from.size() - pathAt - query.size());

  std::wstring target;
  if (!scheme.empty()) {
    target = to;
  } else if (to.starts_with(L"//")) {
    target = std::wstring(kHttps) + std::wstring(to);
  } else if (to.starts_with(L'/')) {
    target = std::wstring(origin) + std::wstring(to);
  } else if (to.starts_with(L'?')) {
    target = std::wstring(origin) + (path.empty() ? L"/" : std::wstring(path)) + std::wstring(to);
  } else {
    const std::size_t question = std::min(to.find(L'?'), to.size());
    const std::size_t slash = path.rfind(L'/');
    const std::wstring folder = slash == std::wstring_view::npos ? L"/" : std::wstring(path.substr(0, slash + 1));
    target = std::wstring(origin) + WithoutDots(folder + std::wstring(to.substr(0, question))) +
             std::wstring(to.substr(question));
  }
  std::wstring clean;
  for (const wchar_t c : target) {  // some servers leave a space in it as it is
    if (c == L' ') {
      clean += L"%20";
    } else {
      clean += c;
    }
  }
  if (!IsHttpsUrl(clean)) {
    return std::unexpected(std::string(kNowhere));
  }
  return clean;
}

}  // namespace sovereign::tray
