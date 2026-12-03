#pragma once

// A release's number, which both sides read: the tray's updater (which release
// is newer, tray/update.h) and the service's (what installer it was asked to
// run, service/self_update_win.cpp; what it is itself). Here so the service
// takes it from the shared code rather than the tray's.

#include <cctype>
#include <charconv>
#include <compare>
#include <cstddef>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace sovereign {

struct Version {
  int major = 0;
  int minor = 0;
  int patch = 0;
  auto operator<=>(const Version&) const = default;
};

// 0.0.0: a build for development (CMakeLists.txt) - no updates for it.
inline bool IsDevelopmentBuild(const Version& v) { return v == Version{}; }

// "1.2.3" or "v1.2.3"; nullopt for anything else (pre-release suffixes
// included - the updater only follows plain releases; leading zeros and parts
// over 99999 too).
inline std::optional<Version> ParseVersion(std::string_view text) {
  if (text.starts_with('v')) {
    text.remove_prefix(1);
  }
  Version version;
  int* const parts[] = {&version.major, &version.minor, &version.patch};
  for (std::size_t i = 0; i < 3; ++i) {
    if (text.empty() || !std::isdigit(static_cast<unsigned char>(text.front())) ||
        (text.size() > 1 && text.front() == '0' && std::isdigit(static_cast<unsigned char>(text[1])))) {
      return std::nullopt;
    }
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), *parts[i]);
    if (error != std::errc{} || *parts[i] > 99999) {
      return std::nullopt;
    }
    text.remove_prefix(static_cast<std::size_t>(end - text.data()));
    if (i < 2) {
      if (!text.starts_with('.')) {
        return std::nullopt;
      }
      text.remove_prefix(1);
    }
  }
  return text.empty() ? std::optional(version) : std::nullopt;
}

inline std::string ToString(const Version& version) {
  return std::format("{}.{}.{}", version.major, version.minor, version.patch);
}

}  // namespace sovereign
