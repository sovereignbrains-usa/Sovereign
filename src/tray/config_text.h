#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// The config editor's pure rules (the Config page of a configuration): where
// a config.json the user typed breaks and why, in their words; a minified
// config laid out to be read; a history file's time. Apart from Win32 so they
// can be unit-tested (tests/unit/config_text_test.cpp).

namespace sovereign::tray {

// `text` (UTF-8, lines ending in \n) checked as a configuration's config.json:
// JSON, an object, a non-empty "outbounds" - what CheckSubscriptionConfig
// asks of a subscription. Not ok: `error` for the user and, if it's about a
// place, `line` and `column` (1-based; the column in UTF-16 units, as the
// editor counts) where the caret should go.
struct ConfigTextCheck {
  bool ok = false;
  std::size_t line = 0;  // 0: not about a place
  std::size_t column = 0;
  std::wstring error;
};
ConfigTextCheck CheckConfigText(std::string_view text);

// A config squeezed into few lines (a subscription's minified body: lines
// longer than kSqueezedLine bytes on average) laid out with two-space
// indents, the fields in their order; anything else - or not JSON - as it is.
inline constexpr std::size_t kSqueezedLine = 160;
std::string ReadableConfig(std::string_view text);

// A history file's name (settings.h: YYYYMMDD-HHMMSS-mmm.json, UTC) as unix
// seconds; nullopt if it isn't one.
std::optional<std::int64_t> HistoryTime(std::wstring_view fileName);

}  // namespace sovereign::tray
