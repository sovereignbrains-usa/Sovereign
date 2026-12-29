#include "log_ring.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <utility>

namespace sovereign::service {

std::string_view TruncateUtf8(std::string_view text, std::size_t maxBytes) {
  if (text.size() <= maxBytes) {
    return text;
  }
  std::size_t end = maxBytes;
  // Step back over continuation bytes (10xxxxxx) so the cut lands before the
  // lead byte of a multi-byte sequence rather than inside it.
  while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0U) == 0x80U) {
    --end;
  }
  return text.substr(0, end);
}

std::string_view FirstPart(std::string_view text, std::size_t maxBytes) {
  if (text.size() <= maxBytes) {
    return text;
  }
  if (const std::size_t line = text.substr(0, maxBytes).rfind('\n'); line != std::string_view::npos) {
    return text.substr(0, line + 1);
  }
  const std::string_view whole = TruncateUtf8(text, maxBytes);
  return whole.empty() ? text.substr(0, std::max<std::size_t>(maxBytes, 1)) : whole;  // not UTF-8 at all
}

namespace {

std::int64_t NowMs() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

bool IsDigit(char c) { return c >= '0' && c <= '9'; }
bool IsLetter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool IsHex(char c) { return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

// "ERROR[0489] " - the level and the seconds since the core started.
std::string_view WithoutLevel(std::string_view message) {
  std::size_t i = 0;
  while (i < message.size() && message[i] >= 'A' && message[i] <= 'Z') {
    ++i;
  }
  if (i == 0 || i >= message.size() || message[i] != '[') {
    return message;
  }
  std::size_t j = i + 1;
  while (j < message.size() && IsDigit(message[j])) {
    ++j;
  }
  if (j == i + 1 || message.substr(j, 2) != "] ") {
    return message;
  }
  return message.substr(j + 2);
}

// "[733181642 1m9s] " - the connection's id and age.
std::string_view WithoutContext(std::string_view message) {
  if (message.size() < 4 || message[0] != '[' || !IsDigit(message[1])) {
    return message;
  }
  std::size_t i = 1;
  while (i < message.size() && IsDigit(message[i])) {
    ++i;
  }
  if (i >= message.size() || message[i] != ' ') {
    return message;
  }
  const std::size_t close = message.find("] ", i);
  if (close == std::string_view::npos || close > 48) {
    return message;
  }
  return message.substr(close + 2);
}

// Whether the run of digits at [begin, end) belongs to an address or a name:
// a part of an IPv4 address ("5.45.215.23") or of a host ("s1.example"),
// next to a letter ("1m9s", "h3"), or a group of an IPv6 address
// ("2001:db8::1", "[::1]"). Those tell two lines apart; a port, an id or a
// stream number does not.
bool KeepsDigits(std::string_view text, std::size_t begin, std::size_t end) {
  const char before = begin > 0 ? text[begin - 1] : '\0';
  const char after = end < text.size() ? text[end] : '\0';
  if (before == '.' || after == '.' || IsLetter(before) || IsLetter(after)) {
    return true;
  }
  if (after == ':' && end + 1 < text.size() && (IsHex(text[end + 1]) || text[end + 1] == ':')) {
    return true;
  }
  if (before == ':' && (after == ']' || (begin > 1 && text[begin - 2] == ':'))) {
    return true;
  }
  return false;
}

}  // namespace

// The line as it is compared with the previous one: no level, no connection
// context, and every number that is not part of an address turned into '#'.
// "ERROR[0489] dial 5.45.215.23:443: timeout" and "ERROR[0494] dial
// 5.45.215.23:8443: timeout" are one line; 5.45.215.23 and 5.45.215.24 are not.
std::string CollapseKey(std::string_view message) {
  const std::string_view text = WithoutContext(WithoutLevel(message));
  std::string key;
  key.reserve(text.size());
  for (std::size_t i = 0; i < text.size();) {
    if (!IsDigit(text[i])) {
      key.push_back(text[i]);
      ++i;
      continue;
    }
    std::size_t end = i;
    while (end < text.size() && IsDigit(text[end])) {
      ++end;
    }
    if (KeepsDigits(text, i, end)) {
      key.append(text.substr(i, end - i));
    } else {
      key.push_back('#');
    }
    i = end;
  }
  return key;
}

LogRing::LogRing(std::size_t capacity) : capacity_(std::max<std::size_t>(capacity, 1)) {}

void LogRing::Append(LogLevel level, std::string_view message) {
  const std::scoped_lock lock(mutex_);
  PushLocked(level, message, NowMs(), 0);
}

void LogRing::PushLocked(LogLevel level, std::string_view message, std::int64_t timeMs, std::uint64_t repeats) {
  LogEntry entry{0, level, std::string(TruncateUtf8(message, kMaxMessageBytes)), timeMs, repeats};
  entry.seq = ++lastSeq_;
  if (entries_.size() == capacity_) {
    entries_.pop_front();
  }
  entries_.push_back(std::move(entry));
}

void LogRing::FlushLocked() {
  if (collapsed_ == 0) {
    return;
  }
  PushLocked(collapseLevel_, collapsedText_, collapsedTimeMs_, collapsed_);
  collapsed_ = 0;
  collapsedText_.clear();
}

void LogRing::AppendCollapsed(LogLevel level, std::string_view message) {
  std::string key = CollapseKey(message);
  const std::int64_t now = NowMs();
  const std::scoped_lock lock(mutex_);
  if (lastSeq_ > 0 && level == collapseLevel_ && key == collapseKey_) {
    ++collapsed_;
    collapsedText_.assign(TruncateUtf8(message, kMaxMessageBytes));
    collapsedTimeMs_ = now;
    return;
  }
  FlushLocked();
  collapseKey_ = std::move(key);
  collapseLevel_ = level;
  PushLocked(level, message, now, 0);
}

std::vector<LogEntry> LogRing::Since(std::uint64_t afterSeq) {
  const std::scoped_lock lock(mutex_);
  // Repeats still being counted are told now: the reader would otherwise not
  // hear of them until a different line came. The run goes on - its next
  // repeats are counted from zero into another entry.
  FlushLocked();
  // Sequence numbers are contiguous inside the ring, so the first wanted
  // entry's position follows from the oldest one's seq — no search needed.
  std::vector<LogEntry> result;
  if (entries_.empty() || afterSeq >= lastSeq_) {
    return result;
  }
  const std::uint64_t firstSeq = entries_.front().seq;
  const std::size_t skip =
      afterSeq < firstSeq ? 0 : static_cast<std::size_t>(afterSeq - firstSeq + 1);
  result.assign(entries_.begin() + static_cast<std::ptrdiff_t>(skip), entries_.end());
  return result;
}

LogLevel EffectiveLevel(LogLevel level, std::string_view message) {
  if (level == LogLevel::Error && message.find("canceled by remote with error code 0") != std::string_view::npos &&
      message.find("closed: stream ") != std::string_view::npos) {
    return LogLevel::Debug;
  }
  return level;
}

std::uint64_t LogRing::LastSeq() const {
  const std::scoped_lock lock(mutex_);
  return lastSeq_;
}

}  // namespace sovereign::service
