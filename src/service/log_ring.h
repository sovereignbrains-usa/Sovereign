#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "core.h"

namespace sovereign::service {

struct LogEntry {
  std::uint64_t seq = 0;
  LogLevel level = LogLevel::Info;
  std::string message;
  std::int64_t timeMs = 0;  // when it was appended, Unix time in milliseconds
  // Non-zero: this entry stands for that many repeats of the line before it
  // (AppendCollapsed), with the text and time of the last of them.
  std::uint64_t repeats = 0;
};

// The core's recent log lines, kept in the service so the tray can page
// through them over the control pipe (the pipe is request/response — lines
// can't be pushed). Bounded: once full, the oldest line is dropped. Every
// line gets a sequence number that keeps increasing across drops, so a
// reader asking "what came after N" notices a gap instead of re-reading.
// Thread-safe: the core appends from its own threads while the pipe reads.
class LogRing {
 public:
  // Longer lines are cut (on a UTF-8 boundary) — one runaway line must not
  // be able to crowd everything else out of a pipe response.
  static constexpr std::size_t kMaxMessageBytes = 1024;

  explicit LogRing(std::size_t capacity);

  void Append(LogLevel level, std::string_view message);

  // Append, but a line that repeats the previous one (the same text at the same
  // level, CollapseKey: only a port, an id or a counter differs) is not stored
  // again - a Wi-Fi drop made one connection fail 766 times in a minute. When a
  // different line comes, or a reader asks (Since), one entry with `repeats`
  // set says how many were left out. Only the tray's view is folded; ETW still
  // gets every line.
  void AppendCollapsed(LogLevel level, std::string_view message);

  // Entries with seq > afterSeq, oldest first. Repeats AppendCollapsed is still
  // counting are stored first, so a reader learns of them now.
  std::vector<LogEntry> Since(std::uint64_t afterSeq);

  // Sequence number of the newest entry (0 if nothing was ever appended).
  std::uint64_t LastSeq() const;

 private:
  void PushLocked(LogLevel level, std::string_view message, std::int64_t timeMs, std::uint64_t repeats);
  void FlushLocked();

  mutable std::mutex mutex_;
  std::deque<LogEntry> entries_;
  std::size_t capacity_;
  std::uint64_t lastSeq_ = 0;
  // AppendCollapsed's run: the last line's key and level, how many of its
  // repeats were left out, and the last of them.
  std::string collapseKey_;
  LogLevel collapseLevel_ = LogLevel::Info;
  std::uint64_t collapsed_ = 0;
  std::string collapsedText_;
  std::int64_t collapsedTimeMs_ = 0;
};

// The level a core line is kept under. sing-box logs some ordinary endings of
// a connection as ERROR: a QUIC/HTTP/3 stream the other side closed with code
// 0 ("connection upload closed: stream 548 canceled by remote with error code
// 0") - code 0 is "no error" - made 95 of 136 error lines in a day's log and
// hid the real ones. Those are kept as debug; everything else as it came.
LogLevel EffectiveLevel(LogLevel level, std::string_view message);

// A core line as AppendCollapsed compares it: without the level and the
// connection's [id age], numbers that are not part of an address as '#'.
std::string CollapseKey(std::string_view message);

// Longest prefix of `text` that is at most maxBytes long and does not end in
// the middle of a UTF-8 sequence.
std::string_view TruncateUtf8(std::string_view text, std::size_t maxBytes);

// The start of `text` to write first when it takes more than one piece of
// `maxBytes`: up to the end of its last whole line in there, else as
// TruncateUtf8 cuts. Never empty unless the text is.
std::string_view FirstPart(std::string_view text, std::size_t maxBytes);

}  // namespace sovereign::service
