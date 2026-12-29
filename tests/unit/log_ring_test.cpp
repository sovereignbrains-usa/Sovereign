#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "check.h"
#include "log_ring.h"

namespace {

using sovereign::service::LogLevel;
using sovereign::service::LogRing;
using sovereign::service::FirstPart;
using sovereign::service::TruncateUtf8;

void TestTruncateUtf8() {
  CHECK(TruncateUtf8("hello", 10) == "hello");
  CHECK(TruncateUtf8("hello", 5) == "hello");
  CHECK(TruncateUtf8("hello", 3) == "hel");
  // "aж": 'a' + D0 B6. Cutting at 2 would split the Cyrillic letter.
  CHECK(TruncateUtf8("a\xD0\xB6", 2) == "a");
  CHECK(TruncateUtf8("a\xD0\xB6", 3) == "a\xD0\xB6");
  // "€" is E2 82 AC: any cut inside it falls back to before it.
  CHECK(TruncateUtf8("x\xE2\x82\xAC", 2) == "x");
  CHECK(TruncateUtf8("x\xE2\x82\xAC", 3) == "x");
  CHECK(TruncateUtf8("", 0).empty());
}

// A panic's stack goes to ETW in pieces (trace.cpp): by whole lines, every byte once.
void TestFirstPart() {
  CHECK(FirstPart("one\ntwo", 10) == "one\ntwo");
  CHECK(FirstPart("one\ntwo\nthree", 10) == "one\ntwo\n");
  CHECK(FirstPart("a long line\nnext", 6) == "a long");
  CHECK(FirstPart("a\xD0\xB6", 2) == "a");
  CHECK(FirstPart("", 5).empty());
  // Bytes that are no UTF-8: a piece all the same, or whoever writes them in pieces never ends.
  CHECK(FirstPart("\x80\x80\x80\x80", 2).size() == 2);
  CHECK(FirstPart("\xD0\xB6", 0).size() == 1);
  std::string stack = "core panic\n";
  for (int i = 0; i < 300; ++i) {
    stack += "main.frame" + std::to_string(i) + "()\n\tC:/src/file.go:10 +0x1f\n";
  }
  std::string joined;
  for (std::string_view rest = stack; !rest.empty();) {
    const std::string_view part = FirstPart(rest, 3000);
    CHECK(!part.empty() && part.size() <= 3000 && part.back() == '\n');
    joined += part;
    rest.remove_prefix(part.size());
  }
  CHECK(joined == stack);
}

void TestEffectiveLevel() {
  using sovereign::service::EffectiveLevel;
  const std::string closed =
      "ERROR[10857] [733181642 1m9s] connection: connection upload closed: stream 548 canceled by remote with error code 0";
  CHECK(EffectiveLevel(LogLevel::Error, closed) == LogLevel::Debug);
  // A real code stays an error, and only errors are moved.
  CHECK(EffectiveLevel(LogLevel::Error, "connection upload closed: stream 5 canceled by remote with error code 268") ==
        LogLevel::Error);
  CHECK(EffectiveLevel(LogLevel::Warn, closed) == LogLevel::Warn);
  CHECK(EffectiveLevel(LogLevel::Error, "outbound/anytls[A]: failed to create session: EOF") == LogLevel::Error);
  CHECK(EffectiveLevel(LogLevel::Error, "network: missing default interface") == LogLevel::Error);
}

void TestCollapseKey() {
  using sovereign::service::CollapseKey;
  // Level, seconds and the connection's [id age] are not part of the line.
  CHECK(CollapseKey("ERROR[10857] [733181642 1m9s] connection: upload closed: stream 548 canceled") ==
        "connection: upload closed: stream # canceled");
  CHECK(CollapseKey("ERROR[0489] dial 5.45.215.23:443: timeout") == CollapseKey("ERROR[0494] dial 5.45.215.23:8443: timeout"));
  // Another address is another line: IPv4, IPv6, a host with digits.
  CHECK(CollapseKey("dial 5.45.215.23:443: timeout") != CollapseKey("dial 5.45.215.24:443: timeout"));
  CHECK(CollapseKey("dial [2001:db8::1]:443: x") != CollapseKey("dial [2001:db8::2]:443: x"));
  CHECK(CollapseKey("dial [2001:db8::1]:443: x") == CollapseKey("dial [2001:db8::1]:8443: x"));
  CHECK(CollapseKey("dial [2a00:1450:4010::65]:443") != CollapseKey("dial [2a00:1450:4011::65]:443"));
  CHECK(CollapseKey("lookup s1.example.com") != CollapseKey("lookup s2.example.com"));
  CHECK(CollapseKey("outbound/tuic[TUIC]: h3 failed") == "outbound/tuic[TUIC]: h3 failed");
  // Not a prefix: kept as it is.
  CHECK(CollapseKey("[TUIC] x") == "[TUIC] x");
  CHECK(CollapseKey("ERROR x") == "ERROR x");
}

void TestAppendCollapsed() {
  LogRing ring(10);
  ring.AppendCollapsed(LogLevel::Error, "ERROR[0489] dial 5.45.215.23:443: timeout");
  ring.AppendCollapsed(LogLevel::Error, "ERROR[0494] dial 5.45.215.23:8443: timeout");
  ring.AppendCollapsed(LogLevel::Error, "ERROR[0501] dial 5.45.215.23:443: timeout");
  CHECK(ring.LastSeq() == 1);
  // A different line closes the run with one entry: the last repeat's text,
  // and how many were left out.
  ring.AppendCollapsed(LogLevel::Error, "other failure");
  const auto all = ring.Since(0);
  CHECK(all.size() == 3);
  if (all.size() == 3) {
    CHECK(all[0].repeats == 0);
    CHECK(all[1].repeats == 2 && all[1].message == "ERROR[0501] dial 5.45.215.23:443: timeout");
    CHECK(all[1].level == LogLevel::Error && all[1].timeMs >= all[0].timeMs);
    CHECK(all[2].message == "other failure" && all[2].repeats == 0);
  }
  // The same text at another level is another line.
  ring.AppendCollapsed(LogLevel::Warn, "other failure");
  CHECK(ring.Since(0).size() == 4);
  // Another address is another line.
  ring.AppendCollapsed(LogLevel::Warn, "dial 5.45.215.23:443: timeout");
  ring.AppendCollapsed(LogLevel::Warn, "dial 5.45.215.24:443: timeout");
  CHECK(ring.LastSeq() == 6);
}

// A reader is told of repeats still being counted; the run goes on and its
// next repeats come in another entry.
void TestCollapsedFlushOnRead() {
  LogRing ring(10);
  ring.AppendCollapsed(LogLevel::Error, "dial 1.2.3.4:443: timeout");
  ring.AppendCollapsed(LogLevel::Error, "dial 1.2.3.4:444: timeout");
  ring.AppendCollapsed(LogLevel::Error, "dial 1.2.3.4:445: timeout");
  const auto first = ring.Since(1);
  CHECK(first.size() == 1 && first[0].repeats == 2 && first[0].message == "dial 1.2.3.4:445: timeout");
  CHECK(ring.Since(2).empty());
  ring.AppendCollapsed(LogLevel::Error, "dial 1.2.3.4:446: timeout");
  CHECK(ring.LastSeq() == 2);
  const auto second = ring.Since(2);
  CHECK(second.size() == 1 && second[0].repeats == 1);
}

void TestAppendAndSince() {
  LogRing ring(3);
  CHECK(ring.LastSeq() == 0);
  CHECK(ring.Since(0).empty());

  for (int i = 1; i <= 5; ++i) {
    ring.Append(LogLevel::Info, "line " + std::to_string(i));
  }
  CHECK(ring.LastSeq() == 5);

  // Capacity 3: lines 1 and 2 were dropped, sequence numbers keep going.
  const auto all = ring.Since(0);
  CHECK(all.size() == 3);
  if (all.size() == 3) {
    CHECK(all[0].seq == 3 && all[0].message == "line 3");
    CHECK(all[2].seq == 5 && all[2].message == "line 5");
  }

  const auto tail = ring.Since(4);
  CHECK(tail.size() == 1 && tail[0].seq == 5);
  CHECK(ring.Since(5).empty());
  CHECK(ring.Since(100).empty());
}

void TestLongLineIsCut() {
  LogRing ring(1);
  ring.Append(LogLevel::Warn, std::string(LogRing::kMaxMessageBytes * 3, 'x'));
  const auto entries = ring.Since(0);
  CHECK(entries.size() == 1 && entries[0].message.size() == LogRing::kMaxMessageBytes);
  CHECK(entries.size() == 1 && entries[0].level == LogLevel::Warn);
}

// Writers race a reader; every reader snapshot must be a contiguous run of
// sequence numbers, and nothing may be lost from the total count.
void TestConcurrentAppend() {
  constexpr int kWriters = 4;
  constexpr int kLinesPerWriter = 2000;
  constexpr std::size_t kCapacity = 100;
  LogRing ring(kCapacity);

  bool contiguous = true;
  std::jthread reader([&](const std::stop_token& stop) {
    while (!stop.stop_requested()) {
      const auto snapshot = ring.Since(0);
      for (std::size_t i = 1; i < snapshot.size(); ++i) {
        if (snapshot[i].seq != snapshot[i - 1].seq + 1) {
          contiguous = false;
        }
      }
    }
  });

  {
    std::vector<std::jthread> writers;
    writers.reserve(kWriters);
    for (int w = 0; w < kWriters; ++w) {
      writers.emplace_back([&ring, w] {
        for (int i = 0; i < kLinesPerWriter; ++i) {
          ring.Append(LogLevel::Debug, "writer " + std::to_string(w));
        }
      });
    }
  }
  reader.request_stop();
  reader.join();

  constexpr std::uint64_t kTotal = static_cast<std::uint64_t>(kWriters) * kLinesPerWriter;
  CHECK(contiguous);
  CHECK(ring.LastSeq() == kTotal);
  const auto kept = ring.Since(0);
  CHECK(kept.size() == kCapacity);
  CHECK(!kept.empty() && kept.front().seq == kTotal - kCapacity + 1 && kept.back().seq == kTotal);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) — see the catch below
  try {
    TestTruncateUtf8();
    TestFirstPart();
    TestEffectiveLevel();
    TestCollapseKey();
    TestAppendCollapsed();
    TestCollapsedFlushOnRead();
    TestAppendAndSince();
    TestLongLineIsCut();
    TestConcurrentAppend();
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  if (sovereign::test::Failures() != 0) {
    return 1;
  }
  std::cout << "OK\n";
  return 0;
}
