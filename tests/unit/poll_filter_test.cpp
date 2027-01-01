#include <chrono>
#include <exception>
#include <iostream>
#include <string_view>

#include "check.h"
#include "poll_filter.h"

namespace {

using namespace std::chrono_literals;
using sovereign::service::CommandRecord;
using sovereign::service::PollFilter;

CommandRecord Record(std::string_view cmd, std::string_view error = {}, std::chrono::microseconds took = 200us) {
  return {.cmd = cmd, .requestBytes = 20, .error = error, .duration = took};
}

// Only what the tray asks over and over is left out, whatever it says.
void TestCommands() {
  PollFilter filter;
  for (const std::string_view cmd : {"box_start", "box_stop", "kill_switch", "echo", "box_ping", "invalid"}) {
    CHECK(!filter.Routine(Record(cmd)));
    CHECK(!filter.Routine(Record(cmd, "no")));
    CHECK(!filter.Routine(Record(cmd, "no")));
  }
  CHECK(filter.Routine(Record("box_stats")));
  CHECK(filter.Routine(Record("box_logs")));
}

void TestSlow() {
  PollFilter filter;
  CHECK(filter.Routine(Record("box_stats", {}, 999ms)));
  CHECK(!filter.Routine(Record("box_stats", {}, 1s)));
}

// A failure is kept when it starts, when it changes, and once a minute on.
void TestFailures() {
  PollFilter filter;
  const PollFilter::Clock::time_point start{};
  CHECK(!filter.Routine(Record("box_stats", "not running"), start));
  CHECK(filter.Routine(Record("box_stats", "not running"), start + 1s));
  CHECK(!filter.Routine(Record("box_logs", "not running"), start + 1s));  // another poll's
  CHECK(!filter.Routine(Record("box_stats", "broken"), start + 2s));
  CHECK(filter.Routine(Record("box_stats", "broken"), start + 61s));
  CHECK(!filter.Routine(Record("box_stats", "broken"), start + 62s));
  CHECK(filter.Routine(Record("box_stats", "broken"), start + 63s));
  // It went well in between: the next failure is news again.
  CHECK(filter.Routine(Record("box_stats"), start + 64s));
  CHECK(!filter.Routine(Record("box_stats", "broken"), start + 65s));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestCommands();
    TestSlow();
    TestFailures();
  } catch (const std::exception& e) {
    std::cerr << "unhandled exception: " << e.what() << "\n";
    return 1;
  }
  if (sovereign::test::Failures() != 0) {
    return 1;
  }
  std::cout << "OK\n";
  return 0;
}