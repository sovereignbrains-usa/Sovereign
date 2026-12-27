// The PC moving to another network (src/tray/network_watch.h).

#include <chrono>
#include <exception>
#include <iostream>

#include "check.h"
#include "network_watch.h"

namespace {

using sovereign::tray::NetworkWatch;
using namespace std::chrono_literals;

void TestMoves() {
  NetworkWatch watch;
  const NetworkWatch::Clock::time_point t{};
  CHECK(!watch.Seen("", t));  // no box, or no network yet
  CHECK(!watch.Seen("home", t + 1s));  // the first is no move
  CHECK(!watch.Seen("home", t + 60s));
  // A hotspot: said once, after it has stayed.
  CHECK(!watch.Seen("hotspot", t + 61s));
  CHECK(!watch.Seen("hotspot", t + 62s));
  CHECK(watch.Seen("hotspot", t + 64s));
  CHECK(!watch.Seen("hotspot", t + 65s));
  CHECK(!watch.Seen("hotspot", t + 600s));
  // And home again.
  CHECK(!watch.Seen("home", t + 601s));
  CHECK(watch.Seen("home", t + 604s));
}

void TestPassingBy() {
  NetworkWatch watch;
  const NetworkWatch::Clock::time_point t{};
  CHECK(!watch.Seen("home", t));
  // The cable out and in, asleep and awake: no network, then the same one.
  CHECK(!watch.Seen("", t + 10s));
  CHECK(!watch.Seen("", t + 60s));
  CHECK(!watch.Seen("home", t + 61s));
  CHECK(!watch.Seen("home", t + 70s));
  // An interface up without its address yet is a key of its own, for a moment.
  CHECK(!watch.Seen("no address", t + 80s));
  CHECK(!watch.Seen("home", t + 81s));
  CHECK(!watch.Seen("no address", t + 84s));  // counted anew, not from the last time
  CHECK(!watch.Seen("hotspot", t + 86s));
  CHECK(!watch.Seen("hotspot", t + 88s));
  CHECK(watch.Seen("hotspot", t + 89s));
  // Gone in between: what comes after is counted anew too.
  CHECK(!watch.Seen("home", t + 100s));
  CHECK(!watch.Seen("", t + 102s));
  CHECK(!watch.Seen("home", t + 104s));
  CHECK(watch.Seen("home", t + 107s));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestMoves();
    TestPassingBy();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
