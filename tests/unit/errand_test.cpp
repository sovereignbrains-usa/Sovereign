// Work off the owner's thread (src/tray/errand.h): the owner never waits for
// it, one at a time, its result taken once.

#include <atomic>
#include <chrono>
#include <exception>
#include <future>
#include <iostream>
#include <semaphore>
#include <stdexcept>
#include <string>

#include "check.h"
#include "errand.h"

namespace {

using sovereign::tray::Errand;
using namespace std::chrono_literals;

void TestTheOwnerDoesNotWait() {
  std::counting_semaphore<> done(0);
  Errand<std::string> errand([&done] { done.release(); });
  CHECK(!errand.Busy());
  CHECK(!errand.Take());  // nothing started

  std::promise<void> hangs;
  errand.Start([&hangs] {
    hangs.get_future().wait();
    return std::string("first");
  });
  // Still running: both answer at once, whatever it waits for.
  CHECK(errand.Busy());
  CHECK(!errand.Take());
  // One at a time: this one is dropped.
  errand.Start([] { return std::string("second"); });
  hangs.set_value();
  CHECK(done.try_acquire_for(10s));
  CHECK(errand.Busy());  // until it's taken
  CHECK(errand.Take() == "first");
  CHECK(!errand.Busy());
  CHECK(!errand.Take());  // once

  errand.Start([] { return std::string("third"); });
  CHECK(done.try_acquire_for(10s));
  CHECK(errand.Take() == "third");
}

void TestWorkThatThrowsIsDone() {
  std::counting_semaphore<> done(0);
  Errand<std::string> errand([&done] { done.release(); });
  errand.Start([]() -> std::string { throw std::runtime_error("no memory"); });
  CHECK(done.try_acquire_for(10s));
  CHECK(errand.Take() == "");  // not "busy" for ever
  CHECK(!errand.Busy());
}

void TestTheDestructorWaits() {
  std::atomic<bool> finished = false;
  {
    Errand<int> errand([] {});
    errand.Start([&finished] {
      std::this_thread::sleep_for(50ms);
      finished = true;
      return 1;
    });
  }
  CHECK(finished);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestTheOwnerDoesNotWait();
    TestWorkThatThrowsIsDone();
    TestTheDestructorWaits();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
