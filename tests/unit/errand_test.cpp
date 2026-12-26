// Work off the owner's thread (src/tray/errand.h): the owner never waits for
// it, one at a time, its result taken once, broken off at a word.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <exception>
#include <future>
#include <iostream>
#include <mutex>
#include <semaphore>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <thread>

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
  errand.Start([&hangs](const std::stop_token&) {
    hangs.get_future().wait();
    return std::string("first");
  });
  // Still running: both answer at once, whatever it waits for.
  CHECK(errand.Busy());
  CHECK(!errand.Take());
  // One at a time: this one is dropped.
  errand.Start([](const std::stop_token&) { return std::string("second"); });
  hangs.set_value();
  CHECK(done.try_acquire_for(10s));
  CHECK(errand.Busy());  // until it's taken
  CHECK(errand.Take() == "first");
  CHECK(!errand.Busy());
  CHECK(!errand.Take());  // once

  errand.Start([](const std::stop_token&) { return std::string("third"); });
  CHECK(done.try_acquire_for(10s));
  CHECK(errand.Take() == "third");
}

void TestWorkThatThrowsIsDone() {
  std::counting_semaphore<> done(0);
  Errand<std::string> errand([&done] { done.release(); });
  errand.Start([](const std::stop_token&) -> std::string { throw std::runtime_error("no memory"); });
  CHECK(done.try_acquire_for(10s));
  CHECK(errand.Take() == "");  // not "busy" for ever
  CHECK(!errand.Busy());
}

// Work that waits for nothing but the word to stop.
bool UntilStopped(const std::stop_token& stop) {
  std::mutex mutex;
  std::condition_variable_any never;
  std::unique_lock lock(mutex);
  never.wait_for(lock, stop, 30s, [] { return false; });
  return stop.stop_requested();
}

void TestCancelBreaksTheWorkOff() {
  std::counting_semaphore<> done(0);
  Errand<std::string> errand([&done] { done.release(); });
  CHECK(!errand.Cancel());  // nothing ran
  errand.TellToStop();

  const auto from = std::chrono::steady_clock::now();
  errand.Start([](const std::stop_token& stop) { return std::string(UntilStopped(stop) ? "stopped" : "waited"); });
  CHECK(errand.Cancel() == "stopped");  // what it brought, the owner's to keep or drop
  CHECK(!errand.Busy());
  CHECK(!errand.Take());

  // The next one has a token of its own, not the used one.
  errand.Start([](const std::stop_token& stop) { return std::string(stop.stop_requested() ? "stopped" : "goes"); });
  CHECK(errand.Cancel().has_value());
  errand.Start([](const std::stop_token& stop) {
    std::this_thread::sleep_for(20ms);
    return std::string(stop.stop_requested() ? "stopped" : "goes");
  });
  while (!errand.Take()) {
    std::this_thread::sleep_for(1ms);
  }

  // Several told at once are stopped at once.
  Errand<bool> first([] {});
  Errand<bool> second([] {});
  first.Start(UntilStopped);
  second.Start(UntilStopped);
  first.TellToStop();
  second.TellToStop();
  CHECK(first.Cancel() == true);
  CHECK(second.Cancel() == true);
  {
    Errand<bool> quits([] {});  // and the destructor doesn't wait for the work's own end
    quits.Start(UntilStopped);
  }
  CHECK(std::chrono::steady_clock::now() - from < 15s);
}

void TestTheDestructorWaits() {
  std::atomic<bool> finished = false;
  {
    Errand<int> errand([] {});
    errand.Start([&finished](const std::stop_token&) {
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
    TestCancelBreaksTheWorkOff();
    TestTheDestructorWaits();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
