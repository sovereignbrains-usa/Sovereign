#pragma once

#include <functional>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace sovereign::tray {

// One piece of blocking work at a time on a thread of its own, for an owner
// whose loop mustn't stand still. The tray's worker downloaded the routing's
// lists between two polls: on a network that kept each download waiting for
// ten seconds the user's clicks waited behind them, five minutes long
// (25.12.2026).
//
// Start, Busy and Take are for the owner's thread alone. `done` is called on
// the side thread, once there's a result to take. The destructor waits for the
// work that still runs.
template <typename T>
class Errand {
 public:
  explicit Errand(std::function<void()> done) : done_(std::move(done)) {}

  // From Start until its result is taken.
  bool Busy() const { return thread_.joinable(); }

  // Not while Busy: that work goes on, this one is dropped. Work that throws
  // brings a T{}.
  void Start(std::function<T()> work) {
    if (Busy()) {
      return;
    }
    thread_ = std::jthread([this, work = std::move(work)] {
      std::optional<T> result;
      try {
        result = work();
      } catch (...) {
        result = T{};
      }
      {
        const std::scoped_lock lock(mutex_);
        result_ = std::move(result);
      }
      done_();
    });
  }

  // The result, once; nullopt: none started, or not done yet.
  std::optional<T> Take() {
    if (!Busy()) {
      return std::nullopt;
    }
    std::optional<T> result;
    {
      const std::scoped_lock lock(mutex_);
      result = std::exchange(result_, std::nullopt);
    }
    if (result) {
      thread_.join();  // it has only `done` left to call
    }
    return result;
  }

 private:
  std::function<void()> done_;
  std::mutex mutex_;  // result_'s
  std::optional<T> result_;
  std::jthread thread_;  // the last member: joined before what it uses goes away
};

}  // namespace sovereign::tray
