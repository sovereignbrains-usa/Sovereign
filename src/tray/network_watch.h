#pragma once

#include <chrono>
#include <string>
#include <string_view>
#include <utility>

namespace sovereign::tray {

// Whether the PC has moved to another network - the home Wi-Fi to the phone's
// hotspot - by the key the core names the one it's on with (gocore's
// smartNetKey, a hash; the box runs on across the change). What was measured on
// the one before says nothing of the one it's on now.
class NetworkWatch {
 public:
  using Clock = std::chrono::steady_clock;

  // How long it stays on one before that's where it is: on the way from one to
  // another an interface comes up without its address, or an old one is back
  // for a moment.
  static constexpr std::chrono::seconds kSettle{3};

  // The key at this poll; empty - no network, or none known yet - is not
  // another one. True once for each move; the first one seen is no move.
  bool Seen(std::string_view key, Clock::time_point now) {
    if (key.empty() || key == on_) {
      coming_.clear();
      return false;
    }
    if (on_.empty()) {
      on_ = key;
      return false;
    }
    if (key != coming_) {
      coming_ = key;
      since_ = now;
      return false;
    }
    if (now - since_ < kSettle) {
      return false;
    }
    on_ = std::move(coming_);
    coming_.clear();
    return true;
  }

 private:
  std::string on_;
  std::string coming_;  // another one, not there for long enough yet
  Clock::time_point since_{};
};

}  // namespace sovereign::tray