#pragma once

#include <chrono>
#include <map>
#include <mutex>
#include <string>

#include "control.h"

namespace sovereign::service {

// The requests the flight recorder needn't keep: the tray asks the service
// several questions a second for as long as it runs, and their answers pushed
// everything else out of the recorder's 16 MB - three minutes of history and
// 7 GB written a day (01.01.2027). A poll that went well says nothing of use
// to whoever reads the recorder; one that failed does, but not every second.
class PollFilter {
 public:
  using Clock = std::chrono::steady_clock;

  // An answer slower than this is worth a line: the service was stuck on it.
  static constexpr std::chrono::milliseconds kSlow{1000};
  // The same poll failing with the same error is kept this often.
  static constexpr std::chrono::minutes kFailureRest{1};

  // Whether `record` is one of them. Any thread.
  bool Routine(const CommandRecord& record, Clock::time_point now = Clock::now());

 private:
  struct Failure {
    std::string error;
    Clock::time_point kept;
  };
  std::mutex mutex_;
  std::map<std::string, Failure, std::less<>> failures_;  // by command: the last one kept
};

}  // namespace sovereign::service