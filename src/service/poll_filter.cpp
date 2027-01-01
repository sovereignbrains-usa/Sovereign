#include "poll_filter.h"

#include <algorithm>
#include <array>
#include <string_view>

namespace sovereign::service {

namespace {

// What the tray asks by itself, over and over (src/tray/main.cpp, Worker).
constexpr std::array<std::string_view, 10> kPolls = {
    "box_stats",  "box_logs",  "box_delays", "box_smart", "box_blocked",
    "box_exitip", "box_sites", "box_speed",  "box_trace", "box_dns",
};

}  // namespace

bool PollFilter::Routine(const CommandRecord& record, Clock::time_point now) {
  if (std::ranges::find(kPolls, record.cmd) == kPolls.end()) {
    return false;
  }
  const std::scoped_lock lock(mutex_);
  const auto last = failures_.find(record.cmd);
  if (record.error.empty()) {
    if (last != failures_.end()) {
      failures_.erase(last);  // over: the next one is news
    }
    return record.duration < kSlow;
  }
  if (last != failures_.end() && last->second.error == record.error && now - last->second.kept < kFailureRest) {
    return true;
  }
  failures_.insert_or_assign(std::string(record.cmd), Failure{.error = std::string(record.error), .kept = now});
  return false;
}

}  // namespace sovereign::service