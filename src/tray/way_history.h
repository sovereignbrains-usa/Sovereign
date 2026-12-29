#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// How each way to the servers did over the last week. One round of the latency test says how the ways do
// this minute; which of them is the better here, day and evening, only many rounds tell. A finished round
// is kept every kHistoryEvery, summed by day: a few numbers a way, nothing of what the user opened. In
// way-history.json of the tray's folder (settings.h); never sent anywhere.

namespace sovereign::tray {

// A round is kept, and started if none ran by itself, this often: 12 a day.
inline constexpr std::int64_t kHistoryEvery = std::int64_t{2} * 60 * 60;
inline constexpr std::int64_t kHistoryDays = 7;

// NOLINTNEXTLINE(bugprone-exception-escape): moving a std::map allocates in MSVC's library
struct WayHistory {
  struct Day {
    int rounds = 0;
    int failed = 0;             // of them, those it didn't answer
    std::int64_t openSum = 0;   // over those it did: ms to open a site (Delay::connect)
    std::int64_t lossSum = 0;   // and percent of requests lost

    bool operator==(const Day&) const = default;
  };
  // The configuration's id and the way's tag there: not its tag among the combined, which changes with
  // the other configurations.
  using Key = std::pair<std::string, std::string>;

  std::int64_t lastAt = 0;  // the last round kept, unix s
  std::map<Key, std::map<std::int64_t, Day>> ways;  // by day since 1970, UTC

  bool operator==(const WayHistory&) const = default;
};

// One way in a finished round.
struct WayRound {
  std::string profile;
  std::string tag;
  bool failed = false;
  int openMs = 0;
  int loss = 0;
};

// A way over the days kept.
struct WayWeek {
  int rounds = 0;  // 0: nothing known
  int failed = 0;
  int openMs = 0;  // the average over the rounds it answered; 0: none
  int loss = 0;    // percent, the same way
  int days = 0;    // from its first round kept to now, 1 to kHistoryDays

  bool operator==(const WayWeek&) const = default;
};

// What isn't the history's own text gives an empty one, what's wrong in it is left out: it starts anew.
WayHistory ParseWayHistory(std::string_view text);
std::string WayHistoryText(const WayHistory& history);

// Whether a round finished now is to be kept (the clock set back counts as time passed).
bool HistoryDue(const WayHistory& history, std::int64_t now);

// Keeps a round, and drops the days gone by and the ways of configurations not among `profiles`.
void KeepRound(WayHistory& history, std::span<const WayRound> round, const std::vector<std::string>& profiles,
               std::int64_t now);

WayWeek WeekOf(const WayHistory& history, const WayHistory::Key& way, std::int64_t now);

// The best of the ways over the week.
struct WeekBest {
  bool known = false;               // enough rounds of two ways at least, and one of them answered
  std::optional<std::size_t> way;   // nullopt: none is clearly better than the next
};

// By how long a site opens through it, a failure counted as the wait it costs. Only ways with rounds
// enough are compared, and of about the same days: one added yesterday missed the week's bad evenings.
WeekBest BestOfWeek(std::span<const WayWeek> weeks);

}  // namespace sovereign::tray
