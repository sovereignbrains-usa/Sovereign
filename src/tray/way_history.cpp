#include "way_history.h"

#include "json_field.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>

namespace sovereign::tray {

namespace {

constexpr std::int64_t kDay = std::int64_t{24} * 60 * 60;
constexpr std::size_t kMaxWays = 5000;           // more than any subscription has
constexpr int kMaxDayRounds = 1000;              // a file edited by hand must not overflow the sums
constexpr std::int64_t kMaxOpenMs = std::int64_t{10} * 60 * 1000;
constexpr int kEnoughRounds = 6;                 // half a day of them
constexpr double kFailureMs = 5000;              // what a try that fails costs who waits for the site
constexpr double kLossMs = 10;                   // a percent lost, as DelayScore has it
constexpr double kClearlyMs = 15;
constexpr double kClearlyShare = 0.1;

// The first day of those kept.
std::int64_t FirstDay(std::int64_t now) { return now / kDay - kHistoryDays + 1; }

double Cost(const WayWeek& week) {
  const double failed = static_cast<double>(week.failed) / week.rounds;
  return (1 - failed) * (week.openMs + kLossMs * week.loss) + failed * kFailureMs;
}

}  // namespace

WayHistory ParseWayHistory(std::string_view text) {
  WayHistory history;
  const auto json = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    return history;
  }
  history.lastAt = (std::max)(Field<std::int64_t>(json, "lastAt", 0), std::int64_t{0});
  const auto ways = json.find("ways");
  if (ways == json.end() || !ways->is_array()) {
    return history;
  }
  for (const auto& way : *ways) {
    WayHistory::Key key{Field<std::string>(way, "profile", ""), Field<std::string>(way, "tag", "")};
    if (key.second.empty() || history.ways.size() >= kMaxWays) {
      continue;
    }
    const auto days = way.find("days");
    if (days == way.end() || !days->is_array()) {
      continue;
    }
    std::map<std::int64_t, WayHistory::Day> kept;
    for (const auto& day : *days) {
      // [day, rounds, failed, openSum, lossSum]
      std::array<std::int64_t, 5> n{};
      if (!day.is_array() || day.size() != n.size() ||
          !std::ranges::all_of(day, [](const auto& field) { return field.is_number_integer(); })) {
        continue;
      }
      std::ranges::transform(day, n.begin(), [](const auto& field) { return field.template get<std::int64_t>(); });
      const auto [at, rounds, failed, openSum, lossSum] = n;
      if (at < 0 || rounds <= 0 || rounds > kMaxDayRounds || failed < 0 || failed > rounds || openSum < 0 ||
          openSum > (rounds - failed) * kMaxOpenMs || lossSum < 0 || lossSum > (rounds - failed) * 100) {
        continue;
      }
      kept[at] = {.rounds = static_cast<int>(rounds), .failed = static_cast<int>(failed), .openSum = openSum,
                  .lossSum = lossSum};
    }
    while (kept.size() > static_cast<std::size_t>(kHistoryDays)) {
      kept.erase(kept.begin());
    }
    if (!kept.empty()) {
      history.ways[std::move(key)] = std::move(kept);
    }
  }
  return history;
}

std::string WayHistoryText(const WayHistory& history) {
  auto ways = nlohmann::json::array();
  for (const auto& [key, kept] : history.ways) {
    auto days = nlohmann::json::array();
    for (const auto& [at, day] : kept) {
      days.push_back(nlohmann::json::array({at, day.rounds, day.failed, day.openSum, day.lossSum}));
    }
    ways.push_back({{"profile", key.first}, {"tag", key.second}, {"days", std::move(days)}});
  }
  // The tags came from subscription servers: not UTF-8 must not throw.
  return nlohmann::json{{"lastAt", history.lastAt}, {"ways", std::move(ways)}}.dump(
             -1, ' ', false, nlohmann::json::error_handler_t::replace) +
         "\n";
}

bool HistoryDue(const WayHistory& history, std::int64_t now) {
  return now < history.lastAt || now - history.lastAt >= kHistoryEvery;
}

void KeepRound(WayHistory& history, std::span<const WayRound> round, const std::vector<std::string>& profiles,
               std::int64_t now) {
  const std::int64_t today = now / kDay;
  for (const WayRound& way : round) {
    if (way.tag.empty() || (!way.failed && way.openMs <= 0)) {
      continue;  // it answered, how long a site took isn't known: nothing to compare by
    }
    WayHistory::Day& day = history.ways[{way.profile, way.tag}][today];
    if (day.rounds >= kMaxDayRounds) {
      continue;
    }
    ++day.rounds;
    if (way.failed) {
      ++day.failed;
    } else {
      day.openSum += (std::min)(static_cast<std::int64_t>(way.openMs), kMaxOpenMs);
      day.lossSum += std::clamp(way.loss, 0, 100);
    }
  }
  std::erase_if(history.ways, [&](auto& way) {
    // A day to come: the clock was ahead then.
    std::erase_if(way.second, [&](const auto& day) { return day.first < FirstDay(now) || day.first > today; });
    return way.second.empty() || std::ranges::find(profiles, way.first.first) == profiles.end();
  });
  history.lastAt = now;
}

WayWeek WeekOf(const WayHistory& history, const WayHistory::Key& way, std::int64_t now) {
  WayWeek week;
  const auto found = history.ways.find(way);
  if (found == history.ways.end()) {
    return week;
  }
  const std::int64_t today = now / kDay;
  std::int64_t openSum = 0;
  std::int64_t lossSum = 0;
  for (const auto& [at, day] : found->second) {
    if (at < FirstDay(now) || at > today) {
      continue;
    }
    if (week.rounds == 0) {
      week.days = static_cast<int>(today - at + 1);
    }
    week.rounds += day.rounds;
    week.failed += day.failed;
    openSum += day.openSum;
    lossSum += day.lossSum;
  }
  if (const std::int64_t answered = week.rounds - week.failed; answered > 0) {
    week.openMs = static_cast<int>((openSum + answered / 2) / answered);
    week.loss = static_cast<int>((lossSum + answered / 2) / answered);
  }
  return week;
}

WeekBest BestOfWeek(std::span<const WayWeek> weeks) {
  int most = 0;
  for (const WayWeek& week : weeks) {
    most = (std::max)(most, week.rounds);
  }
  std::optional<std::size_t> best;
  std::optional<double> next;
  for (std::size_t i = 0; i < weeks.size(); ++i) {
    if (weeks[i].rounds < kEnoughRounds || weeks[i].rounds * 4 < most * 3) {
      continue;
    }
    const double cost = Cost(weeks[i]);
    if (!best || cost < Cost(weeks[*best])) {
      if (best) {
        next = Cost(weeks[*best]);
      }
      best = i;
    } else if (!next || cost < *next) {
      next = cost;
    }
  }
  if (!best || !next || weeks[*best].failed == weeks[*best].rounds) {
    return {};
  }
  const double cost = Cost(weeks[*best]);
  WeekBest found{.known = true, .way = {}};
  if (*next - cost >= (std::max)(kClearlyMs, cost * kClearlyShare)) {
    found.way = best;
  }
  return found;
}

}  // namespace sovereign::tray
