// How the ways did over the week (src/tray/way_history.h): what is kept, for how long, and which is the best.

#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

#include "check.h"
#include "ui_content.h"
#include "way_history.h"

namespace {

using namespace sovereign::tray;

constexpr std::int64_t kDay = std::int64_t{24} * 60 * 60;
constexpr std::int64_t kNow = 20'000 * kDay + 3600;
const std::vector<std::string> kProfiles = {"p1", "p2"};

WayRound Ok(const char* tag, int openMs, int loss = 0) {
  return {.profile = "p1", .tag = tag, .failed = false, .openMs = openMs, .loss = loss};
}
WayRound Failed(const char* tag) { return {.profile = "p1", .tag = tag, .failed = true, .openMs = 0, .loss = 0}; }

void Keep(WayHistory& history, const std::vector<WayRound>& round, std::int64_t now) {
  KeepRound(history, round, kProfiles, now);
}

void TestKeepsAndAverages() {
  WayHistory history;
  CHECK(HistoryDue(history, kNow));
  CHECK(WeekOf(history, {"p1", "hy2"}, kNow).rounds == 0);
  Keep(history, {Ok("hy2", 100), Failed("vless"), Ok("tuic", 0)}, kNow);
  CHECK(!HistoryDue(history, kNow + kHistoryEvery - 1));
  CHECK(HistoryDue(history, kNow + kHistoryEvery));
  CHECK(HistoryDue(history, kNow - 1));  // the clock set back
  Keep(history, {Ok("hy2", 201, 5), Ok("vless", 300)}, kNow + kDay);
  Keep(history, {Failed("hy2")}, kNow + kDay + kHistoryEvery);
  CHECK((WeekOf(history, {"p1", "hy2"}, kNow + kDay) ==
         WayWeek{.rounds = 3, .failed = 1, .openMs = 151, .loss = 3, .days = 2}));
  CHECK((WeekOf(history, {"p1", "vless"}, kNow + kDay) ==
         WayWeek{.rounds = 2, .failed = 1, .openMs = 300, .loss = 0, .days = 2}));
  CHECK(!history.ways.contains({"p1", "tuic"}));  // no figure to compare by
  CHECK(WeekOf(history, {"p2", "hy2"}, kNow + kDay).rounds == 0);  // another configuration's
}

void TestForgets() {
  WayHistory history;
  Keep(history, {Ok("old", 100), Ok("hy2", 100)}, kNow);
  Keep(history, {Ok("hy2", 200)}, kNow + 6 * kDay);
  CHECK((WeekOf(history, {"p1", "hy2"}, kNow + 6 * kDay) == WayWeek{.rounds = 2, .failed = 0, .openMs = 150, .loss = 0, .days = 7}));
  // The first day is over a week ago: not counted even before the next round drops it.
  CHECK((WeekOf(history, {"p1", "hy2"}, kNow + 7 * kDay) == WayWeek{.rounds = 1, .failed = 0, .openMs = 200, .loss = 0, .days = 2}));
  Keep(history, {Ok("hy2", 200)}, kNow + 7 * kDay);
  CHECK(!history.ways.contains({"p1", "old"}));
  CHECK(history.ways.at({"p1", "hy2"}).size() == 2);
  // A configuration removed takes its ways with it.
  KeepRound(history, {}, {"p2"}, kNow + 7 * kDay);
  CHECK(history.ways.empty());
  // The clock was ahead, then put right.
  Keep(history, {Ok("hy2", 100)}, kNow + 30 * kDay);
  Keep(history, {Ok("hy2", 200)}, kNow);
  CHECK((WeekOf(history, {"p1", "hy2"}, kNow) == WayWeek{.rounds = 1, .failed = 0, .openMs = 200, .loss = 0, .days = 1}));
}

void TestText() {
  WayHistory history;
  Keep(history, {Ok("🇩🇪 Германия", 120, 2), Failed("vless")}, kNow);
  Keep(history, {Ok("🇩🇪 Германия", 130), Ok("vless", 90)}, kNow + kDay);
  CHECK(ParseWayHistory(WayHistoryText(history)) == history);
  CHECK(ParseWayHistory("") == WayHistory{});
  CHECK(ParseWayHistory("[1]") == WayHistory{});
  CHECK(ParseWayHistory(R"({"lastAt":"x","ways":{}})") == WayHistory{});
  Keep(history, {Ok("\xff\xfe", 90)}, kNow + kDay);  // not UTF-8
  CHECK(!WayHistoryText(history).empty());
  // Each of these is wrong in its own way, the last is right.
  const WayHistory read = ParseWayHistory(
      R"({"lastAt":-5,"ways":[7,{"tag":"a"},{"tag":"","days":[[1,1,0,1,0]]},{"profile":"p","tag":"b","days":[)"
      R"([1,1,0,1],[1,0,0,0,0],[1,1,2,0,0],[1,1,0,-1,0],[1,1,0,1,101],[1,1,1,5,0],[1,1e300,0,1,0],)"
      R"([1,99999999,0,1,0],[1,1,0,99999999999,0],[-1,1,0,1,0],"x",[5,2,1,80,3]]}]})");
  CHECK(read.lastAt == 0 && read.ways.size() == 1);
  CHECK((read.ways.at({"p", "b"}) ==
         std::map<std::int64_t, WayHistory::Day>{{5, {.rounds = 2, .failed = 1, .openSum = 80, .lossSum = 3}}}));
}

void TestBest() {
  const auto week = [](int rounds, int failed, int openMs, int loss = 0) {
    return WayWeek{.rounds = rounds, .failed = failed, .openMs = openMs, .loss = loss, .days = 7};
  };
  const auto best = [](const std::vector<WayWeek>& weeks) { return BestOfWeek(weeks); };
  CHECK(!best({}).known);
  CHECK(!best({week(80, 0, 100)}).known);                    // nothing to compare with
  CHECK(!best({week(5, 0, 100), week(5, 0, 300)}).known);    // too few
  CHECK(!best({week(80, 80, 0), week(80, 80, 0)}).known);    // nothing answers
  CHECK(best({{}, week(80, 0, 300), week(80, 0, 100)}).way == 2);
  CHECK(best({week(80, 0, 100), week(80, 0, 300)}).way == 0);
  // About equal: none is named.
  const WeekBest equal = best({week(80, 0, 200), week(80, 0, 210), week(80, 0, 900)});
  CHECK(equal.known && !equal.way);
  // The faster one that fails every tenth time isn't the better; one failure of 80 is no matter.
  CHECK(best({week(80, 8, 100), week(80, 0, 250)}).way == 1);
  CHECK(best({week(80, 1, 100), week(80, 0, 250)}).way == 0);
  // Losses count.
  CHECK(best({week(80, 0, 100, 20), week(80, 0, 200)}).way == 1);
  // One added yesterday isn't compared with those of the week.
  CHECK(!best({week(12, 0, 50), week(80, 0, 200)}).known);
  CHECK(best({week(12, 0, 50), week(80, 0, 200), week(80, 0, 300)}).way == 1);
}

void TestWords() {
  CHECK(WeekPeriod(7) == L"за неделю" && WeekPeriod(1) == L"за сутки" && WeekPeriod(3) == L"за 3 дня");
  CHECK(WeekTip({}).empty());
  CHECK(WeekTip({.rounds = 84, .failed = 3, .openMs = 181, .loss = 0, .days = 7}) ==
        L"За неделю: открытие в среднем " + WaitText(180) + L", сбоев 3 из 84");
  CHECK(WeekTip({.rounds = 1, .failed = 0, .openMs = 100, .loss = 4, .days = 1}) ==
        L"За сутки: открытие в среднем " + WaitText(100) + L", потерь 4%, без сбоев, проверок 1");
  CHECK(WeekTip({.rounds = 12, .failed = 12, .openMs = 0, .loss = 0, .days = 2}) ==
        L"За 2 дня: ни разу не ответил, проверок 12");

  UiContent c;
  c.protocols = {L"auto", L"a", L"b", L"c"};
  c.protocolTitles = {L"", L"Hysteria 2", L"Hysteria 2", L"AnyTLS"};
  c.protocolAddresses = {{}, {.host = L"h", .port = L"443", .udp = true}, {.host = L"h", .port = L"8443", .udp = true},
                         {.host = L"h", .port = L"443", .udp = false}};
  CHECK(WeekLine(c).empty());
  c.weeks = {{}, {.rounds = 84, .failed = 0, .openMs = 120, .loss = 0, .days = 7},
             {.rounds = 84, .failed = 0, .openMs = 220, .loss = 0, .days = 7},
             {.rounds = 84, .failed = 2, .openMs = 320, .loss = 0, .days = 7}};
  CHECK(WeekLine(c) == L"За неделю лучше всех: Hysteria 2 (" + WayPortText(c.protocolAddresses[1]) +
                           L")\u00A0— открытие " + WaitText(120) + L", без сбоев");
  c.weeks[1].openMs = 215;
  CHECK(WeekLine(c) == L"За неделю явно лучшего способа нет");
  c.weeks[3] = {.rounds = 84, .failed = 1, .openMs = 80, .loss = 0, .days = 7};
  CHECK(WeekLine(c) == L"За неделю лучше всех: AnyTLS\u00A0— открытие " + WaitText(80) + L", сбоев 1 из 84");
  // Of several servers: where it is, too.
  c.locations.resize(4);
  c.locations[1].countryName = c.locations[2].countryName = L"США";
  c.locations[3].countryName = L"Германия";
  CHECK(WeekLine(c) == L"За неделю лучше всех: Германия, AnyTLS\u00A0— открытие " + WaitText(80) + L", сбоев 1 из 84");
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestKeepsAndAverages();
    TestForgets();
    TestText();
    TestBest();
    TestWords();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
