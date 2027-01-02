// The tray's decisions (src/tray/tray_model.h) without Win32: when to send
// box_start/box_stop, what the icon shows, how rates come out of box_stats.

#include <chrono>
#include <exception>
#include <iostream>
#include <optional>
#include <string>

#include "check.h"
#include "tray_model.h"

namespace {

using sovereign::tray::Action;
using sovereign::tray::Display;
using sovereign::tray::Stats;
using sovereign::tray::TrayModel;
using namespace std::chrono_literals;

const TrayModel::Clock::time_point t0{};

Stats Running(std::int64_t down, std::int64_t up, std::int64_t generation = 1) {
  Stats stats;
  stats.running = true;
  stats.uplinkBytes = up;
  stats.downlinkBytes = down;
  stats.connections = 2;
  stats.generation = generation;
  return stats;
}

// Stopped: what box_stats says while no box runs (a function - a Stats holds a map, and a static one
// could throw before main).
Stats Stopped() { return {}; }

void TestStartsWhenWantedAndServiceUp() {
  TrayModel m(true);
  CHECK(m.OnPoll(std::nullopt, t0) == Action::None);  // no service yet
  CHECK(m.GetDisplay() == Display::Starting);           // not an error for the first seconds

  CHECK(m.OnPoll(Stopped(), t0 + 1s) == Action::Start);
  CHECK(m.GetDisplay() == Display::Starting);
  CHECK(m.OnPoll(Stopped(), t0 + 2s) == Action::None);  // start still in flight: no second one

  m.OnStartResult("", t0 + 2s);
  CHECK(m.GetDisplay() == Display::On);
  CHECK(m.OnPoll(Running(0, 0), t0 + 3s) == Action::None);
  CHECK(m.GetDisplay() == Display::On);
}

void TestRates() {
  TrayModel m(true);
  m.OnPoll(Running(1000, 100), t0);
  CHECK(m.DownRate() == 0 && m.UpRate() == 0);  // one sample only
  m.OnPoll(Running(3000, 600), t0 + 2s);
  CHECK(m.DownRate() == 1000 && m.UpRate() == 250);
  CHECK(m.Connections() == 2);
  // A new generation restarted the counters: no rate across the reset.
  m.OnPoll(Running(10, 10, 2), t0 + 3s);
  CHECK(m.DownRate() == 0 && m.UpRate() == 0);
}

void TestFailedStartRetriesAfterBackoff() {
  TrayModel m(true);
  CHECK(m.OnPoll(Stopped(), t0) == Action::Start);
  m.OnStartResult("parse config: bad", t0);
  CHECK(m.GetDisplay() == Display::Error);
  CHECK(m.LastError() == "parse config: bad");
  CHECK(m.OnPoll(Stopped(), t0 + 5s) == Action::None);
  CHECK(m.OnPoll(Stopped(), t0 + TrayModel::kRetryAfter) == Action::Start);
  m.OnStartResult("", t0 + TrayModel::kRetryAfter);
  CHECK(m.LastError().empty());
  CHECK(m.GetDisplay() == Display::On);
}

// The first subscription is still being downloaded when the VPN is turned on (26.12.2026).
void TestStartWaitsForItsConfig() {
  TrayModel m(false);
  CHECK(m.OnPoll(Stopped(), t0) == Action::None);
  CHECK(m.SetWantOn(true, t0) == Action::Start);
  m.OnStartWaits();
  CHECK(m.GetDisplay() == Display::Starting);  // on its way, not an error
  CHECK(m.OnPoll(Stopped(), t0 + 1s) == Action::Start);  // and no back-off
  m.OnStartWaits();
  CHECK(m.OnPoll(Stopped(), t0 + 2s) == Action::Start);
  m.OnStartResult("", t0 + 2s);
  CHECK(m.GetDisplay() == Display::On);
}

void TestServiceRestartRestartsTheBox() {
  TrayModel m(true);
  m.OnPoll(Stopped(), t0);
  m.OnStartResult("", t0);
  m.OnPoll(Running(0, 0), t0 + 1s);
  CHECK(m.OnPoll(std::nullopt, t0 + 2s) == Action::None);  // service restarting
  CHECK(m.GetDisplay() == Display::Starting);               // a few seconds: no alarm
  CHECK(m.OnPoll(Stopped(), t0 + 3s) == Action::Start);      // back, box gone: start again
}

// The service away (an update, a restart): "connecting" - or "off" when the
// user turned it off - for kServiceGrace, "not running" only after that; an
// answer in between starts the count over.
void TestServiceDownOnlyAfterGrace() {
  const auto grace = TrayModel::kServiceGrace;
  TrayModel m(true);
  CHECK(m.GetDisplay() == Display::Starting);  // before the first poll
  m.OnPoll(std::nullopt, t0);
  m.OnPoll(std::nullopt, t0 + grace - 1s);
  CHECK(m.GetDisplay() == Display::Starting);
  m.OnPoll(std::nullopt, t0 + grace);
  CHECK(m.GetDisplay() == Display::ServiceDown);

  m.OnPoll(Stopped(), t0 + grace + 1s);  // back
  m.OnPoll(std::nullopt, t0 + grace + 2s);
  CHECK(m.GetDisplay() == Display::Starting);  // away again: counted anew
  m.OnPoll(std::nullopt, t0 + 2 * grace + 2s);
  CHECK(m.GetDisplay() == Display::ServiceDown);

  TrayModel off(false);
  off.OnPoll(std::nullopt, t0);
  CHECK(off.GetDisplay() == Display::Off);
  off.OnPoll(std::nullopt, t0 + grace);
  CHECK(off.GetDisplay() == Display::ServiceDown);
}

void TestOffStopsOnceAndStaysOff() {
  TrayModel m(true);
  m.OnPoll(Stopped(), t0);
  m.OnStartResult("", t0);
  m.OnPoll(Running(0, 0), t0 + 1s);

  CHECK(m.SetWantOn(false, t0 + 2s) == Action::Stop);
  m.OnStopResult("", t0 + 2s);
  CHECK(m.GetDisplay() == Display::Off);
  CHECK(m.OnPoll(Stopped(), t0 + 3s) == Action::None);
  CHECK(m.GetDisplay() == Display::Off);

  CHECK(m.SetWantOn(true, t0 + 4s) == Action::Start);  // back on: immediately
}

void TestOffWhileServiceDownDoesNothing() {
  TrayModel m(true);
  m.OnPoll(std::nullopt, t0);
  CHECK(m.SetWantOn(false, t0) == Action::None);
  CHECK(m.OnPoll(Stopped(), t0 + 1s) == Action::None);
  CHECK(m.GetDisplay() == Display::Off);
}

void TestAlreadyStartedElsewhereCountsAsOn() {
  TrayModel m(true);
  m.OnPoll(Stopped(), t0);
  m.OnStartResult("box already started; call box_stop first", t0);
  CHECK(m.GetDisplay() == Display::Error);
  CHECK(m.OnPoll(Running(0, 0), t0 + 1s) == Action::None);
  CHECK(m.GetDisplay() == Display::On);
  CHECK(m.LastError().empty());
}

Stats RunningWith(const std::string& configSha256) {
  Stats s = Running(0, 0);
  s.configSha256 = configSha256;
  return s;
}

void TestRestartsOnConfigMismatchOnce() {
  TrayModel m(true);
  m.SetExpectedConfig("new");
  CHECK(m.OnPoll(RunningWith("old"), t0) == Action::Stop);  // config.json changed
  m.OnStopResult("", t0);
  CHECK(m.SelectionWaits());  // stopped for the restart: no server switch until it runs again
  CHECK(m.GetDisplay() == Display::Starting);
  CHECK(m.OnPoll(Stopped(), t0 + 1s) == Action::Start);      // started with the new one
  m.OnStartResult("", t0 + 1s);
  // The service still reports something else (a hashing disagreement):
  // no restart loop.
  CHECK(m.OnPoll(RunningWith("old"), t0 + 2s) == Action::None);
  CHECK(m.OnPoll(RunningWith("old"), t0 + 3s) == Action::None);
  CHECK(!m.SelectionWaits());  // restarted already: selections go to this box
  // Another config: enforced again, once.
  m.SetExpectedConfig("newer");
  CHECK(m.OnPoll(RunningWith("old"), t0 + 4s) == Action::Stop);
}

// The stop for a new config failed: the box still runs the old one (servers
// the new list has aren't in its selector - "no such option", 04.11.2026), so
// the restart is owed and tried again after kRetryAfter, not given up.
void TestFailedConfigRestartTriedAgain() {
  TrayModel m(true);
  m.SetExpectedConfig("new");
  CHECK(m.OnPoll(RunningWith("old"), t0) == Action::Stop);
  m.OnStopResult("pipe busy", t0);
  CHECK(m.SelectionWaits());
  CHECK(m.OnPoll(RunningWith("old"), t0 + 1s) == Action::None);  // not every poll
  CHECK(m.SelectionWaits());
  CHECK(m.OnPoll(RunningWith("old"), t0 + TrayModel::kRetryAfter) == Action::Stop);
  m.OnStopResult("", t0 + TrayModel::kRetryAfter);
  CHECK(m.OnPoll(Stopped(), t0 + TrayModel::kRetryAfter + 1s) == Action::Start);
  m.OnStartResult("", t0 + TrayModel::kRetryAfter + 1s);
  CHECK(m.OnPoll(RunningWith("new"), t0 + TrayModel::kRetryAfter + 2s) == Action::None);
  CHECK(!m.SelectionWaits());
}

// "Переподключить": stopped once, started at the next poll.
void TestReconnect() {
  TrayModel m(true);
  m.SetExpectedConfig("same");
  m.OnPoll(RunningWith("same"), t0);
  CHECK(m.Reconnect(t0 + 1s) == Action::Stop);
  m.OnStopResult("", t0 + 1s);
  CHECK(m.GetDisplay() == Display::Starting);
  CHECK(m.ReconnectError().empty());
  CHECK(m.OnPoll(Stopped(), t0 + 2s) == Action::Start);
  m.OnStartResult("", t0 + 2s);
  CHECK(m.OnPoll(RunningWith("same"), t0 + 3s) == Action::None);

  // After a start that failed: at the next poll, not when its time comes.
  TrayModel failed(true);
  failed.SetExpectedConfig("same");
  CHECK(failed.OnPoll(Stopped(), t0) == Action::Start);
  failed.OnStartResult("no such host", t0);
  CHECK(failed.GetDisplay() == Display::Error);
  CHECK(failed.Reconnect(t0 + 1s) == Action::None);
  CHECK(failed.GetDisplay() == Display::Starting);
  CHECK(failed.OnPoll(Stopped(), t0 + 2s) == Action::Start);

  // Turned off: nothing to reconnect.
  TrayModel off(false);
  off.SetExpectedConfig("same");
  off.OnPoll(Stopped(), t0);
  CHECK(off.Reconnect(t0 + 1s) == Action::None);
  CHECK(off.OnPoll(RunningWith("same"), t0 + 2s) == Action::None);
}

// Its stop failed: tried again after kRetryAfter, and why is there to be said - the box ran on as it
// was, and nothing told the user (02.01.2027).
void TestFailedReconnectIsRetried() {
  const auto later = t0 + 1s + TrayModel::kRetryAfter;
  TrayModel m(true);
  m.SetExpectedConfig("same");
  m.OnPoll(RunningWith("same"), t0);
  CHECK(m.Reconnect(t0 + 1s) == Action::Stop);
  m.OnStopResult("pipe busy", t0 + 1s);
  CHECK(m.ReconnectError() == "pipe busy");
  CHECK(m.OnPoll(RunningWith("same"), t0 + 2s) == Action::None);  // not every poll
  CHECK(m.ReconnectError() == "pipe busy");  // the box found running doesn't make it done
  CHECK(m.OnPoll(RunningWith("same"), later) == Action::Stop);
  m.OnStopResult("", later);
  CHECK(m.ReconnectError().empty());
  CHECK(m.OnPoll(Stopped(), later + 1s) == Action::Start);
  m.OnStartResult("", later + 1s);
  CHECK(m.OnPoll(RunningWith("same"), later + 2s) == Action::None);
  CHECK(m.OnPoll(RunningWith("same"), later + 60s) == Action::None);

  // The stop said it failed, and there's no box all the same: started, nothing left to say.
  TrayModel gone(true);
  gone.SetExpectedConfig("same");
  gone.OnPoll(RunningWith("same"), t0);
  CHECK(gone.Reconnect(t0 + 1s) == Action::Stop);
  gone.OnStopResult("close: timeout", t0 + 1s);
  CHECK(gone.OnPoll(Stopped(), t0 + 2s) == Action::Start);
  CHECK(gone.ReconnectError().empty());

  // Turned off meanwhile: that's the last word.
  TrayModel off(true);
  off.SetExpectedConfig("same");
  off.OnPoll(RunningWith("same"), t0);
  CHECK(off.Reconnect(t0 + 1s) == Action::Stop);
  off.OnStopResult("pipe busy", t0 + 1s);
  CHECK(off.SetWantOn(false, t0 + 2s) == Action::Stop);
  CHECK(off.ReconnectError().empty());
}

// Asked for while it can't be done: owed till it can.
void TestReconnectWaits() {
  TrayModel m(true);
  m.SetExpectedConfig("same");
  m.OnPoll(RunningWith("same"), t0);
  m.OnPoll(std::nullopt, t0 + 1s);
  CHECK(m.Reconnect(t0 + 2s) == Action::None);  // nobody to tell
  CHECK(m.OnPoll(std::nullopt, t0 + 3s) == Action::None);
  CHECK(m.OnPoll(RunningWith("same"), t0 + 4s) == Action::Stop);

  // Nothing to start after the stop: what runs isn't given up till there is.
  TrayModel bare(true);
  bare.OnPoll(RunningWith("same"), t0);
  CHECK(bare.Reconnect(t0 + 1s) == Action::None);
  CHECK(bare.OnPoll(RunningWith("same"), t0 + 2s) == Action::None);
  bare.SetExpectedConfig("same");
  CHECK(bare.OnPoll(RunningWith("same"), t0 + 3s) == Action::Stop);
}

void TestMatchingOrUnknownConfigLeftAlone() {
  TrayModel m(true);
  m.SetExpectedConfig("same");
  CHECK(m.OnPoll(RunningWith("same"), t0) == Action::None);
  m.SetExpectedConfig("");  // no usable config.json: nothing to enforce
  CHECK(m.OnPoll(RunningWith("other"), t0 + 1s) == Action::None);
  TrayModel off(false);
  off.SetExpectedConfig("new");
  CHECK(off.OnPoll(RunningWith("old"), t0) == Action::None);  // off: not ours to manage
}

// Off shows from the click, not from the service's answer: box_stop waits for
// the core to close, and the window stood that long (19.11.2026). A stop that
// failed leaves the box running: on again. A config restart's stop isn't the
// user's: on through it.
void TestOffShownBeforeTheStopAnswers() {
  TrayModel m(true);
  m.OnPoll(Stopped(), t0);
  m.OnStartResult("", t0);
  m.OnPoll(Running(0, 0), t0 + 1s);
  CHECK(m.GetDisplay() == Display::On);

  CHECK(m.SetWantOn(false, t0 + 2s) == Action::Stop);
  CHECK(m.GetDisplay() == Display::Off);  // the box still runs
  m.OnStopResult("pipe busy", t0 + 2s);
  CHECK(m.GetDisplay() == Display::On);  // it does: said so
  CHECK(m.LastError() == "pipe busy");

  CHECK(m.SetWantOn(false, t0 + 3s) == Action::Stop);
  CHECK(m.GetDisplay() == Display::Off);
  m.OnStopResult("", t0 + 3s);
  CHECK(m.GetDisplay() == Display::Off);
  CHECK(m.OnPoll(Stopped(), t0 + 4s) == Action::None);
  CHECK(m.GetDisplay() == Display::Off);

  CHECK(m.SetWantOn(true, t0 + 5s) == Action::Start);
  CHECK(m.GetDisplay() == Display::Starting);  // shown before the start answers too

  TrayModel restart(true);
  restart.SetExpectedConfig("new");
  CHECK(restart.OnPoll(RunningWith("old"), t0) == Action::Stop);
  CHECK(restart.GetDisplay() == Display::On);
}

// The computer restarted right after the user turned the VPN off: the service
// hadn't heard yet and started it at boot. The tray said "on" over a box it
// didn't look after (25.12.2026). Off stays off: that box goes, once or as
// often as it takes; one the user or somebody else started stays theirs.
void TestOffStopsTheBoxFromTheBoot() {
  Stats boot = Running(0, 0);
  boot.atBoot = true;

  TrayModel m(false);
  CHECK(m.OnPoll(boot, t0) == Action::Stop);
  CHECK(m.GetDisplay() == Display::Off);  // never shown on
  m.OnStopResult("", t0);
  CHECK(m.GetDisplay() == Display::Off);
  CHECK(m.OnPoll(Stopped(), t0 + 1s) == Action::None);

  TrayModel busy(false);
  CHECK(busy.OnPoll(boot, t0) == Action::Stop);
  busy.OnStopResult("pipe busy", t0);
  CHECK(busy.GetDisplay() == Display::On);  // it does run
  CHECK(busy.OnPoll(boot, t0 + 1s) == Action::None);  // not every poll
  CHECK(busy.OnPoll(boot, t0 + TrayModel::kRetryAfter) == Action::Stop);
  // Turned on meanwhile: it runs already, there's nothing left to do.
  busy.OnStopResult("pipe busy", t0 + TrayModel::kRetryAfter);
  CHECK(busy.SetWantOn(true, t0 + TrayModel::kRetryAfter + 1s) == Action::None);
  CHECK(busy.GetDisplay() == Display::On);
  CHECK(busy.OnPoll(boot, t0 + 3 * TrayModel::kRetryAfter) == Action::None);

  // Wanted on: the boot's box is what the user wants.
  TrayModel on(true);
  CHECK(on.OnPoll(boot, t0) == Action::None);
  CHECK(on.GetDisplay() == Display::On);

  TrayModel other(false);
  CHECK(other.OnPoll(Running(0, 0), t0) == Action::None);
}

void TestCutHostStart() {
  using sovereign::tray::CutHostStart;
  CHECK(CutHostStart(L"mc.yandex.ru", 26) == L"mc.yandex.ru");
  // Whole labels off the start, the longest tail that fits: not "…gs-win.data.microsoft.com".
  CHECK(CutHostStart(L"settings-win.data.microsoft.com", 26) == L"…data.microsoft.com");
  CHECK(CutHostStart(L"v10.events.data.microsoft.com", 26) == L"…events.data.microsoft.com");
  // Two labels at least; a site too long even so is cut by characters.
  const std::wstring cut = CutHostStart(L"averyveryveryverylonglabelname.com", 12);
  CHECK(cut.size() == 12 && cut.starts_with(L"…") && cut.ends_with(L"belname.com"));
  CHECK(CutHostStart(L"x.averyveryveryverylonglabelname.com", 12).size() == 12);
}

void TestFlowStreams() {
  using sovereign::tray::FlowWay;
  using sovereign::tray::FlowWayOf;
  CHECK(FlowWayOf("direct") == FlowWay::Direct && FlowWayOf("direct 2") == FlowWay::Direct);
  CHECK(FlowWayOf("warp") == FlowWay::Warp && FlowWayOf("warp 3") == FlowWay::Warp);
  CHECK(FlowWayOf("warp-via") == FlowWay::Vpn && FlowWayOf("directly") == FlowWay::Vpn);
  CHECK(FlowWayOf("proxy") == FlowWay::Vpn && FlowWayOf("direct x") == FlowWay::Vpn);
  CHECK(FlowWayOf("") == FlowWay::None);

  // A rate a stream, from two polls of the same box; a total that dropped is nothing.
  TrayModel m(true);
  Stats first = Running(0, 0);
  first.flows = {{"proxy", 1000}, {"direct", 500}, {"warp", 900}};
  Stats second = Running(0, 0);
  second.flows = {{"proxy", 3000}, {"direct 2", 100}, {"direct", 1500}, {"warp", 100}};
  m.OnPoll(first, t0);
  m.OnPoll(second, t0 + 2s);
  CHECK(m.FlowRate(FlowWay::Vpn) == 1000);
  CHECK(m.FlowRate(FlowWay::Direct) == 550);  // (1500 - 500 + 100) / 2
  CHECK(m.FlowRate(FlowWay::Warp) == 0);
  m.OnPoll(std::nullopt, t0 + 3s);
  CHECK(m.FlowRate(FlowWay::Vpn) == 0);
}

// Off while the service was away: the box it runs on is stopped when it answers.
void TestOffWhileServiceDownIsOwed() {
  TrayModel m(true);
  m.OnPoll(Running(0, 0), t0);
  m.OnPoll(std::nullopt, t0 + 1s);  // a poll it didn't answer
  CHECK(m.SetWantOn(false, t0 + 2s) == Action::None);
  CHECK(m.OnPoll(Running(0, 0), t0 + 3s) == Action::Stop);
  CHECK(m.GetDisplay() == Display::Off);  // the stop is on its way
  m.OnStopResult("", t0 + 3s);
  // Told once: a box somebody starts after that is left alone, as ever.
  CHECK(m.OnPoll(Stopped(), t0 + 4s) == Action::None);
  CHECK(m.OnPoll(Running(0, 0, 2), t0 + 5s) == Action::None);
  CHECK(m.GetDisplay() == Display::On);

  // Turned on again before it came back: nothing is owed.
  TrayModel again(true);
  again.OnPoll(Running(0, 0), t0);
  again.OnPoll(std::nullopt, t0 + 1s);
  again.SetWantOn(false, t0 + 2s);
  again.SetWantOn(true, t0 + 3s);
  CHECK(again.OnPoll(Running(0, 0), t0 + 4s) == Action::None);

  // It came back with nothing running: the click had its way without a stop.
  TrayModel gone(true);
  gone.OnPoll(Running(0, 0), t0);
  gone.OnPoll(std::nullopt, t0 + 1s);
  gone.SetWantOn(false, t0 + 2s);
  CHECK(gone.OnPoll(Stopped(), t0 + 3s) == Action::None);
  CHECK(gone.OnPoll(Running(0, 0, 2), t0 + 4s) == Action::None);
}

// A stop that failed is asked for again - whoever started the box, not only the boot.
void TestFailedOffIsRetried() {
  TrayModel m(true);
  m.OnPoll(Running(0, 0), t0);
  CHECK(m.SetWantOn(false, t0 + 1s) == Action::Stop);
  m.OnStopResult("pipe busy", t0 + 1s);
  CHECK(m.GetDisplay() == Display::On);
  CHECK(m.OnPoll(Running(0, 0), t0 + 2s) == Action::None);  // not every second
  CHECK(m.OnPoll(Running(0, 0), t0 + 1s + TrayModel::kRetryAfter) == Action::Stop);
  m.OnStopResult("", t0 + 1s + TrayModel::kRetryAfter);
  CHECK(m.GetDisplay() == Display::Off);
  CHECK(m.LastError().empty());
  CHECK(m.OnPoll(Running(0, 0, 2), t0 + 40s) == Action::None);
}

void TestStartsOffAndStaysOff() {
  TrayModel m(false);
  CHECK(m.OnPoll(Stopped(), t0) == Action::None);
  CHECK(m.GetDisplay() == Display::Off);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestStartsWhenWantedAndServiceUp();
    TestRates();
    TestFailedStartRetriesAfterBackoff();
    TestStartWaitsForItsConfig();
    TestServiceRestartRestartsTheBox();
    TestServiceDownOnlyAfterGrace();
    TestOffStopsOnceAndStaysOff();
    TestOffShownBeforeTheStopAnswers();
    TestOffWhileServiceDownDoesNothing();
    TestOffStopsTheBoxFromTheBoot();
    TestOffWhileServiceDownIsOwed();
    TestFailedOffIsRetried();
    TestAlreadyStartedElsewhereCountsAsOn();
    TestStartsOffAndStaysOff();
    TestFlowStreams();
    TestCutHostStart();
    TestRestartsOnConfigMismatchOnce();
    TestFailedConfigRestartTriedAgain();
    TestReconnect();
    TestFailedReconnectIsRetried();
    TestReconnectWaits();
    TestMatchingOrUnknownConfigLeftAlone();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
