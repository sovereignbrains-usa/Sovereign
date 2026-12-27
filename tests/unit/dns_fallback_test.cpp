// What runs instead of a local DNS server that doesn't answer (src/tray/dns_fallback.h).

#include <chrono>
#include <exception>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <vector>

#include "check.h"
#include "dns_fallback.h"
#include "dns_times.h"
#include "routing.h"

namespace {

using sovereign::tray::DnsFallback;
using sovereign::tray::DnsTimes;
using sovereign::tray::LocalDnsId;
using sovereign::tray::LocalDnsOrder;
using LocalDns = sovereign::tray::RoutingSettings::LocalDns;
using namespace std::chrono_literals;

constexpr DnsFallback::Clock::time_point kStart{};

// A run in which these answered and the rest was silent.
DnsTimes Answer(std::initializer_list<LocalDns> which) {
  DnsTimes times;
  for (const LocalDns dns : {LocalDns::Cloudflare, LocalDns::Google, LocalDns::Quad9, LocalDns::Yandex, LocalDns::System,
                             LocalDns::Custom}) {
    bool answers = false;
    for (const LocalDns one : which) {
      answers = answers || one == dns;
    }
    times.results.push_back({.id = LocalDnsId(dns), .ms = answers ? 12 : 0, .error = answers ? "" : "i/o timeout"});
  }
  return times;
}

const std::vector<LocalDns>& Order() {
  static const std::vector<LocalDns> order = LocalDnsOrder(LocalDns::Cloudflare);
  return order;
}

// The one in use fails, the servers are asked, and these answer.
std::optional<DnsFallback::Move> Fail(DnsFallback& f, DnsFallback::Clock::time_point at,
                                      std::initializer_list<LocalDns> which) {
  f.Failed(3, at);
  CHECK(f.WantsRun(at));
  f.TimesAsked(at);
  return f.Judge(Order(), Answer(which), at + 3s);
}

void TestAsks() {
  DnsFallback f;
  CHECK(!f.WantsRun(kStart) && !f.Instead(Order()) && !f.BackDue());
  // Three within a minute.
  f.Failed(2, kStart);
  CHECK(!f.WantsRun(kStart));
  f.Failed(1, kStart + 61s);
  CHECK(!f.WantsRun(kStart + 61s));
  f.Failed(2, kStart + 62s);
  CHECK(f.WantsRun(kStart + 62s));
  // A run under way isn't asked for again; one that came to nothing is, later.
  f.TimesAsked(kStart + 62s);
  CHECK(!f.WantsRun(kStart + 63s) && !f.WantsRun(kStart + 91s));
  CHECK(f.WantsRun(kStart + 92s));
}

void TestStays() {
  DnsFallback f;
  // It answers after all.
  CHECK(!Fail(f, kStart, {LocalDns::Cloudflare, LocalDns::Google}));
  CHECK(!f.Instead(Order()) && !f.WantsRun(kStart + 1h));
  // Nobody does: the user's line is down, however long.
  for (auto at = kStart + 2h; at < kStart + 3h; at += 1min) {
    CHECK(!Fail(f, at, {}));
  }
  CHECK(!f.Instead(Order()));
  // A run the window asked for moves nothing, whoever is silent in it.
  CHECK(!f.Judge(Order(), Answer({LocalDns::Google}), kStart + 4h));
  CHECK(!f.Instead(Order()));
  CHECK(!f.Judge({}, Answer({LocalDns::Google}), kStart + 4h));
}

void TestMovesAndReturns() {
  DnsFallback f;
  // To the first that answers, not the next in the order.
  const auto moved = Fail(f, kStart, {LocalDns::Yandex, LocalDns::System});
  CHECK(moved && moved->from == LocalDns::Cloudflare && moved->to == LocalDns::Yandex && moved->silent);
  CHECK(f.Instead(Order()) == LocalDns::Yandex && !f.BackDue());
  // The pick is asked now and then, silent as long as it is.
  CHECK(!f.WantsRun(kStart + 9min) && f.WantsRun(kStart + 10min));
  f.TimesAsked(kStart + 10min);
  CHECK(!f.Judge(Order(), Answer({LocalDns::Google, LocalDns::Yandex}), kStart + 10min));
  CHECK(f.Instead(Order()) == LocalDns::Yandex && !f.BackDue());
  // It answers: back when nobody would notice, not at once.
  CHECK(!f.Judge(Order(), Answer({LocalDns::Cloudflare, LocalDns::Yandex}), kStart + 20min));
  CHECK(f.Instead(Order()) == LocalDns::Yandex && f.BackDue());
  // Silent again before that moment came: not to be gone back to.
  CHECK(!f.Judge(Order(), Answer({LocalDns::Yandex}), kStart + 30min));
  CHECK(!f.BackDue());
  CHECK(!f.Judge(Order(), Answer({LocalDns::Cloudflare, LocalDns::Yandex}), kStart + 40min));
  CHECK(f.BackDue());
  f.GoBack();
  CHECK(!f.Instead(Order()) && !f.BackDue() && !f.WantsRun(kStart + 2h));
}

void TestTheOtherFallsSilentToo() {
  DnsFallback f;
  CHECK(Fail(f, kStart, {LocalDns::Google}));
  // Too soon after the last move, then not.
  CHECK(!Fail(f, kStart + 1min, {LocalDns::Quad9}));
  CHECK(f.Instead(Order()) == LocalDns::Google);
  const auto next = Fail(f, kStart + 3min, {LocalDns::Quad9});
  CHECK(next && next->from == LocalDns::Google && next->to == LocalDns::Quad9 && next->silent);
  // The pick itself, when it's the first that answers.
  const auto back = Fail(f, kStart + 6min, {LocalDns::Cloudflare});
  CHECK(back && back->from == LocalDns::Quad9 && back->to == LocalDns::Cloudflare && back->silent);
  CHECK(!f.Instead(Order()) && !f.BackDue());
}

void TestSystem() {
  DnsFallback f;
  // A router answers from its memory with the internet gone: asked once more
  // before the names go to the provider in the open.
  CHECK(!Fail(f, kStart, {LocalDns::System}));
  CHECK(!f.Instead(Order()));
  CHECK(!f.WantsRun(kStart + 10s) && f.WantsRun(kStart + 30s));
  f.TimesAsked(kStart + 30s);
  // The line went down for good in between: from the beginning.
  CHECK(!f.Judge(Order(), Answer({}), kStart + 33s));
  CHECK(!f.WantsRun(kStart + 5min));
  CHECK(!Fail(f, kStart + 6min, {LocalDns::System}));
  f.TimesAsked(kStart + 7min);
  const auto moved = f.Judge(Order(), Answer({LocalDns::System}), kStart + 7min);
  CHECK(moved && moved->to == LocalDns::System && moved->silent);
  CHECK(f.Instead(Order()) == LocalDns::System);
  // Asked more often, and off it at once - to any that is encrypted.
  CHECK(!f.WantsRun(kStart + 8min) && f.WantsRun(kStart + 9min));
  const auto off = f.Judge(Order(), Answer({LocalDns::Quad9, LocalDns::System}), kStart + 9min);
  CHECK(off && off->from == LocalDns::System && off->to == LocalDns::Quad9 && !off->silent);
  CHECK(f.Instead(Order()) == LocalDns::Quad9);

  // The user's own pick is the system's: nothing to get off.
  DnsFallback own;
  const auto order = LocalDnsOrder(LocalDns::System);
  CHECK(!own.Judge(order, Answer({LocalDns::System, LocalDns::Cloudflare}), kStart));
  CHECK(!own.Instead(order));
}

void TestNewNetwork() {
  DnsFallback f;
  f.Failed(2, kStart);
  f.NetworkChanged();
  f.Failed(2, kStart + 1s);  // the other network's don't count
  CHECK(!f.WantsRun(kStart + 1s));
  f.Reset();
  CHECK(Fail(f, kStart, {LocalDns::Google}));
  // The pick is asked at once there, and comes back at once: the connections are gone anyway.
  f.NetworkChanged();
  CHECK(f.WantsRun(kStart + 10s));
  f.TimesAsked(kStart + 10s);
  // No line there yet: again in a minute, still as on a new one.
  CHECK(!f.Judge(Order(), Answer({}), kStart + 13s));
  CHECK(!f.WantsRun(kStart + 69s) && f.WantsRun(kStart + 70s));
  f.TimesAsked(kStart + 70s);
  const auto back = f.Judge(Order(), Answer({LocalDns::Cloudflare, LocalDns::Google}), kStart + 73s);
  CHECK(back && back->to == LocalDns::Cloudflare && !back->silent);
  CHECK(!f.Instead(Order()));
  // Silent there as well: from now on as anywhere.
  CHECK(Fail(f, kStart + 10min, {LocalDns::Google}));
  f.NetworkChanged();
  f.TimesAsked(kStart + 11min);
  CHECK(!f.Judge(Order(), Answer({LocalDns::Google}), kStart + 11min));
  CHECK(!f.WantsRun(kStart + 13min) && f.WantsRun(kStart + 21min));
  CHECK(!f.Judge(Order(), Answer({LocalDns::Cloudflare, LocalDns::Google}), kStart + 21min));
  CHECK(f.BackDue());
}

void TestLocalNetworkClosed() {
  DnsFallback f;
  CHECK(!Fail(f, kStart, {LocalDns::System}));
  f.TimesAsked(kStart + 1min);
  CHECK(f.Judge(Order(), Answer({LocalDns::System}), kStart + 1min));
  // Closed since: the system's resolver, the router, isn't there to run.
  const auto closed = LocalDnsOrder(LocalDns::Cloudflare, true);
  CHECK(!f.Instead(closed));
  CHECK(!f.Judge(closed, Answer({LocalDns::Cloudflare}), kStart + 3min));
  CHECK(!f.Instead(Order()) && !f.WantsRun(kStart + 1h));  // nor when it's open again
}

void TestReset() {
  DnsFallback f;
  CHECK(Fail(f, kStart, {LocalDns::Google}));
  f.Reset();
  CHECK(!f.Instead(Order()) && !f.WantsRun(kStart + 1h));
  // And nothing of the last move holds the next.
  CHECK(Fail(f, kStart + 1min, {LocalDns::Google}));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestAsks();
    TestStays();
    TestMovesAndReturns();
    TestTheOtherFallsSilentToo();
    TestSystem();
    TestNewNetwork();
    TestLocalNetworkClosed();
    TestReset();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
