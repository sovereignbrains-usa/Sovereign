#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "dns_times.h"
#include "routing.h"

namespace sovereign::tray {

// What the box runs instead of the local DNS server the user picked, while that
// one doesn't answer. The core's log says dials to it fail; every server is
// then asked (box_dns, dns_times.h), and:
//  - the one in use answers after all: a hiccup, nothing moves;
//  - none does: the user's network is down, not the server. Until 0.6.111 each
//    outage of a few minutes moved it on, one server after another, down to the
//    system's resolver - the provider's, unencrypted - and there it stayed till
//    the tray was restarted;
//  - it's silent and another answers: that one, the first in the order there is.
// While something runs instead, the pick is asked now and then and comes back
// once it answers. That restarts the box: from the system's resolver, or after
// the PC moved to another network (its connections are gone anyway), at once;
// from an encrypted one when nobody would notice.
//
// `order` everywhere: LocalDnsOrder's as it is now, the pick first.
class DnsFallback {
 public:
  using Clock = std::chrono::steady_clock;
  using LocalDns = RoutingSettings::LocalDns;

  static constexpr std::size_t kFailures = 3;  // so many failed dials...
  static constexpr std::chrono::seconds kWindow{60};  // ...within this ask for a run
  static constexpr std::chrono::seconds kRunGap{30};  // between two runs asked for here
  static constexpr std::chrono::minutes kMoveGap{2};  // between two moves off a silent server
  // The pick asked again, while another runs instead: the system's resolver, an encrypted one, and a
  // network it wasn't asked on yet.
  static constexpr std::chrono::minutes kAskFromSystem{2};
  static constexpr std::chrono::minutes kAskFromOther{10};
  static constexpr std::chrono::minutes kAskOnNewNetwork{1};

  // What runs instead of the pick; nullopt: the pick itself. One that isn't in
  // the order (the system's, the local network closed since) doesn't.
  std::optional<LocalDns> Instead(std::span<const LocalDns> order) const;

  // So many dials to the one in use failed.
  void Failed(std::uint64_t times, Clock::time_point now);
  // The PC is on another network (network_watch.h).
  void NetworkChanged();
  // The user picked one by hand: that one, from now.
  void Reset() { *this = {}; }

  // Whether the servers are to be asked now; TimesAsked once they are.
  bool WantsRun(Clock::time_point now) const;
  void TimesAsked(Clock::time_point now) { asked_ = now; }

  // A run is over: what it moves the box to.
  struct Move {
    LocalDns from = LocalDns::Auto;
    LocalDns to = LocalDns::Auto;
    bool silent = false;  // `from` stopped answering: said to the user; else a way back
  };
  std::optional<Move> Judge(std::span<const LocalDns> order, const DnsTimes& times, Clock::time_point now);

  // Whether the pick answers and something else still runs, for want of a
  // moment to go back in; GoBack does.
  bool BackDue() const { return instead_ && pickAnswers_; }
  void GoBack();

 private:
  std::optional<LocalDns> instead_;
  std::vector<Clock::time_point> failures_;  // within kWindow, kFailures at most
  bool silent_ = false;       // they came to kFailures: a run is due, and may move the box on
  bool onlySystem_ = false;   // the last run found nobody but the system's resolver
  bool newNetwork_ = false;   // since the pick was last heard, or anybody
  bool pickAnswers_ = false;  // in the last run
  std::optional<Clock::time_point> asked_;
  std::optional<Clock::time_point> moved_;
};

}  // namespace sovereign::tray