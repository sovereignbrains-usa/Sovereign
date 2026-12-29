#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include "delays.h"

// Which way WARP's tunnel goes (main.cpp WatchWarp asks the service and does
// what's said here): over the VPN through one of its servers, or directly -
// and directly only where a check has shown WARP to answer there and through no
// server (24.12.2026: till then it was sent directly unchecked when the last
// server failed, which where Cloudflare is blocked is no way at all, and never
// came back). No network, no Win32: unit-tested in tests/unit/warp_test.cpp.

namespace sovereign::tray {

struct WarpWatch {
  std::vector<std::string> servers;  // the VPN's, that it may go through; empty: it goes directly, no choice
  std::string direct;                // the way around the VPN; empty: there's none to try
  std::string way;                   // the one it goes through now, of those
  std::optional<bool> answers;       // what the last check said; none yet: nullopt
  bool directWorks = false;          // it answers directly, and through no server: that's its way
  bool noUdp = false;                // the servers that answer themselves carry no UDP: that's why
  std::string good;                  // the server it answered through last: a new box starts on it

  std::vector<std::string> tried;  // the servers it was silent through, this round
  bool blamed = false;             // one of them answered itself: WARP's fault, not the internet's
  bool probing = false;            // directly works, and one server is being asked again
  int misses = 0;                  // directly, silent in a row with the internet silent too
  int checks = 0;                  // directly, answered since a server was last asked
  int probeAfter = 0;              // ask one after this many; twice as many each time it's in vain
};

// What to do after a check: the next one soon (the way has changed, WireGuard
// needs its handshake) or at the usual time; `wentDirect`: directly has just
// been found to work; `nowhere`: every way there is has been tried and WARP is
// silent on all of them, with an internet that works - it may be the device.
struct WarpStep {
  bool soon = false;
  bool wentDirect = false;
  bool nowhere = false;
};

// A box has started: the servers it may go through and the way around them.
// What `was` learned stays: directly where that worked, else the server it
// last answered through, else the best of them.
WarpWatch StartWarpWatch(const WarpWatch& was, std::vector<std::string> servers, std::string direct,
                         const std::map<std::string, Delay>& delays);

// The PC is on another network: what was learned of the last one's - directly
// it answers, a server there is silent - is forgotten, the server WARP last
// answered through stays the first to try.
void WarpNetworkChanged(WarpWatch& watch, const std::map<std::string, Delay>& delays);

// A check is over: whether WARP answered, and whether the way it goes through
// (WarpWatch::way) answered by itself. Moves `watch` on to its next way.
WarpStep JudgeWarp(WarpWatch& watch, bool answered, bool wayAnswered, const std::map<std::string, Delay>& delays);

}  // namespace sovereign::tray
