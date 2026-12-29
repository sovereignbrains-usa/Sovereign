#include "warp_watch.h"

#include <algorithm>
#include <utility>

namespace sovereign::tray {

namespace {

// Directly, checked every five minutes: a server asked again after an hour,
// then two, four, six at most - each asking leaves WARP silent for some 15 s.
constexpr int kProbeFirst = 12;
constexpr int kProbeMost = 72;
// Directly, silent along with the internet: this many checks in a row before
// it's taken for WARP's own silence.
constexpr int kMisses = 3;

bool Has(const std::vector<std::string>& tags, const std::string& tag) {
  return std::find(tags.begin(), tags.end(), tag) != tags.end();
}

// Those of the servers that answer carry no UDP, all of them: WireGuard is UDP.
bool NoUdp(const std::vector<std::string>& servers, const std::map<std::string, Delay>& delays) {
  bool any = false;
  for (const std::string& tag : servers) {
    const auto it = delays.find(tag);
    if (it == delays.end() || it->second.state != Delay::State::Ok) {
      continue;
    }
    if (it->second.udpError.empty() && it->second.udpLoss < 100) {
      return false;  // it does, or it wasn't measured
    }
    any = true;
  }
  return any;
}

// The round over again, from the best server.
void StartOver(WarpWatch& w, const std::map<std::string, Delay>& delays) {
  w.tried.clear();
  w.blamed = false;
  w.directWorks = false;
  w.misses = 0;
  w.way = NextWarpServer(w.servers, {}, delays);
}

WarpStep Answered(WarpWatch& w, const std::map<std::string, Delay>& delays) {
  w.answers = true;
  w.misses = 0;
  if (w.servers.empty()) {
    return {};
  }
  if (w.way != w.direct) {
    w.good = w.way;
    w.tried.clear();
    w.blamed = false;
    w.directWorks = false;
    w.noUdp = false;
    return {};
  }
  if (!w.directWorks) {
    w.directWorks = true;
    w.tried.clear();
    w.checks = 0;
    w.probeAfter = kProbeFirst;
    return {.soon = false, .wentDirect = true};
  }
  if (++w.checks < w.probeAfter) {
    return {};
  }
  w.checks = 0;
  std::string next = NextWarpServer(w.servers, w.tried, delays);
  if (next.empty()) {
    w.tried.clear();
    next = NextWarpServer(w.servers, w.tried, delays);
  }
  w.way = std::move(next);
  w.probing = true;
  return {.soon = true};
}

}  // namespace

WarpWatch StartWarpWatch(const WarpWatch& was, std::vector<std::string> servers, std::string direct,
                         const std::map<std::string, Delay>& delays) {
  WarpWatch w;
  w.servers = std::move(servers);
  w.direct = std::move(direct);
  if (w.servers.empty()) {
    return w;
  }
  w.good = was.good;
  if (was.directWorks && !w.direct.empty()) {
    w.directWorks = true;
    w.noUdp = was.noUdp;
    w.probeAfter = was.probeAfter;
    w.checks = was.checks;
    w.way = w.direct;
  } else {
    w.way = Has(w.servers, w.good) ? w.good : NextWarpServer(w.servers, {}, delays);
  }
  return w;
}

void WarpNetworkChanged(WarpWatch& watch, const std::map<std::string, Delay>& delays) {
  WarpWatch was;
  was.good = watch.good;
  watch = StartWarpWatch(was, watch.servers, watch.direct, delays);
}

WarpStep JudgeWarp(WarpWatch& watch, bool answered, bool wayAnswered, const std::map<std::string, Delay>& delays) {
  WarpWatch& w = watch;
  if (w.probing) {
    w.probing = false;
    if (answered) {
      return Answered(w, delays);  // over the VPN again
    }
    w.tried.push_back(w.way);
    w.probeAfter = std::min(w.probeAfter * 2, kProbeMost);
    w.way = w.direct;  // what the user was told stands: it does work there
    return {.soon = true};
  }
  if (answered) {
    return Answered(w, delays);
  }
  w.answers = false;
  if (w.servers.empty()) {
    return {.nowhere = wayAnswered};
  }
  if (w.way == w.direct) {
    const bool worked = w.directWorks;
    if (worked && !wayAnswered && ++w.misses < kMisses) {
      return {.soon = true};  // no internet, it seems: not a reason to go round the servers yet
    }
    StartOver(w, delays);
    return {.soon = worked, .nowhere = !worked};  // neither way: the next round at its time, over the VPN
  }
  w.blamed = w.blamed || wayAnswered;
  w.tried.push_back(w.way);
  if (std::string next = NextWarpServer(w.servers, w.tried, delays); !next.empty()) {
    w.way = std::move(next);
    return {.soon = true};
  }
  if (!w.blamed) {  // no server answered either: the internet, not WARP
    StartOver(w, delays);
    return {};
  }
  w.noUdp = NoUdp(w.servers, delays);
  if (w.direct.empty()) {
    StartOver(w, delays);
    return {.nowhere = true};
  }
  w.way = w.direct;
  return {.soon = true};
}

}  // namespace sovereign::tray
