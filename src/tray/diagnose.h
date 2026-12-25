#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>

#include "diagnostics.h"
#include "routing.h"

// The checks themselves (diagnostics.h judges): the tray's own requests go
// through the system like any program's - into the TUN, through the rules -
// so what they meet is what the user's programs meet. Blocking: run on a
// thread of its own.

namespace sovereign::tray {

// In the order the page lists them.
enum class CheckId : std::uint8_t { Exit, RussiaDirect, DnsLeak, WebRtc, Ipv6, Lan, DnsLatency, Speed, Route, Exposure };
inline constexpr std::size_t kCheckCount = 10;

struct DiagnoseInput {
  RoutingSettings routing;
  std::string host;  // Route: the address to look up (UTF-8); empty - kRouteProbes
  std::optional<ProgramWay> program{};  // Route: a program asked about instead (its `open` is filled here)
  std::wstring userAgent;
  // Where the newest connection to one of the addresses went (the service's
  // box_route): Route and Speed ask it after their requests.
  std::function<std::optional<RouteWay>(const std::vector<std::string>&)> routeOf;
  // The local network closed by the user (settings.h lanClosed, in force:
  // the connection on, or held shut without it - lanClosedAlways), and the addresses let in: Lan says the router not
  // answering is what was asked for - and answering, that the closing leaks.
  bool lanClosed = false;
  bool lanClosedAlways = false;
  std::vector<std::string> lanAllowed;
  // The VPN's own exit, as the core finds it through the server in use
  // (box_exitip); empty while unknown. The checks' requests are the tray's:
  // with only chosen programs and sites through the VPN (`selective`: what
  // no rule names goes directly, or only the listed apps go through) they go
  // directly like anything unlisted - what they see is then the user's own
  // address, not the VPN's, and that is as meant (16.10.2026: the page took
  // it for the VPN's and called the home address "the VPN's exit").
  std::string vpnIp;
  std::string vpnCountry;
  // The same, as it is now (address, country): asked for before the checks
  // that compare with it, for the one above is from when they were asked to
  // start - right after a connect or a change of server it's empty or the
  // old server's, and a site seeing the new one read as a leak (29.10.2026).
  // May wait for the lookup to finish; empty answer: nothing newer is known.
  std::function<std::pair<std::string, std::string>()> vpnNow;
  // What sites see through each server of the list, where known (box_exitip
  // through each): a site seeing one of them is the traffic going through
  // another of the user's servers - the core's address a moment old - not
  // round the VPN (09.12.2026: a configuration turned on, the banner said
  // the traffic went round the VPN while it went through it).
  std::vector<std::string> serverExits;
  bool selective = false;
  // The connection wanted on. Off, nothing goes through the core - Route says so, not "no
  // connection seen" as if a rule had cut the site (20.11.2026, the routing page's audit).
  bool on = true;
  bool up = true;     // the box runs, not just wanted on
  bool held = false;  // without it the kill switch lets nothing out
};

// Each check as it starts (Running) and as it ends.
using DiagnoseProgress = std::function<void(CheckId, const CheckResult&)>;

void RunChecks(const std::stop_token& stop, const std::vector<CheckId>& which, const DiagnoseInput& input,
               const DiagnoseProgress& progress);

// Whether an adapter of the computer (not the tunnel) has a global IPv6
// address: where a direct connection could go out over IPv6. Without one,
// an IPv6 answer for a direct name is a reset waiting (05.11.2026: ya.ru).
bool HasNativeIpv6();

}  // namespace sovereign::tray
