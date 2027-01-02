#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sovereign::tray {

// What the tray shows.
enum class Display : std::uint8_t {
  ServiceDown,  // the control pipe doesn't answer
  Off,          // the user turned it off
  Starting,     // turned on, box_start sent or about to be
  On,           // the box runs
  Error,        // turned on, but the last box_start failed (retried after a backoff)
};

// A name the box's connections went to lately: the outbound it left by, and the program whose rule
// sent it there (its file name; empty: a site's rule did, a list, or no rule).
struct RecentSite {
  std::string host;
  std::string tag;
  std::string program;
};

// One box_stats answer (see ControlHandler in src/service/control.cpp).
// NOLINTNEXTLINE(bugprone-exception-escape): moving a std::map allocates in MSVC's library
struct Stats {
  bool running = false;
  std::int64_t uplinkBytes = 0;
  std::int64_t downlinkBytes = 0;
  std::int64_t connections = 0;
  std::int64_t generation = 0;
  std::string configSha256;  // of the config the box runs; empty if unknown
  bool killSwitch = false;     // the kill switch's filters are in place
  bool killSwitchLan = true;   // and let the local network through
  bool lanClosed = false;      // the local network's filters are in place
  bool lanGuard = false;       // ...the ones for the VPN off, which go with this tray
  std::vector<std::string> lanAllowed;  // with these addresses let in
  // Bytes up and down together by the outbound a rule picked ("flows": the
  // window's live streams); totals of the box's generation.
  std::map<std::string, std::int64_t> flows;
  // The names the box's connections went to lately, newest first ("recent":
  // the routing board's "сейчас:").
  std::vector<RecentSite> recent;
  bool atBoot = false;  // the service started this box itself, at boot; nobody has started one since
  std::string network;  // the network the PC is on (network_watch.h); empty: none, or not known
};

// Which of the window's streams an outbound a rule picked is: the config's
// direct ("direct", "direct 2"), WARP's endpoint ("warp", "warp 2" - not
// "warp-via", WARP's own way out), anything else through the VPN; None for
// no outbound.
enum class FlowWay : std::uint8_t { None, Vpn, Direct, Warp };
FlowWay FlowWayOf(std::string_view tag);

// A whole host in a line of a few ("сейчас закрыто: …"), over `limit` characters
// cut at its start - the site it's under stays - and by whole labels:
// "…data.microsoft.com", not "…gs-win.data.microsoft.com" (20.11.2026). Two
// labels at least; when even they don't fit, it's cut by characters.
std::wstring CutHostStart(std::wstring_view host, std::size_t limit);

enum class Action : std::uint8_t { None, Start, Stop };

// The tray's decisions, apart from Win32 so they can be tested
// (tests/unit/tray_model_test.cpp). The worker thread feeds it a poll result
// every second and carries out the Action it returns.
//
// "On" is a standing intent, not a one-off command: while it holds and the
// service answers but the box isn't running - the service restarted, the
// machine rebooted and the tray just started, or the previous start failed -
// the model asks for a start again, failed starts no more often than
// kRetryAfter. "Off" stops the box once and then leaves it alone - but for one
// the service started by itself at boot: it goes by what it was told last, and
// a computer that restarts right after the click may not have let that through
// (25.12.2026: off before the restart, the VPN shown on after it, through a
// config of an hour before). Off means off: that box is stopped. Nor does
// "once" count a stop that didn't take: a click while the service didn't answer
// (the box ran on in it, shown as on, 26.12.2026), or one it failed, is owed
// until a stop succeeds or nothing runs - after kRetryAfter if it failed.
//
// While on, the box must run the tray's config: when the service reports a
// different config hash (config.json changed - a subscription refresh, or while
// the tray wasn't running) the model stops the box, and the next poll starts
// it with the current config. Once per expected config: if the hash still
// differs after that, it doesn't loop. A stop that failed isn't that once:
// tried again after kRetryAfter (05.11.2026: a box left on the old config
// had none of the servers the window offered - "no such option in the
// selector" on every pick).
class TrayModel {
 public:
  using Clock = std::chrono::steady_clock;
  static constexpr std::chrono::seconds kRetryAfter{15};
  // How long the service may not answer before the tray says it isn't running:
  // an update or a restart takes it away for a few seconds (the installer
  // stops it, replaces the files, starts it - the tray often comes up first).
  // Until then: connecting (or off, if the user turned it off).
  static constexpr std::chrono::seconds kServiceGrace{15};

  explicit TrayModel(bool wantOn) : wantOn_(wantOn) {}

  // The user's toggle. Returns the action to carry out right away.
  Action SetWantOn(bool on, Clock::time_point now);

  // The hash of the config a start would send now (empty: none/unknown - no
  // enforcement). See Sha256Hex in src/common/sha256.h.
  void SetExpectedConfig(std::string sha256) { expectedConfig_ = std::move(sha256); }
  bool WantOn() const { return wantOn_; }

  // A box_stats result (nullopt: the service didn't answer). Returns the
  // action to carry out.
  Action OnPoll(const std::optional<Stats>& stats, Clock::time_point now);

  // Results of the actions the model asked for. An empty error is success.
  void OnStartResult(const std::string& error, Clock::time_point now);
  // Not started yet, and no failure: its config is still on its way (the first
  // subscription downloads). Asked for again at the next poll.
  void OnStartWaits();
  void OnStopResult(const std::string& error, Clock::time_point now);

  // "Переподключить": the box stopped, and started at the next poll with the
  // config as it is then. Returns the action to carry out right away. A stop
  // that can't be made - the service doesn't answer, there's no config to
  // start with after it - is owed until it can, and one that failed is tried
  // again after kRetryAfter: it was lost, and nothing said so (02.01.2027).
  Action Reconnect(Clock::time_point now);
  // Why the stop Reconnect asked for failed, for as long as it's owed; else empty.
  const std::string& ReconnectError() const { return reconnectError_; }

  // Whether a switch of the box's selector waits: no box running (a stop
  // just made), or it runs another config than the expected one and the
  // restart for that is still owed - a server of the new config isn't in it
  // yet. After the one restart a hash that still differs doesn't hold it up.
  bool SelectionWaits() const {
    if (!last_ || !last_->running) {
      return true;
    }
    return !expectedConfig_.empty() && last_->configSha256 != expectedConfig_ && restartedFor_ != expectedConfig_;
  }

  Display GetDisplay() const;
  // Bytes per second over the last two polls of the same box generation;
  // zero until there are two.
  double DownRate() const { return downRate_; }
  double UpRate() const { return upRate_; }
  // The same by stream (FlowWayOf), up and down together.
  double FlowRate(FlowWay way) const { return flowRates_[static_cast<std::size_t>(way)]; }
  std::int64_t Connections() const { return last_ ? last_->connections : 0; }
  // The last start/stop failure, cleared by the next success.
  const std::string& LastError() const { return lastError_; }

 private:
  Action Decide(Clock::time_point now);
  void ForgetReconnect();

  bool wantOn_;
  bool serviceUp_ = false;
  std::optional<Clock::time_point> downSince_;  // the first poll it didn't answer, since it last did
  bool downLong_ = false;                       // ...and that was kServiceGrace ago or more
  bool startInFlight_ = false;
  // The user turned it off and the stop isn't answered yet: shown off from
  // the click, not from the service's answer (box_stop waits for the core to
  // close - the window turned only after that, 19.11.2026); on again if the
  // stop fails.
  bool stopping_ = false;
  bool offOwed_ = false;  // turned off, and the box wasn't told or didn't stop: stopped as soon as it can be
  std::optional<Clock::time_point> retryAt_;
  std::optional<Stats> last_;
  std::optional<Clock::time_point> lastAt_;
  double downRate_ = 0;
  double upRate_ = 0;
  std::array<double, 4> flowRates_{};  // by FlowWay
  std::string lastError_;
  std::string expectedConfig_;
  std::string restartedFor_;  // the expected config a mismatch restart was made for
  std::optional<Clock::time_point> restartRetryAt_;  // its stop failed: tried again from then
  bool reconnect_ = false;  // Reconnect was asked for and the box hasn't stopped yet
  std::optional<Clock::time_point> reconnectRetryAt_;  // its stop failed: tried again from then
  std::string reconnectError_;                         // ...with this
};

}  // namespace sovereign::tray
