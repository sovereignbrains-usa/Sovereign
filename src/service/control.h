#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "boot_store.h"
#include "core.h"
#include "kill_switch.h"
#include "log_ring.h"
#include "seal.h"
#include "sealing.h"
#include "self_update.h"

namespace sovereign::service {

// What the service records about one control request (ETW, see trace.h).
// Deliberately never the request itself: box_start carries a full sing-box
// config with passwords and keys, and anything else is echoed back verbatim.
struct CommandRecord {
  // A known command name, "echo" for anything the handler just echoes back,
  // "invalid" for a request that isn't a JSON object - never a string taken
  // from the request as is.
  std::string_view cmd;
  std::size_t requestBytes = 0;
  // Empty on success, otherwise the error message the response carried.
  std::string_view error;
  std::chrono::microseconds duration{};
};

// Called once per handled request, on the thread that handled it. Must not
// throw: it runs after the response is built, inside the pipe server's loop.
using CommandObserver = std::function<void(const CommandRecord&)>;

// The control-pipe protocol: one JSON request in, one JSON response out.
// Kept apart from the pipe transport and from any concrete core so it can be
// exercised with a fake ICore (tests/unit/control_test.cpp).
//
// Commands: ping (echo), box_ping, box_start {config, at_boot?}, box_stop {restart?}, box_boot {at_boot},
// box_stats, box_logs {since}, box_urltest {tags, url?, timeout_ms?},
// box_delays, box_exitip {tag, refresh?}, box_sites {tag, refresh?}, box_speed {tag, start?},
// box_trace {tag, via?, start?}, box_dns {servers?, start?}, box_route {targets} (a name and its
// addresses, or one program: "Telegram.exe" -> program {"direct": 2}, its open connections), box_smart,
// kill_switch {enabled, allow_lan?, lan_closed?, lan_guard?, lan_allowed?},
// update_install {version, installer, session, release},
// seal {data} -> sealed {blob}, unseal {blob} -> unsealed {data} (base64 both ways; seal.h).
class ControlHandler {
 public:
  // box_urltest's limits: what one test may ask of the core. More servers than a config of
  // kMaxMessageBytes has room for: at 256 (until 0.6.123) a subscription of 256 had no latency at all.
  static constexpr std::size_t kMaxUrlTestTags = 16384;
  static constexpr std::size_t kMaxTagBytes = 2048;  // a subscription's name for a server, however long
  // box_dns's: the servers one run may ask, and what their JSON may take.
  static constexpr std::size_t kMaxDnsServers = 16;
  static constexpr std::size_t kMaxDnsBytes = 16384;
  static constexpr std::size_t kMaxUrlBytes = 2048;
  static constexpr std::int64_t kMinUrlTestTimeoutMs = 1000;
  static constexpr std::int64_t kMaxUrlTestTimeoutMs = 30000;
  static constexpr std::int64_t kDefaultUrlTestTimeoutMs = 5000;
  // sing-box's own default (common/urltest).
  static constexpr std::string_view kDefaultUrlTestUrl = "https://www.gstatic.com/generate_204";

  // box_route's limits: a name and its addresses (gocore/route.go keeps the
  // answer within one read of the tray's pipe buffer).
  static constexpr std::size_t kMaxRouteTargets = 32;
  static constexpr std::size_t kMaxRouteTargetBytes = 253;

  // A box_logs response is capped so it always fits one read of the tray's
  // pipe buffer; the rest is fetched with the returned `next`.
  static constexpr std::size_t kMaxLogsResponseBytes = 3584;

  // core may be null (DLL missing): core commands then answer an error and
  // everything else still works. lastConfig is the service's memory of the
  // last successful box_start (replayed on resume from sleep): set on
  // box_start, cleared on box_stop. killSwitch may be null too: kill_switch then
  // answers an error. What it holds on construction (persistent filters from
  // before a restart) is reported as active until the tray says otherwise;
  // Windows not telling then, it is asked again before anything is done with
  // them and by box_stats (CheckFilters).
  //
  // Threads: Handle() comes from one thread at a time (the pipe server serves
  // one client after another); ResumeAfterSleep() and RetryAfterSleep() may come
  // from another (the SCM's power events) at any moment. The state both touch - lastConfig, the
  // kill switch's settings, the core's start/stop - is under one lock; the
  // long core calls (box_urltest, box_delays, box_exitip) run outside it, so a
  // resume never waits for a latency test.
  //
  // boot may be null too: box_start's at_boot is then ignored and box_boot
  // answers an error. With one, box_start {at_boot: true} keeps the config it
  // started for the next boot, {at_boot: false} drops it (no at_boot: as it
  // was); box_boot {at_boot} does the same for the running config - the
  // user's "connect at startup" switched while connected.
  //
  // updates may be null too: update_install then answers an error. It runs
  // outside the state lock. The signed description (release) is checked again
  // there; a request without one is refused.
  //
  // sealer may be null too: seal and unseal then answer an error. They need
  // to know whose files they serve - Handle's `caller`, the client's SID
  // (pipe_access.h) - and are refused without one. Outside the state lock.
  //
  // lanGuard may be null too: a kill_switch that asks for it (lan_guard, the
  // local network closed with the VPN off; lan_closed is the same with it on,
  // so only one of the two) then answers an error, the rest of it done.
  // Unlike the kill switch's filters nothing of it outlives the client that
  // asked - Handle's `process` - or this service, so there's nothing to find
  // in place on construction.
  //
  // restartHold may be null too: a restart with the kill switch off is then
  // as bare as it was (HoldForRestart).
  ControlHandler(ICore* core, LogRing& coreLog, std::optional<std::string>& lastConfig,
                 CommandObserver observer = {}, IKillSwitch* killSwitch = nullptr, IBootStore* boot = nullptr,
                 IUpdateRunner* updates = nullptr, ISealer* sealer = nullptr, ILanGuard* lanGuard = nullptr,
                 ILanGuard* restartHold = nullptr);

  // update_install's limit on the installer's path.
  static constexpr std::size_t kMaxInstallerPathBytes = 2048;
  // update_install's limit on the signed description (update.json).
  static constexpr std::size_t kMaxSignedReleaseBytes = std::size_t{64} * 1024;
  // update_install with the VPN on and the kill switch off holds the kill
  // switch on - nothing goes out by the real address while the service is
  // replaced - and the next service keeps it (IUpdateRunner::HeldSince) till
  // its box is up, or this long.
  static constexpr std::chrono::minutes kUpdateHold{3};
  // A box_stop {restart: true} - the tray's restart, a box_start is to follow -
  // holds the internet shut till that start is done, and no longer than this:
  // it may never come (another client's TUN is up, the config is gone). After
  // a sleep the start is tried again, and held for as long all the same.
  static constexpr std::chrono::seconds kRestartHold{30};

  // seal's and unseal's limit, and unseal's "not this caller's" (sealing.h).
  static constexpr std::size_t kMaxSealBytes = ipc::kMaxSealBytes;
  static constexpr std::string_view kUnsealRefused = ipc::kUnsealRefused;

  // `caller`: the SID of the client's user (PipeClient::sid); empty - unknown.
  // `process`: the client's (PipeClient::process); null - unknown.
  std::string Handle(const std::string& request, std::string_view caller = {}, ProcessRef process = {});

  struct ResumeOutcome {
    bool replayed = false;  // false: no core, or no config to replay
    std::string stopError;
    std::string startError;
  };

  // After a resume from sleep, from whatever thread reports it (the SCM's):
  // restart the box with the last started config - always restart rather than
  // probe, wintun's adapter and the routes aren't guaranteed to survive a
  // suspend. Under the state lock, so a box_start/box_stop/kill_switch in flight
  // finishes first and the replay sees its result. (Before, the power-event
  // thread read lastConfig while the pipe thread could be assigning it - a data
  // race on a std::string.) `self`: this process, to hold the internet for
  // over the restart as over the tray's (HoldForRestart); null - it isn't held.
  //
  // A start that failed - the adapters may still be coming back - is owed: the
  // caller asks for it again (RetryAfterSleep, RetryPause), and what holds the
  // internet stays to its own end, kRestartHold after the wake-up.
  ResumeOutcome ResumeAfterSleep(ProcessRef self = {});

  // The start a wake-up still owes, tried again. replayed = false: nothing is
  // owed - it's done, or the tray started or stopped the box meanwhile.
  ResumeOutcome RetryAfterSleep();

  // How long to wait before another try of a start that failed `failed` times,
  // at the boot or after a sleep: soon while the network comes up, then every
  // 5 s for two minutes, then once a minute.
  static constexpr std::chrono::seconds RetryPause(int failed) {
    return std::chrono::seconds(failed <= 1 ? 1 : failed == 2 ? 2 : failed <= 26 ? 5 : 60);
  }

  struct BootOutcome {
    bool tried = false;  // false: nothing to start, or the tray came first
    std::string error;   // a failed try: worth another once the network is up
  };

  // At the service's start, from its own thread: the config kept for boot
  // started, if there is one and the tray hasn't started or stopped the box
  // since the service came up (its box_start/box_stop wins). The kill
  // switch's filters found in place are made anew first, and once more over
  // the started config's tunnel. box_stats says "at_boot" of that box till the
  // tray starts or stops one: it was started by what the service was told
  // last, and the user may have turned it off since (tray_model.h).
  BootOutcome StartAtBoot();

  // How often box_stats - the tray asks once a second - looks whether the
  // filters are still there. The tests don't wait for it.
  void CheckFiltersEvery(std::chrono::milliseconds interval) { filterCheckEvery_ = interval; }

 private:
  // Set by Dispatch for the observer.
  struct Outcome {
    std::string_view cmd = "invalid";
    std::string error;
  };

  std::string Dispatch(const std::string& request, std::string_view caller, ProcessRef process, Outcome& outcome);
  // StartAtBoot, under the lock.
  void StartKept(BootOutcome& outcome);
  // The remembered config started again after a sleep: owed if it fails.
  [[nodiscard]] std::string StartRemembered();
  // What filters are in place, from Windows and from what they keep, till it
  // has been told once. The filtering engine may not be up yet when the
  // service is, and "can't be asked" isn't "there are none".
  void RecallFilters();
  // The kill switch's rules for `settings` over the running config's tunnel.
  [[nodiscard]] std::string ApplyKillSwitch(const KillSwitchSettings& settings);
  // The same settings over what runs now. A failure is in the log, and tried
  // again by CheckFilters.
  std::string RefreshFilters();
  // Now and then (CheckFiltersEvery): the filters asked for if they aren't
  // known yet, renewed if they are to be, and found gone if something else
  // lifted them - the kill switch isn't said to be on without them.
  void CheckFilters();
  // Before the running box goes for another to come: with the kill switch off,
  // its filters of the way out for the time between the two, as long as
  // `holder` runs and at most kRestartHold. Nothing for a box without a TUN (the traffic was never
  // its) nor with the kill switch on (its own filters stay). A failure doesn't
  // stop the restart: it's in the log, and the restart goes as it did before.
  void HoldForRestart(ProcessRef holder);
  void EndRestartHold();

  ICore* core_;
  LogRing& coreLog_;
  std::optional<std::string>& lastConfig_;
  std::string lastConfigHash_;  // its SHA-256, once asked for (box_stats, every second); empty: not yet
  CommandObserver observer_;
  IKillSwitch* killSwitch_;
  IBootStore* boot_;
  IUpdateRunner* updates_;
  ISealer* sealer_;
  ILanGuard* lanGuard_;
  ILanGuard* restartHold_;
  std::vector<std::string> guardAllowed_;  // whom the lock lanGuard_ holds lets in
  KillSwitchSettings killSettings_;  // as last applied
  bool killActive_ = false;          // filters in place
  bool killKnown_ = false;           // Windows has said whether there are any
  bool killStale_ = false;           // in place, but not made over what runs now
  std::string refreshError_;         // why, as last logged
  std::chrono::steady_clock::time_point filtersChecked_;
  std::chrono::milliseconds filterCheckEvery_{5000};
  bool bootDone_ = false;            // StartAtBoot started it, or the tray took over
  bool startedAtBoot_ = false;       // the box is StartAtBoot's
  bool resumeOwed_ = false;          // the start after a sleep failed: RetryAfterSleep's to try again
  // The kill switch held for an update (kUpdateHold), and whether a box has
  // started since.
  std::optional<std::chrono::system_clock::time_point> heldSince_;
  bool heldBoxUp_ = false;
  // Guards lastConfig_ and its hash, lanGuard_'s and restartHold_'s calls, guardAllowed_, what is known of the
  // kill switch's filters (killSettings_ to filtersChecked_), bootDone_, startedAtBoot_, resumeOwed_,
  // heldSince_, the boot store and the core's start/stop sequence - between Handle(), ResumeAfterSleep(),
  // RetryAfterSleep() and StartAtBoot() (see the constructor).
  std::mutex stateMutex_;
};

}  // namespace sovereign::service
