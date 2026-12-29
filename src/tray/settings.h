#pragma once

#include <cstddef>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "app_rules.h"
#include "lan.h"
#include "profiles.h"
#include "routing.h"
#include "update.h"

namespace sovereign::tray {

// The tray owns the user's side of things; the service only executes pipe
// commands and keeps nothing on disk (issue #8: the pipe is control only).
// Everything lives in %LOCALAPPDATA%\Sovereign, which only this user (and
// SYSTEM/admins) can read - it holds configs with passwords and keys.
//
//   tray.json    {"wantOn", "profiles", "protocol", "routing", "appsMode", "apps",
//                 "appPaths", "hideExitIp", "delaysDetailed", "routeDetailed", "serversByDelay", "connectAtStartup",
//                 "pageSizes", "logLevel", "killSwitch", "killSwitchChosen", "lanClosed",
//                 "lanClosedAlways", "lanAllowed", "updates"}
//   tray.bak.json          tray.json once more, for when Windows finds it empty
//                          or not JSON (a blue screen, a failing disk). Written
//                          after it, and only with every secret in it sealed:
//                          with one in the clear the copy before stays
//   profiles\<id>\         one configuration (profiles.h), each with:
//     config.json            the sing-box config: the subscription's copy,
//                            the user's edits on it, or the user's own; the
//                            tray adds its own bits (the protocol pick, the
//                            apps, the cache file) when it sends it to box_start
//     subscription.json      the subscription as it last arrived and was
//                            taken: what config.json is based on (config_sync.h)
//     subscription.new.json  a newer one that waits for the user's choice,
//                            because config.json has edits of their own
//     history\               config.json as it was before each replacement,
//                            the newest kHistoryKeep, named by UTC time
//   history\     the config.json of each configuration removed
//   rules\       the lists the routing uses (routing.h), <tag>.srs, refreshed daily
//   way-history.json       how each way did over the last week (way_history.h)
//
// A tray from before profiles kept one configuration in the folder itself
// (config.json... and "subscriptionUrl" in tray.json): LoadSettings moves it
// into profiles\p1\ once.
//
// Sealed at rest: the configuration files, their history and, in tray.json,
// a subscription's address, the relay's key and the WARP device (its private
// key and Cloudflare's token for it). Not with this user's DPAPI -
// anything running as the user (a stealer) opens that as easily as the tray
// does - but by the service (src/service/seal.h): it seals as SYSTEM, bound to
// the user, and answers only the installed tray. A file on disk:
// "sovereign-sealed/1\n" + base64 + "\n"; a field: "sealed:" + base64. With
// the service not answering, what's written stays in the clear (PlainLeft) and
// is sealed once it answers; what's read waits for it (SealedLocked, locked).
// Another Windows - a copied folder, a reinstall - can't open them at all.

// What the service seals and opens through (main.cpp: the pipe). Without one
// set - the tests - files are written and read as they are.
enum class SealError : std::uint8_t {
  Unavailable,  // no answer, or not now: try again
  Refused,      // the service answered: this never opens here (another user's, another Windows', altered)
};
struct Sealer {
  std::function<std::optional<std::string>(std::string_view plain)> seal;
  std::function<std::expected<std::string, SealError>(std::string_view blob)> unseal;
};
// Once, before LoadSettings and before any thread; forgets what was opened.
void SetSealer(Sealer sealer);

// A configuration file that's there and can't be read just now: thrown by
// LoadConfig, LoadOriginal, LoadPending and LoadPast - it isn't missing, and
// is worth another try.
struct NotReadable : std::runtime_error {
  using std::runtime_error::runtime_error;
};
// Sealed, and the service isn't answering.
struct SealedLocked : NotReadable {
  SealedLocked() : NotReadable("sealed, and the service isn't answering") {}
};
// Windows doesn't let it be read: an antivirus or a backup holds it, or the
// disk fails. (26.12.2026: this read as "no such file" - a config held for a
// moment turned the VPN off as having nothing to run.)
struct FileBusy : NotReadable {
  explicit FileBusy(unsigned long error) : NotReadable("can't be read, error " + std::to_string(error)) {}
};

// Something is in the clear that the service could seal: written while it
// wasn't answering, or from before sealing. Set by SetSealer too - the first
// SealLeftovers looks at everything.
[[nodiscard]] bool PlainLeft();
// Seals every configuration file left in the clear (tray.json's fields are
// sealed by the next SaveSettings). false: some still are - try later.
bool SealLeftovers();
// How many sealed files and fields the service refused since the last call:
// they're gone for this Windows; read as missing.
[[nodiscard]] int TakeRefused();

std::filesystem::path DataDir();  // created if missing
// The file there whole or not at all: written beside it, on the disk before it
// takes the name - or a blue screen a moment later leaves the name with
// nothing under it. Throws; the file from before stays then.
// Later: not waited for till it's on the disk, which a busy one makes seconds
// of - for what's written on the disk right after.
enum class Flush : std::uint8_t { Now, Later };
void WriteWhole(const std::filesystem::path& path, std::string_view bytes, Flush how = Flush::Now);
// profiles\<id>\, created if missing; `id` must be IsProfileId.
std::filesystem::path ProfileDir(const std::string& id);
// The folder and all in it; no error if it isn't there.
void RemoveProfileDir(const std::string& id);

struct TraySettings {
  bool wantOn = false;
  std::vector<Profile> profiles;  // in the order the window lists them
  // The proxy selector's option to use in the config the box runs (all the
  // configurations on, combine.h); empty = the config's default (protocol_choice.h).
  std::string protocol;
  // Where traffic goes and how names resolve (routing.h). A tray from before
  // it starts with the defaults and the rules its configurations had.
  RoutingSettings routing;
  AppsMode appsMode = AppsMode::Exclude;  // per-app routing (app_rules.h)
  std::vector<std::string> apps;          // exe names, as sing-box's process_name
  // Where a listed app's exe was last seen, by its name in `apps`: only for
  // its icon in the window - the rule matches the name wherever it runs. Not
  // a std::map: MSVC's debug map allocates when moved, and settings move.
  std::vector<std::pair<std::string, std::string>> appPaths;
  bool hideExitIp = false;  // the window shows the exit's country, not its address
  // The servers' latency in full - its spread, the requests, the connection's
  // time; else one figure, rounded to 5 ms (the rest is the network's noise).
  bool delaysDetailed = false;
  // The routing page: the scheme alone (false), or with what goes each way just now and the
  // blocked counts too.
  bool routeDetailed = false;
  // The servers' page lists them fastest first (the last test's figures);
  // false: in the subscription's order.
  bool serversByDelay = true;
  // Started at sign-in (--background): connects if it was on when the PC went
  // off. False: starts turned off whatever it was.
  bool connectAtStartup = true;
  // The window's size the user gave a page by dragging its border, by the page's name
  // (ui_content.h kUiPageNames), in DIPs; a 0 width or height: the page's own. Pages
  // with none aren't listed. Not a std::map (appPaths).
  struct PageSize {
    int width = 0;
    int height = 0;
  };
  std::vector<std::pair<std::string, PageSize>> pageSizes;
  UpdateMode updates = UpdateMode::Check;  // what the updater does unasked (update.h)
  int updateQuietMinutes = static_cast<int>(kQuietInput.count());  // installing unasked: minutes without input (kQuietChoices)
  std::string logLevel;     // what the core writes (log_level.h); empty = the config's
  // The kill switch (the service's kill_switch.h): in force while the
  // connection is meant to be on, so a drop doesn't let traffic around it.
  // On for a new user (0.4.70 on: the window offers the way out when it locks
  // the internet - main.cpp UpdateLockout). Off in a tray.json the user never
  // switched it in (0.5.6 on: killSwitchChosen) is what an update from before
  // 0.4.70 left - turned on once, and said so (killSwitchTurnedOn).
  bool killSwitch = true;
  bool killSwitchChosen = false;    // the user switched it (Settings): what it says stays
  bool killSwitchTurnedOn = false;  // this load turned it on; not saved
  // The local network closed both ways while the connection is meant to be
  // on - nothing of it reaches the PC, the PC reaches nothing of it - but for
  // the addresses let in. Open, the kill switch doesn't close it either. (A
  // tray.json from before it had "killSwitchLan": false for the same wish.)
  bool lanClosed = false;
  // ...and while the connection is off too ("Держать и без VPN"), by filters
  // that go with the tray (the service's lan_guard): closed, killed or crashed,
  // it leaves the network open. Off unless the user turns it on.
  bool lanClosedAlways = false;
  std::vector<LanHost> lanAllowed;  // at most kMaxLanAllowed
  // The subscription relay (relay.h): with no connection up, subscriptions are
  // fetched through it rather than directly. tray.json keeps the key sealed
  // (above), or with this user's DPAPI while the service doesn't answer;
  // both empty = none.
  std::string relayUrl;
  std::string relayKey;
  // Sovereign's own relay (kSovereignRelayUrl) instead, when none of the user's
  // own is set: opt-in, asked about on the first subscription added with no
  // connection, or switched on in the settings.
  bool sharedRelay = false;
  // Sealed fields the service didn't open at load (it wasn't answering), as
  // stored, by LockedUrlKey(id), kLockedRelayKey or kLockedWarpAccount; their
  // own field is empty meanwhile. SaveSettings writes them back as they were;
  // UnlockSettings opens them.
  std::vector<std::pair<std::string, std::string>> locked;
  // Where this load got all this; not saved. The user is told of the last two.
  enum class Loaded : std::uint8_t {
    AsSaved,   // tray.json, or a first start's defaults
    FromCopy,  // tray.json is gone or isn't JSON: its copy
    Lost,      // it isn't JSON, and there's no copy: the defaults
  };
  Loaded loaded = Loaded::AsSaved;
};

inline constexpr std::string_view kLockedRelayKey = "relay:key";
// routing.warpAccount: its private key and token, sealed whole.
inline constexpr std::string_view kLockedWarpAccount = "warp:account";
[[nodiscard]] std::string LockedUrlKey(std::string_view profileId);
[[nodiscard]] bool IsLocked(const TraySettings& settings, std::string_view key);
void DropLocked(TraySettings& settings, std::string_view key);
// Opens what the service can now; true if anything changed (save then).
bool UnlockSettings(TraySettings& settings);

// An app's remembered exe path, or null; and setting one (replacing).
const std::string* AppPath(const TraySettings& settings, const std::string& app);
void SetAppPath(TraySettings& settings, const std::string& app, std::string path);
// The programs typed in another case than their exe's ("telegram.exe") spelled as it is ("Telegram.exe"):
// one program, one name (before sing-box 1.14.11 such a rule never worked). True: something changed.
bool SpellPrograms(TraySettings& settings);

// A change to which programs go through the VPN (app_rules.h), said by what
// it changes and not as the whole list anew: two made one after another both
// stay, whatever list the window had in sight.
struct AppsChange {
  std::optional<AppsMode> mode;
  std::vector<std::pair<std::string, std::string>> add;  // exe names, each with its path (its icon; empty: not known)
  std::vector<std::string> remove;                       // exe names
};
// Names compared case-blind, as Windows has them: one that's listed already
// isn't added again.
void ApplyAppsChange(TraySettings& settings, const AppsChange& change);

// The apps sent around the proxy (AppsMode::Exclude) as routing rules, one a
// program, directly - since 0.4.51 a program goes any way a rule can (through
// WARP, blocked), and sites the user sent somewhere win over it. Only the
// listed through the proxy (Include) stays a mode of its own. Done by
// LoadSettings.
void MoveAppsToRules(TraySettings& settings);

// A missing tray.json, or one that isn't JSON, is read from its copy; with
// none, it gives the defaults (`loaded` says which): a broken settings file
// must not keep the tray from starting. One that's there but
// stays unreadable for a few seconds throws FileBusy: on the defaults the
// kill switch would go off and the next save would write over everything the
// user has set. Moves a tray's single configuration from before profiles into
// one (see above).
TraySettings LoadSettings();
// WriteWhole: a crash mid-save leaves the old file. The copy after it (Later:
// the one from before stays, for a blue screen before the save that follows).
void SaveSettings(const TraySettings& settings, Flush how = Flush::Now);
// The settings as tray.json has them, the secrets in the clear - what is still
// locked isn't there. For the file that takes them to another PC
// (settings_file.h), never for the disk as it is.
[[nodiscard]] nlohmann::json SettingsToJson(const TraySettings& settings);
// And back, read as defensively as tray.json. Nothing of this PC's is looked at.
[[nodiscard]] TraySettings SettingsFromJson(const nlohmann::json& json);

// The routing's lists (routing.h): rules\<tag>.srs (or another `extension`:
// AdGuard's, made a source rule-set, is .json) - its path, written
// atomically, and how old it is (nullopt: not there; hours::max(): dated
// ahead of the clock).
std::filesystem::path RuleSetPath(const std::string& tag, std::string_view extension = ".srs");
void SaveRuleSet(const std::string& tag, const std::string& bytes, std::string_view extension = ".srs");
std::optional<std::chrono::hours> RuleSetAge(const std::string& tag, std::string_view extension = ".srs");

// way-history.json as it is (way_history.h reads it); empty: none yet. Throws
// FileBusy like LoadSettings.
std::string LoadWayHistory();
void SaveWayHistory(const std::string& text);

// A profile's files, in `dir` (ProfileDir). config.json's text, or nullopt
// if there is none; throws NotReadable if it can't be read just now.
[[nodiscard]] std::optional<std::string> LoadConfig(const std::filesystem::path& dir);
// Atomic, like SaveSettings.
void SaveConfig(const std::filesystem::path& dir, const std::string& text);

[[nodiscard]] std::optional<std::string> LoadOriginal(const std::filesystem::path& dir);
void SaveOriginal(const std::filesystem::path& dir, const std::string& text);
[[nodiscard]] std::optional<std::string> LoadPending(const std::filesystem::path& dir);
void SavePending(const std::filesystem::path& dir, const std::string& text);
void ClearPending(const std::filesystem::path& dir);   // no error if there is none
void ClearOriginal(const std::filesystem::path& dir);  // likewise: no subscription, no base

// Keeps `text` (a config.json about to be replaced, or removed) in
// `dir`\history\, dropping the oldest beyond kHistoryKeep.
inline constexpr std::size_t kHistoryKeep = 20;
void SaveHistory(const std::filesystem::path& dir, const std::string& text);
// `dir`\history\'s files, newest first.
[[nodiscard]] std::vector<std::filesystem::path> ListHistory(const std::filesystem::path& dir);
// One of them opened - read once, not kept opened like config.json; nullopt
// if it's gone or never opens here. Throws NotReadable like LoadConfig.
[[nodiscard]] std::optional<std::string> LoadPast(const std::filesystem::path& path);
// A configuration's config.json (`dir`, ProfileDir) into DataDir()\history\ as
// it is on disk - sealed or not, opened or not: one the service can't open
// just now isn't lost with its folder. Nothing if there is none.
void ArchiveConfig(const std::filesystem::path& dir);

}  // namespace sovereign::tray
