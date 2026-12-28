#pragma once

// windows.h's min/max macros break std::min/max.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "update.h"

namespace sovereign::tray {

// What the updater works through: the tray takes it as it is, a test brings its own places, keys,
// folder and minute (tests/unit/updater_test.cpp).
struct UpdaterParts {
  // Empty: Download (fetch.h). Told to stop, it comes back within moments.
  std::function<std::expected<std::string, std::string>(const std::string& url, std::size_t maxBytes,
                                                        const std::function<void(std::size_t)>& progress,
                                                        const std::stop_token& stop)>
      download;
  std::function<std::optional<Release>(std::string_view text)> parse;  // empty: ParseSignedRelease
  std::wstring folder;                                                 // empty: %TEMP%\Sovereign-Update
  std::chrono::milliseconds minute = std::chrono::minutes(1);          // how long its minutes last
};

// Keeps Sovereign up to date from the release's signed update.json (update.h
// kUpdateSources, ParseSignedRelease), wherever it is served from: checks a
// minute after start and then every 12 hours, sooner after a failure (RetryAfter), unless told to
// look only when asked (SetAutomatic); or when asked. On request it
// downloads the new installer from the first of its places that gives it,
// checks it against the signed size and sha256 and leaves it ready to run. Running it is the UI
// thread's job (LaunchInstaller): it needs the user's consent through UAC. All network work happens
// on the updater's own thread, never the tray's worker - a download takes a while.
class Updater {
 public:
  // Off: a development build (update.h IsDevelopmentBuild) - never checks.
  enum class Status : std::uint8_t { Idle, Checking, UpToDate, Available, Downloading, Ready, Failed, Off };
  struct State {
    Status status = Status::Idle;
    std::string latest;      // the newest release's version, once known
    std::string error;       // Failed, or Available after a failed download or launch: why
    bool downloadFailed = false;  // that error is a download's: gone with the next check, which tries again
    bool asked = false;      // the user asked for the install; till it failed
    std::wstring installer;  // Ready: the verified installer on disk
    std::string signedRelease;  // Ready: the update.json it was checked against, for the service
    std::string installerSha256;  // Ready: what the installer on disk was checked to be (LaunchInstaller looks again)
    std::string boxLatest;   // the newest stable sing-box, once known (kSingBoxReleasesApi)
    std::wstring checkedAt;  // when a release was last found out about, local "18:27"; empty: not yet
    // Downloading the installer: bytes got, bytes expected (the release's size; 0 - unknown), and the
    // speed since it began, bytes a second - what the page's percent and "left" come from.
    std::uint64_t downloaded = 0;
    std::uint64_t total = 0;
    double bytesPerSecond = 0;
  };

  // `changed` runs after every state change, on the updater's thread or on the caller's of Install
  // and LaunchFailed. `cache`: where the last verified update.json is kept - the places it names are
  // asked too, after a restart as well.
  Updater(Version current, const std::wstring& userAgent, bool automatic, std::wstring cache, std::function<void()> changed,
          UpdaterParts parts = {});
  ~Updater();  // cuts a download short
  Updater(const Updater&) = delete;
  Updater& operator=(const Updater&) = delete;
  Updater(Updater&&) = delete;
  Updater& operator=(Updater&&) = delete;

  void Check();
  // Checks on its own (every kCheckEvery) or only when asked. Turned back on
  // with a check overdue, it checks now.
  void SetAutomatic(bool automatic);
  // Downloads the newest release, or takes it as downloaded already. `asked`: by the user
  // (State::asked) - an installer that is here has only this to change.
  void Install(bool asked);
  // The user declined UAC, or the installer didn't start or didn't finish: back to Available.
  void LaunchFailed(const std::string& why);
  State Get() const;

 private:
  void Run(const std::stop_token& stop);
  // Both say why they failed; empty - they didn't.
  std::string DoCheck(const std::stop_token& stop);
  std::string DoInstall(const std::stop_token& stop);
  // Into `installer`, checked; none - `why`.
  void DownloadInstaller(const Release& release, const std::stop_token& stop, std::optional<std::string>& installer,
                         std::string& why);
  void LoadCache();
  // The installers of the versions before: nobody cleans %TEMP%, and there were 31 of them there by
  // 0.6.112. Those newer than this Sovereign stay, unless they are older than `newest`.
  void DropInstallers(const Version& newest) const;
  std::vector<std::string> Sources() const;
  void Set(const std::function<void(State&)>& change);

  const Version current_;
  const std::wstring cache_;
  const std::function<void()> changed_;
  const UpdaterParts parts_;
  mutable std::mutex mutex_;
  std::condition_variable_any wake_;
  bool automatic_;
  bool automaticChanged_ = false;  // wakes the thread to wait anew
  bool checkRequested_ = false;
  bool installRequested_ = false;
  State state_;
  std::optional<Release> release_;  // the newer release, once found; mutex_
  std::optional<Release> known_;    // the updater's thread's: the newest verified, its sources asked too
  std::jthread thread_;             // last: starts once everything above exists
};

// The version an installer is being launched for, kept in `path` for the tray that starts after it: one
// that is older knows by it that the installer failed, or was cut short. An empty version: forget it.
void RememberTried(const std::wstring& path, const std::string& version);
// That version, once: the file goes. nullopt: none.
std::optional<Version> TakeTried(const std::wstring& path);

// Runs a downloaded installer elevated (UAC) and without its wizard: it
// stops the tray and the service, replaces the files and starts both again.
// Empty on success, otherwise why not ("отменено" when the user said no).
// The file sat in %TEMP% (the user's, writable by whatever runs as them) from
// the check to the click: it is held open, shared for reading only, and
// hashed again against `sha256` right before the elevated launch, so nothing
// can swap it in between.
[[nodiscard]] std::string LaunchInstaller(HWND owner, const std::wstring& path, const std::string& sha256);

}  // namespace sovereign::tray
