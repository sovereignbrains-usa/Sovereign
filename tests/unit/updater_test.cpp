// The updater's thread (src/tray/updater.h) with a network, a folder and a
// minute of the test's own: what it tries again and when, what it has when a
// newer release comes out under a downloaded one, what it leaves on the disk.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <exception>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <mutex>
#include <new>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>

#include "check.h"
#include "sha256.h"
#include "update.h"
#include "updater.h"

namespace {

using namespace std::chrono_literals;
using sovereign::Version;
using sovereign::tray::InstallerName;
using sovereign::tray::Release;
using sovereign::tray::Updater;
using sovereign::tray::UpdaterParts;
using Status = Updater::Status;
using Answer = std::expected<std::string, std::string>;

constexpr Version kOurs{0, 1, 0};

std::string InstallerBytes(std::string_view version) { return "the installer of " + std::string(version); }

// Every address of the updater's, answered here: a release's description is
// its version alone, an installer's address ends with it.
class Web {
 public:
  enum class Installers : std::uint8_t { Good, Down, Wrong, Throw, Hang };

  Answer Get(const std::string& url, const std::stop_token& stop) {
    if (url == sovereign::tray::kSingBoxReleasesApi) {
      return std::unexpected("not asked about here");
    }
    if (const auto at = url.rfind("/get/"); at != std::string::npos) {
      ++installersAsked;
      switch (installers.load()) {
        case Installers::Good: return InstallerBytes(url.substr(at + 5));
        case Installers::Down: return std::unexpected("no way there");
        case Installers::Wrong: return "something else";
        case Installers::Throw: throw std::bad_alloc();
        case Installers::Hang: break;
      }
      for (const auto end = std::chrono::steady_clock::now() + 20s;
           !stop.stop_requested() && std::chrono::steady_clock::now() < end;) {
        std::this_thread::sleep_for(5ms);
      }
      return std::unexpected("cut");
    }
    // Two places, both asked in a pass: the first counts them.
    if (url == sovereign::tray::kUpdateSources.front()) {
      ++checks;
      if (failingChecks > 0) {
        --failingChecks;
        down = true;
      } else {
        down = false;
      }
    }
    if (down) {
      return std::unexpected("no network");
    }
    const std::scoped_lock lock(mutex_);
    return latest_;
  }

  void Publish(std::string version) {
    const std::scoped_lock lock(mutex_);
    latest_ = std::move(version);
  }

  std::atomic<int> checks = 0;
  std::atomic<int> failingChecks = 0;  // the next so many passes have no network
  std::atomic<int> installersAsked = 0;
  std::atomic<Installers> installers = Installers::Good;

 private:
  std::atomic<bool> down = false;
  std::mutex mutex_;
  std::string latest_ = "0.1.0";
};

std::optional<Release> Parse(std::string_view text) {
  const auto version = sovereign::ParseVersion(text);
  if (!version) {
    return std::nullopt;
  }
  const std::string bytes = InstallerBytes(text);
  Release release{};
  release.version = *version;
  release.urls = {"https://updates.test/get/" + std::string(text)};
  release.sha256 = sovereign::Sha256Hex(bytes);
  release.installerSize = bytes.size();
  release.signedText = std::string(text);
  return release;
}

// A folder of the test's, gone with it.
class Folder {
 public:
  Folder()
      : path_(std::filesystem::temp_directory_path() / std::format("sovereign-updater-test-{}", GetCurrentProcessId())) {
    std::filesystem::remove_all(path_);
    std::filesystem::create_directories(path_);
  }
  Folder(const Folder&) = delete;
  Folder& operator=(const Folder&) = delete;
  ~Folder() {
    try {
      std::filesystem::remove_all(path_);
    } catch (...) {
      static_cast<void>(std::fputs("the test's folder stays in %TEMP%\n", stderr));
    }
  }
  std::filesystem::path Installer(const Version& version) const { return path_ / InstallerName(version); }
  const std::filesystem::path& Path() const { return path_; }
  void Put(const std::string& name, std::string_view text) const {
    std::ofstream(path_ / name, std::ios::binary) << text;
  }

 private:
  std::filesystem::path path_;
};

std::string ReadAll(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(file), {}};
}

UpdaterParts Parts(Web& web, const Folder& folder, std::chrono::milliseconds minute) {
  UpdaterParts parts{};
  parts.download = [&web](const std::string& url, std::size_t, const std::function<void(std::size_t)>&,
                          const std::stop_token& stop) { return web.Get(url, stop); };
  parts.parse = Parse;
  parts.folder = folder.Path().wstring();
  parts.minute = minute;
  return parts;
}

bool WaitFor(const std::function<bool()>& ready) {
  for (const auto end = std::chrono::steady_clock::now() + 5s; std::chrono::steady_clock::now() < end;) {
    if (ready()) {
      return true;
    }
    std::this_thread::sleep_for(2ms);
  }
  return ready();
}

bool Reaches(const Updater& updater, Status status) {
  return WaitFor([&] { return updater.Get().status == status; });
}

const auto kNothing = [] {};

// The PC just woke up and its network hasn't: minutes, not half a day.
void TestAFailedCheckIsTriedAgain() {
  const Folder folder;
  Web web;
  web.Publish("0.2.0");
  web.failingChecks = 2;
  const auto began = std::chrono::steady_clock::now();
  const Updater updater(kOurs, L"test", true, {}, kNothing, Parts(web, folder, 10ms));  // 12 hours: 7.2 s
  CHECK(Reaches(updater, Status::Available));
  CHECK(std::chrono::steady_clock::now() - began < 4s);
  CHECK(updater.Get().latest == "0.2.0");
  CHECK(updater.Get().error.empty());
  CHECK(web.checks == 3);
  // It worked: the next one is half a day away, not in minutes.
  std::this_thread::sleep_for(500ms);
  CHECK(web.checks == 3);
}

void TestANewerReleaseTakesTheDownloadedOnesPlace() {
  const Folder folder;
  Web web;
  web.Publish("0.2.0");
  Updater updater(kOurs, L"test", false, {}, kNothing, Parts(web, folder, 1min));
  updater.Check();
  CHECK(Reaches(updater, Status::Available));
  updater.Install(true);
  CHECK(Reaches(updater, Status::Ready));
  const auto first = updater.Get();
  CHECK(first.latest == "0.2.0" && first.signedRelease == "0.2.0" && first.asked);
  CHECK(first.installer == folder.Installer({0, 2, 0}).wstring());
  CHECK(ReadAll(first.installer) == InstallerBytes("0.2.0"));

  // The same release asked about again: the installer stays.
  int checks = web.checks;
  updater.Check();
  CHECK(WaitFor([&] { return web.checks > checks; }));
  std::this_thread::sleep_for(50ms);
  CHECK(updater.Get().status == Status::Ready && !updater.Get().installer.empty());

  // A newer one: the version and the installer are never of two releases.
  web.Publish("0.3.0");
  updater.Check();
  CHECK(WaitFor([&] { return updater.Get().latest == "0.3.0"; }));
  const auto between = updater.Get();
  CHECK(between.status == Status::Available);
  CHECK(between.installer.empty() && between.signedRelease.empty() && between.installerSha256.empty());
  CHECK(between.asked);  // the user asked for the newest
  // What the tray says of the old one's launch now is not about this one.
  updater.LaunchFailed("late");
  CHECK(updater.Get().error.empty());

  updater.Install(false);
  CHECK(Reaches(updater, Status::Ready));
  const auto second = updater.Get();
  CHECK(second.latest == "0.3.0" && second.signedRelease == "0.3.0");
  CHECK(ReadAll(second.installer) == InstallerBytes("0.3.0"));
  CHECK(!std::filesystem::exists(folder.Installer({0, 2, 0})));
}

void TestTheEndCutsADownload() {
  const Folder folder;
  Web web;
  web.Publish("0.2.0");
  web.installers = Web::Installers::Hang;
  std::chrono::steady_clock::time_point told;
  {
    Updater updater(kOurs, L"test", false, {}, kNothing, Parts(web, folder, 1min));
    updater.Install(true);
    CHECK(WaitFor([&] { return web.installersAsked == 1; }));
    told = std::chrono::steady_clock::now();
  }
  CHECK(std::chrono::steady_clock::now() - told < 2s);
  CHECK(!std::filesystem::exists(folder.Installer({0, 2, 0})));
}

// It didn't download: said, and gone with the next check, which comes soon -
// installing unasked goes on from there.
void TestAFailedDownloadIsTriedAgain() {
  for (const auto how : {Web::Installers::Down, Web::Installers::Wrong, Web::Installers::Throw}) {
    const Folder folder;
    Web web;
    web.Publish("0.2.0");
    web.installers = how;
    Updater updater(kOurs, L"test", true, {}, kNothing, Parts(web, folder, 40ms));  // retried in 200 ms
    updater.Install(true);
    CHECK(WaitFor([&] { return !updater.Get().error.empty(); }));
    const auto failed = updater.Get();
    CHECK(failed.status == Status::Available && failed.downloadFailed);
    CHECK(!failed.asked);  // the next one is not the user's any more
    CHECK(failed.installer.empty());
    web.installers = Web::Installers::Good;
    CHECK(WaitFor([&] { return updater.Get().error.empty(); }));
    CHECK(updater.Get().status == Status::Available && !updater.Get().downloadFailed);
    updater.Install(false);
    CHECK(Reaches(updater, Status::Ready));
    CHECK(!updater.Get().asked);
  }
}

// UAC declined, the installer failed: the user's click tries again, a check
// doesn't - and with the file that is here.
void TestALaunchThatFailed() {
  const Folder folder;
  Web web;
  web.Publish("0.2.0");
  Updater updater(kOurs, L"test", false, {}, kNothing, Parts(web, folder, 1min));
  updater.Install(false);
  CHECK(Reaches(updater, Status::Ready));
  CHECK(web.installersAsked == 1);

  // The click on an update that waits for a quiet moment: asked, nothing more to do for it.
  const int checks = web.checks;
  updater.Install(true);
  CHECK(updater.Get().asked && updater.Get().status == Status::Ready);
  std::this_thread::sleep_for(50ms);
  CHECK(web.checks == checks);

  updater.LaunchFailed("declined");
  const auto failed = updater.Get();
  CHECK(failed.status == Status::Available && failed.error == "declined");
  CHECK(!failed.asked && !failed.downloadFailed && failed.installer.empty());
  updater.Check();
  CHECK(WaitFor([&] { return web.checks > checks; }));
  std::this_thread::sleep_for(50ms);
  CHECK(updater.Get().error == "declined");

  updater.Install(true);
  CHECK(Reaches(updater, Status::Ready));
  CHECK(web.installersAsked == 1);

  // Not the file that was checked: downloaded anew.
  updater.LaunchFailed("changed");
  folder.Put(InstallerName({0, 2, 0}), "somebody's");
  updater.Install(true);
  CHECK(Reaches(updater, Status::Ready));
  CHECK(web.installersAsked == 2);
  CHECK(ReadAll(folder.Installer({0, 2, 0})) == InstallerBytes("0.2.0"));
}

void TestOldInstallersGo() {
  const Folder folder;
  for (const char* name : {"Sovereign-Setup-0.0.9.exe", "Sovereign-Setup-0.1.0.exe", "Sovereign-Setup-0.2.0.exe",
                           "Sovereign-Setup-old.exe", "notes.txt"}) {
    folder.Put(name, "x");
  }
  Web web;
  const Updater updater(kOurs, L"test", false, {}, kNothing, Parts(web, folder, 1min));
  CHECK(WaitFor([&] { return !std::filesystem::exists(folder.Path() / "Sovereign-Setup-old.exe") &&
                             !std::filesystem::exists(folder.Installer({0, 0, 9})) &&
                             !std::filesystem::exists(folder.Installer(kOurs)); }));
  CHECK(std::filesystem::exists(folder.Installer({0, 2, 0})));  // it may be waiting for a quiet moment
  CHECK(std::filesystem::exists(folder.Path() / "notes.txt"));
}

void TestNothingNewer() {
  const Folder folder;
  Web web;
  {
    Updater updater(kOurs, L"test", false, {}, kNothing, Parts(web, folder, 1min));
    updater.Install(true);
    CHECK(Reaches(updater, Status::UpToDate));
    CHECK(!updater.Get().asked);
    web.failingChecks = 1;
    updater.Install(true);
    CHECK(Reaches(updater, Status::Failed));
    CHECK(updater.Get().error == "no network");
  }
  // A development build has no release to go for.
  Updater development(Version{0, 0, 0}, L"test", true, {}, kNothing, Parts(web, folder, 1ms));
  CHECK(Reaches(development, Status::Off));
  development.Install(true);
  CHECK(development.Get().status == Status::Off);
  CHECK(web.installersAsked == 0);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestAFailedCheckIsTriedAgain();
    TestANewerReleaseTakesTheDownloadedOnesPlace();
    TestTheEndCutsADownload();
    TestAFailedDownloadIsTriedAgain();
    TestALaunchThatFailed();
    TestOldInstallersGo();
    TestNothingNewer();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
