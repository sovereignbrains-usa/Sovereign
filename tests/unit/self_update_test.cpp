// The service's half of an update (src/service/self_update_win.cpp): what it
// refuses to run as SYSTEM, which paths it doesn't open at all, what it keeps
// in its folder.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <wil/resource.h>

#include <chrono>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

#include "check.h"
#include "self_update_win.h"
#include "signed_samples.h"
#include "version.h"

namespace {

using sovereign::Version;
using sovereign::service::SelfUpdate;
using sovereign::test::kSignedByPrimary;
using sovereign::test::kSignedByTest;

// What signed_samples.h signs: 0.2.0, these nine bytes.
constexpr std::string_view kInstaller = "installer";
constexpr Version kBefore{0, 1, 0};

// A folder of the test's own, gone with it.
class Folder {
 public:
  Folder()
      : path_(std::filesystem::temp_directory_path() / (L"sovereign-self-update-" + std::to_wstring(GetCurrentProcessId()))) {
    std::filesystem::remove_all(path_);
    std::filesystem::create_directories(path_);
  }
  ~Folder() {
    try {
      std::filesystem::remove_all(path_);
    } catch (...) {
      static_cast<void>(std::fputs("the test's folder stays in %TEMP%\n", stderr));
    }
  }
  Folder(const Folder&) = delete;
  Folder& operator=(const Folder&) = delete;
  Folder(Folder&&) = delete;
  Folder& operator=(Folder&&) = delete;

  [[nodiscard]] std::filesystem::path operator/(std::wstring_view name) const { return path_ / name; }

 private:
  std::filesystem::path path_;
};

void Write(const std::filesystem::path& path, std::string_view text) {
  std::ofstream(path, std::ios::binary | std::ios::trunc) << text;
}

std::string Read(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

bool Says(const std::string& answer, std::string_view what) {
  if (answer.contains(what)) {
    return true;
  }
  std::cerr << "the answer: " << answer << "\n";
  return false;
}

std::string Release() { return std::string(kSignedByPrimary); }

void TestRefusals() {
  const Folder folder;
  const auto update = folder / L"Update";
  const auto file = folder / L"setup.exe";
  const std::string path = file.string();
  Write(file, kInstaller);
  SelfUpdate runner(kBefore, update.wstring());

  // The version: a real one, not a step back, not over a build of one's own.
  CHECK(Says(runner.Install("0.2", path, 1, Release()), "непонятная версия"));
  CHECK(Says(SelfUpdate({0, 3, 0}, update.wstring()).Install("0.2.0", path, 1, Release()), "старее"));
  CHECK(Says(SelfUpdate({0, 0, 0}, update.wstring()).Install("0.2.0", path, 1, Release()), "для разработки"));

  // The description: none at all (all there was to check then came from the network, unsigned), another
  // key's, changed after it was signed, another release's.
  CHECK(Says(runner.Install("0.2.0", path, 1, ""), "подписи"));
  CHECK(Says(runner.Install("0.2.0", path, 1, "{}"), "подписи"));
  CHECK(Says(runner.Install("0.2.0", path, 1, std::string(kSignedByTest)), "подписи"));
  std::string changed = Release();
  changed.replace(changed.find("0.2.0"), 5, "0.3.0");
  CHECK(Says(runner.Install("0.3.0", path, 1, changed), "подписи"));
  CHECK(Says(runner.Install("0.3.0", path, 1, Release()), "другой версии"));

  // The file: missing, a folder, of another size, of the same size with other bytes.
  CHECK(Says(runner.Install("0.2.0", (folder / L"none.exe").string(), 1, Release()), "не прочитала"));
  CHECK(Says(runner.Install("0.2.0", (folder / L"").string(), 1, Release()), "не прочитала"));
  Write(file, "installer and more");
  CHECK(Says(runner.Install("0.2.0", path, 1, Release()), "размером"));
  Write(file, "Installer");
  CHECK(Says(runner.Install("0.2.0", path, 1, Release()), "контрольной суммой"));

  // Nothing of all that got as far as the service's folder.
  CHECK(!std::filesystem::exists(update));
}

// Everything matches: the file is copied and started. Nine bytes aren't a program, so Windows refuses -
// the last thing that can go wrong, and the only one here.
void TestCopied() {
  const Folder folder;
  const auto update = folder / L"Update";
  const auto file = folder / L"setup.exe";
  const auto copied = update / L"Sovereign-Setup-0.2.0.exe";
  Write(file, kInstaller);
  SelfUpdate runner(kBefore, update.wstring());
  CHECK(Says(runner.Install("0.2.0", file.string(), 1, Release()), "не запустился"));
  CHECK(Read(copied) == kInstaller);
  // The same version again is a repair.
  CHECK(Says(SelfUpdate({0, 2, 0}, update.wstring()).Install("0.2.0", file.string(), 1, Release()), "не запустился"));

  // The next service clears it and leaves the rest: the log of that update, the hold.
  Write(update / L"setup.log", "log");
  Write(update / L"held", "1");
  const SelfUpdate next({0, 2, 0}, update.wstring());
  CHECK(!std::filesystem::exists(copied));
  CHECK(std::filesystem::exists(update / L"setup.log"));
  CHECK(std::filesystem::exists(update / L"held"));
}

// Paths that lead off this computer's disks: refused by their look, nothing is opened.
void TestForeignPaths() {
  const Folder folder;
  const auto file = folder / L"setup.exe";
  Write(file, kInstaller);
  SelfUpdate runner(kBefore, (folder / L"Update").wstring());

  const std::string name = "\\\\.\\pipe\\sovereign-self-update-" + std::to_string(GetCurrentProcessId());
  const wil::unique_hfile pipe(CreateNamedPipeA(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                                PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 512, 512, 0,
                                                nullptr));
  CHECK(pipe.is_valid());
  const auto nobodyCame = [&] {
    return ConnectNamedPipe(pipe.get(), nullptr) == FALSE && GetLastError() == ERROR_PIPE_LISTENING;
  };
  static_cast<void>(nobodyCame());  // the first call may only say that the pipe listens now
  CHECK(nobodyCame());

  const std::string local = file.string();
  for (const std::string& path :
       {name, "\\\\?\\pipe\\" + name.substr(9), std::string("\\\\localhost\\share\\setup.exe"),
        std::string("//localhost/share/setup.exe"), "\\\\?\\" + local, "\\\\.\\" + local, std::string("setup.exe"),
        std::string("C:setup.exe"), std::string("C:\\"), std::string("C:/setup.exe"), std::string("\xFF\xFE"),
        std::string()}) {
    CHECK(Says(runner.Install("0.2.0", path, 1, Release()), "не на диске этого компьютера"));
  }
  CHECK(nobodyCame());

  // A letter with no drive behind it: a drive of this computer's is asked for, not a letter.
  const DWORD drives = GetLogicalDrives();
  for (char letter = 'A'; letter <= 'Z'; ++letter) {
    if ((drives >> (letter - 'A') & 1U) == 0) {
      CHECK(Says(runner.Install("0.2.0", std::string(1, letter) + ":\\setup.exe", 1, Release()),
                 "не на диске этого компьютера"));
      break;
    }
  }
}

void TestHold() {
  const Folder folder;
  const auto update = folder / L"Update";
  SelfUpdate runner(kBefore, update.wstring());
  CHECK(!runner.HeldSince());
  runner.Hold(true);
  const auto since = SelfUpdate(kBefore, update.wstring()).HeldSince();  // the next service's question
  const auto ago = std::chrono::system_clock::now() - since.value_or(std::chrono::system_clock::time_point{});
  CHECK(ago >= std::chrono::seconds(0) && ago < std::chrono::seconds(30));
  runner.Hold(false);
  CHECK(!runner.HeldSince());

  for (const std::string_view junk : {"", "-1", "12 34", "99999999999999999999999", "0123456789012345678901234567890123"}) {
    Write(update / L"held", junk);
    CHECK(!runner.HeldSince());
  }

  // The service can't tell its own folder: nothing to keep a hold in, nowhere to copy to.
  SelfUpdate nowhere(kBefore, {});
  nowhere.Hold(true);
  CHECK(!nowhere.HeldSince());
  const auto file = folder / L"setup.exe";
  Write(file, kInstaller);
  CHECK(Says(nowhere.Install("0.2.0", file.string(), 1, Release()), "не создала папку"));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  // No window about a file that isn't a program.
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX | SEM_NOGPFAULTERRORBOX);
  try {
    TestRefusals();
    TestCopied();
    TestForeignPaths();
    TestHold();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
