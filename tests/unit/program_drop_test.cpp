// What a file brought from Explorer is as a program (program_drop.h): an exe itself, a shortcut what it starts -
// real shortcuts, written by the shell into a folder of the test's own.

#include "program_drop.h"

#include <objbase.h>
#include <shlobj.h>

#include <wil/com.h>
#include <wil/resource.h>
#include <wil/result.h>

#include <chrono>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <string>
#include <system_error>

#include "check.h"

namespace {

namespace fs = std::filesystem;
using sovereign::tray::BroughtProgram;
using sovereign::tray::ProgramOf;
using sovereign::tray::SquirrelProgram;

fs::path File(const fs::path& path) {
  fs::create_directories(path.parent_path());
  std::ofstream(path) << "MZ";
  return path;
}

std::wstring Shortcut(const fs::path& at, const fs::path& target, const wchar_t* arguments = L"") {
  const auto link = wil::CoCreateInstance<ShellLink, IShellLinkW>();
  THROW_IF_FAILED(link->SetPath(target.c_str()));
  THROW_IF_FAILED(link->SetArguments(arguments));
  THROW_IF_FAILED(link.query<IPersistFile>()->Save(at.c_str(), TRUE));
  return at.wstring();
}

void Arguments() {
  CHECK(SquirrelProgram(L"--processStart Discord.exe") == L"Discord.exe");
  CHECK(SquirrelProgram(L"--processStart \"My App.exe\" --process-start-args \"--x\"") == L"My App.exe");
  CHECK(SquirrelProgram(L"--processStart=Slack.exe --a") == L"Slack.exe");
  CHECK(SquirrelProgram(L"").empty());
  CHECK(SquirrelProgram(L"--processStart").empty());
  CHECK(SquirrelProgram(L"--processStart ").empty());
  CHECK(SquirrelProgram(L"--processStartAndWait Discord.exe").empty());
  // Nothing but a name: it's looked for beside Update.exe.
  CHECK(SquirrelProgram(L"--processStart ..\\..\\evil.exe").empty());
  CHECK(SquirrelProgram(L"--processStart readme.txt").empty());
}

void Files(const fs::path& home) {
  const fs::path game = File(home / L"Моя Игра" / L"Game Client.exe");
  const std::optional<BroughtProgram> itself = ProgramOf(game.wstring());
  CHECK(itself && itself->name == L"Game Client.exe" && itself->path == game.wstring());

  // Spelled as the file is, however it's asked for: the core compares by the letter.
  const std::optional<BroughtProgram> loud = ProgramOf((game.parent_path() / L"GAME CLIENT.EXE").wstring());
  CHECK(loud && loud->name == L"Game Client.exe");

  CHECK(!ProgramOf(File(home / L"notes.txt").wstring()));
  CHECK(!ProgramOf(home.wstring()));
  CHECK(!ProgramOf(L""));

  const std::optional<BroughtProgram> started = ProgramOf(Shortcut(home / L"Игра.lnk", game));
  CHECK(started && started->name == L"Game Client.exe");
  CHECK(!ProgramOf(Shortcut(home / L"Заметки.lnk", home / L"notes.txt")));
  CHECK(!ProgramOf((home / L"нет такого.lnk").wstring()));
  CHECK(!ProgramOf(File(home / L"сломан.lnk").wstring()));
}

void Squirrel(const fs::path& home) {
  const fs::path app = home / L"Discord";
  const fs::path update = File(app / L"Update.exe");
  const fs::path before = File(app / L"app-1.0.9" / L"Discord.exe");
  const fs::path now = File(app / L"app-1.0.10" / L"Discord.exe");
  File(app / L"packages" / L"Discord.exe");
  fs::last_write_time(before, fs::last_write_time(now) - std::chrono::hours(24));
  const std::optional<BroughtProgram> started =
      ProgramOf(Shortcut(home / L"Discord.lnk", update, L"--processStart Discord.exe"));
  CHECK(started && started->name == L"Discord.exe" && started->path.ends_with(L"app-1.0.10\\Discord.exe"));
  // Its updater by itself is what it says it is.
  const std::optional<BroughtProgram> updater = ProgramOf(Shortcut(home / L"Updater.lnk", update));
  CHECK(updater && updater->name == L"Update.exe");
}

void Run() {
  const fs::path home = fs::temp_directory_path() / std::format(L"sovereign-drop-{}", GetCurrentProcessId());
  const auto tidy = wil::scope_exit([&] {
    std::error_code none;
    fs::remove_all(home, none);
  });
  fs::create_directories(home);
  Arguments();
  Files(home);
  Squirrel(home);
}

}  // namespace

int main() {
  if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {
    return 3;
  }
  try {
    Run();
  } catch (const std::exception& e) {
    std::fprintf(stderr, "program-drop: %s\n", e.what());
    ++sovereign::test::Failures();
  }
  CoUninitialize();
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
