// Who the service takes requests from on its control pipe (src/service/pipe_access.h):
// the decision as such, and then a real PipeServer on a pipe of its own - a client
// of the trusted image is served, a stranger is cut off before it is read (as long
// as this test doesn't run elevated: an elevated client is served by design); and
// what a client or another program can't do to the server: hold it, end it, keep
// it from stopping.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <wil/resource.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <iostream>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "check.h"
#include "pipe_access.h"
#include "pipe_server.h"

namespace {

using sovereign::service::IsAllowedPipeClient;
using sovereign::service::PipeClient;
using sovereign::service::PipeServer;

constexpr wchar_t kTray[] = LR"(C:\Program Files\Sovereign\sovereign-tray.exe)";

void TestDecision() {
  const std::wstring tray = kTray;
  const PipeClient trayClient{tray, false};
  const PipeClient trayInOtherCase{LR"(c:\program files\sovereign\SOVEREIGN-TRAY.EXE)", false};
  const PipeClient stranger{LR"(C:\Users\user\Downloads\evil.exe)", false};
  const PipeClient elevated{LR"(C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe)", true};
  const PipeClient unknown{};  // image and token unreadable

  CHECK(IsAllowedPipeClient(trayClient, tray));
  CHECK(IsAllowedPipeClient(trayInOtherCase, tray));
  CHECK(!IsAllowedPipeClient(stranger, tray));
  CHECK(!IsAllowedPipeClient(unknown, tray));
  CHECK(IsAllowedPipeClient(elevated, tray));
  // The same folder under another name, a different drive, a longer path: not the tray.
  CHECK(!IsAllowedPipeClient({LR"(C:\Program Files\Sovereign\sovereign-tray.exe.bak)", false}, tray));
  CHECK(!IsAllowedPipeClient({LR"(D:\Program Files\Sovereign\sovereign-tray.exe)", false}, tray));
  CHECK(!IsAllowedPipeClient({LR"(C:\Program Files\Sovereign\sovereign-core.exe)", false}, tray));

  // A service that can't tell its own path trusts no program, only elevated ones.
  const std::optional<std::wstring> noPath = std::wstring();
  CHECK(!IsAllowedPipeClient(unknown, noPath));
  CHECK(!IsAllowedPipeClient(stranger, noPath));
  CHECK(IsAllowedPipeClient(elevated, noPath));

  // Console mode for development: no restriction beyond the DACL.
  CHECK(IsAllowedPipeClient(stranger, std::nullopt));
  CHECK(IsAllowedPipeClient(unknown, std::nullopt));
}

std::wstring OwnImage() {
  std::wstring path(32768, L'\0');
  path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
  return path;
}

bool OwnTokenElevated() {
  wil::unique_handle token;
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
         GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof elevation, &returned) &&
         elevation.TokenIsElevated != 0;
}

// One request the way the tray makes it. nullopt: the server cut us off.
std::optional<std::string> Request(const std::wstring& pipeName, const std::string& request) {
  wil::unique_hfile pipe;
  for (int attempt = 0; attempt < 100 && !pipe; ++attempt) {
    pipe.reset(CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
    if (!pipe) {
      Sleep(50);  // the server hasn't made its instance yet, or is on the previous client
    }
  }
  if (!pipe) {
    return std::nullopt;
  }
  DWORD mode = PIPE_READMODE_MESSAGE;
  SetNamedPipeHandleState(pipe.get(), &mode, nullptr, nullptr);
  DWORD written = 0;
  if (!WriteFile(pipe.get(), request.data(), static_cast<DWORD>(request.size()), &written, nullptr)) {
    return std::nullopt;
  }
  char buffer[256]{};
  DWORD read = 0;
  if (!ReadFile(pipe.get(), buffer, sizeof buffer, &read, nullptr) || read == 0) {
    return std::nullopt;
  }
  return std::string(buffer, read);
}

// This process's user as a SID string: what the server should see of us.
std::string OwnSid() {
  wil::unique_handle token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return {};
  }
  DWORD needed = 0;
  GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed);
  std::vector<std::byte> buffer(needed);
  char* text = nullptr;
  if (needed == 0 || !GetTokenInformation(token.get(), TokenUser, buffer.data(), needed, &needed) ||
      !ConvertSidToStringSidA(reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid, &text)) {
    return {};
  }
  const wil::unique_hlocal owned(text);
  return text;
}

// Runs a PipeServer that answers "served" to anything and counts its calls.
struct Served {
  std::atomic<int> calls{0};
  std::string sid;  // the last client's, as the server saw it (written before `calls` counts it)
  sovereign::service::ProcessRef process;  // the same
  std::string answer = "served";
  std::jthread thread;
  Served(const std::wstring& pipeName, const std::optional<std::wstring>& trusted,
         std::chrono::milliseconds clientLimit = std::chrono::seconds(10), std::string reply = "served")
      : answer(std::move(reply)) {
    // An exception out of the server ends the run (std::terminate) - loud, as it should be.
    thread = std::jthread([this, pipeName, trusted, clientLimit](const std::stop_token& stop) {  // NOLINT(bugprone-exception-escape)
      PipeServer server(
          pipeName,
          [this](const std::string&, const PipeClient& client) {
            sid = client.sid;
            process = client.process;
            ++calls;
            return answer;
          },
          trusted, clientLimit);
      server.Run(stop);
    });
  }
};

void TestServer() {
  const std::wstring base = L"\\\\.\\pipe\\sovereign-pipe-access-test-" + std::to_wstring(GetCurrentProcessId());
  const bool elevated = OwnTokenElevated();

  {  // No restriction: console mode.
    Served served(base + L"-open", std::nullopt);
    CHECK(Request(base + L"-open", "{}") == "served");
    CHECK(served.calls == 1);
  }
  {  // The trusted image is this very program.
    Served served(base + L"-self", OwnImage());
    CHECK(Request(base + L"-self", "{}") == "served");
    CHECK(Request(base + L"-self", "{}") == "served");  // and again: the instance is reused
    CHECK(served.calls == 2);
    // Whose request it was, for seal/unseal: this process's user.
    CHECK(served.sid.starts_with("S-1-") && served.sid == OwnSid());
    // And the process, to wait for its end: this one is still here.
    CHECK(served.process && WaitForSingleObject(served.process.get(), 0) == WAIT_TIMEOUT);
  }
  {  // Another program is trusted; this one is a stranger - unless it is elevated.
    Served served(base + L"-other", std::wstring(kTray));
    const auto answer = Request(base + L"-other", "{}");
    if (elevated) {
      CHECK(answer == "served");
      CHECK(served.calls == 1);
    } else {
      CHECK(!answer);
      CHECK(served.calls == 0);
    }
    // Either way the server lives on for the next client.
    const auto again = Request(base + L"-other", "{}");
    CHECK(static_cast<bool>(again) == elevated);
  }
  {  // A service with no path of its own: strangers are cut off the same way.
    Served served(base + L"-nopath", std::wstring());
    const auto answer = Request(base + L"-nopath", "{}");
    CHECK(static_cast<bool>(answer) == elevated);
    CHECK(served.calls == (elevated ? 1 : 0));
  }
  std::cout << "pipe server tested " << (elevated ? "elevated" : "not elevated") << "\n";
}

// A client's end of the pipe, open and nothing more.
wil::unique_hfile Open(const std::wstring& pipeName) {
  wil::unique_hfile pipe;
  for (int attempt = 0; attempt < 100 && !pipe; ++attempt) {
    pipe.reset(CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
    if (!pipe) {
      Sleep(20);
    }
  }
  return pipe;
}

// Asks the server to stop and says how long it took to.
std::chrono::milliseconds StopTime(Served& served) {
  const auto start = std::chrono::steady_clock::now();
  served.thread.request_stop();
  served.thread.join();
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
}

void TestClientsThatHoldThePipe() {
  using std::chrono::milliseconds;
  using std::chrono::seconds;
  const std::wstring base = L"\\\\.\\pipe\\sovereign-pipe-hold-test-" + std::to_wstring(GetCurrentProcessId());

  {  // One that says nothing: the next is served once its time is up.
    Served served(base + L"-silent", std::nullopt, milliseconds(300));
    const wil::unique_hfile silent = Open(base + L"-silent");
    CHECK(silent.is_valid());
    CHECK(Request(base + L"-silent", "{}") == "served");
    CHECK(served.calls == 1);
  }
  {  // One that asks and never reads an answer bigger than the pipe's buffer.
    Served served(base + L"-unread", std::nullopt, milliseconds(300), std::string(65'536, 'x'));
    const wil::unique_hfile unread = Open(base + L"-unread");
    DWORD written = 0;
    CHECK(WriteFile(unread.get(), "{}", 2, &written, nullptr));
    const auto next = Request(base + L"-unread", "{}");
    CHECK(!next || next->starts_with('x'));  // its small buffer isn't the point here
    CHECK(served.calls == 2);
  }
  {  // The same with an answer that fits it: the write ends, the reading doesn't.
    Served served(base + L"-kept", std::nullopt, milliseconds(300));
    const wil::unique_hfile kept = Open(base + L"-kept");
    DWORD written = 0;
    CHECK(WriteFile(kept.get(), "{}", 2, &written, nullptr));
    CHECK(Request(base + L"-kept", "{}") == "served");
    CHECK(served.calls == 2);
  }
  {  // An answer read late, but in time, comes whole.
    Served served(base + L"-late", std::nullopt, seconds(20));
    const wil::unique_hfile late = Open(base + L"-late");
    DWORD written = 0;
    CHECK(WriteFile(late.get(), "{}", 2, &written, nullptr));
    Sleep(200);
    char buffer[64]{};
    DWORD read = 0;
    CHECK(ReadFile(late.get(), buffer, sizeof buffer, &read, nullptr));
    CHECK(std::string(buffer, read) == "served");
  }
  {  // The stop doesn't wait for a client: neither a silent one...
    Served served(base + L"-stop", std::nullopt, seconds(20));
    const wil::unique_hfile silent = Open(base + L"-stop");
    CHECK(silent.is_valid());
    Sleep(100);
    CHECK(StopTime(served) < seconds(5));
  }
  {  // ... nor one that has its answer waiting.
    Served served(base + L"-stop2", std::nullopt, seconds(20));
    const wil::unique_hfile kept = Open(base + L"-stop2");
    DWORD written = 0;
    CHECK(WriteFile(kept.get(), "{}", 2, &written, nullptr));
    while (served.calls == 0) {
      Sleep(10);
    }
    CHECK(StopTime(served) < seconds(5));
  }
}

void TestPipeThatCantBeServed() {
  const std::wstring base = L"\\\\.\\pipe\\sovereign-pipe-taken-test-" + std::to_wstring(GetCurrentProcessId());
  {  // The name is another program's: the server doesn't join its pipe, lives on, and serves once it's free.
    wil::unique_hfile taken(CreateNamedPipeW((base + L"-taken").c_str(), PIPE_ACCESS_DUPLEX,
                                             PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                             PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nullptr));
    CHECK(taken.is_valid());
    Served served(base + L"-taken", std::nullopt);
    Sleep(300);
    {
      // The only instance there is is the other program's.
      const wil::unique_hfile first(CreateFileW((base + L"-taken").c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                                OPEN_EXISTING, 0, nullptr));
      CHECK(first.is_valid());
      const wil::unique_hfile second(CreateFileW((base + L"-taken").c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                                 OPEN_EXISTING, 0, nullptr));
      CHECK(!second.is_valid());
    }
    CHECK(served.calls == 0);
    taken.reset();
    CHECK(Request(base + L"-taken", "{}") == "served");
  }
  {  // The same, stopped while it waits for the name.
    const wil::unique_hfile taken(CreateNamedPipeW((base + L"-stop").c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 1,
                                                   4096, 4096, 0, nullptr));
    Served served(base + L"-stop", std::nullopt);
    Sleep(100);
    CHECK(StopTime(served) < std::chrono::seconds(5));
  }
  {  // Clients that open the pipe the moment it's there and leave: some before the server listens.
    const std::wstring name = base + L"-gone";
    const std::jthread hammer([&name](const std::stop_token& stop) {
      while (!stop.stop_requested()) {
        const wil::unique_hfile gone(
            CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
      }
    });
    for (int round = 0; round < 300; ++round) {
      const Served served(name, std::nullopt);
      Sleep(1);
    }
  }
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestDecision();
    TestServer();
    TestClientsThatHoldThePipe();
    TestPipeThatCantBeServed();
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
