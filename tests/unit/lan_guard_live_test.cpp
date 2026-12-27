// The local network's lock with the VPN off (WfpLanGuard) on the real filtering
// engine: that it shuts the neighbours and leaves the internet and its names,
// and that it goes by itself - with the client that asked for it, with the
// process that put it up, and when its time is out. The kill switch's own set
// beside it: that Windows takes every filter of it and shuts both ways, and
// that the persistent ones are told of as they are. Needs an administrator (the
// CI runner is one); run without, it checks only that a refusal is told and
// holds nothing.
//
// What it asks of the network is whether Windows refuses a connection itself
// (WSAEACCES): 10.255.255.1 needn't exist, and nothing has to answer.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <wil/resource.h>

#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "check.h"
#include "kill_switch.h"
#include "kill_switch_wfp.h"

namespace {

using sovereign::service::BuildKillSwitchRules;
using sovereign::service::BuildLanGuardRules;
using sovereign::service::KillSwitchRule;
using sovereign::service::KillSwitchSettings;
using sovereign::service::ParsePrefix;
using sovereign::service::Prefix;
using sovereign::service::ProcessRef;
using sovereign::service::WfpKillSwitch;
using sovereign::service::WfpLanGuard;

constexpr char kNeighbour[] = "10.255.255.1";
constexpr char kLinkLocal[] = "169.254.7.7";
constexpr char kInternet[] = "192.0.2.1";  // the documentation's range: outside, and nobody's

bool Elevated() {
  wil::unique_handle token;
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
         GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof elevation, &returned) &&
         elevation.TokenIsElevated != 0;
}

// What Windows says of a connection there: an error, or 0 - made, or nothing
// said for a second (the network's silence; a refusal comes at once).
int ConnectError(const char* address, std::uint16_t port) {
  const wil::unique_socket socket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  u_long nonBlocking = 1;
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(port);
  if (!socket || ioctlsocket(socket.get(), FIONBIO, &nonBlocking) != 0 ||
      inet_pton(AF_INET, address, &to.sin_addr) != 1) {
    CHECK(!"a socket to try");
    return 0;
  }
  if (connect(socket.get(), reinterpret_cast<const sockaddr*>(&to), sizeof to) == 0) {
    return 0;
  }
  if (const int error = WSAGetLastError(); error != WSAEWOULDBLOCK) {
    return error;
  }
  fd_set failed;
  FD_ZERO(&failed);
  FD_SET(socket.get(), &failed);
  timeval second{.tv_sec = 1, .tv_usec = 0};
  if (select(0, nullptr, nullptr, &failed, &second) <= 0) {
    return 0;
  }
  int error = 0;
  int size = sizeof error;
  return getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size) == 0 ? error : 0;
}

// Whether Windows itself refuses this PC a connection there.
bool Refused(const char* address, std::uint16_t port) { return ConnectError(address, port) == WSAEACCES; }

bool Eventually(const std::function<bool()>& what) {
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
  while (!what()) {
    if (std::chrono::steady_clock::now() > until) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  return true;
}

// This program once more, as a process to end.
wil::unique_process_information Child(const wchar_t* argument) {
  std::wstring image(32768, L'\0');
  image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
  std::wstring command = L"\"" + image + L"\" " + argument;
  STARTUPINFOW startup{};
  startup.cb = sizeof startup;
  wil::unique_process_information child;
  CHECK(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                       &startup, &child));
  return child;
}

// The way the pipe server hands a client over: a handle that can only be waited on.
ProcessRef Waitable(DWORD pid) {
  const HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, pid);
  return process == nullptr ? ProcessRef() : ProcessRef(process, [](void* handle) { CloseHandle(handle); });
}

void TestNotElevated() {
  WfpLanGuard guard;
  CHECK(!guard.Hold(BuildLanGuardRules({}), Waitable(GetCurrentProcessId()), {}).empty());
  CHECK(!guard.Holding());
  guard.Release();
}

void TestShutsNeighboursOnly() {
  CHECK(!Refused(kNeighbour, 445));
  // Reached only from an interface with such an address of its own: with none
  // Windows has no way there, and says that before the filters are asked.
  const int linkLocal = ConnectError(kLinkLocal, 80);
  WfpLanGuard guard;
  CHECK(!guard.Holding());
  const ProcessRef self = Waitable(GetCurrentProcessId());
  const std::string error = guard.Hold(BuildLanGuardRules({}), self, {});
  CHECK(error.empty());
  if (!error.empty()) {
    std::cerr << error << "\n";
    return;
  }
  CHECK(guard.Holding());
  CHECK(Refused(kNeighbour, 445));
  CHECK(Refused("192.168.255.1", 80));
  CHECK(Refused("172.31.255.1", 80));
  CHECK(Refused("100.127.255.1", 80));
  if (linkLocal != WSAENETUNREACH) {
    CHECK(Refused(kLinkLocal, 80));
  }
  std::cout << kLinkLocal << ": " << linkLocal << " before the lock, " << ConnectError(kLinkLocal, 80) << " under it\n";
  CHECK(Refused(kNeighbour, 5353));
  // The router's names are the way to the internet here, and the internet is open.
  CHECK(!Refused(kNeighbour, 53));
  CHECK(!Refused(kInternet, 443));

  // An address let in, and out again: each set in place of the last.
  CHECK(guard.Hold(BuildLanGuardRules({kNeighbour}), self, {}).empty());
  CHECK(!Refused(kNeighbour, 445));
  CHECK(Refused("192.168.255.1", 80));
  CHECK(guard.Hold(BuildLanGuardRules({}), self, {}).empty());
  CHECK(Refused(kNeighbour, 445));

  // One that can't be: the one held stays.
  CHECK(!guard.Hold(BuildLanGuardRules({kNeighbour}), {}, {}).empty());
  CHECK(guard.Holding() && Refused(kNeighbour, 445));

  guard.Release();
  CHECK(!guard.Holding());
  CHECK(!Refused(kNeighbour, 445));
}

// The client gone - killed, not closed: nobody told the service anything.
void TestGoesWithTheClient() {
  WfpLanGuard guard;
  const wil::unique_process_information client = Child(L"--wait");
  CHECK(guard.Hold(BuildLanGuardRules({}), Waitable(client.dwProcessId), {}).empty());
  CHECK(guard.Holding() && Refused(kNeighbour, 445));
  CHECK(TerminateProcess(client.hProcess, 1));
  CHECK(Eventually([&] { return !guard.Holding(); }));
  CHECK(!Refused(kNeighbour, 445));

  // The next client's is as good as the first's.
  CHECK(guard.Hold(BuildLanGuardRules({}), Waitable(GetCurrentProcessId()), {}).empty());
  CHECK(guard.Holding() && Refused(kNeighbour, 445));
  guard.Release();

  // Gone before the lock was up: the handle outlives the process.
  const wil::unique_process_information brief = Child(L"--wait");
  const ProcessRef gone = Waitable(brief.dwProcessId);
  CHECK(TerminateProcess(brief.hProcess, 1));
  CHECK(WaitForSingleObject(brief.hProcess, 20000) == WAIT_OBJECT_0);
  CHECK(guard.Hold(BuildLanGuardRules({}), gone, {}).empty());
  CHECK(Eventually([&] { return !guard.Holding(); }));
  CHECK(!Refused(kNeighbour, 445));
}

// The service gone the same way: Windows takes the filters off itself.
void TestGoesWithTheService() {
  const wil::unique_process_information service = Child(L"--hold");
  CHECK(Eventually([] { return Refused(kNeighbour, 445); }));
  CHECK(TerminateProcess(service.hProcess, 1));
  CHECK(Eventually([] { return !Refused(kNeighbour, 445); }));
}

// The internet held over a restart of the box: the kill switch's rules - this
// program the core's part, let through - over by itself once its time is out.
// One address is shut here, not the machine's internet.
void TestTimedHold() {
  std::wstring image(32768, L'\0');
  image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
  const ProcessRef self = Waitable(GetCurrentProcessId());
  KillSwitchRule block;
  block.weight = 1;
  block.remotePrefixes = {ParsePrefix(kInternet).value_or(Prefix{.bits = 32})};
  block.name = "the test's address";
  KillSwitchRule core;
  core.permit = true;
  core.weight = 9;
  core.coreApp = true;
  core.name = "the core";

  WfpLanGuard hold(image);
  CHECK(!Refused(kInternet, 443));
  const std::string error = hold.Hold({block}, self, std::chrono::seconds(3));
  CHECK(error.empty());
  CHECK(hold.Holding() && Refused(kInternet, 443));
  CHECK(Eventually([&] { return !hold.Holding(); }));
  CHECK(!Refused(kInternet, 443));

  // The core's own connections pass, and its rule needs a guard that knows it.
  CHECK(hold.Hold({block, core}, self, std::chrono::seconds(30)).empty());
  CHECK(hold.Holding() && !Refused(kInternet, 443));
  hold.Release();
  CHECK(!hold.Holding());
  WfpLanGuard lan;
  CHECK(!lan.Hold({block, core}, self, {}).empty());
  CHECK(!lan.Holding() && !Refused(kInternet, 443));
}

// A port listened on at `address`, one of the PC's to itself; 0 takes a free one.
wil::unique_socket Listen(const char* address, std::uint16_t& port) {
  wil::unique_socket socket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  sockaddr_in at{};
  at.sin_family = AF_INET;
  at.sin_port = htons(port);
  int size = sizeof at;
  CHECK(socket && inet_pton(AF_INET, address, &at.sin_addr) == 1 &&
        bind(socket.get(), reinterpret_cast<const sockaddr*>(&at), sizeof at) == 0 && listen(socket.get(), 16) == 0 &&
        getsockname(socket.get(), reinterpret_cast<sockaddr*>(&at), &size) == 0);
  port = ntohs(at.sin_port);
  return socket;
}

// Whether a connection there is made (ConnectError says 0 of silence too).
bool Connects(const char* address, std::uint16_t port) {
  const wil::unique_socket socket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  u_long nonBlocking = 1;
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(port);
  if (!socket || ioctlsocket(socket.get(), FIONBIO, &nonBlocking) != 0 ||
      inet_pton(AF_INET, address, &to.sin_addr) != 1) {
    CHECK(!"a socket to try");
    return false;
  }
  if (connect(socket.get(), reinterpret_cast<const sockaddr*>(&to), sizeof to) == 0) {
    return true;
  }
  if (WSAGetLastError() != WSAEWOULDBLOCK) {
    return false;
  }
  fd_set made;
  FD_ZERO(&made);
  FD_SET(socket.get(), &made);
  timeval seconds{.tv_sec = 2, .tv_usec = 0};
  return select(0, nullptr, &made, nullptr, &seconds) > 0;
}

// The kill switch's own set, both ways and both families. Whole but for one
// thing: "everything else" is one address on the way out and one port on the
// way in, or the machine this runs on would be cut off from who runs it. No
// other machine is here to connect from, so the PC connects to itself, with
// the rule for that taken out where it would answer for the rest.
void TestShutsTheWayIn() {
  std::wstring image(32768, L'\0');
  image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
  std::wstring other(MAX_PATH, L'\0');
  other.resize(GetSystemDirectoryW(other.data(), static_cast<UINT>(other.size())));
  other += L"\\cmd.exe";
  const ProcessRef self = Waitable(GetCurrentProcessId());
  const auto address = [](const char* text) {
    const auto prefix = ParsePrefix(text);
    CHECK(prefix.has_value());
    return prefix.value_or(Prefix{.bits = 32});
  };
  constexpr char kHome[] = "127.0.0.1";
  constexpr char kTunnel[] = "127.0.0.9";  // as if it were the tunnel's
  std::uint16_t port = 0;
  const wil::unique_socket home = Listen(kHome, port);
  const wil::unique_socket tunnel = Listen(kTunnel, port);
  const auto set = [&](const KillSwitchSettings& settings, bool toItself) {
    auto rules = BuildKillSwitchRules(settings, {address(kTunnel), address("fdfe:dcba:9876::1")});
    if (!toItself) {
      std::erase_if(rules, [](const KillSwitchRule& r) { return r.loopback; });
    }
    int narrowed = 0;
    for (KillSwitchRule& r : rules) {
      if (r.name != "everything else") {
        continue;
      }
      ++narrowed;
      if (r.inbound) {
        r.localPorts = {port};
      } else {
        r.remotePrefixes = {address(r.v6 ? "2001:db8::1" : kInternet)};
      }
    }
    CHECK(narrowed == 4);
    return rules;
  };
  const KillSwitchSettings open{.enabled = true, .allowLan = true, .lanClosed = false, .lanAllowed = {}};
  const KillSwitchSettings strict{.enabled = true, .allowLan = false, .lanClosed = false, .lanAllowed = {}};
  const KillSwitchSettings closed{
      .enabled = true, .allowLan = true, .lanClosed = true, .lanAllowed = {"192.168.31.1", "fe80::1"}};
  CHECK(!Refused(kInternet, 443) && Connects(kHome, port) && Connects(kTunnel, port));

  WfpLanGuard program(other);  // this program is one of the PC's many
  WfpLanGuard core(image);     // this program is the core
  for (const KillSwitchSettings& settings : {open, strict, closed}) {
    const std::string error = program.Hold(set(settings, true), self, {});
    CHECK(error.empty());
    if (!error.empty()) {
      std::cerr << error << "\n";
      return;
    }
    CHECK(Refused(kInternet, 443));
    CHECK(Connects(kHome, port));  // the PC to itself
    CHECK(program.Hold(set(settings, false), self, {}).empty());
    CHECK(!Connects(kHome, port));   // anybody to a program that listens
    CHECK(Connects(kTunnel, port));  // through the tunnel
    program.Release();
    CHECK(core.Hold(set(settings, false), self, {}).empty());
    CHECK(!Refused(kInternet, 443) && Connects(kHome, port));
    core.Release();
  }
  CHECK(!Refused(kInternet, 443) && Connects(kHome, port));
}

// The persistent filters, put up and lifted: what is said of them, by who put
// them up and by whoever comes next. They shut one address; not tried where a
// kill switch is in force.
void TestPersistent() {
  std::wstring image(32768, L'\0');
  image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
  WfpKillSwitch before(image);  // Windows is asked for the core's id whether a rule names it or not
  if (before.Active() != false) {
    std::cout << "a kill switch is in force here: the persistent filters not tried\n";
    return;
  }
  CHECK(!before.Kept());
  KillSwitchRule block;
  block.weight = 1;
  block.remotePrefixes = {ParsePrefix(kInternet).value_or(Prefix{.bits = 32})};
  block.name = "the test's address";
  const std::string kept = R"({"the test's":"settings"})";
  const std::string error = before.Apply({block}, kept);
  CHECK(error.empty());
  if (!error.empty()) {
    std::cerr << error << "\n";
  }
  CHECK(before.Active() == true && before.Kept() == kept && Refused(kInternet, 443));
  WfpKillSwitch after(image);
  CHECK(after.Active() == true && after.Kept() == kept);
  // Lifted beside it, as by --unblock: seen, not remembered.
  CHECK(sovereign::service::RemoveKillSwitch().empty());
  CHECK(before.Active() == false && !before.Kept() && !Refused(kInternet, 443));
  CHECK(before.Apply({block}, kept).empty() && after.Active() == true);
  CHECK(after.Apply({}, {}).empty() && before.Active() == false && !Refused(kInternet, 443));
}

int Run(std::string_view mode) {
  if (mode == "--wait") {
    Sleep(60000);
    return 0;
  }
  if (mode == "--hold") {
    WfpLanGuard guard;
    if (!guard.Hold(BuildLanGuardRules({}), Waitable(GetCurrentProcessId()), {}).empty()) {
      return 1;
    }
    Sleep(60000);
    return 0;
  }
  WSADATA data{};
  if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
    std::cerr << "no Winsock\n";
    return 2;
  }
  if (Elevated()) {
    TestShutsNeighboursOnly();
    TestGoesWithTheClient();
    TestGoesWithTheService();
    TestTimedHold();
    TestShutsTheWayIn();
    TestPersistent();
    std::cout << "the lock and the kill switch tried on the filtering engine\n";
  } else {
    TestNotElevated();
    std::cout << "not an administrator: only the refusal checked\n";
  }
  WSACleanup();
  return sovereign::test::Failures() == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    return Run(argc > 1 ? argv[1] : "");
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 2;
  }
}
