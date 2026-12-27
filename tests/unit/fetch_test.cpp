// The tray's https (src/tray/fetch.h) against a server that keeps it waiting:
// told to stop, a fetch comes back within moments and leaves nothing open; a
// connection that fails by itself still says why.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>  // before windows.h

#include <windows.h>
#include <ws2tcpip.h>

#include <chrono>
#include <exception>
#include <format>
#include <functional>
#include <future>
#include <iostream>
#include <stop_token>
#include <string>
#include <string_view>

#include "check.h"
#include "fetch.h"

namespace {

using namespace std::chrono_literals;

// A server on this computer that takes connections and never says a word.
class SilentServer {
 public:
  SilentServer() : listener_(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) {
    sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener_, reinterpret_cast<const sockaddr*>(&at), sizeof at) != 0 || listen(listener_, 4) != 0) {
      return;  // no port: the checks fail
    }
    int size = sizeof at;
    getsockname(listener_, reinterpret_cast<sockaddr*>(&at), &size);
    port_ = ntohs(at.sin_port);
  }
  SilentServer(const SilentServer&) = delete;
  SilentServer& operator=(const SilentServer&) = delete;
  ~SilentServer() {
    CloseCaller();
    closesocket(listener_);
  }

  std::wstring Url() const { return std::format(L"https://127.0.0.1:{}/list", port_); }

  // Whether someone connected within `wait`; kept as the caller.
  bool Called(std::chrono::milliseconds wait) {
    if (!Readable(listener_, wait)) {
      return false;
    }
    CloseCaller();
    caller_ = accept(listener_, nullptr, nullptr);
    return caller_ != INVALID_SOCKET;
  }

  // Whether the caller hung up within `wait`, what it said first read through.
  bool HungUp(std::chrono::milliseconds wait) const {
    const auto until = std::chrono::steady_clock::now() + wait;
    while (std::chrono::steady_clock::now() < until) {
      char said[1024];
      if (Readable(caller_, 50ms) && recv(caller_, said, sizeof said, 0) <= 0) {
        return true;
      }
    }
    return false;
  }

  void CloseCaller() {
    if (caller_ != INVALID_SOCKET) {
      closesocket(caller_);
      caller_ = INVALID_SOCKET;
    }
  }

 private:
  static bool Readable(SOCKET of, std::chrono::milliseconds wait) {
    fd_set set{};
    FD_ZERO(&set);
    FD_SET(of, &set);
    const timeval limit{.tv_sec = static_cast<long>(wait.count() / 1000),
                        .tv_usec = static_cast<long>(wait.count() % 1000 * 1000)};
    return select(0, &set, nullptr, nullptr, &limit) > 0;
  }

  SOCKET listener_;
  SOCKET caller_ = INVALID_SOCKET;
  unsigned short port_ = 0;
};

constexpr std::string_view kCancelled = "(код 12017)";  // ERROR_WINHTTP_OPERATION_CANCELLED

// `fetch` stopped while the server keeps it waiting: its error comes at once.
void StoppedWhileItWaits(const std::function<std::string(const std::wstring&, const std::stop_token&)>& fetch) {
  SilentServer server;
  std::stop_source stop;
  auto error = std::async(std::launch::async, [&] { return fetch(server.Url(), stop.get_token()); });
  CHECK(server.Called(10s));
  CHECK(error.wait_for(300ms) == std::future_status::timeout);  // it does wait

  const auto told = std::chrono::steady_clock::now();
  stop.request_stop();
  const std::string said = error.get();
  const auto took = std::chrono::steady_clock::now() - told;
  std::cout << "stopped in " << std::chrono::duration_cast<std::chrono::milliseconds>(took).count() << " ms: " << said << "\n";
  CHECK(took < 2s);
  CHECK(said.contains(kCancelled));
  CHECK(server.HungUp(2s));       // nothing of it is left on the line
  CHECK(!server.Called(200ms));  // nor does it come again
}

void TestStoppedAtOnce() {
  StoppedWhileItWaits([](const std::wstring& url, const std::stop_token& stop) {
    return sovereign::tray::Download(url, L"test", 1024, {}, stop).error_or("");
  });
  StoppedWhileItWaits([](const std::wstring& url, const std::stop_token& stop) {
    const auto got = sovereign::tray::FetchSubscription(url, L"test", {}, {}, stop);
    return got ? std::string() : got.error();
  });
  StoppedWhileItWaits([](const std::wstring& url, const std::stop_token& stop) {
    const auto got = sovereign::tray::HttpsSend(url, L"test", L"POST", "a body", L"X-Test: 1", 1024, stop);
    return got ? std::string() : got.error();
  });
}

void TestStoppedBeforeItBegan() {
  SilentServer server;
  std::stop_source stop;
  stop.request_stop();
  const auto got = sovereign::tray::Download(server.Url(), L"test", 1024, {}, stop.get_token());
  CHECK(!got && got.error().contains(kCancelled));
  CHECK(!server.Called(300ms));  // not even a connection
}

// The host that isn't let through hears nothing, not even a connection.
void TestNothingGoesPastTheGate() {
  SilentServer server;
  std::string asked;
  const auto got = sovereign::tray::FetchSubscription(server.Url(), L"test", {}, [&asked](const std::string& host) {
    asked = host;
    return false;
  });
  CHECK(!got && got.error().contains("не удаётся направить через VPN"));
  CHECK(asked == "127.0.0.1");
  CHECK(!server.Called(300ms));
}

void TestAFailureSaysWhy() {
  SilentServer server;
  auto error = std::async(std::launch::async, [&] {
    const auto got = sovereign::tray::Download(server.Url(), L"test", 1024);
    return got ? std::string() : got.error();
  });
  // Hung up on, as often as it calls: an error of its own, long before any
  // timeout.
  const auto from = std::chrono::steady_clock::now();
  while (error.wait_for(0ms) != std::future_status::ready && std::chrono::steady_clock::now() - from < 25s) {
    if (server.Called(50ms)) {
      server.CloseCaller();
    }
  }
  const std::string said = error.get();
  std::cout << "hung up on: " << said << "\n";
  CHECK(said.starts_with("сервер не ответил (код 12"));
  CHECK(!said.contains(kCancelled));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
      std::cerr << "no winsock\n";
      return 2;
    }
    TestStoppedAtOnce();
    TestStoppedBeforeItBegan();
    TestNothingGoesPastTheGate();
    TestAFailureSaysWhy();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
