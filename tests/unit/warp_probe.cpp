// A WARP device registered with Cloudflare by the tray's own code
// (src/tray/warp_register.h) and deleted right after: by hand, not a ctest.
//
//   warp-probe
//
// We register as an Android client of a certain version (kWarpClientVersion);
// the day Cloudflare stops taking it, this says so before the users do - run
// it ahead of a release. Prints what came back, never the key or the token.
// Asked about before and after: what Cloudflare says of a device it no longer
// has is what the client gets another one by (WarpDeviceGone).
// 0: registered, read and deleted, and known to be gone.

// windows.h's min/max macros break std::min/max.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <exception>
#include <format>
#include <iostream>

#include "warp.h"
#include "warp_register.h"

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  SetConsoleOutputCP(CP_UTF8);
  try {
    std::cout << std::format("registering as {} at {}\n", sovereign::tray::kWarpClientVersion,
                             sovereign::tray::kWarpRegisterUrl);
    const auto account = sovereign::tray::RegisterWarpDevice();
    if (!account) {
      const int status = account.error();
      std::cout << std::format("FAIL: status {} - the client would say: {}\n", status,
                               sovereign::tray::WarpRefusal(status));
      if (status >= 200 && status <= 299) {
        std::cout << "The answer isn't one the client can read; a device it made is deleted, if the answer has its id "
                     "and token.\n";
      }
      return 1;
    }
    std::cout << std::format("OK: a device, peer {}:{}, reserved {:02x}{:02x}{:02x}, IPv4 {}, IPv6 {}\n", account->host,
                             account->port, account->reserved[0], account->reserved[1], account->reserved[2],
                             account->address4.empty() ? "no" : "yes", account->address6.empty() ? "no" : "yes");
    const int there = sovereign::tray::AskWarpDevice(*account);
    const int deleted = sovereign::tray::DeleteWarpDevice(*account);  // whatever that was
    if (deleted < 200 || deleted > 299) {
      std::cout << std::format("FAIL: the device wasn't deleted: status {}\n", deleted);
      return 1;
    }
    std::cout << std::format("OK: deleted, status {}\n", deleted);
    const int gone = sovereign::tray::AskWarpDevice(*account);
    const bool told = there == 200 && sovereign::tray::WarpDeviceGone(gone);
    std::cout << std::format("{}: asked about it, status {} before and {} after\n", told ? "OK" : "FAIL", there, gone);
    return told ? 0 : 1;
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 1;
  }
}
