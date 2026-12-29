// diagnose-probe: the checks (src/tray/diagnose.h) from a console, on this
// machine as it is - for trying them out by hand, not a ctest (they go to
// the internet). `diagnose-probe [all|route <address>] [--selective] [--vpn <ip> [country]]`.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <array>
#include <cstdio>
#include <exception>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include "diagnose.h"

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  using sovereign::tray::CheckId;
  SetConsoleOutputCP(CP_UTF8);
  try {
    const std::string_view what = argc > 1 ? argv[1] : "all";
    std::vector<CheckId> which = {CheckId::OwnAddress, CheckId::Exit, CheckId::DnsLeak,
                                  CheckId::WebRtc,     CheckId::Ipv6, CheckId::Exposure};
    sovereign::tray::DiagnoseInput input;
    input.userAgent = L"Sovereign diagnose-probe";
    if (what == "route" && argc > 2) {
      which = {CheckId::Route};
      input.host = sovereign::tray::HostIn(argv[2]);
    }
    // As the tray says it: --selective (only chosen things through the VPN),
    // --vpn <ip> [country] (the core's exit, box_exitip).
    for (int i = 2; i < argc; ++i) {
      const std::string_view arg = argv[i];
      if (arg == "--selective") {
        input.selective = true;
        input.routing.finalDirect = true;
        input.routing.russia.reset();
      } else if (arg == "--vpn" && i + 1 < argc) {
        input.vpnIp = argv[++i];
        if (i + 1 < argc && std::string_view(argv[i + 1]).size() == 2) {
          input.vpnCountry = argv[++i];
        }
      }
    }
    static constexpr std::array<const char*, sovereign::tray::kCheckCount> kNames = {
        "own address", "exit", "dns leak", "webrtc", "ipv6", "route", "exposure"};
    const std::stop_source stop;
    sovereign::tray::RunChecks(stop.get_token(), which, input,
                               [](CheckId id, const sovereign::tray::CheckResult& r) {
                                 if (r.status == sovereign::tray::CheckResult::Status::Running) {
                                   return;
                                 }
                                 static constexpr std::array<const char*, 5> kStatus = {"-", "...", "OK  ", "WARN", "FAIL"};
                                 std::printf("%s %-12s %s\n     %s\n", kStatus.at(static_cast<std::size_t>(r.status)),
                                             kNames.at(static_cast<std::size_t>(id)), r.summary.c_str(), r.detail.c_str());
                               });
  } catch (const std::exception& e) {
    std::fprintf(stderr, "diagnose-probe: %s\n", e.what());
    return 1;
  }
  return 0;
}
