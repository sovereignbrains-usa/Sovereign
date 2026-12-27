#pragma once

#include <windows.h>

#include <wil/resource.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>

#include "core.h"

namespace sovereign::service {

// How long the DLL's box_start and box_stop may take before the core is taken
// for hung. With the TUN a good pair of them is 25-30 s together.
struct HangLimits {
  std::chrono::milliseconds start{std::chrono::seconds(120)};
  std::chrono::milliseconds stop{std::chrono::seconds(60)};
};

// Told what hung: "box_start_hung" or "box_stop_hung". Runs on a thread of its
// own while the call is still in the DLL, which can't be made to return.
using HangHandler = std::function<void(const char* what)>;

// ICore backed by sovereign-gocore.dll: sing-box hosted as a c-shared Go DLL
// (see gocore/). Talks to it only through its C exports.
class GoCore final : public ICore {
 public:
  // Loads the DLL from `dllPath` (an absolute path — see the comment on
  // ResolveGoCoreDllPath in go_core.cpp for why we don't rely on implicit
  // DLL search order). Throws wil::ResultException on failure. Without
  // `onHang` a start or a stop that never returns is waited for forever.
  explicit GoCore(const std::wstring& dllPath, HangHandler onHang = {}, HangLimits limits = {});

  // Unregisters the log callback before the object goes away; the DLL
  // guarantees no callback into `this` is running or can start afterward.
  ~GoCore() override;

  GoCore(const GoCore&) = delete;
  GoCore& operator=(const GoCore&) = delete;
  GoCore(GoCore&&) = delete;
  GoCore& operator=(GoCore&&) = delete;

  // Strings returned by the DLL are allocated with its own (MinGW/UCRT)
  // allocator; each is copied into a std::string and freed via the DLL's own
  // box_free — never via the host's CRT free(), which would be undefined
  // behavior across the CRT boundary.
  [[nodiscard]] std::string Ping() override;
  [[nodiscard]] std::string Start(const std::string& configJson) override;
  [[nodiscard]] std::string Stop() override;
  CoreStats Stats() override;
  FlowReport Flows() override;
  std::optional<RouteSeen> RouteOf(const std::vector<std::string>& targets) override;
  std::vector<SmartVerdict> SmartLearned() override;
  std::map<std::string, std::uint64_t> BlockedCounts() override;
  BlockedWho BlockedByWho() override;
  [[nodiscard]] std::string StartUrlTest(const UrlTestRequest& request) override;
  std::vector<DelayResult> Delays() override;
  ExitIp LookupExitIp(const std::string& tag, bool refresh) override;
  SiteResults LookupSites(const std::string& tag, bool refresh) override;
  SpeedResult LookupSpeed(const std::string& tag, bool start) override;
  TraceResult LookupTrace(const std::string& tag, const std::string& via, bool start) override;
  DnsTimes LookupDns(const std::string& servers, bool start) override;
  [[nodiscard]] std::string Select(const std::string& selector, const std::string& outbound) override;
  void SetLogSink(LogSink sink) override;

 private:
  using BoxPingFn = char*(__cdecl*)();
  using BoxStartFn = char*(__cdecl*)(const char*);
  using BoxStopFn = char*(__cdecl*)();
  using BoxStatsFn = int(__cdecl*)(std::int64_t*, std::int64_t*, std::int64_t*, std::int64_t*);
  using BoxFlowsFn = char*(__cdecl*)();
  using BoxRouteFn = char*(__cdecl*)(const char*);
  using BoxSmartFn = char*(__cdecl*)();
  using BoxBlockedFn = char*(__cdecl*)();
  using BoxUrlTestFn = char*(__cdecl*)(const char*);
  using BoxDelaysFn = char*(__cdecl*)();
  using BoxExitIpFn = char*(__cdecl*)(const char*);
  using BoxSitesFn = char*(__cdecl*)(const char*);
  using BoxSpeedFn = char*(__cdecl*)(const char*);
  using BoxTraceFn = char*(__cdecl*)(const char*);
  using BoxDnsFn = char*(__cdecl*)(const char*);
  using BoxSelectFn = char*(__cdecl*)(const char*, const char*);
  using LogCallbackFn = void(__cdecl*)(void*, int, const char*);
  using BoxSetLogCallbackFn = void(__cdecl*)(LogCallbackFn, void*);
  using BoxFreeFn = void(__cdecl*)(char*);

  // Entry point handed to box_set_log_callback; `context` is `this`. Runs on
  // sing-box's goroutines, so it must not throw across the C boundary.
  static void __cdecl OnLog(void* context, int level, const char* message) noexcept;

  // Copies a DLL-allocated string into a std::string and releases the
  // original via boxFree_ — the single chokepoint every string-returning
  // export routes through, so the cross-CRT-free rule can't be forgotten on
  // a new method.
  std::string TakeOwnedString(char* dllString);

  HangHandler onHang_;
  HangLimits limits_;
  wil::unique_hmodule module_;
  BoxPingFn boxPing_ = nullptr;
  BoxStartFn boxStart_ = nullptr;
  BoxStopFn boxStop_ = nullptr;
  BoxStatsFn boxStats_ = nullptr;
  BoxFlowsFn boxFlows_ = nullptr;
  BoxRouteFn boxRoute_ = nullptr;
  BoxBlockedFn boxBlocked_ = nullptr;  // optional, like box_smart
  BoxSmartFn boxSmart_ = nullptr;  // optional: a DLL without box_smart (older) leaves it empty
  BoxUrlTestFn boxUrlTest_ = nullptr;
  BoxDelaysFn boxDelays_ = nullptr;
  BoxExitIpFn boxExitIp_ = nullptr;
  BoxSpeedFn boxSpeed_ = nullptr;  // optional, like box_sites
  BoxTraceFn boxTrace_ = nullptr;  // optional, like box_sites
  BoxDnsFn boxDns_ = nullptr;      // optional, like box_sites
  BoxSitesFn boxSites_ = nullptr;  // optional: a DLL without box_sites (older) leaves it empty
  BoxSelectFn boxSelect_ = nullptr;
  BoxSetLogCallbackFn boxSetLogCallback_ = nullptr;
  BoxFreeFn boxFree_ = nullptr;

  // Held while the sink runs and while it is swapped: once SetLogSink
  // returns, the previous sink is not running anywhere.
  std::mutex sinkMutex_;
  LogSink sink_;
};

// Computes the absolute path to sovereign-gocore.dll next to the running
// executable.
std::wstring ResolveGoCoreDllPath();

}  // namespace sovereign::service
