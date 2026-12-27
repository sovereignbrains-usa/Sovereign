#include "go_core.h"

#include <wil/result.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <system_error>
#include <thread>
#include <utility>

namespace sovereign::service {

namespace {

// GetProcAddress always returns FARPROC; casting it to the export's real
// signature is the only way to call it and is inherent to the Win32 API
// shape. The intermediate uintptr_t cast (rather than a direct
// FARPROC->target reinterpret_cast) is deliberate: clang's
// cast-function-type-mismatch diagnostic is a hard error here (not a
// suppressible lint), and going through an integer breaks the pattern it
// matches on.
template <typename Fn>
Fn ResolveExport(HMODULE module, const char* name) {
  const FARPROC proc = GetProcAddress(module, name);
  THROW_LAST_ERROR_IF(!proc);
  return reinterpret_cast<Fn>(  // NOLINT(performance-no-int-to-ptr)
      reinterpret_cast<std::uintptr_t>(proc));
}

// Windows keeps what it resolved - an address from before the rules changed,
// a fake one the stopped box handed out, a failure from while it was down - and
// the site stays shut until that answer expires (what `ipconfig /flushdns`
// cures). Called after every start and stop of the box, so a new rule or a
// new way takes hold at once. Best effort: dnsapi's export isn't documented,
// and a missing one or a stopped DNS client service leaves things as they
// were - the answers just expire on their own.
void FlushSystemDnsCache() noexcept {
  using FlushFn = BOOL(WINAPI*)();
  const HMODULE dnsapi = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (dnsapi == nullptr) {
    return;
  }
  if (const FARPROC proc = GetProcAddress(dnsapi, "DnsFlushResolverCache")) {
    reinterpret_cast<FlushFn>(  // NOLINT(performance-no-int-to-ptr)
      reinterpret_cast<std::uintptr_t>(proc))();
  }
  FreeLibrary(dnsapi);
}

// Around a call into the DLL that may never return: sing-box waits for its
// parts to close, and one that doesn't keeps the caller - with the control
// protocol's lock - for good. The wait is Windows' own, which doesn't count
// the time the machine slept: a laptop closed during a start isn't a hang.
class HangGuard {
 public:
  HangGuard(const HangHandler& onHang, const char* what, std::chrono::milliseconds limit) {
    if (!onHang || !done_.try_create(wil::EventOptions::ManualReset, nullptr)) {
      return;
    }
    try {
      thread_ = std::thread([&onHang, what, limit, done = done_.get()] {
        if (WaitForSingleObject(done, static_cast<DWORD>(limit.count())) == WAIT_TIMEOUT) {
          onHang(what);
        }
      });
    } catch (const std::system_error&) {
      // No thread to be had: the call goes unguarded, as it's needed more.
      LOG_CAUGHT_EXCEPTION_MSG("no thread to watch the core's call");
    }
  }
  ~HangGuard() {
    if (thread_.joinable()) {
      done_.SetEvent();
      thread_.join();
    }
  }
  HangGuard(const HangGuard&) = delete;
  HangGuard& operator=(const HangGuard&) = delete;
  HangGuard(HangGuard&&) = delete;
  HangGuard& operator=(HangGuard&&) = delete;

 private:
  wil::unique_event_nothrow done_;
  std::thread thread_;
};

}  // namespace

std::wstring ResolveGoCoreDllPath() {
  wchar_t path[MAX_PATH]{};
  THROW_LAST_ERROR_IF(GetModuleFileNameW(nullptr, path, MAX_PATH) == 0);

  std::wstring exePath(path);
  const size_t lastSlash = exePath.find_last_of(L'\\');
  const std::wstring dir = (lastSlash == std::wstring::npos) ? L"." : exePath.substr(0, lastSlash);
  return dir + L"\\sovereign-gocore.dll";
}

GoCore::GoCore(const std::wstring& dllPath, HangHandler onHang, HangLimits limits)
    : onHang_(std::move(onHang)), limits_(limits) {
  // LoadLibraryW with an absolute path we computed ourselves (never a
  // bare filename) — deliberately sidesteps Windows' default DLL search
  // order, which would otherwise probe the current working directory and
  // other locations an attacker could plant a DLL in.
  module_.reset(LoadLibraryW(dllPath.c_str()));
  THROW_LAST_ERROR_IF(!module_);
  // Pinned: a Go c-shared DLL can't be unloaded - its runtime's threads keep
  // running code inside it after any call returns (golang/go#11100), so the
  // FreeLibrary module_'s destructor would do unmaps code under them and the
  // process dies at some random moment later (0xC0000005; seen as a flaky
  // SegFault of the conformance harness in CI, db5401c, and 1 in 60 runs
  // locally). A pinned module stays until the process ends, whatever
  // FreeLibrary says.
  HMODULE pinned = nullptr;
  THROW_IF_WIN32_BOOL_FALSE(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, dllPath.c_str(), &pinned));

  boxPing_ = ResolveExport<BoxPingFn>(module_.get(), "box_ping");
  boxStart_ = ResolveExport<BoxStartFn>(module_.get(), "box_start");
  boxStop_ = ResolveExport<BoxStopFn>(module_.get(), "box_stop");
  boxStats_ = ResolveExport<BoxStatsFn>(module_.get(), "box_stats");
  boxFlows_ = ResolveExport<BoxFlowsFn>(module_.get(), "box_flows");
  boxRoute_ = ResolveExport<BoxRouteFn>(module_.get(), "box_route");
  boxUrlTest_ = ResolveExport<BoxUrlTestFn>(module_.get(), "box_urltest");
  boxDelays_ = ResolveExport<BoxDelaysFn>(module_.get(), "box_delays");
  boxExitIp_ = ResolveExport<BoxExitIpFn>(module_.get(), "box_exitip");
  if (const FARPROC smart = GetProcAddress(module_.get(), "box_smart")) {
    boxSmart_ = reinterpret_cast<BoxSmartFn>(  // NOLINT(performance-no-int-to-ptr)
        reinterpret_cast<std::uintptr_t>(smart));
  }
  if (const FARPROC blocked = GetProcAddress(module_.get(), "box_blocked")) {
    boxBlocked_ = reinterpret_cast<BoxBlockedFn>(  // NOLINT(performance-no-int-to-ptr)
        reinterpret_cast<std::uintptr_t>(blocked));
  }
  if (const FARPROC sites = GetProcAddress(module_.get(), "box_sites")) {
    boxSites_ = reinterpret_cast<BoxSitesFn>(  // NOLINT(performance-no-int-to-ptr)
        reinterpret_cast<std::uintptr_t>(sites));
  }
  if (const FARPROC speed = GetProcAddress(module_.get(), "box_speed")) {
    boxSpeed_ = reinterpret_cast<BoxSpeedFn>(  // NOLINT(performance-no-int-to-ptr)
        reinterpret_cast<std::uintptr_t>(speed));
  }
  if (const FARPROC trace = GetProcAddress(module_.get(), "box_trace")) {
    boxTrace_ = reinterpret_cast<BoxTraceFn>(  // NOLINT(performance-no-int-to-ptr)
        reinterpret_cast<std::uintptr_t>(trace));
  }
  if (const FARPROC dns = GetProcAddress(module_.get(), "box_dns")) {
    boxDns_ = reinterpret_cast<BoxDnsFn>(  // NOLINT(performance-no-int-to-ptr)
        reinterpret_cast<std::uintptr_t>(dns));
  }
  boxSelect_ = ResolveExport<BoxSelectFn>(module_.get(), "box_select");
  boxSetLogCallback_ = ResolveExport<BoxSetLogCallbackFn>(module_.get(), "box_set_log_callback");
  boxFree_ = ResolveExport<BoxFreeFn>(module_.get(), "box_free");

  // Registered once for the object's lifetime; SetLogSink only swaps what
  // OnLog forwards to, so installing a sink never has to cross into Go.
  boxSetLogCallback_(&GoCore::OnLog, this);
}

GoCore::~GoCore() { boxSetLogCallback_(nullptr, nullptr); }

void __cdecl GoCore::OnLog(void* context, int level, const char* message) noexcept {
  auto* self = static_cast<GoCore*>(context);
  try {
    const std::scoped_lock lock(self->sinkMutex_);
    if (self->sink_) {
      self->sink_(static_cast<LogLevel>(level), message);
    }
  } catch (...) {
    // A sink failure must not unwind into Go's stack (undefined behavior
    // across the cgo boundary); a lost log line is the lesser evil. WIL
    // reports it (to ETW in the service, see trace.h).
    LOG_CAUGHT_EXCEPTION_MSG("log sink threw, line dropped");
  }
}

void GoCore::SetLogSink(LogSink sink) {
  const std::scoped_lock lock(sinkMutex_);
  sink_ = std::move(sink);
}

std::string GoCore::TakeOwnedString(char* dllString) {
  if (!dllString) {
    return {};
  }
  std::string result(dllString);
  boxFree_(dllString);
  return result;
}

std::string GoCore::Ping() { return TakeOwnedString(boxPing_()); }

std::string GoCore::Start(const std::string& configJson) {
  const HangGuard guard(onHang_, "box_start_hung", limits_.start);
  std::string error = TakeOwnedString(boxStart_(configJson.c_str()));
  if (error.empty()) {
    FlushSystemDnsCache();  // after: the apps ask again of the box that runs now
  }
  return error;
}

std::string GoCore::Stop() {
  const HangGuard guard(onHang_, "box_stop_hung", limits_.stop);
  std::string error = TakeOwnedString(boxStop_());
  // What the box answered while it ran isn't true without it - after a stop
  // that ended with an error too: the box is gone all the same.
  FlushSystemDnsCache();
  return error;
}

CoreStats GoCore::Stats() {
  CoreStats stats;
  stats.running = boxStats_(&stats.uplinkBytes, &stats.downlinkBytes, &stats.activeConnections,
                            &stats.generation) != 0;
  return stats;
}

std::string GoCore::StartUrlTest(const UrlTestRequest& request) {
  nlohmann::json json;
  json["tags"] = request.tags;
  json["url"] = request.url;
  json["timeout_ms"] = request.timeout.count();
  return TakeOwnedString(boxUrlTest_(json.dump().c_str()));
}

FlowReport GoCore::Flows() {
  // gocore/flows.go writes it: {"flows":{"<tag>":[up,down],...},
  // "recent":[["<host>","<tag>","<program>"],...],"net":"<key>"}; anything
  // else in it is skipped, never thrown.
  const auto json = nlohmann::json::parse(TakeOwnedString(boxFlows_()), nullptr, /*allow_exceptions=*/false);
  FlowReport report;
  if (!json.is_object()) {
    return report;
  }
  if (const auto flows = json.find("flows"); flows != json.end() && flows->is_object()) {
    for (const auto& [tag, pair] : flows->items()) {
      if (pair.is_array() && pair.size() == 2 && pair[0].is_number_integer() && pair[1].is_number_integer()) {
        report.totals.push_back(
            {.tag = tag, .upBytes = pair[0].get<std::int64_t>(), .downBytes = pair[1].get<std::int64_t>()});
      }
    }
  }
  if (const auto recent = json.find("recent"); recent != json.end() && recent->is_array()) {
    for (const auto& site : *recent) {
      if (site.is_array() && site.size() >= 2 && site[0].is_string() && site[1].is_string()) {
        report.recent.push_back({.host = site[0].get<std::string>(),
                                 .tag = site[1].get<std::string>(),
                                 .program = site.size() > 2 && site[2].is_string() ? site[2].get<std::string>() : std::string()});
      }
    }
  }
  if (const auto network = json.find("net"); network != json.end() && network->is_string()) {
    report.network = network->get<std::string>();
  }
  return report;
}

std::vector<SmartVerdict> GoCore::SmartLearned() {
  // gocore/smart.go writes it: {"learned":[{"name","way","why","at"}]};
  // an entry of the wrong shape is skipped, never thrown.
  std::vector<SmartVerdict> out;
  if (boxSmart_ == nullptr) {
    return out;
  }
  const auto json = nlohmann::json::parse(TakeOwnedString(boxSmart_()), nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("learned") || !json["learned"].is_array()) {
    return out;
  }
  for (const auto& line : json["learned"]) {
    if (!line.is_object()) {
      continue;
    }
    const auto text = [&](const char* key) {
      const auto it = line.find(key);
      return it != line.end() && it->is_string() ? it->get<std::string>() : std::string();
    };
    SmartVerdict verdict{.name = text("name"), .way = text("way"), .why = text("why")};
    if (const auto at = line.find("at"); at != line.end() && at->is_number_integer()) {
      verdict.at = at->get<std::int64_t>();
    }
    if (!verdict.name.empty() && !verdict.way.empty()) {
      out.push_back(std::move(verdict));
    }
  }
  return out;
}

std::map<std::string, std::uint64_t> GoCore::BlockedCounts() {
  // gocore/blocked_export.go writes it: {"counts":{"ads":n,...}}; a wrong shape is skipped.
  std::map<std::string, std::uint64_t> out;
  if (boxBlocked_ == nullptr) {
    return out;
  }
  const auto json = nlohmann::json::parse(TakeOwnedString(boxBlocked_()), nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("counts") || !json["counts"].is_object()) {
    return out;
  }
  for (const auto& [category, count] : json["counts"].items()) {
    if (count.is_number_unsigned()) {
      out[category] = count.get<std::uint64_t>();
    }
  }
  return out;
}

BlockedWho GoCore::BlockedByWho() {
  // The same answer: "cloaked":n and "apps":[{"app","path","count","names"}]; an entry of the wrong shape is skipped.
  BlockedWho out;
  if (boxBlocked_ == nullptr) {
    return out;
  }
  const auto json = nlohmann::json::parse(TakeOwnedString(boxBlocked_()), nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    return out;
  }
  if (const auto it = json.find("cloaked"); it != json.end() && it->is_number_unsigned()) {
    out.cloaked = it->get<std::uint64_t>();
  }
  if (const auto it = json.find("apps"); it != json.end() && it->is_array()) {
    for (const auto& entry : *it) {
      if (!entry.is_object() || !entry.value("app", nlohmann::json()).is_string() ||
          !entry.value("count", nlohmann::json()).is_number_unsigned()) {
        continue;
      }
      BlockedApp& app = out.apps.emplace_back(BlockedApp{.app = entry["app"].get<std::string>(),
                                                         .path = entry.value("path", std::string()),
                                                         .count = entry["count"].get<std::uint64_t>()});
      // What it asked: the tray's "Кто обращается" lists it under the program (lost here till 0.6.36).
      if (const auto asked = entry.find("names"); asked != entry.end() && asked->is_array()) {
        for (const auto& name : *asked) {
          if (name.is_string() && !name.get_ref<const std::string&>().empty()) {
            app.names.push_back(name.get<std::string>());
          }
        }
      }
    }
  }
  const auto names = [&json](const char* key, std::vector<std::string>& list) {
    if (const auto it = json.find(key); it != json.end() && it->is_array()) {
      for (const auto& name : *it) {
        if (name.is_string()) {
          list.push_back(name.get<std::string>());
        }
      }
    }
  };
  names("recent", out.recent);
  names("recent_ru", out.recentRussia);
  return out;
}

std::optional<RouteSeen> GoCore::RouteOf(const std::vector<std::string>& targets) {
  // gocore/route.go writes it: {"route":{"outbound","type","chain","rule"}},
  // {"blocked":"ads"} - a block list refused the name - {"program":{"direct":2}}
  // - a program's open connections - or {} - none kept; a field of the wrong
  // type is left empty.
  const auto json =
      nlohmann::json::parse(TakeOwnedString(boxRoute_(nlohmann::json(targets).dump().c_str())), nullptr,
                            /*allow_exceptions=*/false);
  if (json.is_object() && json.contains("blocked") && json["blocked"].is_string()) {
    RouteSeen refused;
    refused.blocked = json["blocked"].get<std::string>();
    return refused;
  }
  if (json.is_object() && json.contains("program") && json["program"].is_object()) {
    RouteSeen seen;
    for (const auto& [tag, count] : json["program"].items()) {
      if (count.is_number_unsigned() && count.get<std::uint64_t>() > 0) {
        seen.program.emplace_back(tag, static_cast<int>(std::min<std::uint64_t>(count.get<std::uint64_t>(), 1'000'000)));
      }
    }
    return seen;
  }
  if (!json.is_object() || !json.contains("route") || !json["route"].is_object()) {
    return std::nullopt;
  }
  const auto& route = json["route"];
  const auto text = [&](const char* key) {
    const auto it = route.find(key);
    return it != route.end() && it->is_string() ? it->get<std::string>() : std::string();
  };
  RouteSeen seen{
      .outbound = text("outbound"), .type = text("type"), .chain = {}, .rule = text("rule"), .blocked = {}};
  if (seen.outbound.empty()) {
    return std::nullopt;
  }
  if (const auto chain = route.find("chain"); chain != route.end() && chain->is_array()) {
    for (const auto& tag : *chain) {
      if (tag.is_string()) {
        seen.chain.push_back(tag.get<std::string>());
      }
    }
  }
  return seen;
}

std::vector<DelayResult> GoCore::Delays() {
  // gocore/urltest.go writes it; anything unexpected in it is skipped rather
  // than thrown - a broken answer must not take the control pipe down.
  const auto json = nlohmann::json::parse(TakeOwnedString(boxDelays_()), nullptr, /*allow_exceptions=*/false);
  std::vector<DelayResult> results;
  if (!json.is_object() || !json.contains("results") || !json["results"].is_array()) {
    return results;
  }
  for (const auto& item : json["results"]) {
    if (!item.is_object() || !item.contains("tag") || !item["tag"].is_string()) {
      continue;
    }
    // An optional count, clamped to what the Go side can send.
    const auto number = [&](const char* key, std::uint64_t most) {
      const auto it = item.find(key);
      return it != item.end() && it->is_number_unsigned()
                 ? static_cast<int>(std::min<std::uint64_t>(it->get<std::uint64_t>(), most))
                 : 0;
    };
    DelayResult result;
    result.tag = item["tag"].get<std::string>();
    result.connectMs = number("connect", 65535);
    if (item.contains("delay") && item["delay"].is_number_unsigned()) {
      result.state = DelayResult::State::Ok;
      result.delayMs = static_cast<int>(std::min<std::uint64_t>(item["delay"].get<std::uint64_t>(), 65535));
      result.jitterMs = number("jitter", 65535);
      result.lossPercent = number("loss", 100);
      result.samples = number("samples", 255);
      result.udpMs = number("udp_delay", 65535);
      result.udpJitterMs = number("udp_jitter", 65535);
      result.udpLossPercent = number("udp_loss", 100);
      if (item.contains("udp_error") && item["udp_error"].is_string()) {
        result.udpError = item["udp_error"].get<std::string>();
      }
    } else if (item.contains("error") && item["error"].is_string()) {
      result.state = DelayResult::State::Failed;
      result.error = item["error"].get<std::string>();
    }
    result.seenDownKbps = number("seen_down", 100'000'000);
    result.seenUpKbps = number("seen_up", 100'000'000);
    if (item.contains("failed_at") && item["failed_at"].is_number_unsigned()) {
      result.failedAt = item["failed_at"].get<std::int64_t>();
      if (item.contains("failed_why") && item["failed_why"].is_string()) {
        result.failedWhy = item["failed_why"].get<std::string>().substr(0, 200);
      }
    }
    if (item.contains("udp_autos") && item["udp_autos"].is_array()) {
      for (const auto& tag : item["udp_autos"]) {
        if (tag.is_string()) {
          result.udpAutos.push_back(tag.get<std::string>());
        }
      }
    }
    result.udpInTcp = item.contains("udp_in_tcp") && item["udp_in_tcp"].is_boolean() && item["udp_in_tcp"].get<bool>();
    results.push_back(std::move(result));
  }
  return results;
}

std::string GoCore::Select(const std::string& selector, const std::string& outbound) {
  return TakeOwnedString(boxSelect_(selector.c_str(), outbound.c_str()));
}

ExitIp GoCore::LookupExitIp(const std::string& tag, bool refresh) {
  nlohmann::json request;
  request["tag"] = tag;
  request["refresh"] = refresh;
  // gocore/exitip.go writes it; a field of the wrong type is left empty.
  const auto json =
      nlohmann::json::parse(TakeOwnedString(boxExitIp_(request.dump().c_str())), nullptr, /*allow_exceptions=*/false);
  ExitIp result;
  result.tag = tag;
  if (!json.is_object()) {
    result.error = "unexpected answer from the core";
    return result;
  }
  const auto text = [&](const char* key) {
    const auto it = json.find(key);
    return it != json.end() && it->is_string() ? it->get<std::string>() : std::string();
  };
  result.ip = text("ip");
  result.country = text("country");
  result.isp = text("isp");
  result.city = text("city");
  result.host = text("host");
  result.error = text("error");
  const auto pending = json.find("pending");
  result.pending = pending != json.end() && pending->is_boolean() && pending->get<bool>();
  return result;
}

SiteResults GoCore::LookupSites(const std::string& tag, bool refresh) {
  SiteResults result;
  result.tag = tag;
  if (boxSites_ == nullptr) {
    result.error = "not supported by this core";
    return result;
  }
  nlohmann::json request;
  request["tag"] = tag;
  request["refresh"] = refresh;
  // gocore/sites.go writes it; whatever is of the wrong shape or type is left out.
  const auto json =
      nlohmann::json::parse(TakeOwnedString(boxSites_(request.dump().c_str())), nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    result.error = "unexpected answer from the core";
    return result;
  }
  const auto text = [](const nlohmann::json& object, const char* key) {
    const auto it = object.find(key);
    return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
  };
  result.error = text(json, "error");
  const auto pending = json.find("pending");
  result.pending = pending != json.end() && pending->is_boolean() && pending->get<bool>();
  const auto list = json.find("results");
  if (list != json.end() && list->is_array()) {
    for (const auto& item : *list) {
      if (!item.is_object()) {
        continue;
      }
      SiteResult site{.site = text(item, "site"), .state = text(item, "state"), .error = text(item, "error")};
      if (!site.site.empty()) {
        result.results.push_back(std::move(site));
      }
    }
  }
  return result;
}

SpeedResult GoCore::LookupSpeed(const std::string& tag, bool start) {
  SpeedResult result;
  result.tag = tag;
  if (boxSpeed_ == nullptr) {
    result.error = "not supported by this core";
    return result;
  }
  nlohmann::json request;
  request["tag"] = tag;
  request["start"] = start;
  const auto json =
      nlohmann::json::parse(TakeOwnedString(boxSpeed_(request.dump().c_str())), nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    result.error = "unexpected answer from the core";
    return result;
  }
  const auto error = json.find("error");
  if (error != json.end() && error->is_string()) {
    result.error = error->get<std::string>().substr(0, 200);
  }
  const auto pending = json.find("pending");
  result.pending = pending != json.end() && pending->is_boolean() && pending->get<bool>();
  const auto kbps = json.find("kbps");
  if (kbps != json.end() && kbps->is_number_unsigned()) {
    result.kbps = static_cast<std::int64_t>(std::min<std::uint64_t>(kbps->get<std::uint64_t>(), 100'000'000));
  }
  return result;
}

TraceResult GoCore::LookupTrace(const std::string& tag, const std::string& via, bool start) {
  TraceResult result;
  result.tag = tag;
  if (boxTrace_ == nullptr) {
    result.error = "not supported by this core";
    return result;
  }
  nlohmann::json request;
  request["tag"] = tag;
  request["via"] = via;
  request["start"] = start;
  // gocore/trace.go writes it; whatever is of the wrong shape or type is left out.
  const auto json =
      nlohmann::json::parse(TakeOwnedString(boxTrace_(request.dump().c_str())), nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    result.error = "unexpected answer from the core";
    return result;
  }
  const auto text = [](const nlohmann::json& object, const char* key) {
    const auto it = object.find(key);
    return it != object.end() && it->is_string() ? it->get<std::string>().substr(0, 200) : std::string();
  };
  const auto flag = [](const nlohmann::json& object, const char* key) {
    const auto it = object.find(key);
    return it != object.end() && it->is_boolean() && it->get<bool>();
  };
  const auto number = [](const nlohmann::json& object, const char* key, std::uint64_t most) {
    const auto it = object.find(key);
    return it != object.end() && it->is_number_unsigned() ? std::min<std::uint64_t>(it->get<std::uint64_t>(), most) : std::uint64_t{0};
  };
  result.error = text(json, "error");
  result.pending = flag(json, "pending");
  result.network = text(json, "net");
  result.port = static_cast<int>(number(json, "port", 65535));
  result.tls = flag(json, "tls");
  result.hidden = flag(json, "hidden");
  const auto steps = json.find("steps");
  if (steps != json.end() && steps->is_array()) {
    for (const auto& item : *steps) {
      if (!item.is_object() || text(item, "id").empty()) {
        continue;
      }
      result.steps.push_back({.id = text(item, "id"),
                              .ok = flag(item, "ok"),
                              .kind = text(item, "kind"),
                              .ms = static_cast<std::int64_t>(number(item, "ms", 600'000)),
                              .port = static_cast<int>(number(item, "port", 65535)),
                              .bytes = static_cast<std::int64_t>(number(item, "bytes", 1'000'000'000)),
                              .tries = static_cast<int>(number(item, "tries", 100)),
                              .error = text(item, "error")});
    }
  }
  return result;
}

DnsTimes GoCore::LookupDns(const std::string& servers, bool start) {
  DnsTimes result;
  if (boxDns_ == nullptr) {
    result.error = "not supported by this core";
    return result;
  }
  nlohmann::json request;
  request["start"] = start;
  if (start) {
    request["servers"] = nlohmann::json::parse(servers, nullptr, /*allow_exceptions=*/false);
    if (!request["servers"].is_array()) {
      result.error = "servers must be a list";
      return result;
    }
  }
  // gocore/dnsping.go writes it; whatever is of the wrong shape or type is left out.
  const auto json =
      nlohmann::json::parse(TakeOwnedString(boxDns_(request.dump().c_str())), nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    result.error = "unexpected answer from the core";
    return result;
  }
  const auto text = [](const nlohmann::json& object, const char* key) {
    const auto it = object.find(key);
    return it != object.end() && it->is_string() ? it->get<std::string>().substr(0, 200) : std::string();
  };
  result.error = text(json, "error");
  const auto pending = json.find("pending");
  result.pending = pending != json.end() && pending->is_boolean() && pending->get<bool>();
  const auto list = json.find("results");
  if (list != json.end() && list->is_array()) {
    for (const auto& item : *list) {
      if (!item.is_object() || text(item, "id").empty()) {
        continue;
      }
      const auto ms = item.find("ms");
      const std::uint64_t took = ms != item.end() && ms->is_number_unsigned() ? ms->get<std::uint64_t>() : 0;
      result.results.push_back({.id = text(item, "id"),
                                .ms = static_cast<std::int64_t>(std::min<std::uint64_t>(took, 600'000)),
                                .error = text(item, "error")});
    }
  }
  return result;
}

}  // namespace sovereign::service
