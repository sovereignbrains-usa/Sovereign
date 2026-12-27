// GoCore's C++ side against gocore-stub.dll: loading by absolute path, export
// resolution, the TakeOwnedString/box_free chokepoint, stats marshalling and
// the log-callback lifetime. The real sovereign-gocore.dll can't be hosted in
// an ASan process (issue #9), and this is the part of the bridge ASan is for;
// the real DLL is exercised by the non-ASan smoke run (tests/smoke).

#include <windows.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "check.h"
#include "go_core.h"

namespace {

using sovereign::service::GoCore;
using sovereign::service::LogLevel;

std::wstring ExeDir() {
  wchar_t path[MAX_PATH]{};
  THROW_LAST_ERROR_IF(GetModuleFileNameW(nullptr, path, MAX_PATH) == 0);
  const std::wstring exe(path);
  return exe.substr(0, exe.find_last_of(L'\\'));
}

// Same integer round-trip as go_core.cpp's ResolveExport, for the same reason
// (clang's cast-function-type-mismatch is a hard error, not a lint).
template <typename Fn>
Fn StubExport(HMODULE module, const char* name) {
  const FARPROC proc = GetProcAddress(module, name);
  THROW_LAST_ERROR_IF(!proc);
  return reinterpret_cast<Fn>(  // NOLINT(performance-no-int-to-ptr)
      reinterpret_cast<std::uintptr_t>(proc));
}

template <typename F>
bool Throws(F&& f) {
  try {
    std::forward<F>(f)();
  } catch (const wil::ResultException&) {
    return true;
  }
  return false;
}

struct StubControls {
  int(__cdecl* outstanding)() = nullptr;
  int(__cdecl* hasLogCallback)() = nullptr;
  void(__cdecl* lastConfig)(char*, std::size_t) = nullptr;
  void(__cdecl* lastUrlTest)(char*, std::size_t) = nullptr;
  void(__cdecl* emitLog)(int, const char*) = nullptr;
  void(__cdecl* emitLogFromThread)(int, const char*) = nullptr;
  void(__cdecl* hangUntil)(HANDLE) = nullptr;
};

StubControls ResolveControls(HMODULE stub) {
  StubControls c;
  c.outstanding = StubExport<decltype(c.outstanding)>(stub, "stub_outstanding");
  c.hasLogCallback = StubExport<decltype(c.hasLogCallback)>(stub, "stub_has_log_callback");
  c.lastConfig = StubExport<decltype(c.lastConfig)>(stub, "stub_last_config");
  c.lastUrlTest = StubExport<decltype(c.lastUrlTest)>(stub, "stub_last_urltest");
  c.emitLog = StubExport<decltype(c.emitLog)>(stub, "stub_emit_log");
  c.emitLogFromThread = StubExport<decltype(c.emitLogFromThread)>(stub, "stub_emit_log_from_thread");
  c.hangUntil = StubExport<decltype(c.hangUntil)>(stub, "stub_hang_until");
  return c;
}

void TestLoadFailures() {
  // No such file, and a real DLL without the gocore exports: both must fail
  // loudly at construction rather than leave a half-resolved core behind.
  CHECK(Throws([] { GoCore core(ExeDir() + L"\\no-such-gocore.dll"); }));

  wchar_t system[MAX_PATH]{};
  THROW_LAST_ERROR_IF(GetSystemDirectoryW(system, MAX_PATH) == 0);
  CHECK(Throws([&] { GoCore core(std::wstring(system) + L"\\version.dll"); }));
}

void TestBridge(const std::wstring& stubPath) {
  // Our own reference keeps the stub loaded after GoCore releases its module,
  // so the controls stay callable for the after-destruction checks below.
  const wil::unique_hmodule keepLoaded(LoadLibraryW(stubPath.c_str()));
  THROW_LAST_ERROR_IF(!keepLoaded);
  const StubControls stub = ResolveControls(keepLoaded.get());

  std::mutex seenMutex;
  std::vector<std::pair<LogLevel, std::string>> seen;

  {
    auto core = std::make_unique<GoCore>(stubPath);
    CHECK(stub.hasLogCallback() == 1);  // registered once, in the constructor

    // Every string export goes back through box_free: nothing outstanding
    // after any call (a CRT free() instead would leave the count up - ASan
    // itself doesn't report it, see gocore_stub.cpp).
    CHECK(core->Ping() == "pong (stub)");
    CHECK(stub.outstanding() == 0);

    const std::string config = R"({"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}]})";
    CHECK(core->Start(config).empty());
    char passed[256]{};
    stub.lastConfig(passed, sizeof passed);
    CHECK(std::string(passed) == config);
    CHECK(core->Start(config) == "box already started; call box_stop first");
    CHECK(stub.outstanding() == 0);

    // The latency test: the request crosses as JSON, the results come back
    // parsed, and whatever of them isn't a result is skipped.
    sovereign::service::UrlTestRequest test;
    test.tags = {"nl", "fi"};
    test.url = "https://example.com/204";
    test.timeout = std::chrono::milliseconds(3000);
    CHECK(core->StartUrlTest(test).empty());
    char request[256]{};
    stub.lastUrlTest(request, sizeof request);
    const auto sent = nlohmann::json::parse(request);
    CHECK(sent["tags"] == nlohmann::json({"nl", "fi"}) && sent["url"] == "https://example.com/204" &&
          sent["timeout_ms"] == 3000);
    using State = sovereign::service::DelayResult::State;
    const auto delays = core->Delays();
    CHECK(delays.size() == 3);
    CHECK(delays.size() == 3 && delays[0].tag == "nl" && delays[0].state == State::Ok && delays[0].delayMs == 48);
    CHECK(delays.size() == 3 && delays[0].jitterMs == 3 && delays[0].lossPercent == 10 && delays[0].samples == 9 &&
          delays[0].connectMs == 412);
    CHECK(delays.size() == 3 && delays[1].state == State::Failed && delays[1].error == "i/o timeout" &&
          delays[1].connectMs == 0);  // negative: not a count, left out
    CHECK(delays.size() == 3 && delays[2].tag == "de" && delays[2].state == State::Pending);
    // Whose UDP goes by it, and that it goes inside a stream; of the wrong type - left out.
    CHECK(delays.size() == 3 && delays[0].udpAutos == std::vector<std::string>({"auto", "sov-host:x"}) &&
          delays[0].udpInTcp && delays[1].udpAutos.empty() && !delays[1].udpInTcp);
    CHECK(stub.outstanding() == 0);

    // The traffic by outbound: the good pairs kept, the rest skipped.
    const auto report = core->Flows();
    const auto& flows = report.totals;
    CHECK(flows.size() == 2);
    // The recent sites: the [name, way, program] kept, one with no program too, the rest skipped.
    CHECK(report.recent.size() == 2);
    CHECK(report.recent.size() == 2 && report.recent[0].host == "ya.ru" && report.recent[0].tag == "direct" &&
          report.recent[1].host == "github.com" && report.recent[1].tag == "proxy" &&
          report.recent[0].program == "Telegram.exe" && report.recent[1].program.empty());
    CHECK(report.network == "5f1c");
    // "up/down" of a tag, "" if it isn't there.
    const auto flow = [&](const char* tag) {
      for (const auto& f : flows) {
        if (f.tag == tag) {
          return std::to_string(f.upBytes) + "/" + std::to_string(f.downBytes);
        }
      }
      return std::string();
    };
    CHECK(flow("proxy") == "10/200");
    CHECK(flow("direct") == "1/5");
    CHECK(stub.outstanding() == 0);

    // Where an address went: the chain's strings kept, the rest skipped.
    const auto route = core->RouteOf({"ya.ru", "77.88.55.242"});
    CHECK(route && route->outbound == "direct" && route->type == "direct" &&
          route->rule == "rule_set=geosite-ru => route(direct)");
    CHECK(route && route->chain == std::vector<std::string>{"direct"});
    CHECK(!core->RouteOf({"example.com"}));
    // A program's: how many of its connections go each way, what isn't a number skipped.
    const auto program = core->RouteOf({"Telegram.exe"});
    const std::vector<std::pair<std::string, int>> open = {{"direct", 2}, {"proxy", 12}};
    CHECK(program && program->outbound.empty() && program->program == open);
    CHECK(stub.outstanding() == 0);

    CHECK(core->Select("proxy", "nl").empty());
    CHECK(core->Select("proxy", "xx") == "no such option in the selector");
    CHECK(core->Select("other", "nl") == "no such selector");
    CHECK(stub.outstanding() == 0);

    // The exit IP: the answer parsed, fields of the wrong type left empty.
    const auto exit = core->LookupExitIp("nl", false);
    CHECK(exit.tag == "nl" && exit.ip == "185.12.34.56" && exit.country == "NL" && exit.isp == "Hetzner Online GmbH" &&
          !exit.pending && exit.error.empty());
    CHECK(core->LookupExitIp("nl", true).pending);
    const auto junk = core->LookupExitIp("junk", false);
    CHECK(junk.ip.empty() && junk.isp.empty() && !junk.pending);
    CHECK(stub.outstanding() == 0);

    // The sites: the answer parsed, entries of the wrong shapes dropped.
    const auto sites = core->LookupSites("nl", false);
    CHECK(sites.tag == "nl" && !sites.pending && sites.error.empty() && sites.results.size() == 3 &&
          sites.results[1].site == "chatgpt" && sites.results[1].state == "blocked" &&
          sites.results[2].error == "i/o timeout");
    CHECK(core->LookupSites("nl", true).pending);
    const auto speed = core->LookupSpeed("nl", false);
    CHECK(speed.tag == "nl" && speed.kbps == 91234 && !speed.pending && speed.error.empty());
    CHECK(core->LookupSpeed("fi", false).pending);
    CHECK(core->LookupSpeed("nl", true).pending);  // "start" crossed to the core
    const auto trace = core->LookupTrace("nl", "fi", false);
    CHECK(trace.tag == "nl" && !trace.pending && trace.error.empty() && trace.network == "tcp" && trace.port == 443 &&
          trace.tls && !trace.hidden && trace.steps.size() == 2);
    CHECK(trace.steps.size() == 2 && trace.steps[0].id == "tcp" && trace.steps[0].ok && trace.steps[0].ms == 48 &&
          trace.steps[1].id == "tls" && !trace.steps[1].ok && trace.steps[1].kind == "silent" && trace.steps[1].tries == 2);
    CHECK(core->LookupTrace("nl", "fi", true).pending);  // "via" and "start" crossed to the core
    CHECK(core->LookupTrace("nl", "", true).error == "no via");
    const auto junkTrace = core->LookupTrace("junk", "", false);
    CHECK(!junkTrace.pending && junkTrace.port == 0 && junkTrace.steps.size() == 1 && junkTrace.steps[0].id == "x" &&
          !junkTrace.steps[0].ok && junkTrace.steps[0].ms == 0);
    const auto dns = core->LookupDns("[]", false);
    CHECK(!dns.pending && dns.error.empty() && dns.results.size() == 3);
    CHECK(dns.results.size() == 3 && dns.results[0].id == "remote:google" && dns.results[0].ms == 31 &&
          dns.results[1].ms == 0 && dns.results[1].error == "i/o timeout" && dns.results[2].ms == 0);
    CHECK(core->LookupDns(R"([{"id":"remote:google","server":{"type":"https"}}])", true).pending);
    CHECK(core->LookupDns("not a list", true).error == "servers must be a list");
    const auto junkSites = core->LookupSites("junk", false);
    CHECK(!junkSites.pending && junkSites.results.size() == 1 && junkSites.results[0].site == "x" &&
          junkSites.results[0].state.empty());
    CHECK(stub.outstanding() == 0);

    const auto running = core->Stats();
    CHECK(running.running);
    CHECK(running.uplinkBytes == 1000);
    CHECK(running.downlinkBytes == 2000);
    CHECK(running.activeConnections == 3);
    CHECK(running.generation == 1);

    CHECK(core->Stop().empty());
    CHECK(core->StartUrlTest(test) == "box not running");
    const auto stopped = core->Stats();
    CHECK(!stopped.running);
    CHECK(stopped.generation == 1);
    CHECK(stub.outstanding() == 0);

    // Log lines reach the sink with their level, also from a foreign thread.
    core->SetLogSink([&](LogLevel level, std::string_view message) {
      const std::scoped_lock lock(seenMutex);
      seen.emplace_back(level, std::string(message));
    });
    stub.emitLog(static_cast<int>(LogLevel::Info), "same thread");
    stub.emitLogFromThread(static_cast<int>(LogLevel::Error), "foreign thread");
    {
      const std::scoped_lock lock(seenMutex);
      CHECK(seen.size() == 2);
      CHECK(seen.size() == 2 && seen[0] == std::pair(LogLevel::Info, std::string("same thread")));
      CHECK(seen.size() == 2 && seen[1] == std::pair(LogLevel::Error, std::string("foreign thread")));
    }

    // A throwing sink must not unwind into the caller (Go's stack in production).
    core->SetLogSink([](LogLevel, std::string_view) { throw std::runtime_error("sink failed"); });
    stub.emitLog(static_cast<int>(LogLevel::Warn), "dropped");

    // An empty sink stops delivery without unregistering the callback.
    core->SetLogSink({});
    stub.emitLog(static_cast<int>(LogLevel::Info), "nobody listens");
    CHECK(stub.hasLogCallback() == 1);
  }

  // The destructor unregistered the callback: a line emitted now must not
  // reach the destroyed GoCore (that would be a use-after-free under ASan).
  CHECK(stub.hasLogCallback() == 0);
  stub.emitLog(static_cast<int>(LogLevel::Info), "after destruction");
  const std::scoped_lock lock(seenMutex);
  CHECK(seen.size() == 2);
}

// A start and a stop that don't come back within their limits are told of
// while the call is still in the DLL; ones that do come back aren't.
void TestHangIsNoticed(const std::wstring& stubPath) {
  using namespace std::chrono_literals;
  const wil::unique_hmodule keepLoaded(LoadLibraryW(stubPath.c_str()));
  THROW_LAST_ERROR_IF(!keepLoaded);
  const StubControls stub = ResolveControls(keepLoaded.get());

  const wil::unique_event release(wil::EventOptions::ManualReset);
  std::mutex toldMutex;
  std::vector<std::string> told;
  // The service ends its process there; here the call is let go, so a guard
  // that never speaks up shows as a test that hangs.
  const auto onHang = [&](const char* what) {
    const std::scoped_lock lock(toldMutex);
    told.emplace_back(what);
    release.SetEvent();
  };

  {
    GoCore quick(stubPath, onHang, {.start = 60s, .stop = 60s});
    const auto before = std::chrono::steady_clock::now();
    CHECK(quick.Start("{}").empty() && quick.Stop().empty());
    CHECK(std::chrono::steady_clock::now() - before < 30s);  // the guard goes with the call
    CHECK(told.empty());
  }

  GoCore core(stubPath, onHang, {.start = 100ms, .stop = 200ms});
  stub.hangUntil(release.get());
  CHECK(core.Start("{}").empty());
  CHECK(told == std::vector<std::string>{"box_start_hung"});
  release.ResetEvent();
  CHECK(core.Stop().empty());
  CHECK((told == std::vector<std::string>{"box_start_hung", "box_stop_hung"}));
  stub.hangUntil(nullptr);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catches below
  try {
    TestLoadFailures();
    TestBridge(ExeDir() + L"\\gocore-stub.dll");
    TestHangIsNoticed(ExeDir() + L"\\gocore-stub.dll");
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  } catch (...) {
    std::cerr << "unexpected non-standard exception\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
