// The control-pipe protocol driven through a fake ICore: proves the service
// talks to "a core", not to GoCore specifically, and pins down every command's
// request/response shape without a DLL, a pipe or a running sing-box.
#include <algorithm>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base64.h"
#include "check.h"
#include "control.h"
#include "core.h"
#include "log_ring.h"
#include "sha256.h"

namespace {

using nlohmann::json;
using sovereign::service::ControlHandler;
using sovereign::service::CoreStats;
using sovereign::service::ICore;
using sovereign::service::LogLevel;
using sovereign::service::LogRing;
using sovereign::service::LogSink;

class FakeCore final : public ICore {
 public:
  std::string Ping() override { return "fake pong"; }

  std::string Start(const std::string& configJson) override {
    if (throws) {
      throw std::runtime_error("the core threw");
    }
    if (running) {
      return "already running";
    }
    if (onStart) {
      onStart();
    }
    if (!startError.empty()) {
      return startError;
    }
    running = true;
    startedWith = configJson;
    return {};
  }

  std::string Stop() override {
    if (onStop) {
      onStop();
    }
    running = running && stuck;
    return stopError;
  }

  CoreStats Stats() override {
    CoreStats result = stats;
    result.running = running;
    return result;
  }

  std::string StartUrlTest(const sovereign::service::UrlTestRequest& request) override {
    if (!running) {
      return "box not running";
    }
    urlTest = request;
    return {};
  }

  std::vector<sovereign::service::DelayResult> Delays() override { return delays; }

  sovereign::service::FlowReport Flows() override { return flows; }

  sovereign::service::ExitIp LookupExitIp(const std::string& tag, bool refresh) override {
    exitIpAsked = {tag, refresh};
    sovereign::service::ExitIp result = exitIp;
    result.tag = tag;
    return result;
  }

  sovereign::service::SpeedResult LookupSpeed(const std::string& tag, bool start) override {
    speedAsked = tag;
    speedStart = start;
    sovereign::service::SpeedResult result = speed;
    result.tag = tag;
    return result;
  }

  sovereign::service::DnsTimes LookupDns(const std::string& servers, bool start) override {
    dnsAsked = {servers, start};
    return dns;
  }
  sovereign::service::FlowReport flows;
  bool throws = false;
  bool stuck = false;             // a stop that fails leaves the box running
  std::function<void()> onStart;  // what's in force while the box starts, and while it stops
  std::function<void()> onStop;
  sovereign::service::DnsTimes dns;
  std::optional<std::pair<std::string, bool>> dnsAsked;
  sovereign::service::TraceResult LookupTrace(const std::string& tag, const std::string& via, bool start) override {
    traceAsked = {tag, via};
    traceStart = start;
    sovereign::service::TraceResult result = trace;
    result.tag = tag;
    return result;
  }

  sovereign::service::SiteResults LookupSites(const std::string& tag, bool refresh) override {
    sitesAsked = {tag, refresh};
    sovereign::service::SiteResults result = sites;
    result.tag = tag;
    return result;
  }

  std::string Select(const std::string& selector, const std::string& outbound) override {
    selected = {selector, outbound};
    return selectError;
  }

  void SetLogSink(LogSink sink) override { installedSink = std::move(sink); }

  std::optional<sovereign::service::RouteSeen> RouteOf(const std::vector<std::string>& targets) override {
    routeAsked = targets;
    return route;
  }

  std::vector<sovereign::service::SmartVerdict> SmartLearned() override { return learned; }

  std::map<std::string, std::uint64_t> BlockedCounts() override { return blocked; }
  sovereign::service::BlockedWho BlockedByWho() override { return blockedWho; }

  std::map<std::string, std::uint64_t> blocked;
  sovereign::service::BlockedWho blockedWho;

  std::vector<sovereign::service::SmartVerdict> learned;
  bool running = false;
  std::optional<std::vector<std::string>> routeAsked;
  std::optional<sovereign::service::RouteSeen> route;
  std::optional<std::pair<std::string, std::string>> selected;
  std::string selectError;
  std::optional<sovereign::service::UrlTestRequest> urlTest;
  std::vector<sovereign::service::DelayResult> delays;
  sovereign::service::ExitIp exitIp;
  std::optional<std::pair<std::string, bool>> exitIpAsked;
  sovereign::service::SiteResults sites;
  sovereign::service::SpeedResult speed;
  std::optional<std::string> speedAsked;
  bool speedStart = false;
  sovereign::service::TraceResult trace;
  std::optional<std::pair<std::string, std::string>> traceAsked;
  bool traceStart = false;
  std::optional<std::pair<std::string, bool>> sitesAsked;
  std::string startError;
  std::string stopError;
  std::string startedWith;
  CoreStats stats;
  LogSink installedSink;
};

class FakeBootStore final : public sovereign::service::IBootStore {
 public:
  std::string Save(const std::string& config) override {
    if (!saveError.empty()) {
      return saveError;
    }
    kept = config;
    return {};
  }
  void Forget() override { kept.reset(); }
  std::optional<std::string> Load() override { return kept; }

  std::optional<std::string> kept;
  std::string saveError;
};

class FakeUpdates final : public sovereign::service::IUpdateRunner {
 public:
  std::string Install(const std::string& version, const std::string& installer, std::uint32_t session,
                      const std::string& signedRelease) override {
    asked = {version, installer, session, signedRelease};
    // What the service had done before the installer ran.
    heldAtInstall = held.has_value();
    if (throws) {
      throw std::runtime_error("no memory for it");
    }
    return error;
  }
  std::optional<std::chrono::system_clock::time_point> HeldSince() override { return held; }
  void Hold(bool on) override {
    if (on) {
      held = std::chrono::system_clock::now();
    } else {
      held.reset();
    }
  }

  std::optional<std::chrono::system_clock::time_point> held;
  bool heldAtInstall = false;
  bool throws = false;

  struct Asked {
    std::string version;
    std::string installer;
    std::uint32_t session = 0;
    std::string signedRelease;
  };
  std::optional<Asked> asked;
  std::string error;
};

json Send(ControlHandler& handler, const std::string& request) {
  return json::parse(handler.Handle(request));
}

bool IsError(const json& response, const std::string& message) {
  return response.value("cmd", "") == "error" && response.value("message", "") == message;
}

void TestMalformedRequests() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);

  CHECK(IsError(Send(handler, "{not json"), "invalid json"));
  CHECK(IsError(Send(handler, "[1,2]"), "request must be a json object"));
  // Found by tests/fuzz/control_fuzz.cpp: this used to throw, and the client got no answer.
  CHECK(IsError(Send(handler, R"({"cmd":5})"), "cmd must be a string"));
  CHECK(IsError(Send(handler, R"({"cmd":"box_logs","since":1e999})"), "invalid json"));  // number overflow, also fuzz
  CHECK(IsError(Send(handler, R"({"cmd":"box_start"})"), "missing config field"));
  CHECK(IsError(Send(handler, R"({"cmd":"box_logs","since":-1})"),
                "since must be a non-negative integer"));
  CHECK(IsError(Send(handler, R"({"cmd":"box_logs","since":"5"})"),
                "since must be a non-negative integer"));
}

void TestEcho() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);
  const json response = Send(handler, R"({"cmd":"ping","from":"test"})");
  CHECK(response.value("cmd", "") == "pong");
  CHECK(response["echo"]["from"] == "test");
}

void TestNoCoreLoaded() {
  LogRing log(10);
  log.Append(LogLevel::Info, "service-side line");
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);

  for (const char* cmd : {"box_ping", "box_stop", "box_stats", "box_delays"}) {
    CHECK(IsError(Send(handler, json{{"cmd", cmd}}.dump()), "gocore not loaded"));
  }
  CHECK(IsError(Send(handler, R"({"cmd":"box_start","config":{}})"), "gocore not loaded"));
  // The log ring belongs to the service and keeps answering without a core.
  const json logs = Send(handler, R"({"cmd":"box_logs"})");
  CHECK(logs.value("cmd", "") == "box_logs" && logs["entries"].size() == 1);
}

// box_urltest checks what it passes on to the core; box_delays reports the
// core's results in the pipe's shape.
void TestUrlTest() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);
  const auto rejected = [&](const std::string& request) {
    return Send(handler, request).value("cmd", "") == "error" && !core.urlTest;
  };
  CHECK(IsError(Send(handler, R"({"cmd":"box_urltest","tags":["a"]})"), "box not running"));
  core.running = true;
  CHECK(rejected(R"({"cmd":"box_urltest"})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":[]})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":"a"})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a",5]})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":[""]})"));
  CHECK(rejected(json{{"cmd", "box_urltest"}, {"tags", std::vector<std::string>{std::string(ControlHandler::kMaxTagBytes + 1, 'x')}}}
                     .dump()));
  CHECK(rejected(json{{"cmd", "box_urltest"},
                      {"tags", std::vector<std::string>(ControlHandler::kMaxUrlTestTags + 1, "a")}}
                     .dump()));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a"],"url":"file:///c:/x"})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a"],"url":"https:///path"})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a"],"url":"http://h/a b"})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a"],"url":7})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a"],"timeout_ms":999})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a"],"timeout_ms":30001})"));
  CHECK(rejected(R"({"cmd":"box_urltest","tags":["a"],"timeout_ms":"5000"})"));

  // Nothing inside the machine's reach: loopback, the router, a cloud's metadata
  // address, a private network, a name that means "here", a host written in a form
  // a resolver reads as an address, user info, an IPv6 literal.
  const auto rejectedUrl = [&](const std::string& url) {
    return rejected(json{{"cmd", "box_urltest"}, {"tags", std::vector<std::string>{"direct"}}, {"url", url}}.dump());
  };
  for (const char* url :
       {"http://localhost/", "http://LOCALHOST:8080/x", "http://localhost./", "http://127.0.0.1/", "https://127.1.2.3:9090/",
        "http://0.0.0.0/", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://172.16.0.1/",
        "http://172.31.255.255/", "http://192.168.31.1/", "http://100.64.0.1/", "http://100.127.255.255/", "http://198.18.0.1/",
        "http://192.0.0.1/", "http://224.0.0.251/", "http://255.255.255.255/", "http://router/", "http://metadata.google.internal/",
        "http://printer.local/", "http://nas.lan/", "http://x.localhost/", "http://2130706433/", "http://0x7f.0.0.1/",
        "http://017.0.0.1/", "http://127.1/", "http://1.2.3/", "http://1.2.3.4.5/", "http://1.2.3.256/", "http://example.1/",
        "http://[::1]/", "http://[fe80::1]:80/", "http://user@example.com/", "http://example.com@127.0.0.1/",
        "http://127.0.0.1\\@example.com/", "http://example.com:/", "http://example.com:80a/", "http://:80/",
        "http://example.com:123456/"}) {
    CHECK(rejectedUrl(url));
  }

  // Defaults: sing-box's own test URL, five seconds.
  CHECK(Send(handler, R"({"cmd":"box_urltest","tags":["nl","fi"]})").value("cmd", "") == "box_urltest_started");
  CHECK(core.urlTest && core.urlTest->tags == std::vector<std::string>({"nl", "fi"}));
  CHECK(core.urlTest && core.urlTest->url == "https://www.gstatic.com/generate_204");
  CHECK(core.urlTest && core.urlTest->timeout == std::chrono::milliseconds(5000));
  CHECK(Send(handler, R"({"cmd":"box_urltest","tags":["nl"],"url":"http://cp.cloudflare.com/","timeout_ms":2000})")
            .value("cmd", "") == "box_urltest_started");
  CHECK(core.urlTest && core.urlTest->url == "http://cp.cloudflare.com/" &&
        core.urlTest->timeout == std::chrono::milliseconds(2000));

  // A subscription of hundreds of servers in one test, and a name in Cyrillic and emoji past 256 bytes.
  std::vector<std::string> many(1500, "server");
  many.front() = std::string(300, 'x');
  CHECK(Send(handler, json{{"cmd", "box_urltest"}, {"tags", many}}.dump()).value("cmd", "") == "box_urltest_started");
  CHECK(core.urlTest && core.urlTest->tags == many);

  // Public hosts stay: names, ports, paths, queries, and addresses just outside the private ranges.
  for (const char* url :
       {"https://www.gstatic.com/generate_204", "https://example.com:8443/a?b=c#d", "http://8.8.8.8/", "https://1.1.1.1:443/",
        "http://172.15.255.255/", "http://172.32.0.1/", "http://100.63.255.255/", "http://100.128.0.1/", "http://192.169.0.1/",
        "http://198.17.0.1/", "http://198.20.0.1/", "http://223.255.255.255/", "http://a.b.example.co.uk./x", "http://xn--80ak6aa92e.com/",
        "http://my-host.example.org?x=1"}) {
    core.urlTest.reset();
    CHECK(Send(handler, json{{"cmd", "box_urltest"}, {"tags", std::vector<std::string>{"nl"}}, {"url", url}}.dump())
              .value("cmd", "") == "box_urltest_started");
    CHECK(core.urlTest && core.urlTest->url == url);
  }

  using sovereign::service::DelayResult;
  core.delays = {{.tag = "nl", .state = DelayResult::State::Ok, .delayMs = 48, .jitterMs = 3, .lossPercent = 10,
                  .samples = 9, .connectMs = 412, .udpAutos = {"auto", "sov-host:x"}, .udpInTcp = true},
                 {.tag = "fi", .state = DelayResult::State::Failed, .error = "i/o timeout"},
                 {.tag = "de", .state = DelayResult::State::Pending}};
  const json delays = Send(handler, R"({"cmd":"box_delays"})");
  CHECK(delays.value("cmd", "") == "box_delays");
  CHECK(delays["results"] == json::parse(R"([{"tag":"nl","delay":48,"jitter":3,"loss":10,"samples":9,"connect":412,)"
                                         R"("udp_autos":["auto","sov-host:x"],"udp_in_tcp":true},)"
                                         R"({"tag":"fi","error":"i/o timeout"},)"
                                         R"({"tag":"de","pending":true}])"));
}

// box_select passes a checked selector and option on and reports the core's
// refusal as an error.
void TestSelect() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);
  const auto rejected = [&](const std::string& request) {
    return Send(handler, request).value("cmd", "") == "error" && !core.selected;
  };
  CHECK(rejected(R"({"cmd":"box_select"})"));
  CHECK(rejected(R"({"cmd":"box_select","selector":"proxy"})"));
  CHECK(rejected(R"({"cmd":"box_select","selector":"","outbound":"nl"})"));
  CHECK(rejected(R"({"cmd":"box_select","selector":"proxy","outbound":5})"));
  CHECK(rejected(json{{"cmd", "box_select"}, {"selector", "proxy"}, {"outbound", std::string(ControlHandler::kMaxTagBytes + 1, 'x')}}.dump()));

  CHECK(Send(handler, R"({"cmd":"box_select","selector":"proxy","outbound":"nl"})").value("cmd", "") ==
        "box_selected");
  CHECK(core.selected == std::make_pair(std::string("proxy"), std::string("nl")));
  core.selectError = "no such option in the selector";
  CHECK(IsError(Send(handler, R"({"cmd":"box_select","selector":"proxy","outbound":"xx"})"),
                "no such option in the selector"));
}

void TestExitIp() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);
  const auto rejected = [&](const std::string& request) {
    return Send(handler, request).value("cmd", "") == "error" && !core.exitIpAsked;
  };
  CHECK(rejected(R"({"cmd":"box_exitip"})"));
  CHECK(rejected(R"({"cmd":"box_exitip","tag":""})"));
  CHECK(rejected(R"({"cmd":"box_exitip","tag":5})"));
  CHECK(rejected(json{{"cmd", "box_exitip"}, {"tag", std::string(ControlHandler::kMaxTagBytes + 1, 'x')}}.dump()));
  CHECK(rejected(R"({"cmd":"box_exitip","tag":"a","refresh":"yes"})"));

  core.exitIp.pending = true;
  json answer = Send(handler, R"({"cmd":"box_exitip","tag":"auto"})");
  CHECK(core.exitIpAsked == std::make_pair(std::string("auto"), false));
  CHECK(answer == json::parse(R"({"cmd":"box_exitip","tag":"auto","pending":true})"));

  core.exitIp = {.tag = {},
                 .pending = false,
                 .ip = "185.12.34.56",
                 .country = "NL",
                 .isp = "Hetzner Online GmbH",
                 .city = "Falkenstein",
                 .host = "static.56.34.12.185.clients.your-server.de",
                 .error = {}};
  answer = Send(handler, R"({"cmd":"box_exitip","tag":"nl","refresh":true})");
  CHECK(core.exitIpAsked == std::make_pair(std::string("nl"), true));
  CHECK(answer == json::parse(R"({"cmd":"box_exitip","tag":"nl","ip":"185.12.34.56","country":"NL",)"
                              R"("isp":"Hetzner Online GmbH","city":"Falkenstein",)"
                              R"("host":"static.56.34.12.185.clients.your-server.de"})"));

  core.exitIp = {
      .tag = {}, .pending = false, .ip = {}, .country = {}, .isp = {}, .city = {}, .host = {}, .error = "i/o timeout"};
  answer = Send(handler, R"({"cmd":"box_exitip","tag":"nl"})");
  CHECK(answer == json::parse(R"({"cmd":"box_exitip","tag":"nl","error":"i/o timeout"})"));

  // box_speed: a tag, a run started only with "start", answered with what the core knows.
  CHECK(Send(handler, R"({"cmd":"box_speed"})").value("cmd", "") == "error" && !core.speedAsked);
  CHECK(Send(handler, R"({"cmd":"box_speed","tag":5})").value("cmd", "") == "error" && !core.speedAsked);
  CHECK(Send(handler, R"({"cmd":"box_speed","tag":"nl","start":1})").value("cmd", "") == "error" &&
        !core.speedAsked);
  core.speed = {.tag = {}, .pending = true, .kbps = 0, .error = {}};
  answer = Send(handler, R"({"cmd":"box_speed","tag":"nl","start":true})");
  CHECK(core.speedAsked == "nl");
  CHECK(core.speedStart);
  CHECK(answer == json::parse(R"({"cmd":"box_speed","tag":"nl","pending":true})"));
  answer = Send(handler, R"({"cmd":"box_speed","tag":"nl"})");
  CHECK(!core.speedStart);  // a poll
  core.speed = {.tag = {}, .pending = false, .kbps = 91234, .error = {}};
  answer = Send(handler, R"({"cmd":"box_speed","tag":"nl"})");
  CHECK(answer == json::parse(R"({"cmd":"box_speed","tag":"nl","kbps":91234})"));
  core.speed = {.tag = {}, .pending = false, .kbps = 0, .error = "another run is going"};
  answer = Send(handler, R"({"cmd":"box_speed","tag":"nl"})");
  CHECK(answer == json::parse(R"({"cmd":"box_speed","tag":"nl","error":"another run is going"})"));

  // box_trace: a tag, a way to ask the server by, a walk started only with "start".
  for (const char* bad : {R"({"cmd":"box_trace"})", R"({"cmd":"box_trace","tag":""})", R"({"cmd":"box_trace","tag":"nl","via":1})",
                          R"({"cmd":"box_trace","tag":"nl","start":1})"}) {
    CHECK(Send(handler, bad).value("cmd", "") == "error" && !core.traceAsked);
  }
  core.trace.pending = true;
  core.trace.network = "tcp";
  answer = Send(handler, R"({"cmd":"box_trace","tag":"nl","via":"fi","start":true})");
  CHECK((core.traceAsked == std::pair<std::string, std::string>("nl", "fi")) && core.traceStart);
  CHECK(answer == json::parse(R"({"cmd":"box_trace","tag":"nl","pending":true,"net":"tcp"})"));
  core.trace = {.tag = {},
                .pending = false,
                .network = "udp",
                .port = 443,
                .tls = true,
                .hidden = true,
                .steps = {{.id = "line", .ok = true, .kind = {}, .ms = 12, .port = 0, .bytes = 0, .tries = 1, .error = {}},
                          {.id = "port", .ok = false, .kind = "silent", .ms = 0, .port = 8443, .bytes = 0, .tries = 2,
                           .error = "i/o timeout"},
                          {.id = "way", .ok = false, .kind = "stalled", .ms = 0, .port = 0, .bytes = 16384, .tries = 0, .error = {}}},
                .error = {}};
  answer = Send(handler, R"({"cmd":"box_trace","tag":"nl"})");
  CHECK((core.traceAsked == std::pair<std::string, std::string>("nl", "")) && !core.traceStart);  // a poll
  CHECK(answer == json::parse(R"({"cmd":"box_trace","tag":"nl","net":"udp","port":443,"tls":true,"hidden":true,"steps":[)"
                              R"({"id":"line","ok":true,"ms":12},)"
                              R"({"id":"port","kind":"silent","port":8443,"tries":2,"error":"i/o timeout"},)"
                              R"({"id":"way","kind":"stalled","bytes":16384}]})"));
  core.trace = {};
  core.trace.error = "no such outbound";
  answer = Send(handler, R"({"cmd":"box_trace","tag":"nl"})");
  CHECK(answer == json::parse(R"({"cmd":"box_trace","tag":"nl","error":"no such outbound"})"));

  // box_dns: a list of servers, each with an id and its settings, timed only with "start".
  const std::string tooMany = [] {
    json servers = json::array();
    for (int i = 0; i < 17; ++i) {
      servers.push_back({{"id", "a"}, {"server", json::object()}});
    }
    return json{{"cmd", "box_dns"}, {"start", true}, {"servers", servers}}.dump();
  }();
  const std::string tooLong =
      json{{"cmd", "box_dns"},
           {"start", true},
           {"servers", json::array({{{"id", "a"}, {"server", {{"server", std::string(20000, 'x')}}}}})}}
          .dump();
  for (const std::string& bad :
       {std::string(R"({"cmd":"box_dns","start":1})"), std::string(R"({"cmd":"box_dns","start":true})"),
        std::string(R"({"cmd":"box_dns","servers":"all"})"), std::string(R"({"cmd":"box_dns","servers":[5]})"),
        std::string(R"({"cmd":"box_dns","servers":[{"id":"","server":{}}]})"),
        std::string(R"({"cmd":"box_dns","servers":[{"id":"a"}]})"),
        std::string(R"({"cmd":"box_dns","servers":[{"id":"a","server":"8.8.8.8"}]})"), tooMany, tooLong}) {
    CHECK(Send(handler, bad).value("cmd", "") == "error" && !core.dnsAsked);
  }
  core.dns.pending = true;
  answer = Send(handler, R"({"cmd":"box_dns","start":true,"servers":[{"id":"a","server":{"type":"local"}}]})");
  CHECK(core.dnsAsked && core.dnsAsked->second &&
        json::parse(core.dnsAsked->first) == json::parse(R"([{"id":"a","server":{"type":"local"}}])"));
  CHECK(answer == json::parse(R"({"cmd":"box_dns","pending":true})"));
  core.dns = {.pending = false, .results = {{.id = "a", .ms = 24, .error = {}}, {.id = "b", .ms = 0, .error = "timeout"}}, .error = {}};
  answer = Send(handler, R"({"cmd":"box_dns"})");
  CHECK(core.dnsAsked && !core.dnsAsked->second);  // a poll
  CHECK(answer == json::parse(R"({"cmd":"box_dns","results":[{"id":"a","ms":24},{"id":"b","error":"timeout"}]})"));
  core.dns = {.pending = false, .results = {}, .error = "box not running"};
  CHECK(Send(handler, R"({"cmd":"box_dns"})") == json::parse(R"({"cmd":"box_dns","error":"box not running"})"));

  // box_sites: checked like box_exitip, answered with what the core knows.
  const auto sitesRejected = [&](const std::string& request) {
    return Send(handler, request).value("cmd", "") == "error" && !core.sitesAsked;
  };
  CHECK(sitesRejected(R"({"cmd":"box_sites"})"));
  CHECK(sitesRejected(R"({"cmd":"box_sites","tag":""})"));
  CHECK(sitesRejected(R"({"cmd":"box_sites","tag":5})"));
  CHECK(sitesRejected(json{{"cmd", "box_sites"}, {"tag", std::string(ControlHandler::kMaxTagBytes + 1, 'x')}}.dump()));
  CHECK(sitesRejected(R"({"cmd":"box_sites","tag":"a","refresh":"yes"})"));

  core.sites = {.tag = {}, .pending = true, .results = {}, .error = {}};
  answer = Send(handler, R"({"cmd":"box_sites","tag":"nl"})");
  CHECK(core.sitesAsked == std::make_pair(std::string("nl"), false));
  CHECK(answer == json::parse(R"({"cmd":"box_sites","tag":"nl","pending":true,"results":[]})"));

  core.sites = {.tag = {},
                .pending = false,
                .results = {{"youtube", "ok", {}}, {"instagram", "fail", "i/o timeout"}},
                .error = {}};
  answer = Send(handler, R"({"cmd":"box_sites","tag":"nl","refresh":true})");
  CHECK(core.sitesAsked == std::make_pair(std::string("nl"), true));
  CHECK(answer == json::parse(R"({"cmd":"box_sites","tag":"nl","results":[{"site":"youtube","state":"ok"},)"
                              R"({"site":"instagram","state":"fail","error":"i/o timeout"}]})"));
}

// The config kept for boot: a start with at_boot keeps or drops it, a stop
// leaves it, box_boot follows "connect at startup"; at the service's start it
// runs by itself - unless the tray came first.
void TestBoot() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeBootStore boot;
  ControlHandler handler(&core, log, lastConfig, {}, nullptr, &boot);

  CHECK(IsError(Send(handler, R"({"cmd":"box_start","config":{},"at_boot":"yes"})"), "at_boot must be a boolean"));
  CHECK(!core.running);
  // No at_boot: the boot config as it was (none).
  CHECK(Send(handler, R"({"cmd":"box_start","config":{"a":1}})").value("cmd", "") == "box_started");
  CHECK(!boot.kept);
  Send(handler, R"({"cmd":"box_stop"})");
  CHECK(Send(handler, R"({"cmd":"box_start","config":{"a":2},"at_boot":true})").value("cmd", "") == "box_started");
  CHECK(boot.kept == std::optional<std::string>(R"({"a":2})"));
  // A stop is a restart as often as an off: the boot config stays.
  Send(handler, R"({"cmd":"box_stop"})");
  CHECK(boot.kept.has_value());
  CHECK(Send(handler, R"({"cmd":"box_start","config":{"a":3},"at_boot":false})").value("cmd", "") == "box_started");
  CHECK(!boot.kept);
  // Failing to keep it doesn't undo the start.
  Send(handler, R"({"cmd":"box_stop"})");
  boot.saveError = "disk full";
  json answer = Send(handler, R"({"cmd":"box_start","config":{"a":4},"at_boot":true})");
  CHECK(answer.value("cmd", "") == "box_started" && answer.value("boot_error", "") == "disk full" && core.running);
  boot.saveError.clear();

  // box_boot: the running config kept, or dropped; nothing runs - nothing kept.
  CHECK(IsError(Send(handler, R"({"cmd":"box_boot"})"), "at_boot must be a boolean"));
  answer = Send(handler, R"({"cmd":"box_boot","at_boot":true})");
  CHECK(answer == json::parse(R"({"cmd":"box_boot","kept":true})"));
  CHECK(boot.kept == std::optional<std::string>(R"({"a":4})"));
  CHECK(Send(handler, R"({"cmd":"box_boot","at_boot":false})") == json::parse(R"({"cmd":"box_boot","kept":false})"));
  CHECK(!boot.kept);
  Send(handler, R"({"cmd":"box_stop"})");
  CHECK(Send(handler, R"({"cmd":"box_boot","at_boot":true})").value("kept", true) == false);
  CHECK(!boot.kept);
  ControlHandler without(&core, log, lastConfig);
  CHECK(IsError(Send(without, R"({"cmd":"box_boot","at_boot":true})"), "boot store unavailable"));

  // At the service's start: the kept config runs, as if the tray had started it.
  {
    std::optional<std::string> fresh;
    FakeCore bootCore;
    FakeBootStore kept;
    kept.kept = R"({"b":1})";
    ControlHandler service(&bootCore, log, fresh, {}, nullptr, &kept);
    bootCore.startError = "network unreachable";
    auto outcome = service.StartAtBoot();
    CHECK(outcome.tried && outcome.error == "network unreachable" && !fresh);
    bootCore.startError.clear();
    bootCore.throws = true;  // its thread has nobody to catch it: an error like any other
    outcome = service.StartAtBoot();
    CHECK(outcome.tried && outcome.error == "the service failed on it: the core threw" && !fresh);
    bootCore.throws = false;
    outcome = service.StartAtBoot();  // tried again: it failed
    CHECK(outcome.tried && outcome.error.empty() && bootCore.running && bootCore.startedWith == R"({"b":1})");
    CHECK(fresh == std::optional<std::string>(R"({"b":1})"));
    CHECK(!service.StartAtBoot().tried);  // once
    // Said to be the boot's till the tray stops it or starts its own.
    CHECK(Send(service, R"({"cmd":"box_stats"})").value("at_boot", false));
    Send(service, R"({"cmd":"box_stop"})");
    CHECK(!Send(service, R"({"cmd":"box_stats"})").value("at_boot", true));
    Send(service, R"({"cmd":"box_start","config":{"b":2}})");
    CHECK(!Send(service, R"({"cmd":"box_stats"})").value("at_boot", true));
  }
  // The tray came first: its start or stop wins over the kept config.
  {
    std::optional<std::string> fresh;
    FakeCore bootCore;
    FakeBootStore kept;
    kept.kept = R"({"b":1})";
    ControlHandler service(&bootCore, log, fresh, {}, nullptr, &kept);
    Send(service, R"({"cmd":"box_stop"})");
    CHECK(!service.StartAtBoot().tried && !bootCore.running);
  }
  // Nothing kept, no store: nothing to try.
  {
    std::optional<std::string> fresh;
    FakeCore bootCore;
    FakeBootStore empty;
    CHECK(!ControlHandler(&bootCore, log, fresh, {}, nullptr, &empty).StartAtBoot().tried);
    CHECK(!ControlHandler(&bootCore, log, fresh).StartAtBoot().tried);
  }
}

void TestRoute() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);
  const auto rejected = [&](const std::string& request) {
    return Send(handler, request).value("cmd", "") == "error" && !core.routeAsked;
  };
  CHECK(rejected(R"({"cmd":"box_route"})"));
  CHECK(rejected(R"({"cmd":"box_route","targets":[]})"));
  CHECK(rejected(R"({"cmd":"box_route","targets":"ya.ru"})"));
  CHECK(rejected(R"({"cmd":"box_route","targets":["ya.ru",""]})"));
  CHECK(rejected(R"({"cmd":"box_route","targets":["ya.ru",5]})"));
  CHECK(rejected(json{{"cmd", "box_route"}, {"targets", {std::string(300, 'x')}}}.dump()));
  CHECK(rejected(json{{"cmd", "box_route"}, {"targets", std::vector<std::string>(33, "ya.ru")}}.dump()));

  // None kept: the answer says nothing of a way.
  json answer = Send(handler, R"({"cmd":"box_route","targets":["ya.ru","77.88.55.242"]})");
  CHECK((core.routeAsked == std::vector<std::string>{"ya.ru", "77.88.55.242"}));
  CHECK(answer == json::parse(R"({"cmd":"box_route"})"));

  core.route = {.outbound = "AnyTLS", .type = "anytls", .chain = {"AnyTLS", "auto", "proxy"}, .rule = {}};
  answer = Send(handler, R"({"cmd":"box_route","targets":["chatgpt.com"]})");
  CHECK(answer == json::parse(
                      R"({"cmd":"box_route","outbound":"AnyTLS","type":"anytls","chain":["AnyTLS","auto","proxy"]})"));
  core.route->rule = "rule_set=geosite-ru => route(direct)";
  CHECK(Send(handler, R"({"cmd":"box_route","targets":["ya.ru"]})").value("rule", "") ==
        "rule_set=geosite-ru => route(direct)");

  // A name a block list refused: whose list, and no way.
  core.route = sovereign::service::RouteSeen{};
  core.route->blocked = "ads";
  answer = Send(handler, R"({"cmd":"box_route","targets":["doubleclick.net"]})");
  CHECK(answer == json::parse(R"({"cmd":"box_route","blocked":"ads"})"));

  // A program has no one way: its open connections, counted by way.
  core.route = sovereign::service::RouteSeen{};
  core.route->program = {{"direct", 2}, {"proxy", 12}};
  answer = Send(handler, R"({"cmd":"box_route","targets":["Telegram.exe"]})");
  CHECK(answer == json::parse(R"({"cmd":"box_route","program":{"direct":2,"proxy":12}})"));
}

void TestSmart() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);
  // Nothing learned yet: an empty list, not an error.
  CHECK(Send(handler, R"({"cmd":"box_smart"})") == json::parse(R"({"cmd":"box_smart","learned":[]})"));
  core.learned.push_back({"rutracker.org", "direct", "", 1700000000});
  core.learned.push_back({"ip:1.2.3.4", "proxy", "cut", 1700000100});
  json answer = Send(handler, R"({"cmd":"box_smart"})");
  CHECK(answer.value("cmd", "") == "box_smart");
  CHECK(answer["learned"].size() == 2);
  CHECK(answer["learned"][1].value("name", "") == "ip:1.2.3.4");
  CHECK(answer["learned"][1].value("why", "") == "cut");
  CHECK(answer["learned"][1].value("at", 0) == 1700000100);

  // What each block category refused: none yet - an empty object; then its numbers.
  CHECK(Send(handler, R"({"cmd":"box_blocked"})") ==
        json::parse(R"({"cmd":"box_blocked","counts":{},"cloaked":0,"apps":[],"recent":[],"recent_ru":[]})"));
  core.blocked = {{"ads", 12}, {"trackers", 3}};
  answer = Send(handler, R"({"cmd":"box_blocked"})");
  CHECK(answer.value("cmd", "") == "box_blocked");
  CHECK(answer["counts"].value("ads", 0) == 12 && answer["counts"].value("trackers", 0) == 3);
  // Who it was for: the programs and the names behind a CNAME.
  core.blockedWho.cloaked = 4;
  core.blockedWho.apps = {{"brave.exe", "C:\\Brave\\brave.exe", 9, {"ads.example.com", "pixel.example.net"}},
                          {"svchost.exe", "", 2}};
  answer = Send(handler, R"({"cmd":"box_blocked"})");
  CHECK(answer.value("cloaked", 0) == 4);
  CHECK(answer["apps"].size() == 2);
  CHECK(answer["apps"][0].value("app", "") == "brave.exe" && answer["apps"][0].value("count", 0) == 9);
  CHECK(answer["apps"][1].value("path", "x").empty());
  // What each asked reaches the tray: under the program in "Кто обращается" (the service dropped it till 0.6.36).
  CHECK(answer["apps"][0]["names"] == json::array({"ads.example.com", "pixel.example.net"}));
  CHECK(answer["apps"][1]["names"] == json::array());
  // And what was refused just now, newest first.
  core.blockedWho.recent = {"ads.example.com", "pixel.example.net"};
  answer = Send(handler, R"({"cmd":"box_blocked"})");
  CHECK(answer["recent"] == json::array({"ads.example.com", "pixel.example.net"}));
  // The Russian sites' block's, apart.
  core.blockedWho.recentRussia = {"funpay.com"};
  answer = Send(handler, R"({"cmd":"box_blocked"})");
  CHECK(answer["recent_ru"] == json::array({"funpay.com"}));
  CHECK(answer["recent"] == json::array({"ads.example.com", "pixel.example.net"}));
}

class FakeKillSwitch final : public sovereign::service::IKillSwitch {
 public:
  std::string Apply(const std::vector<sovereign::service::KillSwitchRule>& rules, const std::string& keep) override {
    ++applied;
    if (!error.empty()) {
      return error;
    }
    last = rules;
    active = !rules.empty();
    kept = active ? std::optional<std::string>(keep) : std::nullopt;
    return {};
  }
  std::optional<bool> Active() override { return unknown ? std::nullopt : std::optional(active); }
  std::optional<std::string> Kept() override { return kept; }

  bool active = false;
  bool unknown = false;  // Windows can't be asked
  int applied = 0;
  std::string error;
  std::vector<sovereign::service::KillSwitchRule> last;
  std::optional<std::string> kept;
};

// Holds while its holder is there: `gone` is the client's end.
class FakeLanGuard final : public sovereign::service::ILanGuard {
 public:
  explicit FakeLanGuard(FakeKillSwitch* beside = nullptr) : beside_(beside) {}

  std::string Hold(const std::vector<sovereign::service::KillSwitchRule>& rules,
                   sovereign::service::ProcessRef process,
                   std::optional<std::chrono::milliseconds> atMost) override {
    ++held;
    if (!error.empty()) {
      return error;
    }
    last = rules;
    holder = std::move(process);
    limit = atMost;
    holding = true;
    appliedWhenHeld = beside_ == nullptr ? 0 : beside_->applied;
    return {};
  }
  void Release() override {
    ++released;
    appliedWhenReleased = beside_ == nullptr ? 0 : beside_->applied;
    holding = false;
    holder.reset();
  }
  bool Holding() override { return holding; }

  void Gone() { holding = false; }

  bool holding = false;
  int held = 0;
  int released = 0;
  int appliedWhenHeld = 0;      // of the kill switch beside it, by then
  int appliedWhenReleased = 0;  // the same
  std::string error;
  std::vector<sovereign::service::KillSwitchRule> last;
  sovereign::service::ProcessRef holder;
  std::optional<std::chrono::milliseconds> limit;

 private:
  FakeKillSwitch* beside_;
};

// The local network's lock with the VPN off: the client's that asked for it,
// and up before the other one goes.
void TestLanGuard() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeKillSwitch killSwitch;
  FakeLanGuard guard(&killSwitch);
  ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, nullptr, nullptr, &guard);
  const auto client = std::make_shared<int>(1);
  const auto ask = [&](ControlHandler& to, const std::string& request) {
    return json::parse(to.Handle(request, "S-1-5-21-1", client));
  };
  const std::string lock = R"({"cmd":"kill_switch","enabled":false,"lan_guard":true,"lan_allowed":["192.168.31.1"]})";
  const std::string withVpn = R"({"cmd":"kill_switch","enabled":true,"lan_closed":true,"lan_allowed":["192.168.31.7"]})";

  CHECK(IsError(ask(handler, R"({"cmd":"kill_switch","enabled":false,"lan_guard":1})"),
                "enabled, allow_lan, lan_closed and lan_guard must be booleans"));
  CHECK(IsError(ask(handler, R"({"cmd":"kill_switch","enabled":false,"lan_guard":true,"lan_closed":true})"),
                "lan_closed is for the VPN on, lan_guard for the VPN off: one of the two"));
  CHECK(IsError(ask(handler, R"({"cmd":"kill_switch","enabled":false,"lan_guard":true,"lan_allowed":["8.8.8.8"]})"),
                "every lan_allowed entry must be in the local network (private, link-local or shared ranges)"));
  CHECK(guard.held == 0);

  // The VPN on, the network closed: the kill switch's set, nothing of the guard's.
  json answer = ask(handler, withVpn);
  CHECK(answer.value("lan_closed", false) && !answer.value("lan_guard", true));
  CHECK(killSwitch.applied == 1 && !guard.holding);

  // Off: the lock goes up first, then the kill switch's set comes down.
  answer = ask(handler, lock);
  CHECK(answer == json::parse(R"({"cmd":"kill_switch","held":false,"active":false,"allow_lan":true,"lan_closed":false,"lan_guard":true})"));
  CHECK(guard.holding && guard.holder == client && !guard.limit && guard.appliedWhenHeld == 1);
  CHECK(killSwitch.applied == 2 && !killSwitch.active);
  // The rules that leave the router's names, not the ones with a tunnel up.
  CHECK(std::any_of(guard.last.begin(), guard.last.end(), [](const auto& r) { return r.permit && r.name == "LAN out: DNS"; }));
  CHECK(std::none_of(guard.last.begin(), guard.last.end(), [](const auto& r) { return r.name == "LAN out: no DNS"; }));
  json stats = ask(handler, R"({"cmd":"box_stats"})");
  CHECK(stats.value("lan_guard", false) && !stats.value("lan_closed", true) && !stats.value("kill_switch", true));
  CHECK(stats["lan_allowed"] == json::array({"192.168.31.1"}));

  // On again: the kill switch's first, the lock's after it.
  const int before = killSwitch.applied;
  answer = ask(handler, withVpn);
  CHECK(!guard.holding && guard.appliedWhenReleased == before + 1);
  stats = ask(handler, R"({"cmd":"box_stats"})");
  CHECK(!stats.value("lan_guard", true) && stats.value("lan_closed", false));
  CHECK(stats["lan_allowed"] == json::array({"192.168.31.7"}));
  // Filters that didn't go in: the lock isn't let go of for nothing.
  ask(handler, lock);
  killSwitch.error = "access denied";
  CHECK(IsError(ask(handler, withVpn), "access denied"));
  CHECK(guard.holding);
  killSwitch.error.clear();

  // Not asked for (a client from before there was one, the switch off): let go.
  ask(handler, R"({"cmd":"kill_switch","enabled":false})");
  CHECK(!guard.holding && !guard.holder);

  // The client gone by itself: seen as it is, with nobody asking.
  ask(handler, lock);
  guard.Gone();
  stats = ask(handler, R"({"cmd":"box_stats"})");
  CHECK(!stats.value("lan_guard", true));

  // It can't be put up: said, and the rest of the request is done all the same -
  // the kill switch left on would keep the internet off with the VPN.
  ask(handler, withVpn);
  guard.error = "opening the filtering engine: 0x00000005";
  CHECK(IsError(ask(handler, lock), "the local network's lock: opening the filtering engine: 0x00000005"));
  CHECK(!killSwitch.active && !guard.holding);
  CHECK(!ask(handler, R"({"cmd":"box_stats"})").value("lan_guard", true));

  // A service that has none says so.
  FakeKillSwitch other;
  ControlHandler none(&core, log, lastConfig, {}, &other);
  CHECK(IsError(ask(none, lock), "the local network's lock: unavailable"));
  CHECK(!ask(none, R"({"cmd":"box_stats"})").value("lan_guard", true));
}

void TestKillSwitch() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  // Unavailable without one.
  {
    ControlHandler none(&core, log, lastConfig);
    CHECK(IsError(Send(none, R"({"cmd":"kill_switch","enabled":true})"), "kill switch unavailable"));
    CHECK(Send(none, R"({"cmd":"box_stats"})").value("kill_switch", true) == false);
  }

  FakeKillSwitch killSwitch;
  ControlHandler handler(&core, log, lastConfig, {}, &killSwitch);
  CHECK(Send(handler, R"({"cmd":"kill_switch"})").value("cmd", "") == "error");
  CHECK(Send(handler, R"({"cmd":"kill_switch","enabled":"yes"})").value("cmd", "") == "error");
  CHECK(Send(handler, R"({"cmd":"kill_switch","enabled":true,"allow_lan":1})").value("cmd", "") == "error");
  CHECK(killSwitch.applied == 0);

  // On: the rules go in, without a tunnel yet (no config ran).
  json answer = Send(handler, R"({"cmd":"kill_switch","enabled":true})");
  CHECK(answer == json::parse(R"({"cmd":"kill_switch","held":false,"active":true,"allow_lan":true,"lan_closed":false,"lan_guard":false})"));
  CHECK(killSwitch.applied == 1 && !killSwitch.last.empty());
  CHECK(std::none_of(killSwitch.last.begin(), killSwitch.last.end(), [](const auto& r) { return !r.localPrefixes.empty(); }));
  // The same again: nothing to do.
  Send(handler, R"({"cmd":"kill_switch","enabled":true})");
  CHECK(killSwitch.applied == 1);

  // A box starts: its tunnel's addresses are let through.
  core.running = false;
  const json started = Send(handler, R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})");
  CHECK(started.value("cmd", "") == "box_started" && !started.contains("kill_switch_error"));
  CHECK(killSwitch.applied == 2);
  CHECK(std::any_of(killSwitch.last.begin(), killSwitch.last.end(), [](const auto& r) { return !r.localPrefixes.empty(); }));
  const json stats = Send(handler, R"({"cmd":"box_stats"})");
  CHECK(stats.value("kill_switch", false) == true && stats.value("kill_switch_lan", false) == true);

  // A failure keeps what was in force, and says why.
  killSwitch.error = "access denied";
  CHECK(IsError(Send(handler, R"({"cmd":"kill_switch","enabled":true,"allow_lan":false})"), "access denied"));
  CHECK(Send(handler, R"({"cmd":"box_stats"})").value("kill_switch_lan", false) == true);
  killSwitch.error.clear();

  // Off: nothing left.
  answer = Send(handler, R"({"cmd":"kill_switch","enabled":false})");
  CHECK(answer.value("active", true) == false && killSwitch.last.empty());
  CHECK(Send(handler, R"({"cmd":"box_stats"})").value("kill_switch", true) == false);

  // The local network closed, without the kill switch: filters in place,
  // the switch itself reported off; the addresses let in come back as sent.
  CHECK(IsError(Send(handler, R"({"cmd":"kill_switch","enabled":false,"lan_closed":true,"lan_allowed":["nope"]})"),
                "every lan_allowed entry must be an address or a subnet"));
  // Not the internet: an entry outside the local network would outrank the block.
  for (const char* outside : {"0.0.0.0/0", "8.8.8.8", "192.168.0.0/15", "::/0", "2001:db8::1"}) {
    CHECK(IsError(Send(handler, std::string(R"({"cmd":"kill_switch","enabled":false,"lan_closed":true,"lan_allowed":[")") +
                                    outside + R"("]})"),
                  "every lan_allowed entry must be in the local network (private, link-local or shared ranges)"));
  }
  answer = Send(handler,
                R"({"cmd":"kill_switch","enabled":false,"lan_closed":true,"lan_allowed":["192.168.31.1"]})");
  CHECK(answer.value("active", true) == false && answer.value("lan_closed", false) == true);
  CHECK(!killSwitch.last.empty());
  json closed = Send(handler, R"({"cmd":"box_stats"})");
  CHECK(closed.value("kill_switch", true) == false && closed.value("lan_closed", false) == true);
  CHECK(closed["lan_allowed"] == json::array({"192.168.31.1"}));
  // Open again: nothing left.
  Send(handler, R"({"cmd":"kill_switch","enabled":false,"lan_closed":false})");
  CHECK(killSwitch.last.empty() && Send(handler, R"({"cmd":"box_stats"})").value("lan_closed", true) == false);

  // A restart finds persistent filters in place: reported active until told.
  // These keep nothing (a version from before they did): the kill switch's.
  FakeKillSwitch leftover;
  leftover.active = true;
  ControlHandler restarted(&core, log, lastConfig, {}, &leftover);
  CHECK(Send(restarted, R"({"cmd":"box_stats"})").value("kill_switch", false) == true);
  Send(restarted, R"({"cmd":"kill_switch","enabled":false})");
  CHECK(leftover.applied == 1 && !leftover.active);

  // Filters keep what they are: the closed network alone stays that after a
  // restart - a box_start re-applies it, not a kill switch in its place.
  const auto isCore = [](const auto& r) { return r.coreApp; };
  const auto isLan = [](const auto& r) { return r.name.starts_with("LAN"); };
  FakeKillSwitch closedOnly;
  {
    ControlHandler before(&core, log, lastConfig, {}, &closedOnly);
    Send(before, R"({"cmd":"kill_switch","enabled":false,"lan_closed":true,"lan_allowed":["192.168.31.1"]})");
  }
  CHECK(closedOnly.active && closedOnly.kept.has_value());
  {
    std::optional<std::string> noConfig;
    FakeCore fresh;
    ControlHandler after(&fresh, log, noConfig, {}, &closedOnly);
    json seen = Send(after, R"({"cmd":"box_stats"})");
    CHECK(seen.value("kill_switch", true) == false && seen.value("lan_closed", false) == true);
    CHECK(seen["lan_allowed"] == json::array({"192.168.31.1"}));
    Send(after, R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})");
    CHECK(closedOnly.applied == 2);
    CHECK(std::none_of(closedOnly.last.begin(), closedOnly.last.end(), isCore));
    CHECK(std::any_of(closedOnly.last.begin(), closedOnly.last.end(), isLan));
  }

  // Both: the network stays closed under the kill switch after a restart.
  FakeKillSwitch both;
  {
    ControlHandler before(&core, log, lastConfig, {}, &both);
    Send(before, R"({"cmd":"kill_switch","enabled":true,"lan_closed":true})");
  }
  {
    std::optional<std::string> noConfig;
    FakeCore fresh;
    ControlHandler after(&fresh, log, noConfig, {}, &both);
    json seen = Send(after, R"({"cmd":"box_stats"})");
    CHECK(seen.value("kill_switch", false) == true && seen.value("lan_closed", false) == true);
    Send(after, R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})");
    CHECK(std::any_of(both.last.begin(), both.last.end(), isCore));
    CHECK(std::any_of(both.last.begin(), both.last.end(), isLan));
  }

  // Kept settings that say there would be no filters at all: as if nothing was kept.
  FakeKillSwitch garbled;
  garbled.active = true;
  garbled.kept = R"({"enabled":false,"allow_lan":true,"lan_closed":false,"lan_allowed":[]})";  // says no filters
  ControlHandler garbledAfter(&core, log, lastConfig, {}, &garbled);
  CHECK(Send(garbledAfter, R"({"cmd":"box_stats"})").value("kill_switch", false) == true);
}

void TestSha256KnownVectors() {
  // FIPS 180-2 examples.
  CHECK(sovereign::Sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(sovereign::Sha256Hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

// What reaches ETW about each request (CommandRecord): the command's name,
// size, error and duration - and nothing taken from the request itself, since
// box_start carries passwords and keys and unknown commands are echoed.
void TestCommandRecords() {
  struct Seen {
    std::string cmd;
    std::size_t bytes = 0;
    std::string error;
  };
  std::vector<Seen> seen;
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig, [&seen](const sovereign::service::CommandRecord& r) {
    seen.push_back({std::string(r.cmd), r.requestBytes, std::string(r.error)});
  });

  const std::string secret = "hunter2-secret-password";
  const std::string start =
      R"({"cmd":"box_start","config":{"outbounds":[{"type":"anytls","password":")" + secret + R"("}]}})";
  handler.Handle(start);
  core.startError = "bad password " + secret;  // a core error echoing config text is still reported
  handler.Handle(R"({"cmd":"box_stop"})");
  core.running = false;
  handler.Handle(start);
  handler.Handle(R"({"cmd":")" + secret + R"(","x":1})");
  handler.Handle("not json");
  handler.Handle("[1,2]");

  CHECK(seen.size() == 6);
  if (seen.size() != 6) {
    return;
  }
  CHECK(seen[0].cmd == "box_start" && seen[0].bytes == start.size() && seen[0].error.empty());
  CHECK(seen[1].cmd == "box_stop" && seen[1].error.empty());
  CHECK(seen[2].cmd == "box_start" && seen[2].error == "bad password " + secret);
  CHECK(seen[3].cmd == "echo" && seen[3].error.empty());  // unknown name is not recorded
  CHECK(seen[4].cmd == "invalid" && seen[4].error == "invalid json");
  CHECK(seen[5].cmd == "invalid" && seen[5].error == "request must be a json object");
  // The config itself never lands in a record; only a core error message can
  // carry what the core chose to put in it (seen[2]).
  for (std::size_t i = 0; i < seen.size(); ++i) {
    CHECK(seen[i].cmd.find(secret) == std::string::npos);
    CHECK(i == 2 || seen[i].error.find(secret) == std::string::npos);
  }

  // No core loaded: core commands are still named, with the error.
  seen.clear();
  ControlHandler noCore(nullptr, log, lastConfig, [&seen](const sovereign::service::CommandRecord& r) {
    seen.push_back({std::string(r.cmd), r.requestBytes, std::string(r.error)});
  });
  noCore.Handle(R"({"cmd":"box_ping"})");
  CHECK(seen.size() == 1 && seen[0].cmd == "box_ping" && seen[0].error == "gocore not loaded");
}

void TestLifecycleAndLastConfig() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);

  CHECK(Send(handler, R"({"cmd":"box_ping"})")["reply"] == "fake pong");

  const json started =
      Send(handler, R"({"cmd":"box_start","config":{"outbounds":[{"type":"direct"}]}})");
  CHECK(started.value("cmd", "") == "box_started");
  CHECK(json::parse(core.startedWith) == json::parse(R"({"outbounds":[{"type":"direct"}]})"));
  CHECK(lastConfig.has_value() && *lastConfig == core.startedWith);

  // A failed start must not overwrite the remembered config.
  const json again = Send(handler, R"({"cmd":"box_start","config":{"log":{}}})");
  CHECK(IsError(again, "already running"));
  CHECK(lastConfig.has_value() && *lastConfig == core.startedWith);

  core.stats.uplinkBytes = 1234;
  core.stats.downlinkBytes = 5678;
  core.stats.activeConnections = 3;
  core.stats.generation = 7;
  core.flows.network = "5f1c";
  const json stats = Send(handler, R"({"cmd":"box_stats"})");
  CHECK(stats.value("cmd", "") == "box_stats");
  CHECK(stats["running"] == true);
  CHECK(stats["uplink"] == 1234 && stats["downlink"] == 5678);
  CHECK(stats["connections"] == 3 && stats["generation"] == 7);
  CHECK(stats.value("network", "") == "5f1c");  // what the PC is on: the tray measures anew on another

  // The running config is named by its hash (the tray compares it with its own).
  CHECK(stats.value("config_sha256", "") == sovereign::Sha256Hex(core.startedWith));

  CHECK(Send(handler, R"({"cmd":"box_stop"})").value("cmd", "") == "box_stopped");
  CHECK(!lastConfig.has_value());
  const json stopped = Send(handler, R"({"cmd":"box_stats"})");
  CHECK(stopped["running"] == false);
  CHECK(!stopped.contains("config_sha256"));

  // The hash is worked out once, and is the next config's with the next config.
  const std::string first = stats.value("config_sha256", "");
  CHECK(Send(handler, R"({"cmd":"box_start","config":{"outbounds":[{"type":"block"}]}})").value("cmd", "") == "box_started");
  for (int i = 0; i < 2; ++i) {
    const json next = Send(handler, R"({"cmd":"box_stats"})");
    CHECK(next.value("config_sha256", "") == sovereign::Sha256Hex(core.startedWith) && next["config_sha256"] != first);
  }
  CHECK(Send(handler, R"({"cmd":"box_stop"})").value("cmd", "") == "box_stopped");

  // A stop that failed and left the box running keeps its config.
  core.running = true;
  core.stuck = true;
  lastConfig = "{}";
  core.stopError = "cannot stop";
  CHECK(IsError(Send(handler, R"({"cmd":"box_stop"})"), "cannot stop"));
  CHECK(lastConfig.has_value());

  // One that ended with an error and no box doesn't: the user turned it off,
  // and the next wake-up from sleep mustn't turn it on again.
  core.stuck = false;
  CHECK(IsError(Send(handler, R"({"cmd":"box_stop"})"), "cannot stop"));
  CHECK(!core.running && !lastConfig.has_value());
  CHECK(!handler.ResumeAfterSleep().replayed && !core.running);
}

// What throws in a command is an answer like any other: without one the tray
// takes the service for dead. The record of it is made too.
void TestExceptionIsAnswered() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  std::vector<std::string> errors;
  ControlHandler handler(&core, log, lastConfig, [&errors](const sovereign::service::CommandRecord& record) {
    errors.emplace_back(record.error);
  });
  core.throws = true;
  const std::string said = "the service failed on it: the core threw";
  CHECK(IsError(Send(handler, R"({"cmd":"box_start","config":{}})"), said));
  CHECK(errors.size() == 1 && errors[0] == said);
  CHECK(!lastConfig.has_value());

  // And the lock is free after it.
  core.throws = false;
  CHECK(Send(handler, R"({"cmd":"box_start","config":{}})").value("cmd", "") == "box_started");
}

void TestLogsPaging() {
  LogRing log(1000);
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);

  const json empty = Send(handler, R"({"cmd":"box_logs","since":0})");
  CHECK(empty["entries"].empty() && empty["next"] == 0 && empty["more"] == false);

  constexpr int kLines = 200;
  for (int i = 1; i <= kLines; ++i) {
    log.Append(i % 2 == 0 ? LogLevel::Warn : LogLevel::Info,
               "line " + std::to_string(i) + " " + std::string(150, 'x'));
  }

  // Page through with `next` until done: every line exactly once, in order,
  // and every response small enough for one tray pipe read.
  std::uint64_t since = 0;
  std::vector<std::uint64_t> seen;
  for (int page = 0; page < 100; ++page) {
    const std::string raw =
        handler.Handle(json{{"cmd", "box_logs"}, {"since", since}}.dump());
    CHECK(raw.size() <= ControlHandler::kMaxLogsResponseBytes);
    const json response = json::parse(raw);
    for (const json& entry : response["entries"]) {
      seen.push_back(entry["seq"].get<std::uint64_t>());
    }
    since = response["next"].get<std::uint64_t>();
    if (response["more"] == false) {
      break;
    }
  }
  CHECK(seen.size() == kLines);
  for (std::size_t i = 0; i < seen.size(); ++i) {
    CHECK(seen[i] == i + 1);
  }
  CHECK(since == kLines);

  const json firstPage = Send(handler, R"({"cmd":"box_logs","since":0})");
  CHECK(firstPage["entries"][0]["level"] == "info");
  CHECK(firstPage["entries"][1]["level"] == "warn");
}

// A line of control characters is six times its size in the answer, more than
// the whole answer may be: it comes cut, and the reader gets past it.
void TestLogsLineTooLongForAnAnswer() {
  LogRing log(10);
  log.Append(LogLevel::Info, "before");
  log.Append(LogLevel::Error, std::string(LogRing::kMaxMessageBytes, '\x01'));
  log.Append(LogLevel::Info, "after");
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);

  std::uint64_t since = 0;
  std::vector<std::string> seen;
  for (int page = 0; page < 10; ++page) {
    const std::string raw = handler.Handle(json{{"cmd", "box_logs"}, {"since", since}}.dump());
    CHECK(raw.size() <= ControlHandler::kMaxLogsResponseBytes);
    const json response = json::parse(raw);
    for (const json& entry : response["entries"]) {
      seen.push_back(entry["message"].get<std::string>());
    }
    since = response["next"].get<std::uint64_t>();
    if (response["more"] == false) {
      break;
    }
  }
  CHECK(since == 3 && seen.size() == 3);
  if (seen.size() == 3) {
    CHECK(seen[0] == "before" && seen[2] == "after");
    CHECK(seen[1].size() >= 256 && seen[1].size() < LogRing::kMaxMessageBytes);
  }
}

void TestLogsSurviveBadUtf8() {
  LogRing log(10);
  log.Append(LogLevel::Error, "bad \xFF\xFE bytes from the network");
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);
  const json response = Send(handler, R"({"cmd":"box_logs"})");
  CHECK(response.value("cmd", "") == "box_logs" && response["entries"].size() == 1);
}

// Folded repeats travel as a number, not as a sentence: the reader is told of
// them at once, and an ordinary line carries no "repeats" at all.
void TestLogsRepeats() {
  LogRing log(10);
  log.AppendCollapsed(LogLevel::Error, "dial 1.2.3.4:443: timeout");
  log.AppendCollapsed(LogLevel::Error, "dial 1.2.3.4:444: timeout");
  log.AppendCollapsed(LogLevel::Error, "dial 1.2.3.4:445: timeout");
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);
  const json response = Send(handler, R"({"cmd":"box_logs","since":0})");
  CHECK(response["entries"].size() == 2 && response["next"] == 2);
  if (response["entries"].size() == 2) {
    CHECK(!response["entries"][0].contains("repeats"));
    CHECK(response["entries"][1]["repeats"] == 2);
    CHECK(response["entries"][1]["message"] == "dial 1.2.3.4:445: timeout");
  }
}

void TestReaderBehindRingDrop() {
  LogRing log(2);
  for (int i = 0; i < 5; ++i) {
    log.Append(LogLevel::Info, "x");
  }
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);
  // Lines 1-3 were dropped: a reader at 1 gets what survived, not an error.
  const json response = Send(handler, R"({"cmd":"box_logs","since":1})");
  CHECK(response["entries"].size() == 2 && response["next"] == 5);
}

void TestReaderAheadAfterRestart() {
  LogRing log(10);
  log.Append(LogLevel::Info, "first");
  log.Append(LogLevel::Warn, "second");
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);
  // A tray that read up to 40 before the service restarted gets the new
  // service's lines from the start instead of waiting for seq 41.
  const json response = Send(handler, R"({"cmd":"box_logs","since":40})");
  CHECK(response["entries"].size() == 2 && response["next"] == 2);
  CHECK(response["entries"][0]["message"] == "first");
}

void TestResumeAfterSleep() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);

  CHECK(!handler.ResumeAfterSleep().replayed);  // nothing started yet

  CHECK(Send(handler, R"({"cmd":"box_start","config":{"a":1}})").value("cmd", "") == "box_started");
  core.startedWith.clear();
  const auto replay = handler.ResumeAfterSleep();
  CHECK(replay.replayed && replay.stopError.empty() && replay.startError.empty());
  CHECK(core.running && core.startedWith == R"({"a":1})");

  // A start that fails after resume keeps the config for the next one.
  core.startError = "no network yet";
  const auto failed = handler.ResumeAfterSleep();
  CHECK(failed.replayed && failed.startError == "no network yet" && lastConfig.has_value());
  core.startError.clear();

  // After an explicit stop the user wants it off: resume leaves it off.
  CHECK(Send(handler, R"({"cmd":"box_stop"})").value("cmd", "") == "box_stopped");
  CHECK(!handler.ResumeAfterSleep().replayed && !core.running);

  // No core at all: nothing to replay.
  std::optional<std::string> noCoreConfig = std::string("{}");
  ControlHandler noCore(nullptr, log, noCoreConfig);
  CHECK(!noCore.ResumeAfterSleep().replayed && !noCore.RetryAfterSleep().replayed);
}

// A start that failed after a wake-up is owed: tried again till it's done, or
// till the tray says otherwise.
void TestResumeIsTriedAgain() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  ControlHandler handler(&core, log, lastConfig);
  const std::string start = R"({"cmd":"box_start","config":{"a":1}})";
  const std::string other = R"({"cmd":"box_start","config":{"a":2}})";
  const auto wakeUpInVain = [&] {
    core.startError.clear();
    Send(handler, R"({"cmd":"box_stop"})");
    CHECK(Send(handler, start).value("cmd", "") == "box_started");
    core.startError = "no network yet";
    CHECK(handler.ResumeAfterSleep().startError == "no network yet" && !core.running);
  };

  // Nothing is owed before a wake-up, nor after one that went well.
  CHECK(!handler.RetryAfterSleep().replayed);
  CHECK(Send(handler, start).value("cmd", "") == "box_started");
  CHECK(handler.ResumeAfterSleep().startError.empty());
  CHECK(!handler.RetryAfterSleep().replayed && core.running);

  // In vain, in vain, done - and over.
  wakeUpInVain();
  auto again = handler.RetryAfterSleep();
  CHECK(again.replayed && again.startError == "no network yet" && again.stopError.empty());
  core.startError.clear();
  core.startedWith.clear();
  again = handler.RetryAfterSleep();
  CHECK(again.replayed && again.startError.empty() && core.running && core.startedWith == R"({"a":1})");
  CHECK(!handler.RetryAfterSleep().replayed);

  // Turned off meanwhile: stays off.
  wakeUpInVain();
  CHECK(Send(handler, R"({"cmd":"box_stop"})").value("cmd", "") == "box_stopped");
  core.startError.clear();
  CHECK(!handler.RetryAfterSleep().replayed && !core.running);

  // The tray asks for the same and gets no further: still owed. It got there: over.
  wakeUpInVain();
  CHECK(IsError(Send(handler, start), "no network yet"));
  CHECK(handler.RetryAfterSleep().replayed);
  core.startError.clear();
  CHECK(Send(handler, start).value("cmd", "") == "box_started");
  CHECK(!handler.RetryAfterSleep().replayed && core.running);

  // Another config: the tray's to bring up, not the old one's to come back.
  wakeUpInVain();
  CHECK(IsError(Send(handler, other), "no network yet"));
  core.startError.clear();
  CHECK(!handler.RetryAfterSleep().replayed && !core.running);

  // The box didn't go, and runs: nothing is owed for the start it was refused.
  CHECK(Send(handler, start).value("cmd", "") == "box_started");
  core.stuck = true;
  core.stopError = "didn't stop";
  const auto stuck = handler.ResumeAfterSleep();
  CHECK(stuck.stopError == "didn't stop" && stuck.startError == "already running");
  CHECK(!handler.RetryAfterSleep().replayed && core.running);
  core.stuck = false;
  core.stopError.clear();

  // What is thrown is an error like any other: these threads have nobody to catch it.
  core.throws = true;
  CHECK(handler.ResumeAfterSleep().startError == "the service failed on it: the core threw");
  CHECK(handler.RetryAfterSleep().startError == "the service failed on it: the core threw");
  core.throws = false;
  CHECK(handler.RetryAfterSleep().startError.empty() && core.running);

  // Soon at first, then every five seconds for two minutes, then once a minute.
  using std::chrono::seconds;
  CHECK(ControlHandler::RetryPause(1) == seconds(1) && ControlHandler::RetryPause(2) == seconds(2));
  CHECK(ControlHandler::RetryPause(3) == seconds(5) && ControlHandler::RetryPause(26) == seconds(5));
  CHECK(ControlHandler::RetryPause(27) == seconds(60) && ControlHandler::RetryPause(100000) == seconds(60));
}

// The kill switch across sleep: its persistent filters are not the core's, so
// restarting the core must neither lift nor rebuild them - including when the
// restart fails (no network yet) and after an explicit stop.
void TestResumeKeepsKillSwitch() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeKillSwitch killSwitch;
  ControlHandler handler(&core, log, lastConfig, {}, &killSwitch);

  CHECK(Send(handler, R"({"cmd":"kill_switch","enabled":true})").value("active", false) == true);
  CHECK(Send(handler, R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})")
            .value("cmd", "") == "box_started");
  const int appliedBefore = killSwitch.applied;
  const auto rulesBefore = killSwitch.last;
  CHECK(killSwitch.active && !rulesBefore.empty());

  const auto replay = handler.ResumeAfterSleep();
  CHECK(replay.replayed && replay.startError.empty());
  CHECK(killSwitch.active && killSwitch.applied == appliedBefore);

  // A failed start: the filters stay, the tunnel's addresses stay in them.
  core.startError = "no network yet";
  CHECK(handler.ResumeAfterSleep().startError == "no network yet");
  CHECK(killSwitch.active && killSwitch.applied == appliedBefore);
  const json stats = Send(handler, R"({"cmd":"box_stats"})");
  CHECK(stats.value("kill_switch", false) == true);
  core.startError.clear();

  // The next try, once the network is back, brings the core up again under the same filters.
  CHECK(handler.ResumeAfterSleep().startError.empty() && core.running);
  CHECK(killSwitch.active && killSwitch.last.size() == rulesBefore.size());

  // After an explicit stop nothing is replayed, and the filters still hold
  // (that is the point of a kill switch: off VPN means no leaks, not open).
  CHECK(Send(handler, R"({"cmd":"box_stop"})").value("cmd", "") == "box_stopped");
  CHECK(!handler.ResumeAfterSleep().replayed);
  CHECK(killSwitch.active);
}

bool TunnelLetOut(const FakeKillSwitch& killSwitch) {
  return std::any_of(killSwitch.last.begin(), killSwitch.last.end(),
                     [](const auto& r) { return r.permit && !r.localPrefixes.empty(); });
}

std::size_t Logged(LogRing& log, std::string_view start) {
  const auto entries = log.Since(0);
  return static_cast<std::size_t>(std::count_if(entries.begin(), entries.end(),
                                                [&](const auto& entry) { return entry.message.starts_with(start); }));
}

// Windows can't say whether the filters are there (its filtering engine isn't
// up yet, or is on its way down): not the same as "none".
void TestFiltersUnknown() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeKillSwitch killSwitch;
  FakeUpdates updates;
  const std::string off = R"({"cmd":"kill_switch","enabled":false})";
  const std::string on = R"({"cmd":"kill_switch","enabled":true})";
  {
    ControlHandler before(&core, log, lastConfig, {}, &killSwitch);
    CHECK(Send(before, on).value("active", false));
  }
  updates.Hold(true);
  killSwitch.unknown = true;
  ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
  handler.CheckFiltersEvery(std::chrono::milliseconds(0));
  // The mark of the update stays: whether it's left over isn't known either.
  CHECK(updates.held.has_value());
  // Neither "off" nor "on" is said to be done, and nothing is put over them blindly.
  const int applied = killSwitch.applied;
  const std::string unknown = "Windows' filtering engine doesn't say which filters are in place";
  CHECK(IsError(Send(handler, off), unknown) && IsError(Send(handler, on), unknown));
  CHECK(killSwitch.applied == applied && killSwitch.active && updates.held);
  CHECK(!Send(handler, R"({"cmd":"box_stats"})").value("kill_switch", true));

  // It answers again: the filters are the kill switch's, the update's hold goes on.
  killSwitch.unknown = false;
  CHECK(Send(handler, R"({"cmd":"box_stats"})").value("kill_switch", false));
  CHECK(Send(handler, off).value("held", false) && killSwitch.active && updates.held);
}

// Something else took the filters off - `--unblock`, a tool that sweeps them:
// not said to be on any longer, and up again when the tray asks.
void TestFiltersGone() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeKillSwitch killSwitch;
  ControlHandler handler(&core, log, lastConfig, {}, &killSwitch);
  const std::string on = R"({"cmd":"kill_switch","enabled":true})";
  const std::string stats = R"({"cmd":"box_stats"})";
  const std::string gone = "the kill switch's filters are gone";
  CHECK(Send(handler, on).value("active", false));
  const int applied = killSwitch.applied;

  // Not looked at on every ask: the tray's come once a second.
  killSwitch.active = false;
  CHECK(Send(handler, stats).value("kill_switch", false) && Logged(log, gone) == 0);
  handler.CheckFiltersEvery(std::chrono::milliseconds(0));
  CHECK(!Send(handler, stats).value("kill_switch", true));
  CHECK(!Send(handler, stats).value("kill_switch", true) && Logged(log, gone) == 1);
  CHECK(killSwitch.applied == applied);  // whether they are wanted is the tray's to say
  CHECK(Send(handler, on).value("active", false) && killSwitch.active && killSwitch.applied == applied + 1);
  CHECK(Send(handler, stats).value("kill_switch", false));

  // In doubt they are taken to be where they were.
  killSwitch.unknown = true;
  CHECK(Send(handler, stats).value("kill_switch", false) && Logged(log, gone) == 1);
}

// The filters not renewed over a new config's tunnel: the VPN ran, and the
// kill switch let nothing into it till one of the two was turned off and on.
void TestFiltersRenewed() {
  LogRing log(20);
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeKillSwitch killSwitch;
  ControlHandler handler(&core, log, lastConfig, {}, &killSwitch);
  handler.CheckFiltersEvery(std::chrono::milliseconds(0));
  const std::string on = R"({"cmd":"kill_switch","enabled":true})";
  const std::string stats = R"({"cmd":"box_stats"})";
  const std::string start = R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})";
  const std::string failure = "the kill switch's filters aren't renewed: busy";
  CHECK(Send(handler, on).value("active", false) && !TunnelLetOut(killSwitch));

  killSwitch.error = "busy";
  const json started = Send(handler, start);
  CHECK(started.value("cmd", "") == "box_started" && started.value("kill_switch_error", "") == "busy");
  // Tried at every look, said once.
  const int tried = killSwitch.applied;
  Send(handler, stats);
  Send(handler, stats);
  CHECK(killSwitch.applied == tried + 2 && Logged(log, failure) == 1 && !TunnelLetOut(killSwitch));
  killSwitch.error.clear();
  Send(handler, stats);
  CHECK(TunnelLetOut(killSwitch) && killSwitch.applied == tried + 3);
  Send(handler, stats);
  CHECK(killSwitch.applied == tried + 3);  // done

  // The tray's own ask renews them too, the same as before or not.
  Send(handler, R"({"cmd":"box_stop"})");
  killSwitch.error = "busy";
  CHECK(Send(handler, R"({"cmd":"box_start","config":{"inbounds":[]}})").value("kill_switch_error", "") == "busy");
  CHECK(IsError(Send(handler, on), "busy") && Logged(log, failure) == 2);
  killSwitch.error.clear();
  CHECK(Send(handler, on).value("active", false) && !TunnelLetOut(killSwitch));
}

// The service's start: the filters found are made anew, a config to start or
// not - they name the core by its volume, whose number may have changed.
void TestFiltersAtBoot() {
  LogRing log(10);
  FakeCore core;
  FakeKillSwitch killSwitch;
  std::optional<std::string> before = R"({"inbounds":[{"type":"tun","address":["10.9.0.1/30"]}]})";
  CHECK(Send(*std::make_unique<ControlHandler>(&core, log, before, sovereign::service::CommandObserver{}, &killSwitch),
             R"({"cmd":"kill_switch","enabled":true,"allow_lan":false})")
            .value("active", false));
  CHECK(TunnelLetOut(killSwitch));

  // No config kept for the boot, or none that starts: over no tunnel.
  {
    std::optional<std::string> lastConfig;
    FakeBootStore boot;
    ControlHandler service(&core, log, lastConfig, {}, &killSwitch, &boot);
    const int applied = killSwitch.applied;
    CHECK(!service.StartAtBoot().tried);
    CHECK(killSwitch.applied == applied + 1 && killSwitch.active && !TunnelLetOut(killSwitch));
    CHECK(!service.StartAtBoot().tried && killSwitch.applied == applied + 1);  // once
    const json stats = Send(service, R"({"cmd":"box_stats"})");
    CHECK(stats.value("kill_switch", false) && !stats.value("kill_switch_lan", true));  // as it was set
  }
  {
    std::optional<std::string> lastConfig;
    FakeBootStore boot;
    boot.kept = R"({"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]})";
    ControlHandler service(&core, log, lastConfig, {}, &killSwitch, &boot);
    const int applied = killSwitch.applied;
    // The core starts under filters that let it out, then its tunnel is let out.
    int byStart = 0;
    core.onStart = [&] { byStart = killSwitch.applied; };
    CHECK(service.StartAtBoot().error.empty());
    CHECK(byStart == applied + 1 && killSwitch.applied == applied + 2 && TunnelLetOut(killSwitch));
    core.onStart = {};
  }
  // Nothing in place: nothing is put up.
  {
    std::optional<std::string> lastConfig;
    FakeBootStore boot;
    FakeKillSwitch none;
    ControlHandler service(&core, log, lastConfig, {}, &none, &boot);
    CHECK(!service.StartAtBoot().tried && none.applied == 0);
  }
}

// The box restarted by the tray itself or after a sleep, the kill switch off:
// nothing goes out by the real address between the old box and the new one.
void TestRestartHold() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeKillSwitch killSwitch;
  FakeLanGuard hold(&killSwitch);
  ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, nullptr, nullptr, nullptr, &hold);
  const auto client = std::make_shared<int>(1);
  const auto ask = [&](const std::string& request) { return json::parse(handler.Handle(request, "S-1-5-21-1", client)); };
  const auto is = [](const json& answer, std::string_view cmd) { return answer.value("cmd", "") == cmd; };
  const std::string start = R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})";
  const std::string restart = R"({"cmd":"box_stop","restart":true})";
  bool heldAtStop = false;
  bool heldAtStart = false;
  core.onStop = [&] { heldAtStop = hold.holding; };
  core.onStart = [&] { heldAtStart = hold.holding; };

  // Nothing runs: there's nothing to restart, and nothing is shut.
  CHECK(is(ask(restart), "box_stopped"));
  CHECK(hold.held == 0 && !heldAtStop);

  // Shut before the old box goes, till the new one is up - for the client that
  // asked, and for a while only.
  CHECK(is(ask(start), "box_started"));
  CHECK(hold.held == 0 && !heldAtStart);
  CHECK(is(ask(restart), "box_stopped"));
  CHECK(heldAtStop && hold.holding && hold.holder == client && hold.limit == ControlHandler::kRestartHold);
  // The kill switch's own set: the core out, the tunnel, everything else shut.
  CHECK(std::any_of(hold.last.begin(), hold.last.end(), [](const auto& r) { return r.permit && r.coreApp; }));
  CHECK(std::any_of(hold.last.begin(), hold.last.end(), [](const auto& r) { return r.permit && !r.localPrefixes.empty(); }));
  CHECK(std::any_of(hold.last.begin(), hold.last.end(),
                    [](const auto& r) { return !r.permit && r.remotePrefixes.empty() && !r.remotePort; }));
  // Out only: with the switch off who gets to the PC is as the user has it.
  CHECK(std::none_of(hold.last.begin(), hold.last.end(), [](const auto& r) { return r.inbound; }));
  CHECK(is(ask(start), "box_started"));
  CHECK(heldAtStart && !hold.holding && !killSwitch.active);

  // A start that fails: the switch is off, so the internet is the user's again.
  CHECK(is(ask(restart), "box_stopped"));
  core.startError = "no network yet";
  CHECK(IsError(ask(start), "no network yet"));
  CHECK(heldAtStart && !hold.holding);
  core.startError.clear();

  // Turned off by the user, at once or while a restart is on its way: not held.
  CHECK(is(ask(start), "box_started"));
  const int before = hold.held;
  CHECK(is(ask(R"({"cmd":"box_stop"})"), "box_stopped"));
  CHECK(!heldAtStop && hold.held == before);
  CHECK(is(ask(start), "box_started"));
  CHECK(is(ask(restart), "box_stopped") && hold.holding);
  CHECK(is(ask(R"({"cmd":"box_stop","restart":false})"), "box_stopped") && !hold.holding);

  // A stop that fails leaves the box, and nothing held.
  CHECK(is(ask(start), "box_started"));
  core.stopError = "didn't stop";
  CHECK(IsError(ask(restart), "didn't stop"));
  CHECK(heldAtStop && !hold.holding);
  core.stopError.clear();
  CHECK(is(ask(restart), "box_stopped"));

  // Not a boolean: refused, the box left alone.
  CHECK(is(ask(start), "box_started"));
  CHECK(IsError(ask(R"({"cmd":"box_stop","restart":1})"), "restart must be a boolean"));
  CHECK(core.running && lastConfig.has_value());

  // Can't be held: the restart goes all the same, and the log says so.
  hold.error = "access denied";
  CHECK(is(ask(restart), "box_stopped") && !hold.holding);
  const json entries = ask(R"({"cmd":"box_logs","since":0})")["entries"];
  CHECK(!entries.empty() &&
        entries.back().value("message", "") == "the internet isn't held over the restart: access denied");
  hold.error.clear();
  CHECK(is(ask(start), "box_started"));

  // The kill switch on: its own filters stay, nothing more is needed.
  CHECK(ask(R"({"cmd":"kill_switch","enabled":true})").value("active", false));
  const int withSwitch = hold.held;
  CHECK(is(ask(restart), "box_stopped") && hold.held == withSwitch && killSwitch.active);
  CHECK(is(ask(start), "box_started"));
  // Only the local network closed: the internet isn't shut by that, so held -
  // with the network as closed as it was.
  CHECK(ask(R"({"cmd":"kill_switch","enabled":false,"lan_closed":true})").value("lan_closed", false));
  CHECK(is(ask(restart), "box_stopped") && hold.holding);
  CHECK(std::any_of(hold.last.begin(), hold.last.end(), [](const auto& r) { return !r.permit && r.name == "LAN out: closed"; }));
  // Switched on while held: over with the start, the kill switch's set in force by then.
  CHECK(ask(R"({"cmd":"kill_switch","enabled":true})").value("active", false));
  const int applied = killSwitch.applied;
  CHECK(is(ask(start), "box_started"));
  CHECK(!hold.holding && hold.appliedWhenReleased == applied + 1);
  CHECK(is(ask(R"({"cmd":"kill_switch","enabled":false})"), "kill_switch"));

  // After a sleep: held for the service itself till the start is done - one
  // that failed is tried again, and the hold ends by itself (its limit).
  const auto self = std::make_shared<int>(2);
  heldAtStop = false;
  heldAtStart = false;
  int asked = hold.held;
  CHECK(handler.ResumeAfterSleep(self).startError.empty());
  CHECK(hold.held == asked + 1 && heldAtStop && heldAtStart && !hold.holding);
  core.startError = "no network yet";
  CHECK(handler.ResumeAfterSleep(self).startError == "no network yet" && hold.holding);
  CHECK(hold.holder == self && hold.limit == ControlHandler::kRestartHold);
  asked = hold.held;
  CHECK(handler.RetryAfterSleep().startError == "no network yet" && hold.holding);
  CHECK(IsError(ask(start), "no network yet") && hold.holding);  // the tray's own try at the same
  CHECK(hold.held == asked);                                      // not held anew: the limit is the wake-up's
  core.startError.clear();
  heldAtStart = false;
  CHECK(handler.RetryAfterSleep().startError.empty() && heldAtStart && !hold.holding);
  // Turned off meanwhile, or another config that doesn't start: the internet is the user's again.
  core.startError = "no network yet";
  CHECK(!handler.ResumeAfterSleep(self).startError.empty() && hold.holding);
  CHECK(is(ask(R"({"cmd":"box_stop"})"), "box_stopped") && !hold.holding);
  core.startError.clear();
  CHECK(is(ask(start), "box_started"));
  core.startError = "no network yet";
  CHECK(!handler.ResumeAfterSleep(self).startError.empty() && hold.holding);
  CHECK(IsError(ask(R"({"cmd":"box_start","config":{"a":2}})"), "no network yet") && !hold.holding);
  core.startError.clear();
  CHECK(is(ask(start), "box_started"));

  // A box without a TUN: the traffic was never its to hold.
  CHECK(is(ask(R"({"cmd":"box_stop"})"), "box_stopped"));
  CHECK(is(ask(R"({"cmd":"box_start","config":{"inbounds":[{"type":"mixed","listen_port":2080}]}})"), "box_started"));
  asked = hold.held;
  CHECK(is(ask(restart), "box_stopped") && hold.held == asked);
}

void TestLogsCarryTime() {
  LogRing log(10);
  const auto before = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  log.Append(LogLevel::Info, "x");
  std::optional<std::string> lastConfig;
  ControlHandler handler(nullptr, log, lastConfig);
  const json response = Send(handler, R"({"cmd":"box_logs"})");
  const json& time = response["entries"][0]["time"];
  CHECK(time.is_number_integer() && time.get<std::int64_t>() >= before &&
        time.get<std::int64_t>() < before + 60'000);
}

void TestUpdateInstall() {
  LogRing log(10);
  std::optional<std::string> lastConfig;
  FakeUpdates updates;
  ControlHandler handler(nullptr, log, lastConfig, {}, nullptr, nullptr, &updates);

  const json ok = Send(
      handler,
      R"({"cmd":"update_install","version":"0.5.46","installer":"C:\\t\\s.exe","session":3,"release":"abc"})");
  CHECK(ok.value("cmd", "") == "update_install");
  CHECK(updates.asked && updates.asked->version == "0.5.46" && updates.asked->installer == "C:\\t\\s.exe" &&
        updates.asked->session == 3 && updates.asked->signedRelease == "abc");

  // The runner's refusal (a checksum that doesn't match...) reaches the tray as it is.
  updates.error = "установщик не совпал с контрольной суммой";
  const std::string asked = R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":"abc"})";
  CHECK(IsError(Send(handler, asked), updates.error));

  // Malformed: the runner is never asked.
  updates.asked.reset();
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":5,"installer":"x","session":1})"),
                "version and installer must be strings"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"","session":1})"),
                "version and installer must be strings"));
  const std::string longPath(ControlHandler::kMaxInstallerPathBytes + 1, 'a');
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":")" + longPath +
                                  R"(","session":1})"),
                "version and installer must be strings"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":-1})"),
                "session must be a session id"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":4294967296})"),
                "session must be a session id"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x"})"),
                "session must be a session id"));
  CHECK(!updates.asked);

  // The signed description: missing, empty (the unsigned way there was before 0.6.113), not a string or a
  // huge one is refused, and the runner is never asked.
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1})"),
                "release must be a signed description"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":""})"),
                "release must be a signed description"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":null})"),
                "release must be a signed description"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":1})"),
                "release must be a signed description"));
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":{}})"),
                "release must be a signed description"));
  const std::string huge(ControlHandler::kMaxSignedReleaseBytes + 1, 'a');
  CHECK(IsError(Send(handler, R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":")" +
                                  huge + R"("})"),
                "release must be a signed description"));
  CHECK(!updates.asked);

  // A service without a runner (tests, older wiring) says so.
  ControlHandler none(nullptr, log, lastConfig);
  CHECK(IsError(Send(none, asked), "updates unavailable"));
}

// An update with nothing for the kill switch to hold, or none coming after
// all: the filters stay as they were.
void TestUpdateLeavesKillSwitch() {
  LogRing log(10);
  const std::string install = R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":"abc"})";
  const std::string start = R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})";

  // The box stopped: nothing to hold (the real address is what the user chose).
  {
    std::optional<std::string> lastConfig;
    FakeCore core;
    FakeKillSwitch killSwitch;
    FakeUpdates updates;
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    CHECK(Send(handler, install).value("held", true) == false);
    CHECK(killSwitch.applied == 0 && !updates.held && !updates.heldAtInstall);
  }
  // The kill switch already on: nothing more to do either.
  {
    std::optional<std::string> lastConfig;
    FakeCore core;
    FakeKillSwitch killSwitch;
    FakeUpdates updates;
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    Send(handler, start);
    Send(handler, R"({"cmd":"kill_switch","enabled":true})");
    const int applied = killSwitch.applied;
    CHECK(Send(handler, install).value("held", true) == false);
    CHECK(killSwitch.applied == applied && !updates.held);
  }
  // The installer refused: the filters go, as they were.
  {
    std::optional<std::string> lastConfig;
    FakeCore core;
    FakeKillSwitch killSwitch;
    FakeUpdates updates;
    updates.error = "установщик не запустился";
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    Send(handler, start);
    CHECK(IsError(Send(handler, install), updates.error));
    CHECK(updates.heldAtInstall && !updates.held && !killSwitch.active);
    CHECK(Send(handler, R"({"cmd":"box_stats"})").value("kill_switch", true) == false);
  }
  // It threw: the same, or the machine would stay shut with no update coming.
  {
    std::optional<std::string> lastConfig;
    FakeCore core;
    FakeKillSwitch killSwitch;
    FakeUpdates updates;
    updates.throws = true;
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    Send(handler, start);
    CHECK(IsError(Send(handler, install), "the update failed: no memory for it"));
    CHECK(updates.heldAtInstall && !updates.held && !killSwitch.active);
  }
}

// The VPN on, the kill switch off: an update holds it on till the new
// service's box is up - nothing goes out by the real address meanwhile.
void TestUpdateHoldsKillSwitch() {
  LogRing log(10);
  const std::string install = R"({"cmd":"update_install","version":"0.5.46","installer":"x","session":1,"release":"abc"})";
  const std::string start = R"({"cmd":"box_start","config":{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}})";
  const std::string off = R"({"cmd":"kill_switch","enabled":false})";

  // Held: on before the installer runs.
  std::optional<std::string> lastConfig;
  FakeCore core;
  FakeKillSwitch killSwitch;
  FakeUpdates updates;
  {
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    Send(handler, start);
    CHECK(Send(handler, install).value("held", false) == true);
    CHECK(updates.heldAtInstall && updates.held && killSwitch.active);
    CHECK(Send(handler, R"({"cmd":"box_stats"})").value("kill_switch", false) == true);
    // The old tray, not killed yet, asks it off: the box running is the old
    // one, about to stop - still held.
    const json answer = Send(handler, off);
    CHECK(answer.value("held", false) == true && answer.value("active", false) == true && killSwitch.active);
  }

  // The installer's service: filters and the mark found, no box yet.
  lastConfig.reset();
  {
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    CHECK(Send(handler, off).value("held", false) == true && killSwitch.active && updates.held);
    // The new box up: the next ask lets go, and the mark goes with it.
    core.running = false;  // the old service's box went with it
    CHECK(Send(handler, start).value("cmd", "") == "box_started");
    const json answer = Send(handler, off);
    CHECK(answer.value("held", true) == false && answer.value("active", true) == false);
    CHECK(!killSwitch.active && !updates.held);
  }

  // The box never came back: after kUpdateHold it lets go anyway.
  lastConfig.reset();
  killSwitch.active = true;
  updates.held = std::chrono::system_clock::now() - ControlHandler::kUpdateHold - std::chrono::seconds(1);
  {
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    CHECK(Send(handler, off).value("held", true) == false && !killSwitch.active && !updates.held);
  }

  // A mark without filters (someone lifted them, --unblock) is left over: cleared.
  updates.Hold(true);
  {
    ControlHandler handler(&core, log, lastConfig, {}, &killSwitch, nullptr, &updates);
    CHECK(!updates.held);
  }
}

// Seals by tagging with the owner and reversing: enough to tell whose a blob
// is and that the handler carries bytes both ways untouched.
class FakeSealer final : public sovereign::service::ISealer {
 public:
  std::optional<std::string> Seal(std::string_view data, std::string_view owner) override {
    if (fail) {
      return std::nullopt;
    }
    std::string blob = std::string(owner) + '|';
    blob.append(data.rbegin(), data.rend());
    return blob;
  }
  std::expected<std::string, sovereign::service::UnsealError> Unseal(std::string_view blob,
                                                                     std::string_view owner) override {
    if (busy) {
      return std::unexpected(sovereign::service::UnsealError::NotNow);
    }
    const std::string prefix = std::string(owner) + '|';
    if (!blob.starts_with(prefix)) {
      return std::unexpected(sovereign::service::UnsealError::Refused);
    }
    const std::string_view body = blob.substr(prefix.size());
    return std::string(body.rbegin(), body.rend());
  }
  bool fail = false;
  bool busy = false;  // Windows can't just now, whatever the blob
};

void TestBase64() {
  namespace base64 = sovereign::base64;
  // RFC 4648, section 10.
  const std::vector<std::pair<std::string, std::string>> vectors{
      {"", ""},         {"f", "Zg=="},         {"fo", "Zm8="},        {"foo", "Zm9v"},
      {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}};
  for (const auto& [plain, encoded] : vectors) {
    CHECK(base64::Encode(plain) == encoded);
    CHECK(base64::Decode(encoded) == plain);
  }
  std::string bytes;
  for (int i = 0; i < 256; ++i) {
    bytes += static_cast<char>(i);
  }
  CHECK(base64::Decode(base64::Encode(bytes)) == bytes);
  // Only what Encode writes: no missing padding, no URL alphabet, no spaces,
  // no padding inside, no bits left over.
  for (const char* bad : {"Zg=", "Zg", "Zh==", "Zm9=", "Zm9v\n", " Zm9v", "Zm=v", "Zg==Zg==", "-_8=", "====", "A==="}) {
    CHECK(!base64::Decode(bad).has_value());
  }
}

void TestSeal() {
  namespace base64 = sovereign::base64;
  LogRing log(10);
  std::optional<std::string> lastConfig;
  const std::string owner = "S-1-5-21-1-2-3-1001";
  const std::string secret = R"({"outbounds":[{"password":"hunter2"}]})";
  const auto seal = [&](ControlHandler& handler, std::string_view data, std::string_view caller) {
    return json::parse(handler.Handle(json{{"cmd", "seal"}, {"data", base64::Encode(data)}}.dump(), caller));
  };
  const auto unseal = [&](ControlHandler& handler, std::string_view blob, std::string_view caller) {
    return json::parse(handler.Handle(json{{"cmd", "unseal"}, {"blob", base64::Encode(blob)}}.dump(), caller));
  };

  {
    ControlHandler handler(nullptr, log, lastConfig);
    CHECK(IsError(seal(handler, secret, owner), "sealing unavailable"));
    CHECK(IsError(unseal(handler, "x", owner), "sealing unavailable"));
  }

  FakeSealer sealer;
  std::vector<std::string> errors;
  ControlHandler handler(
      nullptr, log, lastConfig,
      [&errors](const sovereign::service::CommandRecord& record) { errors.emplace_back(record.error); }, nullptr,
      nullptr, nullptr, &sealer);

  // A client whose user isn't known gets nothing sealed or opened.
  CHECK(IsError(seal(handler, secret, ""), "whose files these are is unknown"));
  CHECK(IsError(unseal(handler, owner + "|x", ""), "whose files these are is unknown"));

  const json sealed = seal(handler, secret, owner);
  CHECK(sealed.value("cmd", "") == "sealed");
  const auto blob = base64::Decode(sealed.value("blob", ""));
  CHECK(blob.has_value() && blob->starts_with(owner + "|"));

  const json opened = unseal(handler, blob.value_or(""), owner);
  CHECK(opened.value("cmd", "") == "unsealed");
  CHECK(base64::Decode(opened.value("data", "")) == secret);

  // Another user's tray, or a blob that isn't one: refused, in the words the tray tells apart.
  CHECK(IsError(unseal(handler, blob.value_or(""), "S-1-5-21-1-2-3-1002"), std::string(ControlHandler::kUnsealRefused)));
  CHECK(IsError(unseal(handler, "garbage", owner), std::string(ControlHandler::kUnsealRefused)));

  // What only didn't work this time isn't said in those words: the tray would
  // give the file up.
  sealer.busy = true;
  CHECK(IsError(unseal(handler, blob.value_or(""), owner), "unsealing failed"));
  sealer.busy = false;
  CHECK(base64::Decode(unseal(handler, blob.value_or(""), owner).value("data", "")) == secret);

  const std::string dataError = "data must be base64 of up to " + std::to_string(ControlHandler::kMaxSealBytes) + " bytes";
  const std::string blobError =
      "blob must be base64 of up to " + std::to_string(ControlHandler::kMaxSealBytes + 4096) + " bytes";
  CHECK(IsError(json::parse(handler.Handle(R"({"cmd":"seal"})", owner)), dataError));
  CHECK(IsError(json::parse(handler.Handle(R"({"cmd":"seal","data":5})", owner)), dataError));
  CHECK(IsError(json::parse(handler.Handle(R"({"cmd":"seal","data":"Zg"})", owner)), dataError));
  CHECK(IsError(json::parse(handler.Handle(R"({"cmd":"unseal","blob":""})", owner)), blobError));
  CHECK(IsError(json::parse(handler.Handle(R"({"cmd":"unseal","blob":"!!!!"})", owner)), blobError));
  const std::string tooBig(ControlHandler::kMaxSealBytes + 1, 'a');
  CHECK(IsError(seal(handler, tooBig, owner), dataError));

  sealer.fail = true;
  CHECK(IsError(seal(handler, secret, owner), "sealing failed"));

  // What the observer (ETW) gets never carries the contents.
  for (const std::string& error : errors) {
    CHECK(error.find("hunter2") == std::string::npos && error.find(base64::Encode(secret)) == std::string::npos);
  }
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) — see the catch below
  try {
    TestMalformedRequests();
    TestEcho();
    TestNoCoreLoaded();
    TestLifecycleAndLastConfig();
    TestCommandRecords();
    TestSha256KnownVectors();
    TestExceptionIsAnswered();
    TestLogsPaging();
    TestLogsLineTooLongForAnAnswer();
    TestLogsSurviveBadUtf8();
    TestLogsRepeats();
    TestReaderBehindRingDrop();
    TestReaderAheadAfterRestart();
    TestLogsCarryTime();
    TestUrlTest();
    TestSelect();
    TestExitIp();
    TestRoute();
    TestSmart();
    TestBoot();
    TestKillSwitch();
    TestLanGuard();
    TestResumeIsTriedAgain();
    TestResumeAfterSleep();
    TestResumeKeepsKillSwitch();
    TestFiltersUnknown();
    TestFiltersGone();
    TestFiltersRenewed();
    TestFiltersAtBoot();
    TestRestartHold();
    TestUpdateInstall();
    TestUpdateLeavesKillSwitch();
    TestUpdateHoldsKillSwitch();
    TestBase64();
    TestSeal();
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  if (sovereign::test::Failures() != 0) {
    return 1;
  }
  std::cout << "OK\n";
  return 0;
}
