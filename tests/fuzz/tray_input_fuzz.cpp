// libFuzzer target: everything the tray does with text it didn't write - a
// subscription body and its headers from the server, the service's pipe
// responses, config.json on disk, a signed release description. None of it may throw or crash on any input
// (the worker thread has nowhere to catch), and the config rewriters must keep
// turning a JSON object into a JSON object. The config merge also keeps its
// promises: one side unchanged gives the other side.

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "app_rules.h"
#include "cache_file.h"
#include "combine.h"
#include "config_sync.h"
#include "delays.h"
#include "diagnostics.h"
#include "dns_times.h"
#include "exit_ip.h"
#include "log_lines.h"
#include "log_level.h"
#include "protocol_choice.h"
#include "routing.h"
#include "server_check.h"
#include "share_links.h"
#include "subscription.h"
#include "update.h"
#include "way_history.h"
#include "way_trace.h"
#include "web_address.h"

namespace {

// A config the merge runs against when the input plays one of its sides.
constexpr std::string_view kSample =
    R"({"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"nl","server":"a","server_port":443}],)"
    R"("route":{"rules":[{"action":"sniff"},{"ip_is_private":true,"outbound":"direct"}],"final":"nl"}})";

void CheckMerge(std::string_view base, std::string_view mine, std::string_view theirs) {
  using namespace sovereign::tray;
  (void)ClassifyArrival(std::string(base), std::string(mine), theirs);
  const auto merged = MergeConfigs(base, mine, theirs);
  const auto isObject = [](std::string_view t) {
    return nlohmann::json::parse(t, nullptr, /*allow_exceptions=*/false).is_object();
  };
  if (!merged) {
    const auto shallow = [](std::string_view t) { return NestingDepth(t) <= kMaxConfigDepth; };
    if (isObject(base) && isObject(mine) && isObject(theirs) && shallow(base) && shallow(mine) && shallow(theirs)) {
      std::abort();
    }
    return;
  }
  if (!isObject(merged->config)) {
    std::abort();
  }
  if ((SameConfig(base, theirs) && !SameConfig(merged->config, mine)) ||
      (SameConfig(base, mine) && !SameConfig(merged->config, theirs))) {
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace sovereign::tray;
  const std::string_view text(reinterpret_cast<const char*>(data), size);

  (void)CheckSubscriptionConfig(text);
  (void)ConfigHasTun(text);
  (void)ParseUpdateInterval(text);
  (void)FindProtocolChoices(text);
  (void)ApplyCoreAuto(AddHostAuto(text));
  (void)ParseLogsResponse(text);
  (void)ParseDelaysResponse(text);
  if (const auto trace = ParseTraceResponse(text)) {
    (void)TraceVerdict(*trace);
    (void)TraceFacts(*trace);
  }
  if (const auto times = ParseDnsResponse(text)) {
    for (const DnsTime& time : times->results) {
      (void)DnsTimeText(*times, {}, time.id);
      if (const auto advice = AdviseDns(*times, time.id); advice && (advice->take == time.id || advice->takeMs <= 0)) {
        std::abort();
      }
    }
  }
  // way-history.json, damaged or edited: what is read is written back the same.
  if (const WayHistory history = ParseWayHistory(text); ParseWayHistory(WayHistoryText(history)) != history) {
    std::abort();
  }
  if (const auto exit = ParseExitIpResponse(text)) {
    (void)HosterOf(exit->host, exit->ip);
  }
  (void)HosterOf(text, "198.51.100.210");
  (void)ParseSignedRelease(text);
  (void)ParseReleaseDescription(text);
  (void)IsUpdateUrl(text);
  (void)InstallerVersion(text);
  (void)sovereign::ParseVersion(text);
  (void)IsHttpsUrl(std::wstring(text.begin(), text.end()));
  (void)UrlHost(std::wstring(text.begin(), text.end()));
  // A host has one name, whatever it was made of; a redirect leads to https or nowhere.
  if (const std::string host = HostName(WideText(text)); HostName(WideText(host)) != host) {
    std::abort();
  }
  if (const auto target = RedirectTarget(L"https://a.example/sub/list?t=1", text); target && !IsHttpsUrl(*target)) {
    std::abort();
  }
  (void)ProviderNotice(text);
  (void)ParseSubscriptionUserinfo(text);

  // What the user pastes, or a QR code holds - keys, Clash YAML, Xray JSON,
  // deep links: the servers found must make a config the tray takes, and
  // base64 must come back as it went.
  const ImportItems items = RecognizeImport(text);
  (void)ParseShareLink(text);
  if (const LinksConfig built = BuildConfig(items); built.config) {
    if (!CheckSubscriptionConfig(*built.config).ok || built.servers == 0 || built.servers > built.found) {
      std::abort();
    }
  }
  if (const LinksConfig subscription = ConfigFromSubscription(text); subscription.config) {
    if (!nlohmann::json::parse(*subscription.config, nullptr, /*allow_exceptions=*/false).is_object()) {
      std::abort();
    }
  }
  // A subscription's config among the configurations that are on, its
  // servers switched off or not, first or after another: a JSON object out,
  // or a reason.
  (void)ListServers(text);
  for (const auto& combined :
       {CombineConfigs({{"a", std::string(text), {"nl"}}}), CombineConfigs({{"a", std::string(text), {}}, {"b", std::string(kSample), {}}}),
        CombineConfigs({{"b", std::string(kSample), {"direct"}}, {"a", std::string(text), {"nl"}}})}) {
    if (combined.config ? !nlohmann::json::parse(*combined.config, nullptr, /*allow_exceptions=*/false).is_object()
                        : combined.error.empty()) {
      std::abort();
    }
  }
  // The server a start failed on: the core's error, or the config it was given.
  for (const auto& failed : {FailedServer(text, kSample), FailedServer("create box: initialize outbound[1]: bad key", text),
                             FailedServer("start box: start outbound/vless[nl]: bad key", text)}) {
    if (failed && failed->tag.empty()) {
      std::abort();
    }
    (void)ServerKey(text, failed ? failed->tag : "nl");
  }
  // A server put right stays as it is the second time.
  if (nlohmann::ordered_json server = nlohmann::ordered_json::parse(text, nullptr, /*allow_exceptions=*/false);
      server.is_object() && NestingDepth(text) <= kMaxConfigDepth) {
    MendServer(server);
    const std::string mended = ServerTrouble(server);
    const nlohmann::ordered_json once = server;
    MendServer(server);
    if (server != once || ServerTrouble(server) != mended) {
      std::abort();
    }
  }
  // What the checks read off the wire: a trace, an address, a STUN answer,
  // a leak report, the service's box_route answer.
  (void)ParseTrace(text);
  (void)ParseQuotedIp(text);
  (void)ParseStunResponse(text, StunId{});
  (void)JudgeDnsLeak(ParseDnsLeak(text));
  if (const auto way = ParseRouteAnswer(text)) {
    (void)JudgeRoutes({SiteWay{.host = std::string(text.substr(0, 16)), .where = {}, .russian = false, .resolved = true, .way = way}},
                      RoutingSettings{});
    (void)JudgeSite({.host = HostIn(text), .where = {}, .russian = false, .resolved = true, .way = way, .blocked = way->blocked},
                    RoutingSettings{}, true, false);
  }
  (void)ClientRuleFor(text, RoutingSettings{});
  if (const std::string program = ProgramIn(text, RoutingSettings{}, {}); !program.empty()) {
    (void)JudgeProgram({.name = program, .path = std::string(text), .running = false, .open = {}}, RoutingSettings{}, true, false);
  }

  // The routing over a config from a subscription, its rules taken, a rule
  // typed, tray.json's routing: a JSON object stays one.
  (void)ImportRules(text);
  (void)ParseRule(text, RouteRule::Action::Direct);
  const RoutingSettings fuzzedRouting =
      RoutingFromJson(nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false));
  for (const RoutingSettings& routing : {RoutingSettings{}, fuzzedRouting}) {
    const std::string routed = ApplyRouting(text, routing, {{"sov-geoip-ru", "x.srs"}, {"sov-ads", "y.srs"}});
    if (nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false).is_object() &&
        !nlohmann::json::parse(routed, nullptr, /*allow_exceptions=*/false).is_object()) {
      std::abort();
    }
  }
  if (DecodeBase64(EncodeBase64(text)) != std::optional<std::string>(text) && !text.empty()) {
    std::abort();
  }

  const bool object = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false).is_object();
  const std::vector<std::string> apps{"app.exe"};
  for (const std::string& rewritten :
       {ApplyProtocolChoice(text, "auto"), ApplyAppRules(text, AppsMode::Exclude, apps),
        ApplyAppRules(text, AppsMode::Include, apps), ApplyCacheFile(text, R"(C:\ProgramData\Sovereign\cache.db)"),
        ApplyLogLevel(text, "debug")}) {
    if (object && !nlohmann::json::parse(rewritten, nullptr, /*allow_exceptions=*/false).is_object()) {
      std::abort();
    }
  }

  // The input as each side of a merge, and - cut in three at 0x1E - as all three.
  CheckMerge(kSample, text, kSample);
  CheckMerge(kSample, kSample, text);
  CheckMerge(text, kSample, kSample);
  if (const auto a = text.find('\x1e'); a != std::string_view::npos) {
    if (const auto b = text.find('\x1e', a + 1); b != std::string_view::npos) {
      CheckMerge(text.substr(0, a), text.substr(a + 1, b - a - 1), text.substr(b + 1));
    }
  }
  return 0;
}
