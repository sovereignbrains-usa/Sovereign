#include "control.h"

#include <nlohmann/json.hpp>

#include "base64.h"
#include "sha256.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <exception>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

namespace sovereign::service {

namespace {

using Json = nlohmann::json;

Json Error(const std::string& message) {
  Json response;
  response["cmd"] = "error";
  response["message"] = message;
  return response;
}

// Core log lines are text from the network side (domains, peer errors) and
// not guaranteed to be valid UTF-8; nlohmann's default dump throws on that.
std::string Dump(const Json& json) {
  return json.dump(-1, ' ', false, Json::error_handler_t::replace);
}

Json StatsResponse(const CoreStats& stats) {
  Json response;
  response["cmd"] = "box_stats";
  response["running"] = stats.running;
  response["uplink"] = stats.uplinkBytes;
  response["downlink"] = stats.downlinkBytes;
  response["connections"] = stats.activeConnections;
  response["generation"] = stats.generation;
  return response;
}

Json LogsResponse(LogRing& log, std::uint64_t since) {
  // A reader ahead of the newest line kept its place from before a service
  // restart (numbering starts over with the service): read from the start,
  // or it would wait for the new numbers to catch up with the old ones.
  if (since > log.LastSeq()) {
    since = 0;
  }
  Json entries = Json::array();
  std::uint64_t next = since;
  bool more = false;
  // Rough fixed cost of the envelope around the entries array.
  std::size_t size = 64;
  for (const LogEntry& entry : log.Since(since)) {
    Json item;
    item["seq"] = entry.seq;
    item["level"] = std::string(LogLevelName(entry.level));
    item["message"] = entry.message;
    item["time"] = entry.timeMs;
    if (entry.repeats > 0) {
      item["repeats"] = entry.repeats;
    }
    std::size_t itemSize = Dump(item).size() + 1;
    // A line that doesn't fit even alone: the ring's limit is in bytes, and one
    // of control characters takes six in the answer for each. It goes cut, or
    // the reader would ask for it again and again and never see the next.
    for (std::string text = entry.message;
         entries.empty() && size + itemSize > ControlHandler::kMaxLogsResponseBytes && !text.empty();) {
      text.resize(text.size() / 2);
      item["message"] = text;
      itemSize = Dump(item).size() + 1;
    }
    if (size + itemSize > ControlHandler::kMaxLogsResponseBytes) {
      more = true;
      break;
    }
    size += itemSize;
    entries.push_back(std::move(item));
    next = entry.seq;
  }
  // Nothing new: point `next` at the newest line so a reader that started
  // behind a ring drop does not keep asking for lines that are gone.
  if (entries.empty() && !more) {
    next = std::max(since, log.LastSeq());
  }
  Json response;
  response["cmd"] = "box_logs";
  response["entries"] = std::move(entries);
  response["next"] = next;
  response["more"] = more;
  return response;
}

bool EndsWith(std::string_view text, std::string_view suffix) {
  return text.size() >= suffix.size() && text.substr(text.size() - suffix.size()) == suffix;
}

// What `call` answers, or what it threw, in words: Handle()'s way for the
// threads of the boot and of the wake-up, where an exception ends the service.
template <typename Call>
std::string Said(const Call& call) {
  try {
    return call();
  } catch (const std::exception& e) {
    return std::string("the service failed on it: ") + e.what();
  }
}

// A host the service may dial for a latency test: a name of the public
// internet or a public IPv4 address. The core dials from the machine, as
// SYSTEM, through any outbound - "direct" included - so a test URL pointing
// inside (loopback, the router, a cloud's metadata address 169.254.169.254, a
// service on a private network) would turn the answer's timing into a probe
// of what only this machine can reach. Names are judged by their form: one a
// resolver turns into a private address isn't caught here.
bool IsPublicTestHost(std::string_view host) {
  if (host.empty() || host.front() == '[') {
    return false;  // IPv6 literals: no probe site needs one
  }
  std::string lower(host);
  std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  while (!lower.empty() && lower.back() == '.') {
    lower.pop_back();  // "localhost." is localhost
  }
  if (lower.empty() || lower.find('.') == std::string::npos) {
    return false;  // "localhost", "router", a NetBIOS name
  }
  for (const std::string_view suffix : {".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet",
                                         ".localdomain", ".home.arpa"}) {
    if (EndsWith(lower, suffix)) {
      return false;
    }
  }
  const std::size_t lastLabel = lower.rfind('.') + 1;
  const bool numeric = std::isdigit(static_cast<unsigned char>(lower[lastLabel])) != 0;
  if (!numeric) {
    return true;  // a name: no TLD starts with a digit
  }
  // Numeric: only plain dotted-quad is understood (not 2130706433, 0x7f.1, 017.0.0.1 - which
  // a resolver reads as an address too), and only a public one.
  std::vector<unsigned> octet;
  for (std::size_t at = 0; at <= lower.size();) {
    const std::size_t dot = lower.find('.', at);
    const std::string_view part =
        std::string_view(lower).substr(at, dot == std::string::npos ? std::string::npos : dot - at);
    if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0') ||
        !std::all_of(part.begin(), part.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
      return false;
    }
    octet.push_back(static_cast<unsigned>(std::stoul(std::string(part))));
    if (octet.back() > 255 || octet.size() > 4) {
      return false;
    }
    at = dot == std::string::npos ? lower.size() + 1 : dot + 1;
  }
  if (octet.size() != 4) {
    return false;
  }
  const unsigned a = octet[0];
  const unsigned b = octet[1];
  const unsigned c = octet[2];
  const bool notPublic = a == 0 || a == 10 || a == 127 || a >= 224 ||  // "this" network, private, loopback, multicast, reserved
                         (a == 100 && b >= 64 && b <= 127) ||          // carrier-grade NAT
                         (a == 169 && b == 254) ||                     // link-local: cloud metadata
                         (a == 172 && b >= 16 && b <= 31) ||           // private
                         (a == 192 && b == 168) ||                     // private
                         (a == 192 && b == 0 && c == 0) ||             // IETF protocol assignments
                         (a == 198 && (b == 18 || b == 19));           // benchmarking: some VPNs' tunnels
  return !notPublic;
}

// A URL for box_urltest: http(s), with a public host (IsPublicTestHost) and no
// user info, nothing that could split a request line - the core dials it as given.
bool IsTestUrl(const Json& url) {
  if (!url.is_string()) {
    return false;
  }
  const std::string& text = url.get_ref<const std::string&>();
  if (text.size() > ControlHandler::kMaxUrlBytes) {
    return false;
  }
  const std::string_view view(text);
  std::size_t host = 0;
  if (view.starts_with("https://")) {
    host = 8;
  } else if (view.starts_with("http://")) {
    host = 7;
  } else {
    return false;
  }
  if (std::any_of(view.begin(), view.end(), [](char c) { return static_cast<unsigned char>(c) <= ' ' || c == 0x7F; })) {
    return false;
  }
  // The authority: up to the first '/', '?' or '#'. "user@host" and a backslash
  // are what URL parsers read differently from one another - not accepted.
  const std::size_t authorityEnd = view.find_first_of("/?#\\", host);
  std::string_view authority = view.substr(host, authorityEnd == std::string_view::npos ? std::string_view::npos : authorityEnd - host);
  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    return false;
  }
  if (authority.front() == '[') {
    return false;
  }
  const std::size_t colon = authority.find(':');
  if (colon != std::string_view::npos) {
    const std::string_view port = authority.substr(colon + 1);
    if (port.empty() || port.size() > 5 || !std::all_of(port.begin(), port.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
      return false;
    }
    authority = authority.substr(0, colon);
  }
  return IsPublicTestHost(authority);
}

}  // namespace

ControlHandler::ControlHandler(ICore* core, LogRing& coreLog,
                               std::optional<std::string>& lastConfig, CommandObserver observer,
                               IKillSwitch* killSwitch, IBootStore* boot, IUpdateRunner* updates,
                               ISealer* sealer, ILanGuard* lanGuard, ILanGuard* restartHold)
    : core_(core),
      coreLog_(coreLog),
      lastConfig_(lastConfig),
      observer_(std::move(observer)),
      killSwitch_(killSwitch),
      boot_(boot),
      updates_(updates),
      sealer_(sealer),
      lanGuard_(lanGuard),
      restartHold_(restartHold) {
  RecallFilters();
}

void ControlHandler::RecallFilters() {
  if (killKnown_) {
    return;
  }
  const std::optional<bool> active = killSwitch_ != nullptr ? killSwitch_->Active() : std::optional(false);
  filtersChecked_ = std::chrono::steady_clock::now();
  if (!active) {
    return;  // the mark of an update's hold stays with what it may be the mark of
  }
  killKnown_ = true;
  killActive_ = *active;
  // Filters in place, from before a restart: what they keep says what they
  // are. Taken for the kill switch's when they keep nothing (a version from
  // before they did) - otherwise a box_start re-applying them would turn a
  // closed network into the kill switch alone, or open it under the kill
  // switch, till the tray told the service again.
  if (killActive_) {
    const std::optional<std::string> kept = killSwitch_->Kept();
    const std::optional<KillSwitchSettings> settings = kept ? ParseKillSwitchSettings(*kept) : std::nullopt;
    if (settings && (settings->enabled || settings->lanClosed)) {
      killSettings_ = *settings;
    } else {
      killSettings_.enabled = true;
    }
    killStale_ = true;
  }
  // An update's hold (update_install): kept while its filters are; a mark
  // without them is left over. A box that came up before they could be found
  // is the one the hold waits for.
  if (updates_ != nullptr) {
    if (killActive_) {
      heldSince_ = updates_->HeldSince();
      heldBoxUp_ = heldSince_ && lastConfig_;
    }
    if (!heldSince_) {
      updates_->Hold(false);
    }
  }
}

std::string ControlHandler::ApplyKillSwitch(const KillSwitchSettings& settings) {
  // Not over what isn't known: "off" would be answered as done with filters
  // of before still there.
  if (!killKnown_) {
    return "Windows' filtering engine doesn't say which filters are in place";
  }
  const std::vector<Prefix> tun = lastConfig_ ? TunPrefixes(*lastConfig_) : std::vector<Prefix>{};
  std::string error = killSwitch_->Apply(BuildKillSwitchRules(settings, tun), KillSwitchSettingsText(settings));
  if (error.empty()) {
    killSettings_ = settings;
    killActive_ = settings.enabled || settings.lanClosed;
    killStale_ = false;
    refreshError_.clear();
  }
  return error;
}

std::string ControlHandler::RefreshFilters() {
  std::string error = ApplyKillSwitch(killSettings_);
  killStale_ = !error.empty();
  if (error != refreshError_) {  // once, not at every try
    coreLog_.Append(LogLevel::Warn, "the kill switch's filters aren't renewed: " + error);
    refreshError_ = error;
  }
  return error;
}

void ControlHandler::CheckFilters() {
  const auto now = std::chrono::steady_clock::now();
  if (killSwitch_ == nullptr || now - filtersChecked_ < filterCheckEvery_) {
    return;
  }
  filtersChecked_ = now;
  RecallFilters();
  if (!killKnown_ || !killActive_) {
    return;
  }
  if (killSwitch_->Active() == false) {
    // Lifted by something else: --unblock, a tool that sweeps filters.
    coreLog_.Append(LogLevel::Warn, "the kill switch's filters are gone: something other than this service lifted them");
    killActive_ = false;
    killStale_ = false;
    if (heldSince_) {
      heldSince_.reset();
      if (updates_ != nullptr) {
        updates_->Hold(false);
      }
    }
    return;
  }
  if (killStale_) {
    RefreshFilters();
  }
}

void ControlHandler::HoldForRestart(ProcessRef holder) {
  if (restartHold_ == nullptr || !lastConfig_ || (killActive_ && killSettings_.enabled)) {
    return;
  }
  const std::vector<Prefix> tun = TunPrefixes(*lastConfig_);
  if (tun.empty()) {
    return;
  }
  // The local network as the settings have it: closed stays closed, and open
  // with the switch off is open to all of it.
  KillSwitchSettings settings = killSettings_;
  settings.enabled = true;
  std::vector<KillSwitchRule> rules = BuildKillSwitchRules(settings, tun);
  // Out only: with the switch off who gets to the PC is as the user has it,
  // and the closed network's own filters stand by themselves.
  std::erase_if(rules, [](const KillSwitchRule& rule) { return rule.inbound; });
  if (const std::string error = restartHold_->Hold(rules, std::move(holder), kRestartHold); !error.empty()) {
    coreLog_.Append(LogLevel::Warn, "the internet isn't held over the restart: " + error);
  }
}

void ControlHandler::EndRestartHold() {
  if (restartHold_ != nullptr) {
    restartHold_->Release();
  }
}

ControlHandler::ResumeOutcome ControlHandler::ResumeAfterSleep(ProcessRef self) {
  const std::scoped_lock lock(stateMutex_);
  ResumeOutcome outcome;
  if (core_ == nullptr || !lastConfig_) {
    return outcome;
  }
  outcome.replayed = true;
  outcome.stopError = Said([&] {
    HoldForRestart(std::move(self));
    return core_->Stop();
  });
  outcome.startError = StartRemembered();
  return outcome;
}

ControlHandler::ResumeOutcome ControlHandler::RetryAfterSleep() {
  const std::scoped_lock lock(stateMutex_);
  ResumeOutcome outcome;
  if (!resumeOwed_ || core_ == nullptr || !lastConfig_) {
    return outcome;
  }
  outcome.replayed = true;
  outcome.startError = StartRemembered();
  return outcome;
}

std::string ControlHandler::StartRemembered() {
  // A failed start keeps lastConfig_: it's tried again, and only an explicit
  // box_stop means "stay off". The kill switch's filters stay as they are:
  // they follow the config's tunnel addresses, and it's the same config.
  std::string error = Said([&] { return core_->Start(*lastConfig_); });
  // A box that runs all the same - the stop before didn't get to it - owes nothing.
  resumeOwed_ = !error.empty() && !core_->Stats().running;
  if (!resumeOwed_) {
    EndRestartHold();
  }
  return error;
}

ControlHandler::BootOutcome ControlHandler::StartAtBoot() {
  const std::scoped_lock lock(stateMutex_);
  BootOutcome outcome;
  if (std::string error = Said([&] {
        StartKept(outcome);
        return std::string();
      });
      !error.empty()) {
    outcome = {.tried = true, .error = std::move(error)};
  }
  return outcome;
}

void ControlHandler::StartKept(BootOutcome& outcome) {
  // The filters found in place are made anew by whoever runs now, a config to
  // start or not: they name this program by the volume it was on, and a
  // machine that starts with another disk may number its volumes otherwise -
  // the core was then shut out by its own kill switch.
  RecallFilters();
  if (killActive_ && killStale_) {
    RefreshFilters();
  }
  if (bootDone_ || core_ == nullptr || boot_ == nullptr) {
    return;
  }
  const auto config = boot_->Load();
  if (!config) {
    bootDone_ = true;
    return;
  }
  outcome.tried = true;
  outcome.error = core_->Start(*config);
  if (outcome.error.empty()) {
    lastConfig_ = *config;  // replayed after sleep, reported by box_stats - as if the tray had started it
    startedAtBoot_ = true;  // but said: a tray that wants it off stops it
    heldBoxUp_ = heldSince_.has_value();
    bootDone_ = true;
    if (killActive_) {
      RefreshFilters();  // over this config's tunnel
    }
  }
}

std::string ControlHandler::Handle(const std::string& request, std::string_view caller, ProcessRef process) {
  const auto started = std::chrono::steady_clock::now();
  Outcome outcome;
  std::string response;
  try {
    response = Dispatch(request, caller, std::move(process), outcome);
  } catch (const std::exception& e) {
    // Said, not dropped: without an answer the tray takes the service for dead.
    outcome.error = std::string("the service failed on it: ") + e.what();
    response = Dump(Error(outcome.error));
  }
  if (observer_) {
    observer_(CommandRecord{
        .cmd = outcome.cmd,
        .requestBytes = request.size(),
        .error = outcome.error,
        .duration = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - started),
    });
  }
  return response;
}

std::string ControlHandler::Dispatch(const std::string& request, std::string_view caller, ProcessRef process,
                                     Outcome& outcome) {
  const auto fail = [&outcome](std::string message) {
    outcome.error = std::move(message);
    return Dump(Error(outcome.error));
  };

  Json parsed;
  try {
    parsed = Json::parse(request);
  } catch (const Json::exception&) {
    // Not only parse_error: a number too big for a double ("1e999") is an
    // out_of_range - found by tests/fuzz/control_fuzz.cpp, the client used to
    // get no answer at all.
    return fail("invalid json");
  }
  if (!parsed.is_object()) {
    return fail("request must be a json object");
  }

  // A cmd that isn't a string is a malformed request. (value() would throw on
  // it - the pipe server caught that, but the client got no answer at all;
  // found by tests/fuzz/control_fuzz.cpp.)
  if (parsed.contains("cmd") && !parsed.at("cmd").is_string()) {
    return fail("cmd must be a string");
  }
  // outcome.cmd only ever points at these literals, never at request text.
  const std::string cmd = parsed.value("cmd", "");
  for (const std::string_view known :
       {"box_ping", "box_start", "box_stop", "box_stats", "box_logs", "box_urltest", "box_delays", "box_exitip",
        "box_sites", "box_speed", "box_trace", "box_dns", "box_select", "box_route", "box_smart", "box_blocked", "box_boot",
        "kill_switch", "update_install", "seal", "unseal"}) {
    if (cmd == known) {
      outcome.cmd = known;
    }
  }
  if (outcome.cmd == "invalid") {
    outcome.cmd = "echo";
  }

  const bool isCoreCommand = cmd == "box_ping" || cmd == "box_start" || cmd == "box_stop" ||
                             cmd == "box_stats" || cmd == "box_urltest" || cmd == "box_delays" ||
                             cmd == "box_exitip" || cmd == "box_sites" || cmd == "box_speed" || cmd == "box_trace" ||
                             cmd == "box_dns" ||
                             cmd == "box_select" || cmd == "box_route" || cmd == "box_smart" || cmd == "box_blocked";
  if (isCoreCommand && core_ == nullptr) {
    return fail("gocore not loaded");
  }

  // The tray's files: never written to the log, nor the error the observer
  // gets - what they hold isn't the service's to know.
  if (cmd == "seal" || cmd == "unseal") {
    const bool sealing = cmd == "seal";
    if (sealer_ == nullptr) {
      return fail("sealing unavailable");
    }
    if (caller.empty()) {
      return fail("whose files these are is unknown");
    }
    const char* field = sealing ? "data" : "blob";
    const auto it = parsed.find(field);
    const std::size_t limit = sealing ? kMaxSealBytes : kMaxSealBytes + 4096;
    if (it == parsed.end() || !it->is_string() || it->get_ref<const std::string&>().size() > (limit + 2) / 3 * 4) {
      return fail(std::string(field) + " must be base64 of up to " + std::to_string(limit) + " bytes");
    }
    std::optional<std::string> bytes = base64::Decode(it->get_ref<const std::string&>());
    if (!bytes || bytes->size() > limit || (!sealing && bytes->empty())) {
      return fail(std::string(field) + " must be base64 of up to " + std::to_string(limit) + " bytes");
    }
    // The refusal is for good, and the tray gives such a file up; anything
    // else only says that it didn't work this time.
    std::string_view why = "sealing failed";
    std::optional<std::string> result;
    if (sealing) {
      result = sealer_->Seal(*bytes, caller);
    } else if (auto opened = sealer_->Unseal(*bytes, caller)) {
      result = std::move(*opened);
    } else {
      why = opened.error() == UnsealError::Refused ? kUnsealRefused : std::string_view("unsealing failed");
    }
    std::fill(bytes->begin(), bytes->end(), '\0');
    if (!result) {
      return fail(std::string(why));
    }
    Json response;
    response["cmd"] = sealing ? "sealed" : "unsealed";
    response[sealing ? "blob" : "data"] = base64::Encode(*result);
    std::fill(result->begin(), result->end(), '\0');
    return Dump(response);
  }

  if (cmd == "box_ping") {
    Json response;
    response["cmd"] = "box_pong";
    response["reply"] = core_->Ping();
    return Dump(response);
  }

  if (cmd == "box_start") {
    const std::scoped_lock lock(stateMutex_);
    if (!parsed.contains("config")) {
      return fail("missing config field");
    }
    const Json atBoot = parsed.value("at_boot", Json());
    if (!atBoot.is_null() && !atBoot.is_boolean()) {
      return fail("at_boot must be a boolean");
    }
    RecallFilters();
    bootDone_ = true;  // the tray's call from here on, a start at boot still pending or not
    // "config" carries a full sing-box config document as a nested JSON
    // object (not a pre-serialized string) — natural for a JSON-over-pipe
    // request. It is re-serialized here because the core takes the config as
    // raw text, same as `sing-box run -c`.
    const std::string configJson = parsed.at("config").dump();
    const std::string error = core_->Start(configJson);
    if (!error.empty()) {
      // The very start a wake-up owes, asked for by the tray too: it goes on
      // being tried, and held for. Another config is the tray's to bring up.
      resumeOwed_ = resumeOwed_ && lastConfig_ == configJson;
      if (!resumeOwed_) {
        EndRestartHold();  // the switch is off: without a VPN the internet is the user's again
      }
      return fail(error);
    }
    lastConfig_ = configJson;
    startedAtBoot_ = false;
    resumeOwed_ = false;
    heldBoxUp_ = heldSince_.has_value();
    Json response;
    response["cmd"] = "box_started";
    // Kept for the next boot, or dropped. Failing to keep it doesn't undo the
    // start - the box runs; it's reported with it.
    if (boot_ != nullptr && atBoot.is_boolean()) {
      if (!atBoot.get<bool>()) {
        boot_->Forget();
      } else if (const std::string bootError = boot_->Save(configJson); !bootError.empty()) {
        response["boot_error"] = bootError;
      }
    }
    // A new config may bring a tunnel of other addresses: the kill switch
    // follows. Its failure doesn't undo the start - it's reported with it, and
    // tried again (CheckFilters).
    if (killSwitch_ != nullptr && killActive_) {
      if (const std::string killError = RefreshFilters(); !killError.empty()) {
        response["kill_switch_error"] = killError;
      }
    }
    EndRestartHold();  // the tunnel is up; last, with the kill switch in force if it's on by now
    return Dump(response);
  }

  if (cmd == "box_stop") {
    const std::scoped_lock lock(stateMutex_);
    const Json restart = parsed.value("restart", Json());
    if (!restart.is_null() && !restart.is_boolean()) {
      return fail("restart must be a boolean");
    }
    // The boot config stays: a stop is the tray's restart as often as the
    // user's off - box_boot {at_boot: false} says the latter.
    bootDone_ = true;
    resumeOwed_ = false;
    if (restart.is_boolean() && restart.get<bool>()) {
      HoldForRestart(std::move(process));
    } else {
      EndRestartHold();  // off after all: the restart it was held for won't come
    }
    const std::string error = core_->Stop();
    // A stop that ended with an error left no box all the same (gocore lets go
    // of it before it closes it): its config kept, the next wake-up from sleep
    // turned the VPN on again after the user turned it off.
    if (error.empty() || !core_->Stats().running) {
      lastConfig_.reset();
      startedAtBoot_ = false;
    }
    if (!error.empty()) {
      EndRestartHold();
      return fail(error);
    }
    Json response;
    response["cmd"] = "box_stopped";
    return Dump(response);
  }

  if (cmd == "box_stats") {
    const std::scoped_lock lock(stateMutex_);
    CheckFilters();
    Json response = StatsResponse(core_->Stats());
    // Where it went, by the outbound a rule picked: the window's live streams.
    // And the names it went to lately, by the same outbounds: the
    // "Маршруты" page's "сейчас:" lines.
    if (response.value("running", false)) {
      const FlowReport report = core_->Flows();
      Json flows = Json::object();
      for (const FlowTotal& flow : report.totals) {
        flows[flow.tag] = Json::array({flow.upBytes, flow.downBytes});
      }
      response["flows"] = std::move(flows);
      Json recent = Json::array();
      for (const RecentSite& site : report.recent) {
        recent.push_back(Json::array({site.host, site.tag, site.program}));
      }
      response["recent"] = std::move(recent);
      response["network"] = report.network;  // the tray measures anew on another one
    }
    // Which config the box runs, without the config itself (it holds keys):
    // the tray compares it with its own config.json and restarts the box on a
    // mismatch - e.g. config.json changed while the tray wasn't running.
    if (lastConfig_) {
      response["config_sha256"] = Sha256Hex(*lastConfig_);
    }
    response["at_boot"] = startedAtBoot_;
    // As Windows has it, not as it was once told (CheckFilters): the tray asks
    // for what it wants on a difference.
    response["kill_switch"] = killActive_ && killSettings_.enabled;
    response["kill_switch_lan"] = killSettings_.allowLan;
    response["lan_closed"] = killActive_ && killSettings_.lanClosed;
    // As it is now, not as asked: the client that asked may be gone, and the
    // lock with it - the tray that comes next puts up its own.
    const bool guarded = lanGuard_ != nullptr && lanGuard_->Holding();
    response["lan_guard"] = guarded;
    response["lan_allowed"] = guarded ? guardAllowed_ : killSettings_.lanAllowed;
    return Dump(response);
  }

  if (cmd == "kill_switch") {
    const std::scoped_lock lock(stateMutex_);
    if (killSwitch_ == nullptr) {
      return fail("kill switch unavailable");
    }
    const Json enabled = parsed.value("enabled", Json());
    const Json allowLan = parsed.value("allow_lan", Json(true));
    const Json lanClosed = parsed.value("lan_closed", Json(false));
    const Json lanGuard = parsed.value("lan_guard", Json(false));
    const Json lanAllowed = parsed.value("lan_allowed", Json::array());
    if (!enabled.is_boolean() || !allowLan.is_boolean() || !lanClosed.is_boolean() || !lanGuard.is_boolean()) {
      return fail("enabled, allow_lan, lan_closed and lan_guard must be booleans");
    }
    const bool guard = lanGuard.get<bool>();
    if (guard && lanClosed.get<bool>()) {
      return fail("lan_closed is for the VPN on, lan_guard for the VPN off: one of the two");
    }
    if (!lanAllowed.is_array() || lanAllowed.size() > kMaxLanAllowed) {
      return fail("lan_allowed must be an array of up to " + std::to_string(kMaxLanAllowed) + " addresses");
    }
    KillSwitchSettings settings{.enabled = enabled.get<bool>(),
                                .allowLan = allowLan.get<bool>(),
                                .lanClosed = lanClosed.get<bool>(),
                                .lanAllowed = {}};
    for (const Json& address : lanAllowed) {
      const auto prefix = address.is_string() ? ParsePrefix(address.get<std::string>()) : std::nullopt;
      if (!prefix) {
        return fail("every lan_allowed entry must be an address or a subnet");
      }
      if (!IsLanPrefix(*prefix)) {
        return fail("every lan_allowed entry must be in the local network (private, link-local or shared ranges)");
      }
      settings.lanAllowed.push_back(address.get<std::string>());
    }
    RecallFilters();
    // Held for an update (update_install): kept on, whatever the tray says,
    // till a box started since - the new VPN is up - or kUpdateHold went by
    // (the box didn't come back: no reason to keep the computer cut off).
    // The tray asks again and again (its kill switch differs), so it lets go
    // on the first ask after either.
    bool held = false;
    if (heldSince_) {
      const auto now = std::chrono::system_clock::now();
      const bool expired = now - *heldSince_ >= kUpdateHold || *heldSince_ - now >= kUpdateHold;
      held = !settings.enabled && !heldBoxUp_ && !expired;
      if (held) {
        settings.enabled = true;
      }
    }
    // From one of the local network's locks to the other the new one goes up
    // first: closed all along. The VPN-off one failing holds up nothing else
    // of the request: the kill switch left on would cut the internet off.
    std::string guardError;
    if (guard) {
      guardError = lanGuard_ == nullptr ? "unavailable"
                                        : lanGuard_->Hold(BuildLanGuardRules(settings.lanAllowed), std::move(process),
                                                          std::nullopt);
      if (guardError.empty()) {
        guardAllowed_ = settings.lanAllowed;
      }
    }
    const bool wantActive = settings.enabled || settings.lanClosed;
    if (settings != killSettings_ || wantActive != killActive_ || !killKnown_ || (wantActive && killStale_)) {
      if (const std::string error = ApplyKillSwitch(settings); !error.empty()) {
        return fail(error);
      }
    }
    if (!guard && lanGuard_ != nullptr) {
      lanGuard_->Release();
    }
    if (heldSince_ && !held) {
      heldSince_.reset();
      if (updates_ != nullptr) {
        updates_->Hold(false);
      }
    }
    if (!guardError.empty()) {
      return fail("the local network's lock: " + guardError);
    }
    Json response;
    response["cmd"] = "kill_switch";
    response["held"] = held;
    response["active"] = killActive_ && killSettings_.enabled;
    response["allow_lan"] = killSettings_.allowLan;
    response["lan_closed"] = killActive_ && killSettings_.lanClosed;
    response["lan_guard"] = guard;
    return Dump(response);
  }

  if (cmd == "box_logs") {
    // The log ring is the service's, not the core's: it keeps answering
    // (with whatever was logged) even when no core is loaded.
    const Json since = parsed.value("since", Json(0));
    if (!since.is_number_unsigned() && !(since.is_number_integer() && since.get<std::int64_t>() >= 0)) {
      return fail("since must be a non-negative integer");
    }
    return Dump(LogsResponse(coreLog_, since.get<std::uint64_t>()));
  }

  if (cmd == "box_urltest") {
    UrlTestRequest test;
    const Json tags = parsed.value("tags", Json());
    if (!tags.is_array() || tags.empty() || tags.size() > kMaxUrlTestTags) {
      return fail("tags must be an array of 1.." + std::to_string(kMaxUrlTestTags) + " outbound tags");
    }
    for (const Json& tag : tags) {
      if (!tag.is_string() || tag.get<std::string>().empty() || tag.get<std::string>().size() > kMaxTagBytes) {
        return fail("every tag must be a non-empty string");
      }
      test.tags.push_back(tag.get<std::string>());
    }
    const Json url = parsed.value("url", Json(std::string(kDefaultUrlTestUrl)));
    if (!IsTestUrl(url)) {
      return fail("url must be an http(s) URL");
    }
    test.url = url.get<std::string>();
    const Json timeout = parsed.value("timeout_ms", Json(kDefaultUrlTestTimeoutMs));
    if (!timeout.is_number_integer() || timeout.get<std::int64_t>() < kMinUrlTestTimeoutMs ||
        timeout.get<std::int64_t>() > kMaxUrlTestTimeoutMs) {
      return fail("timeout_ms must be " + std::to_string(kMinUrlTestTimeoutMs) + ".." +
                  std::to_string(kMaxUrlTestTimeoutMs));
    }
    test.timeout = std::chrono::milliseconds(timeout.get<std::int64_t>());
    const std::string error = core_->StartUrlTest(test);
    if (!error.empty()) {
      return fail(error);
    }
    Json response;
    response["cmd"] = "box_urltest_started";
    return Dump(response);
  }

  if (cmd == "box_delays") {
    Json results = Json::array();
    for (const DelayResult& result : core_->Delays()) {
      Json item;
      item["tag"] = result.tag;
      switch (result.state) {
        case DelayResult::State::Pending: item["pending"] = true; break;
        case DelayResult::State::Ok:
          item["delay"] = result.delayMs;
          item["jitter"] = result.jitterMs;
          item["loss"] = result.lossPercent;
          item["samples"] = result.samples;
          if (result.udpMs > 0) {
            item["udp_delay"] = result.udpMs;
            item["udp_jitter"] = result.udpJitterMs;
            item["udp_loss"] = result.udpLossPercent;
          } else if (!result.udpError.empty()) {
            item["udp_error"] = result.udpError;
          }
          break;
        case DelayResult::State::Failed: item["error"] = result.error; break;
      }
      if (result.connectMs > 0) {
        item["connect"] = result.connectMs;
      }
      if (result.seenDownKbps > 0 || result.seenUpKbps > 0) {
        item["seen_down"] = result.seenDownKbps;
        item["seen_up"] = result.seenUpKbps;
      }
      if (result.failedAt > 0) {
        item["failed_at"] = result.failedAt;
        item["failed_why"] = result.failedWhy;
      }
      if (!result.udpAutos.empty()) {
        item["udp_autos"] = result.udpAutos;
      }
      if (result.udpInTcp) {
        item["udp_in_tcp"] = true;
      }
      results.push_back(std::move(item));
    }
    Json response;
    response["cmd"] = "box_delays";
    response["results"] = std::move(results);
    return Dump(response);
  }

  if (cmd == "box_select") {
    const Json selector = parsed.value("selector", Json());
    const Json outbound = parsed.value("outbound", Json());
    for (const Json* tag : {&selector, &outbound}) {
      if (!tag->is_string() || tag->get<std::string>().empty() || tag->get<std::string>().size() > kMaxTagBytes) {
        return fail("selector and outbound must be non-empty strings");
      }
    }
    const std::string error = core_->Select(selector.get<std::string>(), outbound.get<std::string>());
    if (!error.empty()) {
      return fail(error);
    }
    Json response;
    response["cmd"] = "box_selected";
    return Dump(response);
  }

  if (cmd == "box_exitip") {
    const Json tag = parsed.value("tag", Json());
    if (!tag.is_string() || tag.get<std::string>().empty() || tag.get<std::string>().size() > kMaxTagBytes) {
      return fail("tag must be a non-empty string");
    }
    const Json refresh = parsed.value("refresh", Json(false));
    if (!refresh.is_boolean()) {
      return fail("refresh must be a boolean");
    }
    const ExitIp exit = core_->LookupExitIp(tag.get<std::string>(), refresh.get<bool>());
    Json response;
    response["cmd"] = "box_exitip";
    response["tag"] = exit.tag;
    if (exit.pending) {
      response["pending"] = true;
    }
    if (!exit.ip.empty()) {
      response["ip"] = exit.ip;
    }
    if (!exit.country.empty()) {
      response["country"] = exit.country;
    }
    if (!exit.isp.empty()) {
      response["isp"] = exit.isp;
    }
    if (!exit.city.empty()) {
      response["city"] = exit.city;
    }
    if (!exit.host.empty()) {
      response["host"] = exit.host;
    }
    if (!exit.error.empty()) {
      response["error"] = exit.error;
    }
    return Dump(response);
  }

  if (cmd == "box_speed") {
    const Json tag = parsed.value("tag", Json());
    if (!tag.is_string() || tag.get<std::string>().empty() || tag.get<std::string>().size() > kMaxTagBytes) {
      return fail("tag must be a non-empty string");
    }
    const Json start = parsed.value("start", Json(false));
    if (!start.is_boolean()) {
      return fail("start must be a boolean");
    }
    const SpeedResult speed = core_->LookupSpeed(tag.get<std::string>(), start.get<bool>());
    Json response;
    response["cmd"] = "box_speed";
    response["tag"] = speed.tag;
    if (speed.pending) {
      response["pending"] = true;
    }
    if (speed.kbps > 0) {
      response["kbps"] = speed.kbps;
    }
    if (!speed.error.empty()) {
      response["error"] = speed.error;
    }
    return Dump(response);
  }

  if (cmd == "box_trace") {
    const Json tag = parsed.value("tag", Json());
    if (!tag.is_string() || tag.get<std::string>().empty() || tag.get<std::string>().size() > kMaxTagBytes) {
      return fail("tag must be a non-empty string");
    }
    const Json via = parsed.value("via", Json(""));
    if (!via.is_string() || via.get<std::string>().size() > kMaxTagBytes) {
      return fail("via must be a string");
    }
    const Json start = parsed.value("start", Json(false));
    if (!start.is_boolean()) {
      return fail("start must be a boolean");
    }
    const TraceResult trace = core_->LookupTrace(tag.get<std::string>(), via.get<std::string>(), start.get<bool>());
    Json response;
    response["cmd"] = "box_trace";
    response["tag"] = trace.tag;
    if (trace.pending) {
      response["pending"] = true;
    }
    if (!trace.network.empty()) {
      response["net"] = trace.network;
    }
    if (trace.port > 0) {
      response["port"] = trace.port;
    }
    if (trace.tls) {
      response["tls"] = true;
    }
    if (trace.hidden) {
      response["hidden"] = true;
    }
    for (const TraceStep& step : trace.steps) {  // what's zero or empty is left out
      Json item;
      item["id"] = step.id;
      if (step.ok) {
        item["ok"] = true;
      }
      if (!step.kind.empty()) {
        item["kind"] = step.kind;
      }
      if (step.ms > 0) {
        item["ms"] = step.ms;
      }
      if (step.port > 0) {
        item["port"] = step.port;
      }
      if (step.bytes > 0) {
        item["bytes"] = step.bytes;
      }
      if (step.tries > 1) {
        item["tries"] = step.tries;
      }
      if (!step.error.empty()) {
        item["error"] = step.error;
      }
      response["steps"].push_back(std::move(item));
    }
    if (!trace.error.empty()) {
      response["error"] = trace.error;
    }
    return Dump(response);
  }

  if (cmd == "box_dns") {
    const Json start = parsed.value("start", Json(false));
    if (!start.is_boolean()) {
      return fail("start must be a boolean");
    }
    const Json servers = parsed.value("servers", Json::array());
    if (!servers.is_array() || servers.size() > kMaxDnsServers || (start.get<bool>() && servers.empty())) {
      return fail("servers must be a list of 1 to 16");
    }
    for (const Json& server : servers) {
      const bool named = server.is_object() && server.contains("id") && server.at("id").is_string() &&
                         !server.at("id").get<std::string>().empty() &&
                         server.at("id").get<std::string>().size() <= kMaxTagBytes;
      if (!named || !server.contains("server") || !server.at("server").is_object()) {
        return fail("a server must have an id and its settings");
      }
    }
    const std::string text = Dump(servers);
    if (text.size() > kMaxDnsBytes) {
      return fail("servers are too long");
    }
    const DnsTimes times = core_->LookupDns(text, start.get<bool>());
    Json response;
    response["cmd"] = "box_dns";
    if (times.pending) {
      response["pending"] = true;
    }
    for (const DnsTime& time : times.results) {
      Json item;
      item["id"] = time.id;
      if (time.ms > 0) {
        item["ms"] = time.ms;
      }
      if (!time.error.empty()) {
        item["error"] = time.error;
      }
      response["results"].push_back(std::move(item));
    }
    if (!times.error.empty()) {
      response["error"] = times.error;
    }
    return Dump(response);
  }

  if (cmd == "box_sites") {
    const Json tag = parsed.value("tag", Json());
    if (!tag.is_string() || tag.get<std::string>().empty() || tag.get<std::string>().size() > kMaxTagBytes) {
      return fail("tag must be a non-empty string");
    }
    const Json refresh = parsed.value("refresh", Json(false));
    if (!refresh.is_boolean()) {
      return fail("refresh must be a boolean");
    }
    const SiteResults sites = core_->LookupSites(tag.get<std::string>(), refresh.get<bool>());
    Json response;
    response["cmd"] = "box_sites";
    response["tag"] = sites.tag;
    if (sites.pending) {
      response["pending"] = true;
    }
    if (!sites.error.empty()) {
      response["error"] = sites.error;
    }
    Json list = Json::array();
    for (const SiteResult& site : sites.results) {
      Json item;
      item["site"] = site.site;
      item["state"] = site.state;
      if (!site.error.empty()) {
        item["error"] = site.error;
      }
      list.push_back(std::move(item));
    }
    response["results"] = std::move(list);
    return Dump(response);
  }

  if (cmd == "box_boot") {
    const std::scoped_lock lock(stateMutex_);
    if (boot_ == nullptr) {
      return fail("boot store unavailable");
    }
    const Json atBoot = parsed.value("at_boot", Json());
    if (!atBoot.is_boolean()) {
      return fail("at_boot must be a boolean");
    }
    // Kept: the running config, if one runs; else nothing is - the next
    // box_start with at_boot keeps its own.
    bool kept = false;
    if (atBoot.get<bool>() && lastConfig_) {
      if (const std::string error = boot_->Save(*lastConfig_); !error.empty()) {
        return fail(error);
      }
      kept = true;
    } else if (!atBoot.get<bool>()) {
      boot_->Forget();
    }
    Json response;
    response["cmd"] = "box_boot";
    response["kept"] = kept;
    return Dump(response);
  }

  if (cmd == "box_route") {
    // A name and the addresses it resolved to: where the newest connection
    // to any of them went.
    const Json targets = parsed.value("targets", Json());
    if (!targets.is_array() || targets.empty() || targets.size() > kMaxRouteTargets) {
      return fail("targets must be an array of 1.." + std::to_string(kMaxRouteTargets) + " names or addresses");
    }
    std::vector<std::string> list;
    for (const Json& target : targets) {
      if (!target.is_string() || target.get<std::string>().empty() ||
          target.get<std::string>().size() > kMaxRouteTargetBytes) {
        return fail("every target must be a non-empty string");
      }
      list.push_back(target.get<std::string>());
    }
    Json response;
    response["cmd"] = "box_route";
    const auto seen = core_->RouteOf(list);
    if (seen && !seen->blocked.empty()) {
      response["blocked"] = seen->blocked;
    } else if (seen && !seen->program.empty()) {
      Json program = Json::object();
      for (const auto& [tag, count] : seen->program) {
        program[tag] = count;
      }
      response["program"] = std::move(program);
    } else if (seen && !seen->outbound.empty()) {
      response["outbound"] = seen->outbound;
      response["type"] = seen->type;
      response["chain"] = seen->chain;
      if (!seen->rule.empty()) {
        response["rule"] = seen->rule;
      }
    }
    return Dump(response);
  }

  if (cmd == "box_smart") {
    // What the engine's smart outbound decided itself, newest first.
    Json learned = Json::array();
    for (const SmartVerdict& v : core_->SmartLearned()) {
      learned.push_back(Json{{"name", v.name}, {"way", v.way}, {"why", v.why}, {"at", v.at}});
    }
    Json response;
    response["cmd"] = "box_smart";
    response["learned"] = std::move(learned);
    return Dump(response);
  }

  if (cmd == "box_blocked") {
    // What each block category has refused: {"counts":{"ads":n,...}}.
    Json counts = Json::object();
    for (const auto& [category, count] : core_->BlockedCounts()) {
      counts[category] = count;
    }
    // And who it was for: "cloaked" (the names behind a CNAME) and "apps", the programs that
    // asked most.
    const auto who = core_->BlockedByWho();
    Json apps = Json::array();
    for (const auto& app : who.apps) {
      apps.push_back({{"app", app.app}, {"path", app.path}, {"count", app.count}, {"names", app.names}});
    }
    Json response;
    response["cmd"] = "box_blocked";
    response["counts"] = std::move(counts);
    response["cloaked"] = who.cloaked;
    response["apps"] = std::move(apps);
    response["recent"] = who.recent;  // refused in the last two minutes: "Сломалось только что"
    response["recent_ru"] = who.recentRussia;  // and by the Russian sites' block, apart
    return Dump(response);
  }

  if (cmd == "update_install") {
    if (updates_ == nullptr) {
      return fail("updates unavailable");
    }
    const Json version = parsed.value("version", Json());
    const Json installer = parsed.value("installer", Json());
    const Json session = parsed.value("session", Json());
    if (!version.is_string() || !installer.is_string() || installer.get<std::string>().empty() ||
        installer.get<std::string>().size() > kMaxInstallerPathBytes) {
      return fail("version and installer must be strings");
    }
    if (!session.is_number_unsigned() || session.get<std::uint64_t>() > UINT32_MAX) {
      return fail("session must be a session id");
    }
    // Missing, or empty: a tray older than update.json, checked by the release's checksum. Anything
    // else has to be the signed file, and a huge one is refused before the installer is touched.
    std::string signedRelease;
    if (parsed.contains("release")) {
      const Json& releaseField = parsed["release"];
      if (!releaseField.is_string()) {
        return fail("release must be a signed description");
      }
      const auto& text = releaseField.get_ref<const std::string&>();
      if (text.size() > kMaxSignedReleaseBytes) {
        return fail("release must be a signed description");
      }
      signedRelease = text;
    }
    // The VPN on and the kill switch off: the installer stops this service,
    // and till the new one's box is up everything would go out bare, by the
    // real address. The filters close it meanwhile (the service's own
    // program stays let through: it is the one that comes back), and the
    // mark tells the next service to keep them (see kill_switch).
    std::optional<KillSwitchSettings> before;
    std::string holdError;
    {
      const std::scoped_lock lock(stateMutex_);
      RecallFilters();
      if (killSwitch_ != nullptr && lastConfig_ && !(killActive_ && killSettings_.enabled)) {
        KillSwitchSettings hold = killSettings_;
        hold.enabled = true;
        const KillSwitchSettings was = killSettings_;
        holdError = ApplyKillSwitch(hold);
        if (holdError.empty()) {
          before = was;
          heldSince_ = std::chrono::system_clock::now();
          heldBoxUp_ = false;
          updates_->Hold(true);
        }
      }
    }
    // An exception is a refusal like any other: the hold below is to be put back.
    const auto install = [&]() -> std::string {
      try {
        return updates_->Install(version.get<std::string>(), installer.get<std::string>(),
                                 static_cast<std::uint32_t>(session.get<std::uint64_t>()), signedRelease);
      } catch (const std::exception& e) {
        return std::string("the update failed: ") + e.what();
      }
    };
    if (const std::string error = install(); !error.empty()) {
      std::string reply = error;
      if (before) {
        const std::scoped_lock lock(stateMutex_);
        if (heldSince_) {
          // Put back as it was; if that fails too, the tray hears it too:
          // the filters hold on, for nothing now.
          if (const std::string restoreError = ApplyKillSwitch(*before); !restoreError.empty()) {
            reply += "; kill switch not put back: " + restoreError;
          }
          heldSince_.reset();
          updates_->Hold(false);
        }
      }
      return fail(reply);
    }
    Json response;
    response["cmd"] = "update_install";
    response["held"] = before.has_value();
    if (!holdError.empty()) {
      response["kill_switch_error"] = holdError;
    }
    return Dump(response);
  }

  // Anything else echoes back (the P0 contract the smoke tests still use).
  Json response;
  response["cmd"] = "pong";
  response["echo"] = parsed;
  return Dump(response);
}

}  // namespace sovereign::service
