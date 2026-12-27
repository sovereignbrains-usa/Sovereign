// libFuzzer target: the service's control protocol - what any local user can
// send down the pipe to a service running as SYSTEM. Every request, however
// malformed, must get back exactly one JSON object with a "cmd", nothing may
// throw out of Handle(), and a box_logs answer must stay within the size the
// tray reads in one go. The core is a fake that accepts any config; the log
// ring holds a few lines, bad UTF-8 included.

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "control.h"
#include "core.h"
#include "log_ring.h"

namespace {

using namespace sovereign::service;

class FakeCore final : public ICore {
 public:
  std::string Ping() override { return "fake"; }
  std::string Start(const std::string& /*configJson*/) override {
    running_ = !running_;  // alternate success and "already running"
    return running_ ? std::string{} : std::string("already running");
  }
  std::string Stop() override {
    running_ = false;
    return {};
  }
  CoreStats Stats() override {
    CoreStats stats;
    stats.running = running_;
    return stats;
  }
  std::string StartUrlTest(const UrlTestRequest& /*request*/) override {
    return running_ ? std::string{} : std::string("box not running");
  }
  std::vector<DelayResult> Delays() override {
    // Tags come from configs: any bytes, bad UTF-8 included.
    return {{.tag = "nl", .state = DelayResult::State::Ok, .delayMs = 48, .jitterMs = 3, .samples = 9, .udpMs = 50,
             .udpJitterMs = 4, .seenDownKbps = 90'000, .udpAutos = {"auto", "sov \xFC"}, .udpInTcp = true},
            {.tag = "naive", .state = DelayResult::State::Ok, .delayMs = 60, .udpError = "udp \xFD"},
            {.tag = "bad \xFF tag", .state = DelayResult::State::Failed, .connectMs = 700, .error = "err \xFE"},
            {.tag = "de", .state = DelayResult::State::Pending}};
  }
  ExitIp LookupExitIp(const std::string& tag, bool /*refresh*/) override {
    // What comes back from the core is as unchecked as a tag: any bytes.
    return {tag, false, "185.12.34.56", "N\xFF", "isp \xFD", "city \xFC", "host \xFB", "err \xFE"};
  }
  TraceResult LookupTrace(const std::string& tag, const std::string& via, bool start) override {
    TraceResult result;
    result.tag = tag;
    result.pending = start;
    result.network = "net \xFF";
    result.steps.push_back({.id = "id \xFE", .ok = false, .kind = via, .ms = -1, .port = 70000, .bytes = 5, .tries = 2,
                            .error = "err \xFD"});
    result.error = "err \xFC";
    return result;
  }
  DnsTimes LookupDns(const std::string& servers, bool start) override {
    return {.pending = start,
            .results = {{.id = servers, .ms = 24, .error = {}}, {.id = "id \xFE", .ms = 0, .error = "err \xFD"}},
            .error = "err \xFC"};
  }
  std::string Select(const std::string& /*selector*/, const std::string& outbound) override {
    // The core's refusal names what the request asked for: any bytes.
    return outbound.size() % 2 == 0 ? std::string{} : "no such option " + outbound;
  }
  void SetLogSink(LogSink /*sink*/) override {}

 private:
  bool running_ = false;
};

// Takes any rules: a kill_switch request - and a box_start's config, whose
// tunnel addresses become rules - get as far as the filters.
class FakeKillSwitch final : public sovereign::service::IKillSwitch {
 public:
  std::string Apply(const std::vector<sovereign::service::KillSwitchRule>& rules, const std::string& /*kept*/) override {
    active_ = !rules.empty();
    return {};
  }
  std::optional<bool> Active() override { return active_; }
  std::optional<std::string> Kept() override { return std::nullopt; }

 private:
  bool active_ = false;
};

// Takes any rules too, the lock's with the VPN off.
class FakeLanGuard final : public sovereign::service::ILanGuard {
 public:
  std::string Hold(const std::vector<sovereign::service::KillSwitchRule>& /*rules*/,
                   sovereign::service::ProcessRef holder,
                   std::optional<std::chrono::milliseconds> /*limit*/) override {
    holder_ = std::move(holder);
    return {};
  }
  void Release() override { holder_.reset(); }
  bool Holding() override { return holder_ != nullptr; }

 private:
  sovereign::service::ProcessRef holder_;
};

// Seals by tagging with the owner: seal/unseal get past the base64 to a sealer.
class FakeSealer final : public sovereign::service::ISealer {
 public:
  std::optional<std::string> Seal(std::string_view data, std::string_view owner) override {
    return std::string(owner) + '|' + std::string(data);
  }
  std::expected<std::string, sovereign::service::UnsealError> Unseal(std::string_view blob,
                                                                     std::string_view owner) override {
    const std::string prefix = std::string(owner) + '|';
    if (!blob.starts_with(prefix)) {
      return std::unexpected(sovereign::service::UnsealError::Refused);
    }
    return std::string(blob.substr(prefix.size()));
  }
};

struct World {
  FakeCore core;
  FakeKillSwitch killSwitch;
  FakeSealer sealer;
  FakeLanGuard lanGuard;
  FakeLanGuard restartHold;
  LogRing log{16};
  std::optional<std::string> lastConfig;
  ControlHandler handler{&core, log, lastConfig, {}, &killSwitch, nullptr, nullptr, &sealer, &lanGuard, &restartHold};

  World() {
    log.Append(LogLevel::Info, "started");
    log.Append(LogLevel::Error, "bad \xFF\xFE bytes from the network");
    log.Append(LogLevel::Warn, std::string(3000, 'x'));
    log.Append(LogLevel::Warn, std::string(3000, '\x01'));  // six bytes in the answer for each
  }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  static World world;
  const std::string request(reinterpret_cast<const char*>(data), size);
  const std::string response = world.handler.Handle(request, "S-1-5-21-1-2-3-1001", std::make_shared<int>(0));
  const auto json = nlohmann::json::parse(response, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("cmd") || !json["cmd"].is_string()) {
    std::abort();
  }
  if (json["cmd"] == "box_logs" && response.size() > ControlHandler::kMaxLogsResponseBytes) {
    std::abort();
  }
  return 0;
}
