// Cloudflare WARP (src/tray/warp.h, x25519.h): the key against RFC 7748's
// vectors, the API's answer read (a real one, its keys and token swapped),
// the account kept in tray.json and the endpoint sing-box gets; which way its
// tunnel goes by what the checks say (warp_watch.h).

#include <nlohmann/json.hpp>

#include <cstddef>
#include <exception>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "delays.h"
#include "share_links.h"
#include "warp.h"
#include "warp_watch.h"
#include "x25519.h"

namespace {

using namespace sovereign::tray;

X25519Key Hex(std::string_view hex) {
  X25519Key key{};
  const auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  for (std::size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<std::uint8_t>(nibble(hex[2 * i]) * 16 + nibble(hex[2 * i + 1]));
  }
  return key;
}

void TestX25519() {
  // RFC 7748 6.1: Alice and Bob.
  const X25519Key alice = Hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const X25519Key bob = Hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  CHECK(X25519Public(alice) == Hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
  CHECK(X25519Public(bob) == Hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
  const X25519Key shared = Hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
  CHECK(X25519(alice, X25519Public(bob)) == shared);
  CHECK(X25519(bob, X25519Public(alice)) == shared);
  // RFC 7748 5.2: the first scalar-multiplication vector.
  CHECK(X25519(Hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
               Hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")) ==
        Hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
}

// What api.cloudflareclient.com answered on 02.10.2026, trimmed, with keys
// and the token swapped for made-up ones.
constexpr std::string_view kAnswer = R"({
  "id": "675ff0e5-cc28-4921-a55c-831d0503d4f2", "type": "a", "model": "PC",
  "key": "QHSV2GnFL/oLe8xls4gu5GEnH0nF6PqRAwkL8zuIEJ4=",
  "account": {"id": "f8e12387-ef32-4326-ada3-554cdeca276a", "account_type": "free", "license": "x"},
  "config": {
    "client_id": "Ie4Q",
    "peers": [{"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
               "endpoint": {"v4": "162.159.192.2:0", "v6": "[2606:4700:d0::a29f:c002]:0",
                            "host": "engage.cloudflareclient.com:2408", "ports": [2408, 500, 1701, 4500]}}],
    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:87bf:c0a0:2c80:262b:5924"}},
    "services": {"http_proxy": "172.16.0.1:2480"}
  },
  "token": "made-up-token", "warp_enabled": false, "tos": "2026-10-02T11:14:54.22Z", "enabled": true
})";

constexpr const char* kPrivate = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";

void TestRegistration() {
  const std::string body = WarpRegisterBody("QHSV2GnFL/oLe8xls4gu5GEnH0nF6PqRAwkL8zuIEJ4=", "2026-10-02T11:14:54.220Z");
  const auto json = nlohmann::json::parse(body);
  CHECK(json["key"] == "QHSV2GnFL/oLe8xls4gu5GEnH0nF6PqRAwkL8zuIEJ4=" && json["tos"] == "2026-10-02T11:14:54.220Z");
  CHECK(json["model"] == "PC" && json["locale"] == "en_US");

  const auto account = ParseWarpRegistration(kAnswer, kPrivate);
  CHECK(account.has_value());
  if (account) {
    CHECK(account->privateKey == kPrivate && account->id == "675ff0e5-cc28-4921-a55c-831d0503d4f2");
    CHECK(account->token == "made-up-token");
    CHECK(account->address4 == "172.16.0.2" && account->address6 == "2606:4700:110:87bf:c0a0:2c80:262b:5924");
    CHECK(account->peerKey == "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=");
    CHECK(account->host == "engage.cloudflareclient.com" && account->port == 2408);
    // "Ie4Q" = 0x21 0xEE 0x10
    CHECK((account->reserved == std::array<int, 3>{0x21, 0xEE, 0x10}));

    // tray.json and back.
    const auto back = WarpFromJson(nlohmann::json::parse(WarpToJson(*account).dump()));
    CHECK(back && back->privateKey == kPrivate && back->reserved == account->reserved && back->port == 2408 &&
          back->address6 == account->address6);

    const auto endpoint = WarpEndpoint(*account, "warp", "proxy");
    CHECK(endpoint["type"] == "wireguard" && endpoint["tag"] == "warp" && endpoint["detour"] == "proxy");
    CHECK(endpoint["address"].size() == 2 && endpoint["address"][0] == "172.16.0.2/32");
    CHECK(endpoint["peers"][0]["address"] == "engage.cloudflareclient.com" && endpoint["peers"][0]["port"] == 2408);
    CHECK(endpoint["peers"][0]["reserved"] == "Ie4Q");  // {0x21, 0xEE, 0x10}: []uint8 in base64, as Go writes it
    CHECK(!WarpEndpoint(*account, "warp", "").contains("detour"));
  // Kept alive: over the proxy an idle tunnel's UDP session was closed every 5 min.
  CHECK(endpoint["peers"][0]["persistent_keepalive_interval"] == 25);
  }

  // What isn't an account.
  CHECK(!ParseWarpRegistration(kAnswer, "short"));
  CHECK(!ParseWarpRegistration("not json", kPrivate));
  CHECK(!ParseWarpRegistration(R"({"config":{"peers":[]}})", kPrivate));
  CHECK(!ParseWarpRegistration(
      R"({"config":{"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}],)"
      R"("interface":{"addresses":{"v4":"<script>"}}}})",
      kPrivate));
  CHECK(!WarpFromJson(nlohmann::json::parse(R"({"privateKey":"x"})")));
  CHECK(!WarpFromJson(nlohmann::json()));
}

// kAnswer with something else in it.
std::string AnswerWith(std::string_view what, std::string_view instead) {
  std::string answer(kAnswer);
  const std::size_t at = answer.find(what);
  CHECK(at != std::string::npos);
  return at == std::string::npos ? answer : answer.replace(at, what.size(), instead);
}

// An address sing-box can't read stops the box, the whole VPN with it: none
// gets into the account, from the API or from tray.json.
void TestAddresses() {
  constexpr std::string_view kHost = "engage.cloudflareclient.com:2408";
  auto account = ParseWarpRegistration(AnswerWith(kHost, "[2606:4700:d0::a29f:c002]:500"), kPrivate);
  CHECK(account && account->host == "2606:4700:d0::a29f:c002" && account->port == 500);
  account = ParseWarpRegistration(AnswerWith(kHost, "162.159.192.1:4500"), kPrivate);
  CHECK(account && account->host == "162.159.192.1" && account->port == 4500);
  // Not one we can read: the usual one.
  for (const char* host : {"", "engage.cloudflareclient.com", "engage.cloudflareclient.com:0", "engage.cloudflareclient.com:70000",
                           "a b:2408", ":2408", "[]:2408", "[1.2.3]:2408", "2606:4700:d0::a29f:c002", "1.2.3.256:2408",
                           "engage.cloudflareclient.com:x"}) {
    account = ParseWarpRegistration(AnswerWith(kHost, host), kPrivate);
    CHECK(account && account->host == "engage.cloudflareclient.com" && account->port == 2408);
  }
  // WARP does without the IPv6 address, not without the IPv4 one.
  constexpr std::string_view k6 = "2606:4700:110:87bf:c0a0:2c80:262b:5924";
  account = ParseWarpRegistration(AnswerWith(k6, "2606:4700:110:87bf"), kPrivate);
  CHECK(account && account->address6.empty() && WarpEndpoint(*account, "warp", "")["address"].size() == 1);
  CHECK(!ParseWarpRegistration(AnswerWith("172.16.0.2", "172.16.0"), kPrivate));
  CHECK(!ParseWarpRegistration(AnswerWith("172.16.0.2", "abc.def"), kPrivate));

  // The same from tray.json, edited by hand or in the JSON editor.
  const auto good = ParseWarpRegistration(kAnswer, kPrivate);
  CHECK(good.has_value());
  if (good) {
    auto json = WarpToJson(*good);
    json["host"] = "[2606:4700:d0::a29f:c002]";
    json["address6"] = "::zz";
    account = WarpFromJson(json);
    CHECK(account && account->host == "2606:4700:d0::a29f:c002" && account->address6.empty());
    json["host"] = "::zz";
    account = WarpFromJson(json);
    CHECK(account && account->host == "engage.cloudflareclient.com");
    json["address4"] = "172.16.0.2.1";
    CHECK(!WarpFromJson(json));
  }
}

// A device made by an answer the client can't read: its id and token, to delete it by.
void TestDeviceIn() {
  const auto made = WarpDeviceIn(AnswerWith("public_key", "another_name"));
  CHECK(made && made->id == "675ff0e5-cc28-4921-a55c-831d0503d4f2" && made->token == "made-up-token" && made->privateKey.empty());
  const auto inside = WarpDeviceIn(R"({"result":{"id":"a","token":"b"}})");
  CHECK(inside && inside->id == "a" && inside->token == "b");
  CHECK(!WarpDeviceIn(R"({"id":"a"})") && !WarpDeviceIn(R"({"token":"b"})") && !WarpDeviceIn("[]") && !WarpDeviceIn("<html>"));
}

// Why there's no device: a refusal isn't silence; the tries get rarer.
void TestRefusal() {
  CHECK(kWarpRegisterUrl.starts_with("https://" + std::string(kWarpRegisterHost) + "/"));
  CHECK(WarpRefusal(0).contains("не ответил"));
  CHECK(WarpRefusal(403) == "Cloudflare отказал (403)");
  CHECK(WarpRefusal(429).contains("подождать"));
  CHECK(WarpRefusal(502) == "у Cloudflare сбой (502)");
  CHECK(WarpRefusal(200).contains("не так") && WarpRefusal(201) == WarpRefusal(200));
  CHECK(WarpDeviceGone(401) && WarpDeviceGone(404));
  for (const int status : {0, 200, 204, 403, 429, 500, 503}) {
    CHECK(!WarpDeviceGone(status));
  }
  CHECK(WarpRetryMinutes(1) == 1 && WarpRetryMinutes(2) == 5 && WarpRetryMinutes(4) == 30 && WarpRetryMinutes(90) == 30);
}

using Delays = std::map<std::string, Delay>;

Delays Measured() {
  Delays delays;
  delays["nl"].state = Delay::State::Ok;
  delays["nl"].ms = 80;
  delays["de"].state = Delay::State::Ok;
  delays["de"].ms = 40;
  return delays;
}

// Over the VPN: the best server first, the next one on silence, and the one it
// answered through again in the next box.
void TestWatchServers() {
  const Delays delays = Measured();
  WarpWatch w = StartWarpWatch({}, {"nl", "de"}, "direct", delays);
  CHECK(w.way == "de" && !w.answers);
  CHECK(JudgeWarp(w, false, true, delays).soon && w.way == "nl" && w.answers == false);
  const WarpStep ok = JudgeWarp(w, true, true, delays);
  CHECK(!ok.soon && !ok.wentDirect && w.way == "nl" && w.answers == true && w.tried.empty() && !w.directWorks);
  CHECK(StartWarpWatch(w, {"de", "nl"}, "direct", delays).way == "nl");
  CHECK(StartWarpWatch(w, {"de"}, "direct", delays).way == "de");  // gone from the servers
  // No server at all: directly, nothing to choose.
  WarpWatch alone = StartWarpWatch({}, {}, "", {});
  CHECK(!JudgeWarp(alone, false, true, {}).soon && alone.answers == false && alone.way.empty());
  CHECK(!JudgeWarp(alone, true, true, {}).wentDirect && alone.answers == true && !alone.directWorks);
}

// Directly, answering, till a server is asked again; how many checks it took.
int ToProbe(WarpWatch& w, const Delays& delays) {
  int checks = 0;
  while (w.way == w.direct && checks < 500) {
    JudgeWarp(w, true, true, delays);
    ++checks;
  }
  return checks;
}

// Directly only once it's seen to work there.
void TestWatchDirect() {
  const Delays delays = Measured();
  WarpWatch w = StartWarpWatch({}, {"nl", "de"}, "direct", delays);
  // The internet is down: no server answered itself - not a reason to go directly.
  JudgeWarp(w, false, false, delays);
  CHECK(!JudgeWarp(w, false, false, delays).soon && w.way == "de" && !w.directWorks);
  // WARP silent through both, one of them well: directly is tried, still silent for the user.
  JudgeWarp(w, false, true, delays);
  CHECK(JudgeWarp(w, false, true, delays).soon && w.way == "direct" && !w.directWorks && w.answers == false);
  // Blocked there too: back over the VPN, the round again at its time.
  WarpWatch blocked = w;
  CHECK(!JudgeWarp(blocked, false, true, delays).soon && blocked.way == "de" && !blocked.directWorks &&
        blocked.answers == false && blocked.tried.empty());
  // Answers: said once, and it stays; a new box starts there.
  CHECK(JudgeWarp(w, true, true, delays).wentDirect && w.directWorks && w.way == "direct" && w.answers == true);
  CHECK(!JudgeWarp(w, true, true, delays).wentDirect && w.way == "direct");
  CHECK(StartWarpWatch(w, {"nl", "de"}, "direct", delays).way == "direct");

  // In an hour a server is asked again: in vain - directly at once, nothing
  // new for the user; another server, later.
  CHECK(ToProbe(w, delays) == 11 && w.way == "de" && w.probing);
  CHECK(JudgeWarp(w, false, true, delays).soon && w.way == "direct" && w.answers == true && w.directWorks);
  CHECK(ToProbe(w, delays) == 24 && w.way == "nl");
  // It answers there: over the VPN again.
  CHECK(!JudgeWarp(w, true, true, delays).wentDirect && w.way == "nl" && !w.directWorks && w.answers == true);

  // Directly stops: a round of the servers at once; with no internet - not till the third silence.
  WarpWatch gone;
  gone.directWorks = true;
  gone = StartWarpWatch(gone, {"nl", "de"}, "direct", delays);
  WarpWatch offline = gone;
  CHECK(JudgeWarp(gone, false, true, delays).soon && gone.way == "de" && !gone.directWorks);
  CHECK(JudgeWarp(offline, false, false, delays).soon && offline.way == "direct" && offline.directWorks);
  CHECK(JudgeWarp(offline, false, false, delays).soon && offline.way == "direct");
  CHECK(JudgeWarp(offline, false, false, delays).soon && offline.way == "de" && !offline.directWorks);
}

// Silent every way there is, the internet well: said once a round, when the
// last way is through - it may be the device (main.cpp RenewWarp).
void TestWatchNowhere() {
  const Delays delays = Measured();
  WarpWatch w = StartWarpWatch({}, {"nl", "de"}, "direct", delays);
  CHECK(!JudgeWarp(w, false, true, delays).nowhere && !JudgeWarp(w, false, true, delays).nowhere && w.way == "direct");
  CHECK(JudgeWarp(w, false, true, delays).nowhere && w.way == "de");
  // The internet is down: nothing said of the device.
  WarpWatch offline = StartWarpWatch({}, {"nl", "de"}, "direct", delays);
  CHECK(!JudgeWarp(offline, false, false, delays).nowhere && !JudgeWarp(offline, false, false, delays).nowhere);
  // Directly it answered and stopped: the servers first.
  WarpWatch direct;
  direct.directWorks = true;
  direct = StartWarpWatch(direct, {"nl"}, "direct", delays);
  CHECK(!JudgeWarp(direct, false, true, delays).nowhere && !JudgeWarp(direct, false, true, delays).nowhere);
  CHECK(JudgeWarp(direct, false, true, delays).nowhere);
  // No way directly in the box; no servers in it.
  WarpWatch closed = StartWarpWatch({}, {"nl"}, "", delays);
  CHECK(JudgeWarp(closed, false, true, delays).nowhere && closed.way == "nl");
  WarpWatch alone = StartWarpWatch({}, {}, "", {});
  CHECK(JudgeWarp(alone, false, true, {}).nowhere && !JudgeWarp(alone, true, true, {}).nowhere);
}

// Another network: what the last one let through is forgotten, the server WARP answered through isn't.
void TestWatchNetwork() {
  const Delays delays = Measured();
  WarpWatch w = StartWarpWatch({}, {"nl", "de"}, "direct", delays);
  JudgeWarp(w, false, true, delays);
  JudgeWarp(w, true, true, delays);  // by nl
  JudgeWarp(w, false, true, delays);
  JudgeWarp(w, false, true, delays);
  JudgeWarp(w, true, true, delays);
  CHECK(w.way == "direct" && w.directWorks && w.answers == true && w.good == "nl");
  WarpNetworkChanged(w, delays);
  CHECK(w.way == "nl" && w.good == "nl" && !w.directWorks && !w.answers && w.tried.empty() && !w.probing);
  CHECK(w.servers.size() == 2 && w.direct == "direct");
  // Another box may be without that server.
  w.good = "gone";
  WarpNetworkChanged(w, delays);
  CHECK(w.way == "de");
}

// WARP silent through both servers, both well themselves.
WarpWatch SilentRound(const Delays& delays) {
  WarpWatch w = StartWarpWatch({}, {"nl", "de"}, "direct", delays);
  JudgeWarp(w, false, true, delays);
  JudgeWarp(w, false, true, delays);
  return w;
}

// The servers carry no UDP: said so - of those that answer, all, and measured.
void TestWatchUdp() {
  Delays delays = Measured();
  CHECK(!SilentRound(delays).noUdp);  // not measured
  delays["nl"].udpError = "no udp";
  CHECK(!SilentRound(delays).noUdp);
  delays["de"].udpLoss = 100;
  WarpWatch w = SilentRound(delays);
  CHECK(w.noUdp);
  delays["de"] = Delay{};
  delays["de"].state = Delay::State::Failed;
  CHECK(SilentRound(delays).noUdp);
  JudgeWarp(w, false, true, delays);
  CHECK(w.noUdp && w.way == "nl");  // the reason stands while it's silent
  JudgeWarp(w, true, true, delays);
  CHECK(!w.noUdp);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestX25519();
    TestRegistration();
    TestAddresses();
    TestDeviceIn();
    TestRefusal();
    TestWatchServers();
    TestWatchDirect();
    TestWatchNowhere();
    TestWatchNetwork();
    TestWatchUdp();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
