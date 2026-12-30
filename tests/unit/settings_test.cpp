// The tray's files (src/tray/settings.h), in a temporary %LOCALAPPDATA%:
// a tray from before profiles has its one configuration moved into
// profiles\p1\ - once, with its subscription, pick and history - a config.json
// put into the folder by hand becomes a configuration too, and profiles'
// files stay in their own folders.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <wil/resource.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "check.h"
#include "sealing.h"
#include "settings.h"
#include "warp.h"

namespace {

namespace fs = std::filesystem;
using namespace sovereign::tray;

void Write(const fs::path& path, const std::string& text) {
  fs::create_directories(path.parent_path());
  std::ofstream(path, std::ios::binary) << text;
}

std::string Read(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// The kill switch: on for a new user, quietly; off in a tray.json the user
// never switched it in (nothing of it, or an update's false) - on, and said;
// off by the user's own hand stays off, and that survives a save.
void TestKillSwitchDefault(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  {
    const TraySettings s = LoadSettings();
    CHECK(s.killSwitch);
    CHECK(!s.killSwitchTurnedOn);
  }
  for (const char* text : {R"({"wantOn":false})", R"({"wantOn":false,"killSwitch":false})"}) {
    Write(data / "tray.json", text);
    const TraySettings s = LoadSettings();
    CHECK(s.killSwitch);
    CHECK(s.killSwitchTurnedOn);
  }
  Write(data / "tray.json", R"({"wantOn":false,"killSwitch":true})");
  CHECK(LoadSettings().killSwitch);
  CHECK(!LoadSettings().killSwitchTurnedOn);
  Write(data / "tray.json", R"({"wantOn":false,"killSwitch":false,"killSwitchChosen":true})");
  {
    TraySettings s = LoadSettings();
    CHECK(!s.killSwitch);
    CHECK(!s.killSwitchTurnedOn);
    SaveSettings(s);
  }
  CHECK(!LoadSettings().killSwitch);
  // The old "killSwitchLan": false meant the local network closed with the
  // kill switch on - judged by what the file said, not by the turning on.
  Write(data / "tray.json", R"({"wantOn":false,"killSwitch":false,"killSwitchLan":false})");
  CHECK(!LoadSettings().lanClosed);
  // The local network shut with the VPN off too: only what the user turned on, and it stays.
  Write(data / "tray.json", R"({"wantOn":false,"lanClosed":true})");
  {
    TraySettings s = LoadSettings();
    CHECK(s.lanClosed && !s.lanClosedAlways);
    s.lanClosedAlways = true;
    SaveSettings(s);
  }
  CHECK(LoadSettings().lanClosed && LoadSettings().lanClosedAlways);
  Write(data / "tray.json", R"({"lanClosed":true,"lanClosedAlways":"yes"})");
  CHECK(LoadSettings().lanClosed && !LoadSettings().lanClosedAlways);
  fs::remove_all(data, ec);
}

// Updates: looked for unasked unless the user said otherwise - a tray.json
// from before the setting too - and the pick survives a save.
void TestUpdates(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  CHECK(LoadSettings().updates == UpdateMode::Check);
  Write(data / "tray.json", R"({"wantOn":false})");
  CHECK(LoadSettings().updates == UpdateMode::Check);
  Write(data / "tray.json", R"({"wantOn":false,"updates":"install"})");
  {
    TraySettings s = LoadSettings();
    CHECK(s.updates == UpdateMode::Install);
    s.updates = UpdateMode::Off;
    SaveSettings(s);
  }
  CHECK(LoadSettings().updates == UpdateMode::Off);
  CHECK(LoadSettings().updateQuietMinutes == 2);
  Write(data / "tray.json", R"({"updateQuietMinutes":10})");
  CHECK(LoadSettings().updateQuietMinutes == 10);
  Write(data / "tray.json", R"({"updateQuietMinutes":7})");
  CHECK(LoadSettings().updateQuietMinutes == 2);
  fs::remove_all(data, ec);
}

// The window's sizes the user gave pages: kept by name through a save; what no window can
// be (a negative, a hundred thousand, text) is the page's own, a page with none isn't kept.
void TestPageSizes(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  CHECK(LoadSettings().pageSizes.empty());
  Write(data / "tray.json",
        R"({"pageSizes":{"logs":{"width":900,"height":0},"settings":{"height":1000},)"
        R"("routing":{"width":-5,"height":100000},"servers":{"width":"wide"},"config":7}})");
  {
    TraySettings s = LoadSettings();
    CHECK(s.pageSizes.size() == 2);
    for (const auto& [name, size] : s.pageSizes) {
      CHECK((name == "logs" && size.width == 900 && size.height == 0) ||
            (name == "settings" && size.width == 0 && size.height == 1000));
    }
    s.pageSizes.emplace_back("servers", TraySettings::PageSize{500, 700});
    SaveSettings(s);
  }
  const TraySettings s = LoadSettings();
  CHECK(s.pageSizes.size() == 3);
  CHECK(std::ranges::any_of(s.pageSizes, [](const auto& p) {
    return p.first == "servers" && p.second.width == 500 && p.second.height == 700;
  }));
  fs::remove_all(data, ec);
}

void TestMigration(const fs::path& data) {
  Write(data / "tray.json",
        R"({"wantOn":true,"subscriptionUrl":"https://sub.example.com/s?token=x","lastRefresh":1790770050,)"
        R"("updateHours":6,"protocol":"NL","apps":["steam.exe"]})");
  Write(data / "config.json", R"({"outbounds":[{"type":"direct","tag":"mine"}]})");
  Write(data / "subscription.json", R"({"outbounds":[{"type":"direct","tag":"theirs"}]})");
  Write(data / "history" / "20260930-120000-000.json", "{}");

  const TraySettings settings = LoadSettings();
  CHECK(settings.wantOn);
  // The apps around the proxy: a rule each, directly (MoveAppsToRules).
  CHECK(settings.apps.empty());
  CHECK(std::any_of(settings.routing.rules.begin(), settings.routing.rules.end(), [](const RouteRule& r) {
    return r.processes == std::vector<std::string>{"steam.exe"} && r.action == RouteRule::Action::Direct &&
           r.domains.empty();
  }));
  CHECK(settings.profiles.size() == 1);
  CHECK(settings.protocol == "NL");  // the pick is one for all now
  if (!settings.profiles.empty()) {
    const Profile& p = settings.profiles.front();
    CHECK(p.id == "p1");
    CHECK(p.url == "https://sub.example.com/s?token=x");
    CHECK(p.name == "sub.example.com");
    CHECK(p.lastRefresh == 1790770050 && p.updateHours == 6 && p.enabled);
  }
  const fs::path dir = data / "profiles" / "p1";
  CHECK(Read(dir / "config.json").find("mine") != std::string::npos);
  CHECK(Read(dir / "subscription.json").find("theirs") != std::string::npos);
  CHECK(fs::exists(dir / "history" / "20260930-120000-000.json"));
  CHECK(!fs::exists(data / "config.json") && !fs::exists(data / "subscription.json"));
  CHECK(LoadConfig(ProfileDir("p1")) == std::optional<std::string>(Read(dir / "config.json")));

  // tray.json knows the profile now: a second start moves nothing and adds nothing.
  const auto saved = nlohmann::json::parse(Read(data / "tray.json"));
  CHECK(saved.contains("profiles") && !saved.contains("subscriptionUrl"));
  CHECK(LoadSettings().profiles.size() == 1);

  // A config.json dropped in by hand: another configuration, off - another is on.
  Write(data / "config.json", R"({"outbounds":[{"type":"direct","tag":"dropped"}]})");
  const TraySettings again = LoadSettings();
  CHECK(again.profiles.size() == 2);
  if (again.profiles.size() == 2) {
    CHECK(again.profiles[0].enabled && !again.profiles[1].enabled);
    CHECK(again.profiles[1].url.empty() && again.profiles[1].name == "Мой конфиг");
    CHECK(Read(data / "profiles" / again.profiles[1].id / "config.json").find("dropped") != std::string::npos);
  }
  CHECK(!fs::exists(data / "config.json"));
}

// 0.4.3's tray.json: one configuration in use and the server pick in it.
void TestFrom043(const fs::path& data) {
  Write(data / "tray.json",
        R"({"wantOn":true,"activeProfile":"p2","profiles":[)"
        R"({"id":"p1","name":"A","url":"","protocol":"x"},{"id":"p2","name":"B","url":"","protocol":"NL"}]})");
  const TraySettings settings = LoadSettings();
  CHECK(settings.profiles.size() == 2);
  if (settings.profiles.size() == 2) {
    CHECK(!settings.profiles[0].enabled && settings.profiles[1].enabled);
  }
  CHECK(settings.protocol == "NL");
  SaveSettings(settings);
  const auto saved = nlohmann::json::parse(Read(data / "tray.json"));
  CHECK(!saved.contains("activeProfile") && saved["protocol"] == "NL");
  CHECK(saved["profiles"][0]["enabled"] == false);
}

// The relay's key: never in tray.json as typed (DPAPI), back on load; a key
// that doesn't decrypt (another user's, a copied file) or an odd address
// leaves no relay rather than a broken one.
void TestRelay(const fs::path& data) {
  const std::string key = "abcdefghijkmnpqrstuvwxyz23456789abcdefgh";
  TraySettings settings = LoadSettings();
  settings.relayUrl = "https://fetch.example.workers.dev/";
  settings.relayKey = key;
  SaveSettings(settings);
  const std::string text = Read(data / "tray.json");
  CHECK(text.find(key) == std::string::npos);
  CHECK(nlohmann::json::parse(text)["relay"]["url"] == "https://fetch.example.workers.dev/");
  const TraySettings back = LoadSettings();
  CHECK(back.relayUrl == settings.relayUrl && back.relayKey == key);

  auto json = nlohmann::json::parse(text);
  json["relay"]["key"] = "bm90IGEgRFBBUEkgYmxvYg==";  // base64, but not DPAPI's
  Write(data / "tray.json", json.dump());
  const TraySettings broken = LoadSettings();
  CHECK(broken.relayUrl.empty() && broken.relayKey.empty());
  CHECK(broken.profiles.size() == back.profiles.size());  // the rest is read as ever

  settings.relayUrl.clear();
  settings.relayKey.clear();
  SaveSettings(settings);
  CHECK(!nlohmann::json::parse(Read(data / "tray.json")).contains("relay"));

  // Sovereign's own relay: a flag, nothing secret in it; off, it leaves no trace.
  CHECK(!LoadSettings().sharedRelay);
  settings.sharedRelay = true;
  SaveSettings(settings);
  CHECK(LoadSettings().sharedRelay);
  settings.sharedRelay = false;
  SaveSettings(settings);
  CHECK(!nlohmann::json::parse(Read(data / "tray.json")).contains("sharedRelay"));
}

void TestFiles(const fs::path& data) {
  const fs::path a = ProfileDir("pa");
  const fs::path b = ProfileDir("pb");
  SaveConfig(a, "A");
  SaveConfig(b, "B");
  SavePending(a, "new");
  CHECK(LoadConfig(a) == std::optional<std::string>("A"));
  CHECK(LoadConfig(b) == std::optional<std::string>("B"));
  CHECK(LoadPending(b) == std::nullopt);
  ClearPending(a);
  ClearPending(a);  // none: not an error
  CHECK(LoadPending(a) == std::nullopt);
  SaveHistory(DataDir(), "removed");
  CHECK(fs::is_directory(data / "history"));
  RemoveProfileDir("pa");
  RemoveProfileDir("pa");  // gone: not an error
  CHECK(!fs::exists(a) && fs::exists(b));

  // The folders are there after asking for them, the ones gone since the last time too.
  fs::remove_all(b);
  CHECK(ProfileDir("pb") == b && fs::is_directory(b));
  fs::remove_all(data / "rules");
  CHECK(RuleSetPath("x").parent_path() == data / "rules" && fs::is_directory(data / "rules"));

  bool threw = false;
  try {
    (void)ProfileDir("..");
  } catch (...) {
    threw = true;
  }
  CHECK(threw);
}

// The service's sealing, played here: up, away (not answering), or refusing
// (a file from another Windows).
enum class Service : std::uint8_t { Up, Away, Refuse };
Service g_service = Service::Up;
int g_unseals = 0;

std::string Scramble(std::string_view text) {
  std::string out(text);
  for (char& c : out) {
    c = static_cast<char>(c ^ 0x5A);
  }
  return out;
}

Sealer FakeService() {
  return {.seal = [](std::string_view plain) -> std::optional<std::string> {
            if (g_service != Service::Up) {
              return std::nullopt;
            }
            return "FAKE" + Scramble(plain);
          },
          .unseal = [](std::string_view blob) -> std::expected<std::string, SealError> {
            ++g_unseals;
            if (g_service == Service::Away) {
              return std::unexpected(SealError::Unavailable);
            }
            if (g_service == Service::Refuse || !blob.starts_with("FAKE")) {
              return std::unexpected(SealError::Refused);
            }
            return Scramble(blob.substr(4));
          }};
}

bool LoadConfigLocked(const fs::path& dir) {
  try {
    (void)LoadConfig(dir);
  } catch (const SealedLocked&) {
    return true;
  }
  return false;
}

// `path` held as an antivirus or a backup holds a file: nobody else opens it.
wil::unique_hfile Hold(const fs::path& path) {
  return wil::unique_hfile(
      CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
}

template <class Read>
bool Busy(const Read& read) {
  try {
    (void)read();
  } catch (const FileBusy&) {
    return true;
  }
  return false;
}

// A file that's there and can't be read isn't a missing one (26.12.2026: a
// config held for a moment turned the VPN off, a tray.json the settings over).
void TestBusyFiles(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  const fs::path dir = data / "profiles" / "p1";
  Write(dir / "config.json", R"({"outbounds":[]})");
  Write(data / "tray.json", R"({"wantOn":true,"killSwitch":true,"profiles":[{"id":"p1","name":"mine"}]})");
  CHECK(!LoadOriginal(dir).has_value());  // none: said so, not thrown
  {
    const auto config = Hold(dir / "config.json");
    CHECK(static_cast<bool>(config));
    CHECK(Busy([&] { return LoadConfig(dir); }));
  }
  CHECK(LoadConfig(dir) == R"({"outbounds":[]})");

  {
    const auto tray = Hold(data / "tray.json");
    CHECK(static_cast<bool>(tray));
    CHECK(Busy([] { return LoadSettings().wantOn; }));  // not the defaults
  }
  // Let go of while it's waited for: read.
  auto tray = Hold(data / "tray.json");
  CHECK(static_cast<bool>(tray));
  std::jthread release([&tray] {
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    tray.reset();
  });
  const TraySettings settings = LoadSettings();
  CHECK(settings.wantOn && settings.killSwitch && settings.profiles.size() == 1);
}

// Every file under `data` - none may hold `secret` in the clear.
bool AnywhereInClear(const fs::path& data, const std::string& secret) {
  for (const auto& entry : fs::recursive_directory_iterator(data)) {
    if (entry.is_regular_file() && Read(entry.path()).find(secret) != std::string::npos) {
      return true;
    }
  }
  return false;
}

// Sealing (settings.h): a tray from before it is sealed in place - files,
// history, links, the relay key, the WARP device - and reads back the same; with the service
// away the sealed waits (locked, kept verbatim through a save) and opens once
// it answers; a write meanwhile stays in the clear until then; what never
// opens is counted; too big for the pipe stays as it is.
void TestSealed(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  const std::string url = "https://sub.example.com/s?token=sub-secret";
  const std::string key = "abcdefghijkmnpqrstuvwxyz23456789abcdefgh";
  const std::string relay = "https://fetch.example.workers.dev/";
  WarpAccount warp;
  warp.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
  warp.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
  warp.address4 = "172.16.0.2";
  warp.token = "warp-token-secret";
  const auto sameWarp = [&](const TraySettings& s) {
    return s.routing.warpAccount && s.routing.warpAccount->privateKey == warp.privateKey &&
           s.routing.warpAccount->token == warp.token;
  };

  // Before sealing: the link and the WARP device in the clear, the key under the user's DPAPI.
  SetSealer({});
  Write(data / "tray.json", R"({"wantOn":false,"profiles":[{"id":"s1","name":"S","url":")" + url +
                                R"(","enabled":true}]})");
  {
    TraySettings s = LoadSettings();
    s.relayUrl = relay;
    s.relayKey = key;
    s.routing.warp = true;
    s.routing.warpAccount = warp;
    SaveSettings(s);
  }
  CHECK(nlohmann::json::parse(Read(data / "tray.json"))["routing"]["warpAccount"].is_object());
  const fs::path dir = ProfileDir("s1");
  SaveConfig(dir, "CONFIG-SECRET");
  SaveOriginal(dir, "ORIGINAL-SECRET");
  Write(dir / "history" / "20261201-120000-000.json", "HISTORY-SECRET");
  Write(data / "history" / "20261201-120000-000.json", "REMOVED-SECRET");

  SetSealer(FakeService());
  g_service = Service::Up;
  {
    const TraySettings s = LoadSettings();
    CHECK(s.profiles.size() == 1 && s.profiles.front().url == url);
    CHECK(s.relayUrl == relay && s.relayKey == key);  // the old key still opens
    CHECK(sameWarp(s));
    CHECK(PlainLeft());
    CHECK(SealLeftovers());
    SaveSettings(s);
    CHECK(!PlainLeft());
  }
  for (const std::string& secret :
       {url, key, warp.privateKey, warp.token, std::string("CONFIG-SECRET"), std::string("ORIGINAL-SECRET"),
        std::string("HISTORY-SECRET"), std::string("REMOVED-SECRET")}) {
    CHECK(!AnywhereInClear(data, secret));
  }
  CHECK(Read(dir / "config.json").starts_with("sovereign-sealed/1\n"));
  const auto tray = nlohmann::json::parse(Read(data / "tray.json"));
  const std::string sealedUrl = tray["profiles"][0]["url"].get<std::string>();
  const std::string sealedKey = tray["relay"]["key"].get<std::string>();
  const std::string sealedWarp = tray["routing"]["warpAccount"].get<std::string>();
  CHECK(sealedUrl.starts_with("sealed:") && sealedKey.starts_with("sealed:") && sealedWarp.starts_with("sealed:"));
  {
    TraySettings s = LoadSettings();
    CHECK(s.profiles.size() == 1 && s.profiles.front().url == url);
    CHECK(s.relayKey == key && s.locked.empty());
    CHECK(sameWarp(s) && s.routing.warp);
    SaveSettings(s);  // the same text: tray.json doesn't change with every save
    CHECK(nlohmann::json::parse(Read(data / "tray.json"))["routing"]["warpAccount"] == sealedWarp);
  }
  CHECK(LoadConfig(dir) == std::optional<std::string>("CONFIG-SECRET"));
  CHECK(LoadOriginal(dir) == std::optional<std::string>("ORIGINAL-SECRET"));
  const int unseals = g_unseals;
  CHECK(LoadConfig(dir) == std::optional<std::string>("CONFIG-SECRET"));
  CHECK(g_unseals == unseals);  // opened once, not every poll

  // The service away at the start: the sealed wait, and stay as they were.
  SetSealer(FakeService());
  g_service = Service::Away;
  TraySettings away = LoadSettings();
  CHECK(away.profiles.size() == 1 && away.profiles.front().url.empty());
  CHECK(IsLocked(away, LockedUrlKey("s1")) && IsLocked(away, kLockedRelayKey) &&
        IsLocked(away, kLockedWarpAccount));
  CHECK(away.relayUrl == relay && away.relayKey.empty());
  CHECK(!away.routing.warpAccount && away.routing.warp);
  CHECK(LoadConfigLocked(dir));
  SaveSettings(away);
  {
    const auto kept = nlohmann::json::parse(Read(data / "tray.json"));
    CHECK(kept["profiles"][0]["url"] == sealedUrl);
    CHECK(kept["relay"]["key"] == sealedKey);
    CHECK(kept["routing"]["warpAccount"] == sealedWarp);
  }
  CHECK(!UnlockSettings(away));
  g_service = Service::Up;
  CHECK(UnlockSettings(away));
  CHECK(away.profiles.front().url == url && away.relayKey == key && away.locked.empty());
  CHECK(sameWarp(away));
  CHECK(LoadConfig(dir) == std::optional<std::string>("CONFIG-SECRET"));
  DropLocked(away, kLockedRelayKey);  // none: nothing happens

  // Written while it's away: in the clear, sealed once it's back.
  g_service = Service::Away;
  SaveConfig(dir, "NEWER-SECRET");
  CHECK(Read(dir / "config.json") == "NEWER-SECRET");
  CHECK(PlainLeft());
  CHECK(!SealLeftovers());
  g_service = Service::Up;
  CHECK(SealLeftovers());
  CHECK(!AnywhereInClear(data, "NEWER-SECRET"));
  CHECK(LoadConfig(dir) == std::optional<std::string>("NEWER-SECRET"));

  // A removed configuration's file goes to history as it is: sealed.
  ArchiveConfig(dir);
  CHECK(!AnywhereInClear(data, "NEWER-SECRET"));

  // Another Windows' files: nothing, said once - not a wait.
  SetSealer(FakeService());
  g_service = Service::Refuse;
  {
    const TraySettings s = LoadSettings();
    CHECK(s.profiles.size() == 1 && s.profiles.front().url.empty());
    CHECK(s.locked.empty() && s.relayKey.empty() && !s.routing.warpAccount);
  }
  CHECK(!LoadConfigLocked(dir));
  CHECK(LoadConfig(dir) == std::nullopt);
  CHECK(TakeRefused() >= 3);
  CHECK(TakeRefused() == 0);

  // Too big for the pipe: as it is.
  SetSealer(FakeService());
  g_service = Service::Up;
  const std::string big(sovereign::ipc::kMaxSealBytes + 1, 'x');
  SaveConfig(dir, big);
  CHECK(Read(dir / "config.json") == big);
  CHECK(LoadConfig(dir) == std::optional<std::string>(big));

  SetSealer({});
  fs::remove_all(data, ec);
}

// tray.json emptied by a blue screen, zeroed by a disk, or gone: its copy, and
// said so; with none, the defaults, said too. The copy holds no secret in the
// clear, nor one this user's programs open.
void TestCopy(const fs::path& data) {
  using Loaded = TraySettings::Loaded;
  std::error_code ec;
  fs::remove_all(data, ec);
  const fs::path tray = data / "tray.json";
  const fs::path copy = data / "tray.bak.json";
  SetSealer({});
  CHECK(LoadSettings().loaded == Loaded::AsSaved);  // a first start

  // One from before copies: made at the first start.
  Write(tray, R"({"wantOn":true,"protocol":"NL","profiles":[{"id":"c1","name":"C","url":""}]})");
  CHECK(LoadSettings().loaded == Loaded::AsSaved);
  CHECK(fs::exists(copy) && Read(copy) == Read(tray));

  for (const std::string& damaged : {std::string(), std::string(512, '\0'), std::string(R"({"wantOn":tr)"),
                                     std::string("[]"), std::string("null")}) {
    Write(tray, damaged);
    const TraySettings s = LoadSettings();
    CHECK(s.loaded == Loaded::FromCopy);
    CHECK(s.wantOn && s.protocol == "NL" && s.profiles.size() == 1);
  }
  fs::remove(tray);
  CHECK(LoadSettings().loaded == Loaded::FromCopy);
  Write(tray, "");
  Write(copy, "");
  CHECK(LoadSettings().loaded == Loaded::Lost);
  fs::remove(copy);
  {
    TraySettings s = LoadSettings();
    CHECK(s.loaded == Loaded::Lost && s.profiles.empty());
    SaveSettings(s);
    CHECK(LoadSettings().loaded == Loaded::AsSaved);  // said once

    // Flush::Later: saved, and the copy waits for the save that follows.
    const std::string whole = Read(copy);
    s.wantOn = !s.wantOn;
    SaveSettings(s, Flush::Later);
    CHECK(Read(tray) != whole && Read(copy) == whole);
    SaveSettings(s);
    CHECK(Read(copy) == Read(tray));
  }

  // A link in the clear: the copy from before stays, without it.
  const std::string url = "https://sub.example.com/s?token=copy-secret";
  const std::string before = Read(copy);
  {
    TraySettings s = LoadSettings();
    s.profiles.push_back({.id = "c2", .name = "D", .url = url, .enabled = true});
    SaveSettings(s);
    CHECK(Read(tray).find(url) != std::string::npos);
    CHECK(!before.empty() && Read(copy) == before);
    (void)LoadSettings();  // nor at a start
    CHECK(Read(copy) == before);

    // The relay's key under the user's own DPAPI, all else empty: not copied either.
    s.profiles.back().url.clear();
    s.relayUrl = "https://fetch.example.workers.dev/";
    s.relayKey = "abcdefghijkmnpqrstuvwxyz23456789abcdefgh";
    SaveSettings(s);
    CHECK(nlohmann::json::parse(Read(tray)).contains("relay"));
    CHECK(Read(copy) == before);

    // WARP's device in the clear.
    s.relayUrl.clear();
    s.relayKey.clear();
    WarpAccount warp;
    warp.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
    warp.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    warp.address4 = "172.16.0.2";
    s.routing.warpAccount = warp;
    SaveSettings(s);
    CHECK(Read(tray).find(warp.privateKey) != std::string::npos);
    CHECK(Read(copy) == before);

    // All of it sealed: copied, and it opens from there.
    SetSealer(FakeService());
    g_service = Service::Up;
    s.profiles.back().url = url;
    SaveSettings(s);
    CHECK(Read(copy) == Read(tray));
    CHECK(!AnywhereInClear(data, url) && !AnywhereInClear(data, warp.privateKey));
    Write(tray, "");
    const TraySettings back = LoadSettings();
    CHECK(back.loaded == Loaded::FromCopy);
    CHECK(back.profiles.size() == 1 && back.profiles.front().url == url);
    CHECK(back.routing.warpAccount && back.routing.warpAccount->privateKey == warp.privateKey);
  }
  SetSealer({});
  fs::remove_all(data, ec);
}

// One field of another type is that field's loss, not the whole start's.
void TestForeignTypes(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  Write(data / "tray.json",
        R"({"wantOn":true,"lanAllowed":[{"address":5},{"address":"192.168.1.7","name":[]},7,null],)"
        R"("profiles":[5,{"id":"f1","name":"F","url":"","updateHours":[]}],"relay":[],)"
        R"("routing":{"services":[{"id":5},{"id":"netflix","way":7,"country":[]},"x"],"warpAccount":5}})");
  const TraySettings s = LoadSettings();
  CHECK(s.wantOn && s.loaded == TraySettings::Loaded::AsSaved);
  CHECK(s.lanAllowed.size() == 1);
  CHECK(!s.lanAllowed.empty() && s.lanAllowed.front().address == "192.168.1.7" && s.lanAllowed.front().name.empty());
  CHECK(std::ranges::any_of(s.profiles, [](const Profile& p) { return p.id == "f1"; }));
  CHECK(!s.routing.warpAccount);
  fs::remove_all(data, ec);
}

// A config.json from before profiles beside a tray.json with rules and WARP:
// tray.json is written on the way, with them in it.
void TestAdoptKeepsRouting(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  SetSealer({});
  {
    TraySettings s;
    s.routing.rules.push_back({.domains = {"example.org"}});
    s.routing.warp = true;
    WarpAccount warp;
    warp.privateKey = "YJ9Lx3UFbVd6R+1QpYx0K5nV5+OYn5cB4m3Hk4qH0lI=";
    warp.peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    warp.address4 = "172.16.0.2";
    s.routing.warpAccount = warp;
    fs::create_directories(data);
    SaveSettings(s);
  }
  Write(data / "config.json", R"({"outbounds":[{"type":"direct","tag":"dropped"}]})");
  CHECK(LoadSettings().profiles.size() == 1);
  // As another start reads it: this one's never saved.
  const TraySettings s = LoadSettings();
  CHECK(s.profiles.size() == 1);
  CHECK(std::ranges::any_of(s.routing.rules, [](const RouteRule& r) {
    return r.domains == std::vector<std::string>{"example.org"};
  }));
  CHECK(s.routing.warp && s.routing.warpAccount);
  fs::remove_all(data, ec);
}

// What a write cut short left is gone at the next start - what else ends in
// .tmp isn't ours.
void TestTornWrites(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  const fs::path torn[] = {data / "tray.json.tmp",
                           data / "way-history.json.tmp",
                           data / "history" / "20261201-120000-000.json.tmp",
                           data / "rules" / "geosite-x.srs.tmp",
                           data / "profiles" / "t1" / "config.json.tmp",
                           data / "profiles" / "t1" / "history" / "20261201-120000-000.json.tmp"};
  const fs::path kept[] = {data / "notes.tmp", data / "profiles" / "t1" / "config.json", data / "rules" / "geosite-x.srs"};
  for (const fs::path& path : torn) {
    Write(path, "HALF");
  }
  for (const fs::path& path : kept) {
    Write(path, "{}");
  }
  (void)LoadSettings();
  for (const fs::path& path : torn) {
    CHECK(!fs::exists(path));
  }
  for (const fs::path& path : kept) {
    CHECK(fs::exists(path));
  }

  // One that fails leaves neither a half nor the file from before spoilt.
  const fs::path target = data / "whole.json";
  WriteWhole(target, "before");
  {
    const auto held = Hold(target);
    bool threw = false;
    try {
      WriteWhole(target, "after");
    } catch (...) {
      threw = true;
    }
    CHECK(held && threw);
  }
  CHECK(Read(target) == "before" && !fs::exists(data / "whole.json.tmp"));
  WriteWhole(target, "");
  CHECK(fs::exists(target) && Read(target).empty());
  fs::remove_all(data, ec);
}

std::size_t Files(const fs::path& dir) {
  std::error_code ec;
  return static_cast<std::size_t>(std::distance(fs::directory_iterator(dir, ec), fs::directory_iterator()));
}

// History when the clock was ahead and has been set right, and when several
// are put away within one millisecond: what was just put away is there.
void TestHistory(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  const fs::path history = data / "history";
  for (std::size_t i = 0; i < kHistoryKeep; ++i) {
    Write(history / ("20990101-000000-" + std::to_string(100 + i) + ".json"), "AHEAD");
  }
  const auto holds = [&](const std::string& text) {
    return std::ranges::any_of(fs::directory_iterator(history),
                               [&](const fs::directory_entry& e) { return Read(e.path()) == text; });
  };
  SaveHistory(data, "NOW");
  CHECK(holds("NOW"));
  CHECK(Files(history) == kHistoryKeep);

  fs::remove_all(history, ec);
  for (std::size_t i = 0; i < kHistoryKeep; ++i) {
    SaveHistory(data, "FAST" + std::to_string(i));
  }
  CHECK(Files(history) == kHistoryKeep);
  for (std::size_t i = 0; i < kHistoryKeep; ++i) {
    CHECK(holds("FAST" + std::to_string(i)));
  }
  SaveHistory(data, "ONE MORE");
  CHECK(Files(history) == kHistoryKeep && holds("ONE MORE") && !holds("FAST0"));
  fs::remove_all(data, ec);
}

// A list dated ahead of the clock is due, not fresh until that day.
void TestRuleSetAge(const fs::path& data) {
  std::error_code ec;
  fs::remove_all(data, ec);
  CHECK(!RuleSetAge("geosite-x"));
  SaveRuleSet("geosite-x", "SRS");
  CHECK(RuleSetAge("geosite-x") == std::chrono::hours(0));
  const fs::path file = data / "rules" / "geosite-x.srs";
  fs::last_write_time(file, fs::file_time_type::clock::now() - std::chrono::hours(30));
  CHECK(RuleSetAge("geosite-x") == std::chrono::hours(30));
  fs::last_write_time(file, fs::file_time_type::clock::now() + std::chrono::hours(24 * 300));
  CHECK(RuleSetAge("geosite-x") == (std::chrono::hours::max)());
  fs::remove_all(data, ec);
}

// A program typed in another case never matched its rule: the core compares names letter for letter.
void TestSpelling() {
  TraySettings s;
  s.routing.rules.push_back({.processes = {"telegram.exe"}});
  s.routing.rules.push_back({.processes = {"chrome.exe", "Chrome.exe", "nowhere.exe"}});
  s.apps = {"telegram.exe"};
  CHECK(!SpellPrograms(s));  // not found yet
  SetAppPath(s, "telegram.exe", R"(C:\Apps\Telegram Desktop\Telegram.exe)");
  SetAppPath(s, "chrome.exe", R"(C:\Chrome\Chrome.exe)");
  SetAppPath(s, "steam.exe", R"(C:\Steam\steam.exe)");
  CHECK(SpellPrograms(s));
  CHECK(s.routing.rules[0].processes == std::vector<std::string>({"Telegram.exe"}));
  CHECK(s.routing.rules[1].processes == std::vector<std::string>({"Chrome.exe", "nowhere.exe"}));  // not twice
  CHECK(s.apps == std::vector<std::string>({"Telegram.exe"}));
  CHECK(AppPath(s, "Telegram.exe") != nullptr && AppPath(s, "telegram.exe") == nullptr);
  CHECK(AppPath(s, "steam.exe") != nullptr);
  CHECK(!SpellPrograms(s));
}

// Changes to the programs' list made one after another: none undoes another.
void TestAppsChange() {
  TraySettings s;
  s.appsMode = AppsMode::Exclude;
  s.apps = {"a.exe", "b.exe"};
  ApplyAppsChange(s, {.mode = {}, .add = {{"c.exe", R"(C:\c.exe)"}}, .remove = {}});
  ApplyAppsChange(s, {.mode = {}, .add = {{"d.exe", ""}}, .remove = {}});  // made with c.exe not in sight yet
  ApplyAppsChange(s, {.mode = AppsMode::Include, .add = {}, .remove = {}});
  ApplyAppsChange(s, {.mode = {}, .add = {}, .remove = {"A.EXE"}});
  ApplyAppsChange(s, {.mode = {}, .add = {}, .remove = {"a.exe"}});  // clicked twice: not another one
  CHECK(s.appsMode == AppsMode::Include);
  CHECK(s.apps == std::vector<std::string>({"b.exe", "c.exe", "d.exe"}));
  CHECK(AppPath(s, "c.exe") != nullptr && AppPath(s, "d.exe") == nullptr);
  ApplyAppsChange(s, {.mode = {}, .add = {{"B.exe", R"(C:\B.exe)"}, {"", ""}}, .remove = {}});
  CHECK(s.apps.size() == 3 && AppPath(s, "B.exe") == nullptr);  // there already
}

}  // namespace

// `--migrate <dir>`: LoadSettings on a copy of a real %LOCALAPPDATA% (<dir>
// holds Sovereign\), and what came of it - no links, no keys.
int Migrate(const fs::path& localAppData) {
  SetEnvironmentVariableW(L"LOCALAPPDATA", localAppData.c_str());
  const TraySettings settings = LoadSettings();
  for (const Profile& p : settings.profiles) {
    std::cout << p.id << (p.enabled ? " (on)" : " (off)") << ": " << p.name
              << (p.url.empty() ? ", own config" : ", subscription") << ", config.json "
              << (LoadConfig(ProfileDir(p.id)) ? "there" : "MISSING") << "\n";
  }
  const auto& r = settings.routing;
  std::cout << "routing:" << (r.russia ? " russia -> " + std::to_string(static_cast<int>(*r.russia)) : std::string())
            << (r.blockAds ? ", ads blocked" : "")
            << (r.quic == RoutingSettings::Quic::Block ? ", quic blocked" : "") << ", rules: " << r.rules.size() << "\n";
  for (const RouteRule& rule : r.rules) {
    std::cout << "  " << RuleText(rule) << " -> " << static_cast<int>(rule.action) << "\n";
  }
  return settings.profiles.empty() ? 1 : 0;
}

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  if (argc == 3 && std::string(argv[1]) == "--migrate") {
    return Migrate(argv[2]);
  }
  const fs::path root = fs::temp_directory_path() / "sovereign-settings-test";
  try {
    fs::remove_all(root);
    fs::create_directories(root);
    SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str());
    const fs::path data = root / "Sovereign";
    TestKillSwitchDefault(data);
    TestUpdates(data);
    TestPageSizes(data);
    TestMigration(data);
    TestFrom043(data);
    TestRelay(data);
    TestFiles(data);
    TestBusyFiles(data);
    TestSealed(data);
    TestCopy(data);
    TestForeignTypes(data);
    TestAdoptKeepsRouting(data);
    TestTornWrites(data);
    TestHistory(data);
    TestRuleSetAge(data);
    TestSpelling();
    TestAppsChange();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  std::error_code ec;
  fs::remove_all(root, ec);
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
