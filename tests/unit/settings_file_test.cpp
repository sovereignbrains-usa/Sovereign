// The settings in one file (src/tray/settings_file.h): what goes in comes
// back, nothing of it can be read without the password, a file altered or a
// later version's is told, and restoring - instead of what's here or next to
// it - keeps chains, picks and this PC's own things right.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "app_rules.h"
#include "base64.h"
#include "check.h"
#include "profiles.h"
#include "routing.h"
#include "settings.h"
#include "settings_file.h"
#include "warp.h"

namespace {

using namespace sovereign::tray;

constexpr std::uint32_t kQuick = 100'000;  // the least a file may have: the tests don't wait
constexpr std::string_view kPassword = "верный пароль";
constexpr std::string_view kHwid = "0f8fad5bd9cb469fa16570867728950e";

std::string Config(std::string_view server) {
  return R"({"outbounds":[{"type":"trojan","tag":")" + std::string(server) + R"(","server":")" + std::string(server) +
         R"(.example","server_port":443,"password":"secret-of-)" + std::string(server) + R"("}]})";
}

RouteRule Rule(std::string domain, RouteRule::Action action) {
  RouteRule rule;
  rule.domains.push_back(std::move(domain));
  rule.action = action;
  return rule;
}

WarpAccount Warp(char key) {
  WarpAccount account;
  account.privateKey = sovereign::base64::Encode(std::string(32, key));
  account.id = "device";
  account.token = "token";
  account.address4 = "172.16.0.2";
  account.peerKey = sovereign::base64::Encode(std::string(32, 'p'));
  return account;
}

Profile Subscription(std::string id, std::string name, std::string url) {
  Profile profile;
  profile.id = std::move(id);
  profile.name = std::move(name);
  profile.url = std::move(url);
  profile.lastRefresh = 1'700'000'000;
  return profile;
}

// A subscription, keys of the user's own through it, a server of their own.
SettingsFile Sample() {
  SettingsFile file;
  file.version = "0.6.96";
  file.saved = 1'798'000'000;
  file.autostart = true;
  TraySettings& s = file.settings;
  Profile sub = Subscription("p1", "Подписка", "https://sub.example/secret-link");
  sub.hwid = kHwid;
  sub.disabled = {"nl"};
  sub.paidTill = 1'800'000'000;
  Profile keys = Subscription("p2", "Ключи", "");
  keys.via = "p1";
  Profile own = Subscription("p3", "Мой сервер", "");
  own.own = OwnServer{};
  own.own->host = "192.0.2.7";
  s.profiles = {sub, keys, own};
  s.wantOn = true;
  s.pageSizes = {{"main", {.width = 900, .height = 700}}};
  s.protocol = "de";
  s.routing.rules = {Rule("bank.example", RouteRule::Action::Direct)};
  s.routing.warpAccount = Warp('a');
  s.lanClosed = true;
  s.lanClosedAlways = true;
  s.lanAllowed = {{.address = "192.168.1.5"}};
  s.relayUrl = "https://relay.example";
  s.relayKey = "relay-secret-key";
  file.configs = {{.id = "p1", .config = Config("de"), .original = Config("de")},
                  {.id = "p2", .config = Config("nl"), .original = {}},
                  {.id = "p3", .config = Config("own"), .original = {}}};
  return file;
}

const Profile* Named(const TraySettings& settings, std::string_view name) {
  const auto it = std::find_if(settings.profiles.begin(), settings.profiles.end(),
                               [&](const Profile& p) { return p.name == name; });
  return it == settings.profiles.end() ? nullptr : &*it;
}

void TestRoundTrip() {
  const std::string bytes = SealSettingsFile(Sample(), kPassword, kQuick);
  CHECK(!LooksLikeSettingsFile(bytes));
  CHECK(bytes.starts_with("sovereign-settings/1\n"));
  for (const std::string_view secret : {"secret-link", "sub.example", "192.0.2.7"}) {
    CHECK(bytes.find(secret) == std::string::npos);
  }
  CHECK(bytes != SealSettingsFile(Sample(), kPassword, kQuick));  // a salt and a nonce of its own each time

  const auto opened = OpenSettingsFile(bytes, kPassword);
  CHECK(opened.has_value());
  if (!opened) {
    return;
  }
  CHECK(opened->version == "0.6.96");
  CHECK(opened->saved == 1'798'000'000);
  CHECK(opened->autostart);
  const TraySettings& s = opened->settings;
  CHECK(!s.wantOn);  // that moment's
  CHECK(s.pageSizes.empty());
  CHECK(s.protocol == "de");
  CHECK(s.profiles.size() == 3);
  CHECK(s.routing.rules.size() == 1);
  CHECK(s.routing.warpAccount && s.routing.warpAccount->privateKey == Warp('a').privateKey);
  CHECK(s.lanClosed && s.lanClosedAlways);
  CHECK(s.lanAllowed.size() == 1);
  if (const Profile* sub = Named(s, "Подписка"); sub != nullptr) {
    CHECK(sub->url == "https://sub.example/secret-link");
    CHECK(sub->hwid == kHwid);
    CHECK(sub->disabled == std::vector<std::string>{"nl"});
    CHECK(sub->paidTill == 1'800'000'000);
    CHECK(sub->lastRefresh == 1'700'000'000);
  } else {
    CHECK(false);
  }
  CHECK(opened->configs.size() == 3);
  CHECK(!opened->configs.empty() && opened->configs.front().config == Config("de") &&
        opened->configs.front().original == Config("de"));
  // An editor's or a mail's line ends cost nothing.
  CHECK(OpenSettingsFile(bytes + "\r\n", kPassword).has_value());
}

void TestTrouble() {
  using enum SettingsFileTrouble;
  const std::string bytes = SealSettingsFile(Sample(), kPassword, kQuick);
  const auto trouble = [](std::string_view file, std::string_view password) {
    const auto opened = OpenSettingsFile(file, password);
    return opened ? std::optional<SettingsFileTrouble>() : opened.error();
  };
  CHECK(trouble(bytes, "верный парол") == Password);
  CHECK(trouble(bytes, "") == Password);
  CHECK(trouble("", kPassword) == NotOurs);
  CHECK(trouble(R"({"outbounds":[]})", kPassword) == NotOurs);
  CHECK(trouble("sovereign-settings/x\nAAAA", kPassword) == NotOurs);
  CHECK(trouble("sovereign-settings/2\nAAAA", kPassword) == Newer);
  CHECK(trouble("sovereign-settings/1\n", kPassword) == Password);
  CHECK(trouble("sovereign-settings/1\nnot base64!", kPassword) == Password);
  CHECK(trouble(bytes.substr(0, bytes.size() / 2), kPassword) == Password);

  // Each part altered: the iterations, the salt, the nonce, the tag, the text.
  const std::string_view header = "sovereign-settings/1\n";
  const auto sealed = sovereign::base64::Decode(std::string_view(bytes).substr(header.size(), bytes.size() - header.size() - 1));
  CHECK(sealed.has_value());
  if (!sealed) {
    return;
  }
  for (const std::size_t at : {std::size_t{3}, std::size_t{4}, std::size_t{20}, std::size_t{32}, sealed->size() - 1}) {
    std::string altered = *sealed;
    altered[at] = static_cast<char>(altered[at] ^ 1);
    CHECK(trouble(std::string(header) + sovereign::base64::Encode(altered), kPassword) == Password);
  }
  // Iterations that would hang the window for hours: not tried.
  std::string hours = *sealed;
  hours[0] = '\x7F';
  CHECK(trouble(std::string(header) + sovereign::base64::Encode(hours), kPassword) == Password);
}

// What's inside is from outside: a link that isn't https, a config that
// isn't one.
void TestInside() {
  SettingsFile file = Sample();
  file.settings.profiles.push_back(Subscription("p4", "Открытая", "http://sub.example/a"));
  file.settings.profiles.push_back(Subscription("p5", "Пустая", ""));
  file.settings.profiles.push_back(Subscription("p6", "Битая", "https://sub.example/b"));
  file.configs.push_back({.id = "p4", .config = Config("a"), .original = {}});
  file.configs.push_back({.id = "p6", .config = "not a config", .original = Config("b")});
  file.configs.push_back({.id = "p7", .config = Config("c"), .original = {}});  // nobody's
  const auto opened = OpenSettingsFile(SealSettingsFile(file, kPassword, kQuick), kPassword);
  CHECK(opened.has_value());
  if (!opened) {
    return;
  }
  CHECK(opened->settings.profiles.size() == 4);
  CHECK(Named(opened->settings, "Открытая") == nullptr);
  CHECK(Named(opened->settings, "Пустая") == nullptr);
  const Profile* broken = Named(opened->settings, "Битая");
  CHECK(broken != nullptr && broken->lastRefresh == 0);  // fetched again
  CHECK(opened->configs.size() == 3);
}

void TestReplace() {
  TraySettings now;
  now.profiles = {Subscription("p1", "Старая", "https://old.example/x")};
  now.wantOn = true;
  now.pageSizes = {{"main", {.width = 500, .height = 400}}};
  now.killSwitch = false;
  const RestorePlan plan = PlanRestore(now, {}, Sample(), RestoreMode::Replace, /*secondPc=*/false, 1'798'000'001);
  CHECK(plan.added == 3);
  CHECK(plan.removed == std::vector<std::string>{"p1"});
  CHECK(plan.files.size() == 3);
  CHECK(FindProfile(plan.settings.profiles, "p1") == nullptr);  // "p1" is still the old one's folder
  for (const ProfileFiles& files : plan.files) {
    CHECK(FindProfile(plan.settings.profiles, files.id) != nullptr);
  }
  CHECK(plan.settings.wantOn);
  CHECK(plan.settings.pageSizes.size() == 1 && plan.settings.pageSizes.front().second.width == 500);
  CHECK(plan.settings.killSwitch);
  CHECK(plan.settings.protocol == "de");
  CHECK(plan.settings.relayKey == "relay-secret-key");
  const Profile* sub = Named(plan.settings, "Подписка");
  const Profile* keys = Named(plan.settings, "Ключи");
  CHECK(sub != nullptr && sub->hwid == kHwid);
  CHECK(sub != nullptr && keys != nullptr && keys->via == sub->id);
  CHECK(plan.settings.routing.warpAccount.has_value());

  const RestorePlan second = PlanRestore(now, {}, Sample(), RestoreMode::Replace, /*secondPc=*/true, 1'798'000'001);
  const Profile* there = Named(second.settings, "Подписка");
  CHECK(there != nullptr && there->hwid.empty());
  CHECK(!second.settings.routing.warpAccount);
}

void TestAdd() {
  TraySettings now;
  now.profiles = {Subscription("p1", "Ключи", "https://other.example/x"),
                  Subscription("p9", "Та же", "https://sub.example/secret-link")};
  now.profiles.back().hwid = "11111111222243338444555555555555";
  now.protocol = "fi";
  now.routing.rules = {Rule("bank.example", RouteRule::Action::Block)};
  now.killSwitch = false;
  now.relayUrl = "https://mine.example";
  now.relayKey = "mine";
  SettingsFile file = Sample();
  file.settings.routing.rules.push_back(Rule("new.example", RouteRule::Action::Direct));
  const RestorePlan plan = PlanRestore(now, {}, file, RestoreMode::Add, /*secondPc=*/false, 5);
  CHECK(plan.removed.empty());
  CHECK(plan.added == 2);  // the subscription is here already
  CHECK(plan.settings.profiles.size() == 4);
  const Profile* same = Named(plan.settings, "Та же");
  CHECK(same != nullptr && same->hwid == now.profiles.back().hwid);
  const Profile* keys = Named(plan.settings, "Ключи 2");  // another "Ключи" is here
  CHECK(keys != nullptr && keys->via == "p9");            // through the one here
  CHECK(plan.settings.protocol == "fi");
  CHECK(!plan.settings.killSwitch);
  CHECK(!plan.settings.lanClosed && !plan.settings.lanClosedAlways);
  CHECK(plan.settings.relayUrl == "https://mine.example");
  CHECK(plan.settings.routing.rules.size() == 2);
  CHECK(!plan.settings.routing.rules.empty() &&
        plan.settings.routing.rules.front().action == RouteRule::Action::Block);  // ours
  CHECK(plan.settings.lanAllowed.size() == 1);
  CHECK(plan.settings.routing.warpAccount.has_value());

  // Again: nothing's new.
  const RestorePlan again = PlanRestore(plan.settings, plan.files, file, RestoreMode::Add, /*secondPc=*/false, 6);
  CHECK(again.added == 0);
  CHECK(again.files.empty());
  CHECK(again.settings.profiles.size() == 4);
  CHECK(again.settings.routing.rules.size() == 2);
}

// Through one the file doesn't have: through none, never directly.
void TestLostVia() {
  SettingsFile file = Sample();
  file.settings.profiles.erase(file.settings.profiles.begin());
  TraySettings now;
  now.profiles = {Subscription("p1", "Чужая", "https://other.example/x")};
  for (const RestoreMode mode : {RestoreMode::Replace, RestoreMode::Add}) {
    const RestorePlan plan = PlanRestore(now, {}, file, mode, /*secondPc=*/false, 5);
    const Profile* keys = Named(plan.settings, "Ключи");
    CHECK(keys != nullptr && !keys->via.empty());
    CHECK(keys != nullptr && FindProfile(plan.settings.profiles, keys->via) == nullptr);
  }
}

void TestPrograms() {
  SettingsFile file = Sample();
  file.settings.appsMode = AppsMode::Include;
  file.settings.apps = {"Telegram.exe", "chrome.exe"};
  TraySettings now;
  CHECK(PlanRestore(now, {}, file, RestoreMode::Add, false, 5).settings.apps.empty());  // ours is another way
  now.appsMode = AppsMode::Include;
  now.apps = {"chrome.exe"};
  const RestorePlan plan = PlanRestore(now, {}, file, RestoreMode::Add, false, 5);
  CHECK((plan.settings.apps == std::vector<std::string>{"chrome.exe", "Telegram.exe"}));
}

void TestSaid() {
  SettingsFile file;
  CHECK(WhatsInside(file).empty());
  file.settings.profiles.resize(1);
  CHECK(WhatsInside(file) == "1 конфигурация");
  file.settings.profiles.resize(3);
  RouteRule sites;
  sites.domains = {"example.com"};
  file.settings.routing.rules.assign(12, sites);
  RouteRule programs;
  programs.processes = {"a.exe", "b.exe"};
  file.settings.routing.rules.push_back(programs);  // no rule of sites: programs alone
  file.settings.apps = {"b.exe"};                   // the same one, once
  CHECK(WhatsInside(file) == "3 конфигурации, 12 правил, 2 приложения");
  file.settings.profiles.resize(21);
  file.settings.routing.rules.resize(5);
  file.settings.apps.clear();
  file.settings.routing.services.resize(11);
  CHECK(WhatsInside(file) == "21 конфигурация, 5 правил, 11 сервисов");
}

void TestDevice() {
  const SettingsFile file = Sample();
  TraySettings now;
  CHECK(TellsDevice(file, now));
  now.profiles = file.settings.profiles;
  CHECK(TellsDevice(file, now));  // the WARP device still is
  now.routing.warpAccount = file.settings.routing.warpAccount;
  CHECK(!TellsDevice(file, now));  // saved here
  SettingsFile plain = Sample();
  plain.settings.routing.warpAccount.reset();
  plain.settings.profiles.front().hwid.clear();
  CHECK(!TellsDevice(plain, TraySettings{}));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestRoundTrip();
    TestTrouble();
    TestInside();
    TestReplace();
    TestAdd();
    TestLostVia();
    TestPrograms();
    TestDevice();
    TestSaid();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  if (sovereign::test::Failures() == 0) {
    std::cout << "settings file: OK\n";
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
