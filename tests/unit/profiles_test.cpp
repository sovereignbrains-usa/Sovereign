// The configurations' list (src/tray/profiles.h): ids that are safe folder
// names, names, Profile-Title, which one is in use after a removal, and
// tray.json's "profiles" read back - and read defensively.

#include <nlohmann/json.hpp>

#include <exception>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#include "check.h"
#include "profiles.h"
#include "routing.h"
#include "share_links.h"

namespace {

using namespace sovereign::tray;

Profile Make(std::string id, std::string name = {}, std::string url = {}) {
  Profile p;
  p.id = std::move(id);
  p.name = std::move(name);
  p.url = std::move(url);
  return p;
}

std::vector<Profile> Three() {
  return {Make("p1", "A", "https://a.example.com/s"), Make("p2", "B"), Make("p3", "C", "https://c.example.com/s")};
}

void TestIds() {
  CHECK(IsProfileId("p1"));
  CHECK(IsProfileId("p1790770050-2"));
  CHECK(!IsProfileId(""));
  CHECK(!IsProfileId(".."));
  CHECK(!IsProfileId("../x"));
  CHECK(!IsProfileId("a\\b"));
  CHECK(!IsProfileId("P1"));   // lowercase only: one folder, one id
  CHECK(!IsProfileId("con"));  // Windows' device names
  CHECK(!IsProfileId("com1"));
  CHECK(!IsProfileId("lpt9"));
  CHECK(IsProfileId("com12"));
  CHECK(!IsProfileId(std::string(kMaxProfileId + 1, 'a')));

  const auto profiles = Three();
  CHECK(NewProfileId(profiles, 7) == "p7");
  CHECK(NewProfileId({Make("p7")}, 7) == "p7-2");
  CHECK(NewProfileId({Make("p7"), Make("p7-2")}, 7) == "p7-3");
  CHECK(IsProfileId(NewProfileId(profiles, 1790770050)));
}

void TestNames() {
  const auto profiles = Three();
  CHECK(UniqueProfileName(profiles, "D") == "D");
  CHECK(UniqueProfileName(profiles, "A") == "A 2");
  CHECK(CleanProfileName("  NL\x01 1\t") == "NL 1");
  CHECK(CleanProfileName(std::string(100, 'x')).size() == kMaxProfileName);
  // Cut by characters, on a UTF-8 boundary.
  std::string cyrillic;
  for (int i = 0; i < 70; ++i) {
    cyrillic += "Я";
  }
  CHECK(CleanProfileName(cyrillic).size() == kMaxProfileName * 2);
  CHECK(DefaultProfileName("https://user@sub.example.com:8443/api?token=x") == "sub.example.com:8443");
  CHECK(DefaultProfileName("") == "Мой конфиг");

  CHECK(ParseProfileTitle("My VPN") == std::optional<std::string>("My VPN"));
  CHECK(ParseProfileTitle("base64:" + EncodeBase64("Мой VPN 🇳🇱")) == std::optional<std::string>("Мой VPN 🇳🇱"));
  CHECK(ParseProfileTitle("BASE64:" + EncodeBase64("x")) == std::optional<std::string>("x"));
  CHECK(!ParseProfileTitle("base64:!!!"));
  CHECK(!ParseProfileTitle("   "));
}

void TestFind() {
  const auto profiles = Three();
  CHECK(FindProfile(profiles, "p2") != nullptr && FindProfile(profiles, "p2")->name == "B");
  CHECK(FindProfile(profiles, "p9") == nullptr);
  CHECK(FindProfileByUrl(profiles, "https://c.example.com/s") == &profiles[2]);
  CHECK(FindProfileByUrl(profiles, "") == nullptr);  // the user's own configs have no link to match
}

void TestServers() {
  Profile p = Make("p1");
  CHECK(IsServerEnabled(p, "NL"));
  SetServerEnabled(p, "NL", false);
  SetServerEnabled(p, "NL", false);  // once
  CHECK(!IsServerEnabled(p, "NL") && p.disabled.size() == 1);
  SetServerEnabled(p, "NL", true);
  CHECK(IsServerEnabled(p, "NL") && p.disabled.empty());
  p.updateHours = 12;
  CHECK(RefreshHours(p) == 12);
  p.userHours = 3;
  CHECK(RefreshHours(p) == 3);
}

void TestJson() {
  auto profiles = Three();
  profiles[0].lastRefresh = 1790770050;
  profiles[0].updateHours = 6;
  profiles[0].autoUpdate = false;
  profiles[0].userHours = 48;
  profiles[0].disabled = {"NL", "FI"};
  profiles[1].enabled = false;
  profiles[0].supportUrl = "https://t.me/support_bot";
  profiles[0].webPageUrl = "https://panel.example.com/me";
  profiles[0].trafficUsed = 3145728;
  profiles[0].trafficTotal = 107374182400ULL;
  profiles[0].expire = 1798761600;
  const auto back = ProfilesFromJson(nlohmann::json::parse(ProfilesToJson(profiles).dump()));
  CHECK(back.size() == 3);
  if (back.size() == 3) {
    CHECK(back[0].supportUrl == "https://t.me/support_bot" && back[0].webPageUrl == "https://panel.example.com/me");
    CHECK(back[0].trafficUsed == 3145728 && back[0].trafficTotal == 107374182400ULL && back[0].expire == 1798761600);
    CHECK(back[1].supportUrl.empty() && back[1].trafficTotal == 0);
    CHECK(back[0].id == "p1" && back[0].url == "https://a.example.com/s" && back[0].lastRefresh == 1790770050);
    CHECK(back[0].updateHours == 6 && !back[0].autoUpdate && back[0].userHours == 48);
    CHECK(back[0].disabled == std::vector<std::string>({"NL", "FI"}));
    CHECK(back[0].enabled && !back[1].enabled && back[2].enabled);
  }

  // tray.json is a file: what's wrong in it is dropped, the rest kept.
  const auto read = ProfilesFromJson(nlohmann::json::parse(R"([
    {"id":"p1","name":"ok","url":""},
    {"id":"..\\..\\Windows","name":"escape"},
    {"id":"p1","name":"twice"},
    {"id":"p2","name":5},
    "not an object",
    {"id":"p3","name":"","updateHours":100000,"userHours":-5,"disabled":["a",1,"a"]},
    {"id":"p4","name":"x","lastRefresh":"soon","enabled":"yes","supportUrl":"javascript:alert","expire":-5}
  ])"));
  if (!read.empty()) {
    CHECK(read.back().supportUrl.empty() && read.back().expire == 0);  // a link that isn't one: never opened
  }
  CHECK(read.size() == 3);
  if (read.size() == 3) {
    CHECK(read[0].name == "ok" && read[1].id == "p3" && read[2].id == "p4");
    CHECK(!read[1].name.empty() && read[1].updateHours == 24 * 7 && read[1].userHours == 0);
    CHECK(read[1].disabled == std::vector<std::string>({"a"}));
    CHECK(read[2].lastRefresh == 0 && read[2].enabled);
  }
  CHECK(ProfilesFromJson(nlohmann::json::parse(R"({"p1":{}})")).empty());

  // 0.4.3's list: one in use, the others weren't running.
  const auto legacy = ProfilesFromJson(
      nlohmann::json::parse(R"([{"id":"p1","name":"A","url":""},{"id":"p2","name":"B","url":""}])"), "p2");
  CHECK(legacy.size() == 2 && !legacy[0].enabled && legacy[1].enabled);
}

// x-hwid: kept as it was made, anything else in tray.json dropped (a new one
// is made at the next fetch).
void TestHwid() {
  const std::string hwid = "0123456789abcdef0123456789abcdef";
  CHECK(IsHwid(hwid));
  CHECK(!IsHwid(""));
  CHECK(!IsHwid(hwid.substr(1)));
  CHECK(!IsHwid(hwid + "0"));
  CHECK(!IsHwid("0123456789ABCDEF0123456789ABCDEF"));
  CHECK(!IsHwid("0123456789abcdef0123456789abcde\n"));

  auto profiles = Three();
  profiles[0].hwid = hwid;
  const auto back = ProfilesFromJson(nlohmann::json::parse(ProfilesToJson(profiles).dump()));
  CHECK(back.size() == 3 && back[0].hwid == hwid && back[1].hwid.empty());

  const auto read = ProfilesFromJson(nlohmann::json::parse(R"([
    {"id":"p1","name":"A","url":"","hwid":"0123456789abcdef0123456789abcdef"},
    {"id":"p2","name":"B","url":"","hwid":"x-hwid: injected\r\nEvil: 1"},
    {"id":"p3","name":"C","url":"","hwid":12}
  ])"));
  CHECK(read.size() == 3 && read[0].hwid == hwid && read[1].hwid.empty() && read[2].hwid.empty());
}

// A chain (via): kept as it was set; itself or not an id - read as directly.
// One naming a configuration that's gone stays: the combine drops its
// servers rather than let them connect directly.
void TestVia() {
  auto profiles = Three();
  profiles[1].via = profiles[0].id;
  const auto back = ProfilesFromJson(nlohmann::json::parse(ProfilesToJson(profiles).dump()));
  CHECK(back.size() == 3 && back[1].via == profiles[0].id && back[0].via.empty());

  const auto read = ProfilesFromJson(nlohmann::json::parse(R"([
    {"id":"p1","name":"A","url":"","via":"p1"},
    {"id":"p2","name":"B","url":"","via":"../etc"},
    {"id":"p3","name":"C","url":"","via":"gone9"},
    {"id":"p4","name":"D","url":"","via":7}
  ])"));
  CHECK(read.size() == 4 && read[0].via.empty() && read[1].via.empty() && read[2].via == "gone9" && read[3].via.empty());
}

// The hosts routed through the VPN: no port, no user info, no path, each once.
void TestSubscriptionHosts() {
  const std::vector<Profile> profiles = {
      Make("p1", "A", "https://Sub.Example.com:8443/s/token?x=1"),
      Make("p2", "B"),  // keys of the user's own: no host
      Make("p3", "C", "https://user:pass@panel.example.ru/sub#frag"),
      Make("p4", "D", "https://sub.example.com/other"),
      Make("p5", "E", "https://203.0.113.7:2096/sub"),
      Make("p6", "F", "https://[2001:db8::1]:443/sub"),
      Make("p7", "G", "not a link"),
  };
  CHECK(SubscriptionHosts(profiles) ==
        std::vector<std::string>({"sub.example.com", "panel.example.ru", "203.0.113.7", "2001:db8::1"}));
  CHECK(SubscriptionHosts({}).empty());

  // As the tray makes them a rule (main.cpp): names and addresses told apart.
  const auto rule = ParseRule("sub.example.com, panel.example.ru, 203.0.113.7, 2001:db8::1", RouteRule::Action::Proxy);
  CHECK(rule.has_value());
  if (rule) {
    CHECK(rule->action == RouteRule::Action::Proxy);
    CHECK(rule->domains == std::vector<std::string>({"sub.example.com", "panel.example.ru"}));
    CHECK(rule->ips == std::vector<std::string>({"203.0.113.7/32", "2001:db8::1/128"}));
  }
  // A name in letters of its own: by the one that goes over the wire.
  CHECK(SubscriptionHosts({Make("p1", "A", "https://Подписка.РФ/s")}) ==
        std::vector<std::string>({"xn--80ahmirfcr.xn--p1ai"}));
}

// Where a panel redirected to is asked through the VPN too, and kept.
void TestRedirectHosts() {
  Profile p = Make("p1", "A", "https://sub.example.com/s");
  CHECK(LearnRedirectHosts(p, {}));
  CHECK(LearnRedirectHosts(p, {"sub.example.com", "cdn.example.net", "cdn.example.net", ""}));
  CHECK(p.redirectHosts == std::vector<std::string>({"cdn.example.net"}));  // its own host isn't one of them
  CHECK(SubscriptionHosts({p, Make("p2", "B", "https://cdn.example.net/s")}) ==
        std::vector<std::string>({"sub.example.com", "cdn.example.net"}));

  const auto back = ProfilesFromJson(nlohmann::json::parse(ProfilesToJson({p}).dump()), {});
  CHECK(back.size() == 1 && back.front().redirectHosts == p.redirectHosts);
  auto damaged = ProfilesToJson({p});
  damaged[0]["redirectHosts"] = {"ok.example", "Not A Host", 7, "", "127.1", "https://x.example/", "ok.example"};
  const auto read = ProfilesFromJson(damaged, {});
  CHECK(read.size() == 1 && read.front().redirectHosts == std::vector<std::string>({"ok.example"}));

  for (std::size_t n = p.redirectHosts.size(); n < kMaxRedirectHosts; ++n) {
    CHECK(LearnRedirectHosts(p, {"h" + std::to_string(n) + ".example"}));
  }
  CHECK(LearnRedirectHosts(p, {"cdn.example.net"}));  // known: takes no room
  CHECK(!LearnRedirectHosts(p, {"one.more.example"}));
  CHECK(p.redirectHosts.size() == kMaxRedirectHosts);
}

// Nothing to run: the VPN turns off by the user's hand, or where there was never anything - not because a
// configuration that had servers lost them by itself.
void TestTurnsOffWithNothing() {
  CHECK(TurnsOffWithNothing({}, false));
  CHECK(TurnsOffWithNothing({Make("p1", "A", "https://a.example.com/s")}, false));  // never came
  std::vector<Profile> came = {Make("p1", "A", "https://a.example.com/s")};
  came[0].lastRefresh = 1790770050;
  CHECK(!TurnsOffWithNothing(came, false));
  CHECK(TurnsOffWithNothing(came, true));
  came[0].enabled = false;
  CHECK(TurnsOffWithNothing(came, false));
  CHECK(!TurnsOffWithNothing({Make("p2", "B")}, false));  // keys of the user's own: its file is gone
  came.push_back(Make("p2", "B"));
  CHECK(!TurnsOffWithNothing(came, false));
}

// A server of the user's own: kept through tray.json, an unsafe host or user dropped to a plain config.
void TestOwnServer() {
  CHECK(IsOwnHost("203.0.113.7") && IsOwnHost("vpn.example.com") && IsOwnHost("2001:db8::1"));
  CHECK(!IsOwnHost("") && !IsOwnHost("-oProxyCommand=x") && !IsOwnHost("a b") && !IsOwnHost("a;b") &&
        !IsOwnHost("a$(b)"));

  Profile server = Make("p1", "Home");
  server.own = OwnServer{"203.0.113.7", 2222, "admin", "key-1", {"reality", "hysteria2"}};
  const auto read = ProfilesFromJson(ProfilesToJson({server, Make("p2", "Sub", "https://a.example.com/s")}));
  CHECK(read.size() == 2 && read[0].own.has_value() && !read[1].own.has_value());
  const OwnServer first = read.empty() ? OwnServer{} : read[0].own.value_or(OwnServer{});
  CHECK(first.host == "203.0.113.7" && first.sshPort == 2222 && first.sshUser == "admin");
  CHECK(first.keyRef == "key-1" && first.protocols.size() == 2);

  // What is typed to add one.
  const auto plain = ParseOwnAddress("  203.0.113.7 ");
  CHECK(plain && plain->host == "203.0.113.7" && plain->sshUser == "root" && plain->sshPort == 22);
  const auto full = ParseOwnAddress("ssh admin@vpn.example.com:2222");
  CHECK(full && full->host == "vpn.example.com" && full->sshUser == "admin" && full->sshPort == 2222);
  const auto v6 = ParseOwnAddress("root@2001:db8::1");
  CHECK(v6 && v6->host == "2001:db8::1" && v6->sshPort == 22);
  const auto v6port = ParseOwnAddress("[2001:db8::1]:2200");
  CHECK(v6port && v6port->host == "2001:db8::1" && v6port->sshPort == 2200);
  CHECK(!ParseOwnAddress("") && !ParseOwnAddress("root@") && !ParseOwnAddress("@host") &&
        !ParseOwnAddress("host:0") && !ParseOwnAddress("host:70000") && !ParseOwnAddress("host:22x") &&
        !ParseOwnAddress("-oProxyCommand=x") && !ParseOwnAddress("a b") && !ParseOwnAddress("[::1") &&
        !ParseOwnAddress("ro;ot@host"));

  auto json = ProfilesToJson({server});
  json[0]["own"]["host"] = "x -oProxyCommand=y";
  const auto unsafe = ProfilesFromJson(json);
  CHECK(unsafe.size() == 1 && !unsafe[0].own.has_value());
  json = ProfilesToJson({server});
  json[0]["own"]["sshPort"] = 99999;
  json[0]["own"]["sshUser"] = "a;b";
  json[0]["own"]["keyRef"] = "../x";
  json[0]["own"]["protocols"] = nlohmann::json::array({"reality", "reality", 5, "a b"});
  const auto clamped = ProfilesFromJson(json);
  CHECK(clamped.size() == 1);
  const OwnServer fixed = clamped.empty() ? OwnServer{} : clamped[0].own.value_or(OwnServer{});
  CHECK(fixed.host == "203.0.113.7" && fixed.sshPort == 65535 && fixed.sshUser == "root" && fixed.keyRef.empty() &&
        fixed.protocols == std::vector<std::string>({"reality"}));
}}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestIds();
    TestNames();
    TestFind();
    TestServers();
    TestJson();
    TestHwid();
    TestVia();
    TestSubscriptionHosts();
    TestRedirectHosts();
    TestTurnsOffWithNothing();
    TestOwnServer();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
