// The checks' pure parts (src/tray/diagnostics.h): what's read off the wire
// and the log, and how results are judged.

#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "check.h"
#include "diagnostics.h"

namespace {

using namespace sovereign::tray;

std::string Bytes(std::initializer_list<int> values) {
  std::string out;
  for (const int v : values) {
    out.push_back(static_cast<char>(v));
  }
  return out;
}

void TestTraceAndIp() {
  const auto trace = ParseTrace("fl=1\nh=www.cloudflare.com\nip=198.51.100.210\nts=1\nloc=DE\ncolo=FRA\n");
  CHECK(trace && trace->ip == "198.51.100.210" && trace->loc == "DE");
  const auto lower = ParseTrace("ip=2a0c:4ac1:4:3e::a\r\nloc=de\r\n");
  CHECK(lower && lower->loc.empty());  // not two capitals: dropped
  CHECK(!ParseTrace("<html>blocked</html>"));
  CHECK(ParseQuotedIp(" \"203.0.113.142\"\n") == std::optional<std::string>("203.0.113.142"));
  CHECK(!ParseQuotedIp("\"999.1.1.1\""));
  CHECK(LooksLikeIp("1.2.3.4") && LooksLikeIp("::1") && !LooksLikeIp("1.2.3") && !LooksLikeIp("a.b.c.d"));
}

void TestStun() {
  StunId id{};
  for (std::size_t i = 0; i < id.size(); ++i) {
    id[i] = static_cast<std::uint8_t>(i + 1);
  }
  const std::string request = StunRequest(id);
  CHECK(request.size() == 20 && request[1] == 0x01 && request[4] == 0x21 && request[19] == 12);

  // 198.51.100.210:50000 as XOR-MAPPED-ADDRESS: port ^ 0x2112, address ^ 0x2112A442.
  std::string response = Bytes({0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42});
  response += request.substr(8, 12);
  response += Bytes({0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xE1, 0xD2, 198 ^ 0x21, 51 ^ 0x12, 100 ^ 0xA4, 210 ^ 0x42});
  CHECK(ParseStunResponse(response, id) == std::optional<std::string>("198.51.100.210"));
  StunId other = id;
  other[0] = 99;
  CHECK(!ParseStunResponse(response, other));  // someone else's answer
  CHECK(!ParseStunResponse(response.substr(0, 25), id));

  // Plain MAPPED-ADDRESS (an old server).
  std::string plain = Bytes({0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42});
  plain += request.substr(8, 12);
  plain += Bytes({0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x13, 0x88, 10, 0, 0, 7});
  CHECK(ParseStunResponse(plain, id) == std::optional<std::string>("10.0.0.7"));

  // IPv6, XOR'd with the cookie and the id: 2001:db8::1.
  std::string v6 = Bytes({0x01, 0x01, 0x00, 0x18, 0x21, 0x12, 0xA4, 0x42});
  v6 += request.substr(8, 12);
  std::string address = Bytes({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
  const std::string mask = Bytes({0x21, 0x12, 0xA4, 0x42}) + request.substr(8, 12);
  for (std::size_t i = 0; i < 16; ++i) {
    address[i] = static_cast<char>(address[i] ^ mask[i]);
  }
  v6 += Bytes({0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0x00, 0x00}) + address;
  CHECK(ParseStunResponse(v6, id) == std::optional<std::string>("2001:db8:0:0:0:0:0:1"));
}

void TestDnsLeak() {
  const auto seen = ParseDnsLeak(
      R"([{"ip":"198.51.100.210","country":"de","org":"PFWeb","type":"ip"},)"
      R"({"ip":"188.122.68.217","country":"de","country_name":"Germany","org":"i3D.net B.V","type":"dns"},)"
      R"({"ip":"2a00:1637:409:93:9999::217","country":"de","asn":"AS49544 i3D.net B.V","type":"dns"},)"
      R"({"ip":"x","type":"dns"},{"type":"conclusion"}])");
  CHECK(seen.size() == 2);
  const auto ok = JudgeDnsLeak(seen);
  CHECK(ok.status == CheckResult::Status::Ok && ok.summary == "i3D.net B.V (DE), AS49544 i3D.net B.V (DE)");
  const auto leak = JudgeDnsLeak({{.ip = "1.1.1.1", .country = "de", .org = "Cloudflare"},
                                  {.ip = "95.167.0.1", .country = "ru", .org = "Rostelecom"}});
  CHECK(leak.status == CheckResult::Status::Fail);
  CHECK(JudgeDnsLeak({}).status == CheckResult::Status::Warn);
  CHECK(ParseDnsLeak("not json").empty());
}

// "Куда пойдёт сайт или программа?": how the way of the one asked about ended, and why, in the user's words.
void TestSite() {
  CHECK(HostIn(" https://YouTube.com/watch?v=1 ") == "youtube.com");
  CHECK(HostIn("ya.ru:443") == "ya.ru");
  CHECK(HostIn("ya.ru") == "ya.ru" && HostIn("  ").empty());

  const auto refused = ParseRouteAnswer(R"({"cmd":"box_route","blocked":"ads"})");
  CHECK(refused && refused->blocked == "ads" && refused->outbound.empty());

  const RouteWay vpn{.outbound = "Финляндия", .type = "anytls", .chain = {"Финляндия", "proxy"}, .rule = {}, .blocked = {}};
  const RouteWay direct{.outbound = "direct", .type = "direct", .chain = {"direct"}, .rule = {}, .blocked = {}};
  const auto site = [](const char* host, std::optional<RouteWay> way, const char* blocked = "", bool resolved = true) {
    return SiteWay{
        .host = host, .where = {}, .russian = false, .resolved = resolved, .way = std::move(way), .blocked = blocked};
  };
  RoutingSettings routing;  // the Russian sites directly
  routing.rules.push_back(*ParseRule("youtube.com", RouteRule::Action::Proxy));
  routing.rules.push_back(*ParseRule("casino.com", RouteRule::Action::Block));

  CheckResult r = JudgeSite(site("youtube.com", vpn), routing, true, true);
  CHECK(r.status == CheckResult::Status::Ok && r.siteEnd == SiteEnd::Went);
  CHECK(r.siteWay == static_cast<int>(RouteRule::Action::Proxy) && r.site == "youtube.com");
  CHECK(r.summary == "youtube.com пойдёт через VPN");
  CHECK(r.detail == "По твоему правилу «youtube.com». Сервер — Финляндия.");
  r = JudgeSite(site("ya.ru", direct), routing, true, true);
  CHECK(r.summary == "ya.ru пойдёт напрямую" && r.detail == "Зона .ru — это «Российские сайты».");
  CHECK(r.siteWay == static_cast<int>(RouteRule::Action::Direct));
  r = JudgeSite(site("example.com", direct), routing, true, true);
  CHECK(r.detail == "Своего правила у него нет: идёт, как всё остальное.");
  // Of a rule with many things, the one that took it.
  routing.rules.push_back(*ParseRule("qwen.ai, alicdn.com, ~tracker", RouteRule::Action::Direct));
  CHECK(JudgeSite(site("img.alicdn.com", direct), routing, true, true).detail == "По твоему правилу «alicdn.com».");
  CHECK(JudgeSite(site("my-tracker.org", direct), routing, true, true).detail == "По твоему правилу «в имени: tracker».");
  // By a service's list, not the core's words for it: its own, alone or among others; which one it can't tell.
  RouteWay service = direct;
  service.rule = "rule_set=sov-svc-netflix => route(direct)";
  CHECK(JudgeSite(site("nflxvideo.net", service), routing, true, true).detail ==
        "Он часть «Netflix», а этот путь ему выбрал ты.");
  service.rule = "rule_set=[sov-svc-telegram-ip sov-svc-netflix sov-svc-spotify] => route(direct)";
  CHECK(JudgeSite(site("netflix.com", service), routing, true, true).detail ==
        "Он часть «Netflix», а этот путь ему выбрал ты.");
  CHECK(JudgeSite(site("cdn.example.net", service), routing, true, true).detail ==
        "Он часть сервиса, которому ты выбрал этот путь.");

  // The user's own block, whatever the core kept of it.
  for (const auto& way : {std::optional<RouteWay>(), std::optional<RouteWay>(RouteWay{
                                                         .outbound = "block", .type = "block", .chain = {}, .rule = {}, .blocked = {}})}) {
    r = JudgeSite(site("casino.com", way, "", false), routing, true, true);
    CHECK(r.siteEnd == SiteEnd::Blocked && r.siteWay == static_cast<int>(RouteRule::Action::Block));
    CHECK(r.summary == "casino.com закрыт «Блоком»");
  }
  // A filter's list, whichever rule the site has besides; the malware's says where it's turned off.
  r = JudgeSite(site("doubleclick.net", std::nullopt, "ads", false), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::Filter && r.siteFilter == "ads" && r.siteWay == -1);
  CHECK(r.summary == "doubleclick.net закрыт фильтром «Реклама»");
  r = JudgeSite(site("evil.example.org", std::nullopt, "malware", false), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::Filter && r.siteFilter == "malware");
  // The VPN down: held by the kill switch, or only not up yet.
  CHECK(JudgeSite(site("example.com", std::nullopt, "", false), routing, false, true).siteEnd == SiteEnd::Held);
  CHECK(JudgeSite(site("example.com", std::nullopt, "", false), routing, false, false).siteEnd == SiteEnd::Silent);
  // No such name; a name with an address and nothing seen going there.
  CHECK(JudgeSite(site("exmple.con", std::nullopt, "", false), routing, true, true).siteEnd == SiteEnd::NoName);
  CHECK(JudgeSite(site("example.com", std::nullopt), routing, true, true).siteEnd == SiteEnd::Silent);
}

// The same question of a program: which of the typed is one, and the way it takes - by its rules, not a try.
void TestProgram() {
  RoutingSettings routing;
  routing.rules.push_back(*ParseRule("Telegram.exe", RouteRule::Action::Direct));
  const std::vector<std::string> known = {"chrome.exe", "dota2.exe"};
  CHECK(ProgramIn(" telegram.EXE ", routing, known) == "Telegram.exe");  // spelled as its rule spells it
  CHECK(ProgramIn("Telegram", routing, known) == "Telegram.exe");        // a bare name, where there's one so called
  const std::string copied = "\"C:\\Games\\Dota 2\\DOTA2.exe\"";  // the Explorer's "Copy as path"
  CHECK(ProgramIn(copied, routing, known) == "dota2.exe");
  CHECK(ProgramIn("C:/Games/other.exe", routing, known) == "other.exe");
  CHECK(ProgramIn("nobody.exe", routing, known) == "nobody.exe");
  for (const char* site : {"nobody", "youtube.com", "https://example.com/setup.exe", "ya.ru", "", "\"", "C:\\", "C:\\Games"}) {
    CHECK(ProgramIn(site, routing, known).empty());
  }

  const auto judged = [&](const char* name, std::vector<std::pair<std::string, int>> open = {}, const char* path = "",
                          bool up = true, bool held = true) {
    return JudgeProgram({.name = name, .path = path, .running = true, .open = std::move(open)}, routing, up, held);
  };
  const auto way = [](RouteRule::Action a) { return static_cast<int>(a); };

  CheckResult r = judged("Telegram.exe", {{"direct", 2}, {"proxy", 12}});
  CHECK(r.program && r.site == "Telegram.exe" && r.status == CheckResult::Status::Ok && r.siteEnd == SiteEnd::Went);
  CHECK(r.siteWay == way(RouteRule::Action::Direct) && r.summary == "Telegram.exe пойдёт напрямую");
  CHECK(r.detail == "По твоему правилу. Сейчас у неё 14 соединений: 2 напрямую, 12 через VPN, к адресам со своим путём.");
  CHECK(judged("Telegram.exe", {{"direct", 1}}).detail == "По твоему правилу. Сейчас у неё 1 соединение, напрямую.");
  CHECK(judged("Telegram.exe", {{"direct", 3}}).detail == "По твоему правилу. Сейчас у неё 3 соединения, все напрямую.");
  routing.rules.front().name = "Мессенджер";
  CHECK(judged("Telegram.exe").detail == "По твоему правилу «Мессенджер».");

  // Nothing names it: as everything else; one that isn't running may be mistyped.
  r = judged("chrome.exe");
  CHECK(r.siteWay == way(RouteRule::Action::Proxy) && r.detail == "Своего правила у неё нет: идёт, как всё остальное.");
  r = judged("chrome.exe", {{"direct", 1}, {"proxy", 4}});  // its own way first
  CHECK(r.detail.ends_with("Сейчас у неё 5 соединений: 4 через VPN, 1 напрямую, к адресам со своим путём."));
  r = JudgeProgram({.name = "crome.exe", .path = {}, .running = false, .open = {}}, routing, true, true);
  CHECK(r.detail.ends_with("Среди запущенных её нет — проверь имя."));

  // Blocked, whatever else says of it; its site rules don't count then.
  routing.rules.push_back(*ParseRule("chrome.exe", RouteRule::Action::Block));
  routing.rules.push_back(*ParseRule("chrome.exe", RouteRule::Action::Proxy));
  r = judged("chrome.exe");
  CHECK(r.siteEnd == SiteEnd::Blocked && r.siteWay == way(RouteRule::Action::Block));
  CHECK(r.summary == "chrome.exe закрыта «Блоком»" && r.status == CheckResult::Status::Warn);

  // For WARP, which is off: said, and on the way of the rest meanwhile.
  routing.rules.push_back(*ParseRule("dota2.exe", RouteRule::Action::Warp));
  r = judged("dota2.exe");
  CHECK(r.siteWay == way(RouteRule::Action::Proxy) && r.detail.find("ждёт WARP, а он выключен") != std::string::npos);
  routing.warp = true;
  routing.warpAccount = WarpAccount{};
  CHECK(judged("dota2.exe").siteWay == way(RouteRule::Action::Warp));

  // A service's own program and a game by where it lies, by the service's way; its own rule comes first.
  routing.services.push_back({.id = "steam", .way = ServiceRoute::Way::Direct, .country = {}});
  r = judged("steam.exe");
  CHECK(r.siteWay == way(RouteRule::Action::Direct) && r.detail == "Она часть «Steam», а этот путь ему выбрал ты.");
  constexpr const char* kGame = R"(D:\SteamLibrary\steamapps\common\Portal 2\portal2.exe)";
  r = judged("portal2.exe", {}, kGame);
  CHECK(r.siteWay == way(RouteRule::Action::Direct) && r.exe == kGame && r.detail.starts_with("Это игра из «Steam»"));
  CHECK(judged("dota2.exe", {}, kGame).siteWay == way(RouteRule::Action::Warp));

  // «В обход блокировок», a service that needs the VPN sent through WARP, which is off: through the VPN meanwhile.
  {
    RoutingSettings smart;
    smart.finalDirect = true;
    smart.smart = true;
    smart.warp = false;
    smart.services.push_back({.id = "telegram", .way = ServiceRoute::Way::Warp, .country = {}});
    smart.services.push_back({.id = "steam", .way = ServiceRoute::Way::Warp, .country = {}});
    const auto its = [&](const char* name) {
      return JudgeProgram({.name = name, .path = {}, .running = true, .open = {}}, smart, true, true);
    };
    CHECK(its("Telegram.exe").siteWay == way(RouteRule::Action::Proxy));
    CHECK(its("Telegram.exe").detail.ends_with("ждёт выключенный WARP. Пока идёт через VPN."));
    CHECK(its("steam.exe").siteWay == way(RouteRule::Action::Direct));
    CHECK(its("steam.exe").detail.ends_with("Пока идёт, как всё остальное."));
  }

  // The VPN down: held by the kill switch, or straight out until it's up.
  r = judged("chatgpt.exe", {}, "", false, true);
  CHECK(r.siteEnd == SiteEnd::Held && r.siteWay == -1);
  r = judged("chatgpt.exe", {}, "", false, false);
  CHECK(r.siteWay == way(RouteRule::Action::Direct) && r.status == CheckResult::Status::Warn);

  // Only the listed programs through the VPN.
  routing.rules.clear();
  routing.appsMode = AppsMode::Include;
  routing.apps = {"chrome.exe"};
  CHECK(judged("Chrome.exe").siteWay == way(RouteRule::Action::Proxy));
  CHECK(judged("other.exe").siteWay == way(RouteRule::Action::Direct));

  const auto seen = ParseRouteAnswer(R"({"cmd":"box_route","program":{"direct":2,"proxy":12,"bad":"x"}})");
  const std::vector<std::pair<std::string, int>> open = {{"direct", 2}, {"proxy", 12}};
  CHECK(seen && seen->outbound.empty() && seen->program == open);
}

void TestRoutes() {
  // The service's answer: a way, or none (no "outbound"), or not box_route's.
  const auto vpn = ParseRouteAnswer(
      R"({"cmd":"box_route","outbound":"AnyTLS · aeza","type":"anytls","chain":["AnyTLS · aeza",5,"proxy"]})");
  CHECK(vpn && vpn->outbound == "AnyTLS · aeza" && vpn->rule.empty());
  CHECK(vpn && vpn->chain == std::vector<std::string>({"AnyTLS · aeza", "proxy"}));
  CHECK(vpn && WayText(*vpn) == "через VPN");
  CHECK(!ParseRouteAnswer(R"({"cmd":"box_route"})"));
  CHECK(!ParseRouteAnswer(R"({"cmd":"error","message":"gocore not loaded"})"));
  CHECK(!ParseRouteAnswer("not json"));
  const RouteWay direct{.outbound = "direct", .type = "direct", .chain = {"direct"}, .rule = "rule_set=geosite-ru"};
  CHECK(WayText(direct) == "напрямую");
  CHECK(WayText(RouteWay{.outbound = "warp 2", .type = "wireguard", .chain = {}, .rule = {}}) == "через WARP");
  CHECK(WayText(RouteWay{.outbound = "Home WG", .type = "wireguard", .chain = {}, .rule = {}}) == "через VPN");
  // The bucket a checked address went to - what the "Пустить иначе" buttons leave out.
  const auto action = [](RouteRule::Action a) { return static_cast<int>(a); };
  CHECK(WayAction(direct) == action(RouteRule::Action::Direct));
  CHECK(WayAction(RouteWay{.outbound = "block", .type = "block", .chain = {}, .rule = {}}) == action(RouteRule::Action::Block));
  CHECK(WayAction(RouteWay{.outbound = "warp 2", .type = "wireguard", .chain = {}, .rule = {}}) == action(RouteRule::Action::Warp));
  CHECK(WayAction(RouteWay{.outbound = "Home WG", .type = "wireguard", .chain = {}, .rule = {}}) == action(RouteRule::Action::Proxy));
  CHECK(WayAction(RouteWay{.outbound = "AnyTLS · aeza", .type = "anytls", .chain = {}, .rule = {}}) == action(RouteRule::Action::Proxy));

  RoutingSettings routing;  // the Russian sites directly
  const auto site = [](const char* host, bool russian, std::optional<RouteWay> way) {
    return SiteWay{.host = host, .where = {}, .russian = russian, .resolved = true, .way = std::move(way)};
  };
  // As it should be: one line by outcome, in the sites' order.
  CheckResult r = JudgeRoutes({site("ya.ru", true, direct), site("spiegel.de", false, vpn), site("chatgpt.com", false, vpn)},
                              routing);
  CHECK(r.status == CheckResult::Status::Ok);
  CHECK(r.summary == "ya.ru → напрямую · spiegel.de, chatgpt.com → через VPN");
  CHECK(r.detail.find("chatgpt.com — через VPN (AnyTLS · aeza)") != std::string::npos);
  CHECK(r.detail.find("ya.ru — напрямую; российская зона .ru → напрямую") != std::string::npos);

  // A foreign site directly: a failure - unless the user's own rule says so.
  r = JudgeRoutes({site("ya.ru", true, direct), site("spiegel.de", false, direct)}, routing);
  CHECK(r.status == CheckResult::Status::Fail);
  CHECK(r.detail.starts_with("spiegel.de идёт мимо VPN"));
  routing.rules.push_back(*ParseRule("spiegel.de", RouteRule::Action::Direct));
  CHECK(JudgeRoutes({site("spiegel.de", false, direct)}, routing).status == CheckResult::Status::Ok);
  routing.rules.clear();

  // Named by what they stand for, as "Проверить всё" sends them (kRouteProbes).
  {
    std::vector<SiteWay> probes;
    probes.reserve(kRouteProbes.size());
    for (const RouteProbe& probe : kRouteProbes) {
      probes.push_back(SiteWay{.host = std::string(probe.host),
                               .where = std::string(probe.where),
                               .russian = probe.russian,
                               .resolved = true,
                               .way = probe.russian ? std::optional<RouteWay>(direct) : vpn});
    }
    CHECK(JudgeRoutes(probes, routing).summary == "Россия → напрямую · Европа, США → через VPN");
  }
  // Only chosen things through the VPN: a foreign site directly is the mode, not a failure.
  r = JudgeRoutes({site("ya.ru", true, direct), site("spiegel.de", false, direct), site("chatgpt.com", false, direct)},
                  routing, /*selective=*/true);
  CHECK(r.status == CheckResult::Status::Ok);
  CHECK(r.summary == "ya.ru, spiegel.de, chatgpt.com → напрямую");
  CHECK(r.detail.starts_with("Через VPN идут только выбранные"));

  // The Russian one through the VPN: a warning with them directly, as it
  // should be with them through the VPN or of no way of their own; a site
  // not seen, a warning either way.
  r = JudgeRoutes({site("ya.ru", true, vpn)}, routing);
  CHECK(r.status == CheckResult::Status::Warn);
  CHECK(r.detail.starts_with("ya.ru идёт через VPN, а российским сайтам задан путь напрямую."));
  routing.russia = RouteRule::Action::Proxy;
  CHECK(JudgeRoutes({site("ya.ru", true, vpn)}, routing).status == CheckResult::Status::Ok);

  // Through WARP (23.10.2026): WARP's way is right, the VPN's warns; WARP off,
  // no way of their own - the VPN's is right.
  const RouteWay warp{.outbound = "warp", .type = "wireguard", .chain = {"warp"}, .rule = {}};
  routing.russia = RouteRule::Action::Warp;
  routing.warp = true;
  routing.warpAccount = WarpAccount{};
  r = JudgeRoutes({site("ya.ru", true, warp), site("chatgpt.com", false, vpn)}, routing);
  CHECK(r.status == CheckResult::Status::Ok);
  CHECK(r.detail.starts_with("Российские сайты идут через WARP"));
  CHECK(ClientRuleFor("ya.ru", routing) == "российская зона .ru → через WARP");
  CHECK(JudgeRoutes({site("ya.ru", true, vpn)}, routing).status == CheckResult::Status::Warn);
  routing.warp = false;
  CHECK(JudgeRoutes({site("ya.ru", true, vpn)}, routing).status == CheckResult::Status::Ok);
  CHECK(ClientRuleFor("ya.ru", routing).empty());

  // Blocked: no address, or no connection seen, is as meant; one through warns.
  routing.russia = RouteRule::Action::Block;
  r = JudgeRoutes({SiteWay{.host = "ya.ru", .where = "Россия", .russian = true, .resolved = false, .way = std::nullopt},
                   site("chatgpt.com", false, vpn)},
                  routing);
  CHECK(r.status == CheckResult::Status::Ok);
  CHECK(r.summary == "Россия → заблокировано · chatgpt.com → через VPN");
  CHECK(JudgeRoutes({site("ya.ru", true, std::nullopt)}, routing).status == CheckResult::Status::Ok);
  r = JudgeRoutes({site("ya.ru", true, direct)}, routing);
  CHECK(r.status == CheckResult::Status::Warn && r.detail.starts_with("ya.ru идёт напрямую, хотя российские сайты в блоке."));

  routing.russia.reset();
  CHECK(JudgeRoutes({site("ya.ru", true, vpn)}, routing).status == CheckResult::Status::Ok);
  r = JudgeRoutes({site("ya.ru", true, vpn), site("chatgpt.com", false, std::nullopt),
                   SiteWay{.host = "nx.example", .where = {}, .russian = false, .resolved = false, .way = std::nullopt}},
                  routing);
  CHECK(r.status == CheckResult::Status::Warn);
  CHECK(r.summary == "ya.ru → через VPN · chatgpt.com → не видно · nx.example → не находится");
}

// The Russian sites through WARP, and one answered: by the way the core says, not by the address alone.
void TestRussiaWarp() {
  using Status = CheckResult::Status;
  const RouteWay warp{.outbound = "warp", .type = "wireguard", .chain = {"warp"}, .rule = {}};
  const RouteWay direct{.outbound = "direct", .type = "direct", .chain = {"direct"}, .rule = {}};
  const RouteWay vpn{.outbound = "NL", .type = "vless", .chain = {"NL", "proxy"}, .rule = {}};
  CHECK(JudgeRussiaWarp(warp, false, false).status == Status::Ok && JudgeRussiaWarp(warp, false, true).status == Status::Ok);
  // Directly: the address isn't the server's, as WARP's isn't.
  CheckResult r = JudgeRussiaWarp(direct, false, false);
  CHECK(r.status == Status::Fail && r.fix == CheckFix::Routing && r.detail.starts_with("Российские сайты идут напрямую, "));
  r = JudgeRussiaWarp(vpn, true, false);
  CHECK(r.status == Status::Fail && r.detail.starts_with("Российские сайты идут через VPN, "));
  // The core doesn't say: the server's address is no WARP, another one may be.
  CHECK(JudgeRussiaWarp(std::nullopt, true, false).status == Status::Fail);
  r = JudgeRussiaWarp(std::nullopt, false, false);
  CHECK(r.status == Status::Warn && r.fix == CheckFix::None);
  // Only chosen things through the VPN, the check not among them.
  r = JudgeRussiaWarp(direct, false, true);
  CHECK(r.status == Status::Warn && r.fix == CheckFix::None);
}

void TestExposure() {
  using Status = CheckResult::Status;
  ExposureFacts facts;
  CHECK(JudgeExposure(facts).status == Status::Ok);
  facts.openPorts = 23;
  CHECK(JudgeExposure(facts).status == Status::Ok);  // ports alone are counted, not judged
  facts.sharingServices = {"LanmanServer"};
  CHECK(JudgeExposure(facts).status == Status::Warn);
  facts.lanClosed = true;  // our filters keep the network off it while connected
  CHECK(JudgeExposure(facts).status == Status::Ok && JudgeExposure(facts).summary == "закрыт фильтром Sovereign");
  CHECK(JudgeExposure(facts).detail.find("Без VPN они снова открыты") != std::string::npos);
  facts.lanClosedAlways = true;  // ...held with the VPN off too: not open again then
  CHECK(JudgeExposure(facts).status == Status::Ok);
  CHECK(JudgeExposure(facts).detail.find("и без VPN, пока запущен Sovereign") != std::string::npos);
  CHECK(JudgeExposure(facts).detail.find("снова открыты") == std::string::npos);
  facts.lanClosedAlways = false;
  facts.profiles[0].firewallOn = false;  // ...but the firewall off is still said: without the VPN it's all open
  CHECK(JudgeExposure(facts).status == Status::Fail);
  facts.profiles[0].firewallOn = true;
  facts.lanClosed = false;
  facts.profiles[2].inboundBlocked = false;
  CHECK(JudgeExposure(facts).status == Status::Fail);  // worse than a service
  facts.profiles[2].inboundBlocked = true;
  facts.profiles[1].firewallOn = false;
  CHECK(JudgeExposure(facts).status == Status::Fail);
  facts.profiles[1].firewallOn = true;
  facts.profiles[1].inboundBlocked = false;  // off firewall's flag is moot, on with allow is not
  CHECK(JudgeExposure(facts).status == Status::Fail);
}

void TestRules() {
  RoutingSettings routing;
  routing.rules.push_back(*ParseRule("qwen.ai, alicdn.com ~tracker 10.0.0.1", RouteRule::Action::Direct));
  CHECK(ClientRuleFor("chat.qwen.ai", routing).find("напрямую") != std::string::npos);
  CHECK(ClientRuleFor("my-tracker.example", routing).find("qwen.ai") != std::string::npos);
  CHECK(ClientRuleFor("10.0.0.1", routing).find("qwen.ai") != std::string::npos);
  CHECK(ClientRuleFor("notqwen.ai", routing).empty());  // a whole label, not a tail of one
  CHECK(ClientRuleFor("ya.ru", routing) == "российская зона .ru → напрямую");
  routing.russia = RouteRule::Action::Block;
  CHECK(ClientRuleFor("ya.ru", routing) == "российская зона .ru → блокировать");
  // Google's sign-in on google.ru isn't a Russian site (14.11.2026); a tail of the name is.
  CHECK(ClientRuleFor("accounts.google.ru", routing).empty());
  CHECK(ClientRuleFor("notgoogle.ru", routing) == "российская зона .ru → блокировать");
  routing.russia.reset();
  CHECK(ClientRuleFor("ya.ru", routing).empty());
  CHECK(Mbps(25'000'000, 2.0) == 100.0);
  CHECK(Mbps(1, 0) == 0);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestTraceAndIp();
    TestStun();
    TestDnsLeak();
    TestRoutes();
    TestSite();
    TestProgram();
    TestRules();
    TestRussiaWarp();
    TestExposure();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
