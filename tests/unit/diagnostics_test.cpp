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
  using Status = CheckResult::Status;
  const auto seen = ParseDnsLeak(
      R"([{"ip":"198.51.100.210","country":"de","org":"PFWeb","type":"ip"},)"
      R"({"ip":"188.122.68.217","country":"de","country_name":"Germany","org":"i3D.net B.V","type":"dns"},)"
      R"({"ip":"2a00:1637:409:93:9999::217","country":"de","asn":"AS49544 i3D.net B.V","type":"dns"},)"
      R"({"ip":"x","type":"dns"},{"type":"conclusion"}])");
  CHECK(seen.size() == 2);
  const auto ok = JudgeDnsLeak(seen, "DE", false);
  CHECK(ok.status == Status::Ok && ok.summary == "i3D.net B.V (DE), AS49544 i3D.net B.V (DE)");
  const std::vector<DnsResolverSeen> russian = {{.ip = "1.1.1.1", .country = "de", .org = "Cloudflare"},
                                                {.ip = "95.167.0.1", .country = "ru", .org = "Rostelecom"}};
  const auto leak = JudgeDnsLeak(russian, "DE", false);
  CHECK(leak.status == Status::Fail && leak.fix == CheckFix::Dns);
  // A resolver in Russia may be the VPN's own, or the one the user chose: no alarm of that.
  for (const auto& r : {JudgeDnsLeak(russian, "RU", false), JudgeDnsLeak(russian, "DE", true)}) {
    CHECK(r.status == Status::Warn && r.fix == CheckFix::None);
  }
  CHECK(JudgeDnsLeak({}, "DE", false).status == Status::Warn);
  CHECK(ParseDnsLeak("not json").empty());
}

RouteWay VpnWay() { return {.outbound = "Финляндия", .type = "anytls", .chain = {"Финляндия", "proxy"}, .rule = {}}; }
RouteWay DirectWay() { return {.outbound = "direct", .type = "direct", .chain = {"direct"}, .rule = {}}; }
RouteWay WarpWay() { return {.outbound = "warp", .type = "wireguard", .chain = {"warp"}, .rule = {}}; }

// The VPN's exit is 203.0.113.7 in Finland, the user's own address 198.51.100.4 in Russia.
ExitFacts Facts() {
  return {.vpnIp = "203.0.113.7", .vpnCountry = "FI", .serverExits = {"203.0.113.9"}, .ownIp = "198.51.100.4"};
}

void TestExit() {
  using Status = CheckResult::Status;
  const auto trace = [](const char* ip, const char* loc) { return std::optional(Trace{.ip = ip, .loc = loc}); };
  ExitFacts facts = Facts();

  CheckResult r = JudgeExit(trace("203.0.113.7", "FI"), VpnWay(), facts);
  CHECK(r.status == Status::Ok && r.summary == "203.0.113.7 · FI");
  CHECK(JudgeExit(trace("203.0.113.9", "NL"), VpnWay(), facts).status == Status::Ok);  // another of the user's servers
  CHECK(JudgeExit(trace("203.0.113.8", "FI"), std::nullopt, facts).status == Status::Ok);  // the exit's country
  r = JudgeExit(trace("203.0.113.8", "SE"), VpnWay(), facts);  // the core saw it go through, and it isn't the user's
  CHECK(r.status == Status::Ok && r.detail.starts_with("Трафик идёт через VPN: у сервера несколько адресов"));

  // Round the VPN: the user's own address, for certain - in the VPN's country too - or a stranger's.
  r = JudgeExit(trace("198.51.100.4", "RU"), std::nullopt, facts);
  CHECK(r.status == Status::Fail && r.fix == CheckFix::KillSwitch);
  CHECK(r.detail.starts_with("Сайты видят твой настоящий адрес"));
  CHECK(JudgeExit(trace("198.51.100.4", "FI"), VpnWay(), facts).status == Status::Fail);
  r = JudgeExit(trace("192.0.2.1", "RU"), std::nullopt, facts);
  CHECK(r.status == Status::Fail && r.detail.starts_with("Сайты видят 192.0.2.1 · RU, а не адрес VPN (203.0.113.7 · FI)"));
  facts.ownIp.clear();
  CHECK(JudgeExit(trace("192.0.2.1", "RU"), VpnWay(), facts).status == Status::Fail);
  // Over IPv6: the server's where the computer has none of its own.
  facts = Facts();
  CHECK(JudgeExit(trace("2001:db8::1", "SE"), std::nullopt, facts).status == Status::Ok);
  facts.nativeIpv6 = true;
  CHECK(JudgeExit(trace("2001:db8::1", "SE"), std::nullopt, facts).status == Status::Fail);

  // The VPN's address not known: nothing to compare with, unless the core says how it went.
  facts = Facts();
  facts.vpnIp.clear();
  facts.serverExits.clear();
  CHECK(JudgeExit(trace("192.0.2.1", "SE"), std::nullopt, facts).status == Status::Warn);
  CHECK(JudgeExit(trace("192.0.2.1", "SE"), VpnWay(), facts).status == Status::Ok);
  CHECK(JudgeExit(trace("198.51.100.4", "RU"), std::nullopt, facts).status == Status::Fail);

  // No answer: the VPN's trouble where the site goes through it, not where it goes past.
  facts = Facts();
  r = JudgeExit(std::nullopt, VpnWay(), facts);
  CHECK(r.status == Status::Fail && r.fix == CheckFix::Reconnect);
  CHECK(JudgeExit(std::nullopt, std::nullopt, facts).status == Status::Fail);
  CHECK(JudgeExit(std::nullopt, DirectWay(), facts).status == Status::Warn);
  CHECK(JudgeExit(std::nullopt, WarpWay(), facts).status == Status::Warn);

  // The check's own site sent past the VPN by a rule: the VPN's address is said, no leak seen in it.
  r = JudgeExit(trace("198.51.100.4", "RU"), DirectWay(), facts);
  CHECK(r.status == Status::Ok && r.summary == "203.0.113.7 · FI" && r.detail.find("идёт напрямую") != std::string::npos);
  r = JudgeExit(trace("192.0.2.200", "RU"), WarpWay(), facts);
  CHECK(r.status == Status::Ok && r.summary == "203.0.113.7 · FI" && r.detail.ends_with("идёт через WARP."));

  // Only chosen things through the VPN: directly is as meant; an address that isn't the user's isn't called so.
  facts.selective = true;
  r = JudgeExit(trace("198.51.100.4", "RU"), DirectWay(), facts);
  CHECK(r.status == Status::Ok && r.summary == "203.0.113.7 · FI" && r.detail.ends_with("видят твой: 198.51.100.4 · RU."));
  r = JudgeExit(trace("203.0.113.7", "FI"), VpnWay(), facts);  // "В обход блокировок": the site didn't open directly
  CHECK(r.status == Status::Ok && r.detail.find("твой") == std::string::npos);
  CHECK(JudgeExit(std::nullopt, std::nullopt, facts).status == Status::Warn);
  facts.vpnIp.clear();
  r = JudgeExit(trace("198.51.100.4", "RU"), DirectWay(), facts);
  CHECK(r.status == Status::Warn && r.summary == "VPN ещё не ответил");
}

void TestWebRtcAndIpv6() {
  using Status = CheckResult::Status;
  ExitFacts facts = Facts();
  const std::optional<std::string> own = "198.51.100.4";
  const std::optional<std::string> vpn = "203.0.113.7";
  const std::optional<std::string> other = "192.0.2.200";
  CHECK(JudgeWebRtc(vpn, std::nullopt, facts).status == Status::Ok);
  CheckResult r = JudgeWebRtc(own, std::nullopt, facts);
  CHECK(r.status == Status::Fail && r.fix == CheckFix::KillSwitch);
  // Directly by the user's own rule: a leak all the same, and the rule is what to change.
  r = JudgeWebRtc(own, DirectWay(), facts);
  CHECK(r.status == Status::Fail && r.fix == CheckFix::Routing);
  CHECK(JudgeWebRtc(other, DirectWay(), facts).status == Status::Fail);
  CHECK(JudgeWebRtc(other, WarpWay(), facts).status == Status::Ok);
  CHECK(JudgeWebRtc(other, VpnWay(), facts).status == Status::Ok);
  CHECK(JudgeWebRtc(other, std::nullopt, facts).status == Status::Warn);
  r = JudgeWebRtc(std::nullopt, std::nullopt, facts);
  CHECK(r.status == Status::Warn && r.summary == "UDP не проходит");
  facts.selective = true;
  CHECK(JudgeWebRtc(own, DirectWay(), facts).status == Status::Ok);

  const auto trace = [](const char* ip, const char* loc) { return std::optional(Trace{.ip = ip, .loc = loc}); };
  facts = Facts();
  CHECK(JudgeIpv6(std::nullopt, false, facts).summary == "не используется");
  CHECK(JudgeIpv6(trace("2001:db8::1", "FI"), false, facts).status == Status::Ok);
  CHECK(JudgeIpv6(trace("2001:db8::1", "SE"), false, facts).status == Status::Ok);  // nothing to leave by
  facts.nativeIpv6 = true;
  r = JudgeIpv6(trace("2001:db8::1", "RU"), true, facts);
  CHECK(r.status == Status::Fail && r.fix == CheckFix::KillSwitch);
  CHECK(JudgeIpv6(trace("2001:db8::1", "SE"), false, facts).status == Status::Warn);
  facts.selective = true;
  r = JudgeIpv6(trace("2001:db8::1", "RU"), true, facts);
  CHECK(r.status == Status::Ok && r.fix == CheckFix::None && r.detail.starts_with("IPv6 идёт напрямую"));
  r = JudgeIpv6(trace("2001:db8::1", "SE"), false, facts);
  CHECK(r.status == Status::Ok && r.detail.find("напрямую") == std::string::npos);
}

void TestHostIn() {
  CHECK(HostIn(" https://YouTube.com/watch?v=1 ") == "youtube.com");
  CHECK(HostIn("ya.ru:443") == "ya.ru");
  CHECK(HostIn("ya.ru") == "ya.ru" && HostIn("  ").empty());
  CHECK(HostIn("example.com/?to=https://other.com") == "example.com");  // not the address inside its query
  CHECK(HostIn("https://user:word@example.com/x") == "example.com");
  CHECK(HostIn("[2001:db8::1]:443") == "2001:db8::1" && HostIn("2001:db8::1") == "2001:db8::1");
  CHECK(HostIn("почта.рф") == "xn--80a1acny.xn--p1ai");
  CHECK(HostIn("example.com и ещё") == "example.com");
}

// "Куда пойдёт сайт или программа?": how the way of the one asked about ended, and why, in the user's words.
void TestSite() {
  const auto refused = ParseRouteAnswer(R"({"cmd":"box_route","blocked":"ads"})");
  CHECK(refused && refused->blocked == "ads" && refused->outbound.empty());

  const RouteWay vpn = VpnWay();
  const RouteWay direct = DirectWay();
  const auto site = [](const char* host, std::optional<RouteWay> way, const char* blocked = "",
                       NameAnswer name = NameAnswer::Found) {
    return SiteWay{.host = host, .name = name, .addresses = {}, .way = std::move(way), .blocked = blocked};
  };
  constexpr NameAnswer kNoAddress = NameAnswer::NoAddress;
  RoutingSettings routing;  // the Russian sites directly
  routing.rules.push_back(*ParseRule("youtube.com", RouteRule::Action::Proxy));
  routing.rules.push_back(*ParseRule("casino.com", RouteRule::Action::Block));

  CheckResult r = JudgeSite(site("youtube.com", vpn), routing, true, true);
  CHECK(r.status == CheckResult::Status::Ok && r.siteEnd == SiteEnd::Went);
  CHECK(r.siteWay == static_cast<int>(RouteRule::Action::Proxy) && r.site == "youtube.com");
  CHECK(r.summary == "youtube.com пойдёт через VPN");
  CHECK(r.detail == "По твоему правилу «youtube.com». Сервер — Финляндия.");
  RouteWay zone = direct;
  zone.rule = "domain_suffix=[.ru .su .xn--p1ai] => route(direct)";
  r = JudgeSite(site("ya.ru", zone), routing, true, true);
  CHECK(r.summary == "ya.ru пойдёт напрямую" && r.detail == "Зона .ru — это «Российские сайты».");
  CHECK(r.siteWay == static_cast<int>(RouteRule::Action::Direct));
  CHECK(JudgeSite(site("xn--80a1acny.xn--p1ai", zone), routing, true, true).detail == "Его зона — это «Российские сайты».");
  RouteWay list = direct;
  list.rule = "rule_set=[sov-geosite-ru sov-geosite-gov-ru] => route(direct)";
  CHECK(JudgeSite(site("vk.com", list), routing, true, true).detail == "Он в списке «Российские сайты».");
  list.rule = "rule_set=sov-geoip-ru => route(direct)";
  CHECK(JudgeSite(site("example.com", list), routing, true, true).detail == "Его адрес в России — это «Российские сайты».");
  r = JudgeSite(site("example.com", direct), routing, true, true);
  CHECK(r.detail == "Своего правила у него нет: идёт, как всё остальное.");
  // Of a rule with many things, the one that took it.
  routing.rules.push_back(*ParseRule("qwen.ai, alicdn.com, ~tracker", RouteRule::Action::Direct));
  CHECK(JudgeSite(site("img.alicdn.com", direct), routing, true, true).detail == "По твоему правилу «alicdn.com».");
  CHECK(JudgeSite(site("my-tracker.org", direct), routing, true, true).detail == "По твоему правилу «в имени: tracker».");
  // One for WARP while that is off is passed over: said, not "no rule of its own".
  routing.rules.push_back(*ParseRule("waits.example", RouteRule::Action::Warp));
  CHECK(JudgeSite(site("waits.example", vpn), routing, true, true).detail ==
        "По твоему правилу «waits.example» он ждёт WARP, а тот выключен. Пока идёт, как всё остальное. Сервер — Финляндия.");
  // By a service's list, not the core's words for it: its own, alone or among others; which one it can't tell.
  routing.services.push_back({.id = "netflix", .way = ServiceRoute::Way::Direct, .country = {}});
  RouteWay service = direct;
  service.rule = "rule_set=sov-svc-netflix => route(direct)";
  CHECK(JudgeSite(site("nflxvideo.net", service), routing, true, true).detail ==
        "Он часть «Netflix», а этот путь ему выбрал ты.");
  service.rule = "rule_set=[sov-svc-telegram-ip sov-svc-netflix sov-svc-spotify] => route(direct)";
  CHECK(JudgeSite(site("netflix.com", service), routing, true, true).detail ==
        "Он часть «Netflix», а этот путь ему выбрал ты.");
  CHECK(JudgeSite(site("cdn.example.net", service), routing, true, true).detail ==
        "Он часть сервиса, у которого свой путь.");
  // Sent through the VPN by "В обход блокировок", not by the user.
  {
    RoutingSettings smart;
    smart.finalDirect = true;
    smart.smart = true;
    RouteWay through = vpn;
    through.rule = "rule_set=sov-svc-telegram => route(proxy)";
    CHECK(JudgeSite(site("telegram.org", through), smart, true, true).detail ==
          "Он часть «Telegram»: в режиме «В обход блокировок» он идёт через VPN. Сервер — Финляндия.");
    RouteWay raced = direct;
    raced.chain = {"direct", "sov-smart"};
    CHECK(JudgeSite(site("example.com", raced), smart, true, true).detail == "Так решил режим «В обход блокировок».");
  }
  // Only the listed programs through the VPN: the one who asked isn't among them.
  {
    RoutingSettings apps;
    apps.appsMode = AppsMode::Include;
    apps.apps = {"chrome.exe"};
    CHECK(JudgeSite(site("example.com", direct), apps, true, true).detail.starts_with("Через VPN идут только программы из списка"));
  }

  // The user's own block, whatever the core kept of it.
  for (const auto& way : {std::optional<RouteWay>(), std::optional<RouteWay>(RouteWay{
                                                         .outbound = "block", .type = "block", .chain = {}, .rule = {}, .blocked = {}})}) {
    r = JudgeSite(site("casino.com", way, "", kNoAddress), routing, true, true);
    CHECK(r.siteEnd == SiteEnd::Blocked && r.siteWay == static_cast<int>(RouteRule::Action::Block));
    CHECK(r.summary == "casino.com закрыт «Блоком»" && r.detail == "По твоему правилу «casino.com».");
  }
  // A service on the block: the user's doing too, not a mistyped name.
  routing.services.front().way = ServiceRoute::Way::Block;
  r = JudgeSite(site("netflix.com", std::nullopt, "", kNoAddress), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::Blocked && r.detail == "Он часть «Netflix», а он у тебя закрыт.");
  // A filter's list, whichever rule the site has besides; the malware's says where it's turned off.
  r = JudgeSite(site("doubleclick.net", std::nullopt, "ads", kNoAddress), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::Filter && r.siteFilter == "ads" && r.siteWay == -1);
  CHECK(r.summary == "doubleclick.net закрыт фильтром «Реклама»");
  r = JudgeSite(site("evil.example.org", std::nullopt, "malware", kNoAddress), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::Filter && r.siteFilter == "malware");
  // Somebody else's secure DNS, closed with the filters on.
  routing.blockAds = true;
  routing.closeDoh = true;
  r = JudgeSite(site("dns.google", std::nullopt, "", kNoAddress), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::Filter && r.siteFilter == "doh" && r.summary == "dns.google закрыт вместе с чужим DNS");
  // The VPN down: held by the kill switch, or straight out until it's up.
  CHECK(JudgeSite(site("example.com", std::nullopt, "", NameAnswer::Failed), routing, false, true).siteEnd == SiteEnd::Held);
  r = JudgeSite(site("example.com", std::nullopt), routing, false, false);
  CHECK(r.siteEnd == SiteEnd::Went && r.siteWay == static_cast<int>(RouteRule::Action::Direct));
  CHECK(r.status == CheckResult::Status::Warn && r.summary == "example.com пока идёт напрямую");
  // No such name; the DNS silent, which says nothing of the name; an address and nothing seen going there.
  r = JudgeSite(site("exmple.con", std::nullopt, "", kNoAddress), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::NoName && r.summary == "У exmple.con нет адреса");
  r = JudgeSite(site("example.com", std::nullopt, "", NameAnswer::Failed), routing, true, true);
  CHECK(r.siteEnd == SiteEnd::Silent && r.detail.find("DNS не ответил") != std::string::npos);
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

void TestRouteAnswer() {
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
}

void TestExposure() {
  using Status = CheckResult::Status;
  ExposureFacts facts;
  CHECK(JudgeExposure(facts).status == Status::Ok);
  facts.firewallRuns = false;  // the profiles say on, and nothing shuts the ports
  facts.lanClosed = true;
  CHECK(JudgeExposure(facts).status == Status::Fail && JudgeExposure(facts).summary == "брандмауэр не работает");
  facts = {};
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

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestTraceAndIp();
    TestStun();
    TestDnsLeak();
    TestRouteAnswer();
    TestExit();
    TestWebRtcAndIpv6();
    TestHostIn();
    TestSite();
    TestProgram();
    TestExposure();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
