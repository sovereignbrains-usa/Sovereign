// Reading the service's box_delays answers (src/tray/delays.h).

#include <chrono>
#include <exception>
#include <iostream>

#include "check.h"
#include "delays.h"
#include "ui_content.h"

namespace {

using namespace sovereign::tray;

void TestParsesResults() {
  const auto delays = ParseDelaysResponse(
      R"({"cmd":"box_delays","results":[{"tag":"nl","delay":48,"jitter":3,"loss":250,"samples":9,"connect":412},)"
      R"({"tag":"fi","error":"i/o timeout"},)"
      R"({"tag":"de","pending":true},{"delay":5},"junk",{"tag":"big","delay":1e9},{"tag":7,"delay":1}]})");
  CHECK(delays.has_value());
  if (!delays) {
    return;
  }
  CHECK(delays->size() == 3);
  CHECK(delays->contains("nl") && delays->at("nl").state == Delay::State::Ok && delays->at("nl").ms == 48);
  CHECK(delays->contains("nl") && delays->at("nl").jitter == 3 && delays->at("nl").loss == 100 &&
        delays->at("nl").samples == 9 && delays->at("nl").connect == 412);
  CHECK(delays->contains("fi") && delays->at("fi").state == Delay::State::Failed &&
        delays->at("fi").error == "i/o timeout");
  CHECK(delays->contains("de") && delays->at("de").state == Delay::State::Pending);
  CHECK(!delays->contains("big"));  // not an integer: skipped, not thrown
}

void TestRejectsWhatIsNotAnAnswer() {
  CHECK(!ParseDelaysResponse("not json"));
  CHECK(!ParseDelaysResponse(R"({"cmd":"error","message":"box not running"})"));
  CHECK(!ParseDelaysResponse(R"({"cmd":"box_delays"})"));
  CHECK(!ParseDelaysResponse(R"({"cmd":"box_delays","results":{}})"));
  CHECK(ParseDelaysResponse(R"({"cmd":"box_delays","results":[]})").has_value());
}

Delay Ok(int ms, int jitter = 0, int loss = 0) {
  return {.state = Delay::State::Ok, .ms = ms, .jitter = jitter, .loss = loss, .samples = 9};
}

// Auto picks the best at once when it has nothing (or a dead server), and
// moves off a live one only for a clear win, twice in a row.
void TestJudgeAuto() {
  const std::vector<std::string> members = {"nl", "fi", "de"};
  std::map<std::string, Delay> delays = {{"nl", Ok(80)}, {"fi", Ok(60, 15)}, {"de", Ok(70)}};
  // The spread counts: fi's 60 ±15 is worse than de's steady 70.
  AutoPick pick = JudgeAuto({}, members, delays);
  CHECK(pick.server == "de" && pick.candidate.empty());

  // A few milliseconds better is noise: no switch, no candidate.
  delays = {{"nl", Ok(64)}, {"fi", Ok(90)}, {"de", Ok(70)}};
  pick = JudgeAuto(pick, members, delays);
  CHECK(pick.server == "de" && pick.candidate.empty());

  // A clear win once makes a candidate; twice, the pick.
  delays = {{"nl", Ok(40)}, {"fi", Ok(90)}, {"de", Ok(70)}};
  pick = JudgeAuto(pick, members, delays);
  CHECK(pick.server == "de" && pick.candidate == "nl" && pick.wins == 1);
  pick = JudgeAuto(pick, members, delays);
  CHECK(pick.server == "nl" && pick.candidate.empty());

  // A win that doesn't repeat is forgotten.
  delays = {{"nl", Ok(80)}, {"fi", Ok(40)}, {"de", Ok(90)}};
  pick = JudgeAuto(pick, members, delays);
  CHECK(pick.server == "nl" && pick.candidate == "fi" && pick.wins == 1);
  delays = {{"nl", Ok(80)}, {"fi", Ok(78)}, {"de", Ok(90)}};
  pick = JudgeAuto(pick, members, delays);
  CHECK(pick.server == "nl" && pick.candidate.empty());

  // Losses weigh: 5% lost is worse than 40 ms more.
  delays = {{"nl", Ok(50, 0, 5)}, {"fi", Ok(90)}, {"de", Ok(95)}};
  CHECK(JudgeAuto({}, members, delays).server == "fi");

  // Protocols of one host: the host is judged by its best, the protocol on it
  // is the best of its own at once (ten ms), the other host needs a clear win twice.
  const std::map<std::string, std::string> hosts = {{"de-naive", "de"}, {"de-vless", "de"}, {"nl-naive", "nl"}};
  const std::vector<std::string> servers = {"de-naive", "de-vless", "nl-naive"};
  std::map<std::string, Delay> hostDelays = {{"de-naive", Ok(66, 4)}, {"de-vless", Ok(51, 2)}, {"nl-naive", Ok(58, 3)}};
  AutoPick onHost = JudgeAuto({.server = "de-naive"}, servers, hostDelays, hosts);
  CHECK(onHost.server == "de-vless" && onHost.candidate.empty());
  // Close protocols on one host don't swap.
  hostDelays = {{"de-naive", Ok(55)}, {"de-vless", Ok(51)}, {"nl-naive", Ok(80)}};
  CHECK(JudgeAuto({.server = "de-naive"}, servers, hostDelays, hosts).server == "de-naive");
  // The other host wins clearly: a candidate first, the host's own protocol on the second.
  hostDelays = {{"de-naive", Ok(120)}, {"de-vless", Ok(110)}, {"nl-naive", Ok(60)}};
  onHost = JudgeAuto({.server = "de-naive"}, servers, hostDelays, hosts);
  CHECK(onHost.server == "de-vless" && onHost.candidate == "nl-naive" && onHost.wins == 1);
  onHost = JudgeAuto(onHost, servers, hostDelays, hosts);
  CHECK(onHost.server == "nl-naive");

  // The best by score is what the page compares auto's server with; none answered: empty.
  CHECK(BestServer(members, delays) == "fi");
  CHECK(BestServer({"x"}, delays).empty());

  // The one in use failed: the best at once.
  delays = {{"nl", {.state = Delay::State::Failed, .error = "timeout"}}, {"fi", Ok(90)}, {"de", Ok(95)}};
  CHECK(JudgeAuto({.server = "nl"}, members, delays).server == "fi");
  // Not measured this time: kept.
  delays = {{"nl", Delay{}}, {"fi", Ok(20)}};
  CHECK(JudgeAuto({.server = "nl"}, members, delays).server == "nl");
  // Gone from the group: replaced.
  CHECK(JudgeAuto({.server = "se"}, members, delays).server == "fi");
  // Nothing answered: kept as it is.
  delays = {{"fi", {.state = Delay::State::Failed}}};
  CHECK(JudgeAuto({.server = "nl", .candidate = "de", .wins = 1}, members, delays).candidate == "de");
}

// WARP's next server: untried, answered first and best first, failed last.
void TestNextWarpServer() {
  const std::vector<std::string> servers = {"nl", "fi", "de", "se"};
  std::map<std::string, Delay> delays = {
      {"nl", Ok(80)}, {"fi", {.state = Delay::State::Failed}}, {"de", Ok(40)}, {"se", Delay{}}};
  CHECK(NextWarpServer(servers, {"nl"}, delays) == "de");
  CHECK(NextWarpServer(servers, {"nl", "de"}, delays) == "se");
  CHECK(NextWarpServer(servers, {"nl", "de", "se"}, delays) == "fi");
  CHECK(NextWarpServer(servers, servers, delays).empty());
  CHECK(NextWarpServer(servers, {}, {}) == "nl");  // nothing measured: in their order
}

}  // namespace

// The service's box_sites answers.
void TestParsesSites() {
  using State = SiteCheck::State;
  const auto got = ParseSitesResponse(
      R"({"cmd":"box_sites","tag":"nl","pending":true,"results":[{"site":"youtube","state":"ok"},)"
      R"({"site":"chatgpt","state":"blocked"},{"site":"instagram","state":"fail","error":"i/o timeout"},)"
      R"({"site":"Bad Site!","state":"ok"},{"site":"telegram","state":"???"},{"state":"ok"},7]})");
  CHECK(got && got->pending && got->error.empty() && got->sites.size() == 4);
  if (!got || got->sites.size() < 4) {
    return;
  }
  CHECK(got->sites[0].site == "youtube" && got->sites[0].state == State::Ok);
  CHECK(got->sites[1].site == "chatgpt" && got->sites[1].state == State::Blocked);
  CHECK(got->sites[2].site == "instagram" && got->sites[2].state == State::Fail);
  CHECK(got->sites[3].site == "telegram" && got->sites[3].state == State::Fail);  // unknown: a failure
  const auto old = ParseSitesResponse(R"({"cmd":"box_sites","tag":"nl","error":"not supported by this core","results":[]})");
  CHECK(old && old->sites.empty() && old->error == "not supported by this core");
  CHECK(!ParseSitesResponse(R"({"cmd":"box_delays","results":[]})"));
  CHECK(!ParseSitesResponse("not json"));
}

// A server's place and sites in a box that stays up for weeks: a few tries in a row, then a rest.
void TestLookupTries() {
  using namespace std::chrono_literals;
  const sovereign::tray::LookupTries::Clock::time_point start{};
  sovereign::tray::LookupTries dead;
  CHECK(!dead.Any() && !dead.Resting(3, false, start));
  for (int i = 0; i < 3; ++i) {
    CHECK(!dead.Resting(3, false, start));  // not measured yet: asked all the same
    dead.Started(start);
  }
  CHECK(dead.Any() && dead.Resting(3, true, start + 59min));
  CHECK(!dead.Resting(3, true, start + 1h));
  CHECK(dead.Resting(3, false, start + 100h));  // down: nothing to ask through
  dead.Started(start + 1h);
  CHECK(dead.Resting(3, true, start + 1h + 1min));  // one an hour, not three

  sovereign::tray::LookupTries known;
  known.Started(start);
  CHECK(!known.Again());
  known.Answered();
  CHECK(known.Again() && known.Resting(3, true, start + 23h) && !known.Resting(3, true, start + 24h));
  known.Started(start + 24h);
  CHECK(known.Again());                              // the last answer is shown meanwhile
  CHECK(!known.Resting(3, true, start + 24h));       // it failed: once more at once
  known.Started(start + 24h);
  CHECK(known.Resting(3, true, start + 24h + 1min) && !known.Resting(3, true, start + 25h));

  sovereign::tray::LookupTries cant;
  cant.Started(start);
  cant.GivenUp();
  CHECK(cant.Resting(2, true, start + 1min) && !cant.Again() && !cant.Resting(2, true, start + 1h));
}

// UDP through a server and what it carried for real (gocore/udpprobe.go, seen.go).
void TestParsesUdpAndSeen() {
  const auto delays = ParseDelaysResponse(
      R"({"cmd":"box_delays","results":[)"
      R"({"tag":"hy2","delay":48,"udp_delay":50,"udp_jitter":4,"udp_loss":300,"udp_error":"ignored","seen_down":90000,"seen_up":2000},)"
      R"({"tag":"naive","delay":60,"udp_error":"no udp"},)"
      R"({"tag":"tuic","error":"timeout","udp_delay":9,"seen_down":5000},)"
      R"({"tag":"de","pending":true,"seen_down":-5}]})");
  CHECK(delays && delays->size() == 4);
  if (!delays || delays->size() < 4) {
    return;
  }
  const Delay& hy2 = delays->at("hy2");
  CHECK(hy2.udpMs == 50 && hy2.udpJitter == 4 && hy2.udpLoss == 100 && hy2.udpError.empty());
  CHECK(hy2.seenDownKbps == 90000 && hy2.seenUpKbps == 2000);
  CHECK(delays->at("naive").udpMs == 0 && delays->at("naive").udpError == "no udp");
  const Delay& tuic = delays->at("tuic");
  CHECK(tuic.state == Delay::State::Failed && tuic.udpMs == 0 && tuic.seenDownKbps == 5000);
  CHECK(delays->at("de").seenDownKbps == 0);
}

// What the core's sov-auto reports (gocore/auto.go): a way that failed, and the UDP way.
void TestParsesAutoState() {
  const auto delays = ParseDelaysResponse(
      R"({"cmd":"box_delays","results":[)"
      R"({"tag":"a","delay":40,"failed_at":1762400000,"failed_why":"connection refused",)"
      R"("udp_autos":["auto",7,"sov-host:x"],"udp_in_tcp":true},)"
      R"({"tag":"b","delay":50,"failed_at":-3,"failed_why":"x","udp_autos":"auto","udp_in_tcp":1}]})");
  CHECK(delays && delays->size() == 2);
  if (!delays || delays->size() < 2) {
    return;
  }
  CHECK(delays->at("a").failedAt == 1762400000 && delays->at("a").failedWhy == "connection refused" &&
        delays->at("a").udpInTcp);
  CHECK(delays->at("b").failedAt == 0 && delays->at("b").failedWhy.empty() && !delays->at("b").udpInTcp);
  // The mark is the option's in use: an auto left for another, or for a pinned way, names its last way still.
  CHECK(UdpGoesBy(delays->at("a"), "auto") && UdpGoesBy(delays->at("a"), "sov-host:x"));
  CHECK(!UdpGoesBy(delays->at("a"), "sov-host:y") && !UdpGoesBy(delays->at("a"), "a") && !UdpGoesBy(delays->at("a"), ""));
  CHECK(!UdpGoesBy(delays->at("b"), "auto"));
}

// What the servers page says of a rate and of a failure.
void TestDelayWords() {
  CHECK(MbitText(2'460) == L"2,5 Мбит/с");
  CHECK(MbitText(90'400) == L"90 Мбит/с");
  CHECK(WaitText(3) == L"3 мс" && WaitText(194) == L"195 мс" && WaitText(1'204) == L"1,2 с");
  // A Go error is never the page's words: short, plain, and "ошибка ядра" for what isn't known.
  CHECK(ShortDelayError(L"Head \"https://www.gstatic.com/generate_204\": context deadline exceeded") == L"не отвечает");
  CHECK(ShortDelayError(L"dial tcp: connect: connection refused") == L"сервер не принимает соединение");
  CHECK(ShortDelayError(L"Application error 0x100 (remote)") == L"сервер не принимает соединение");
  CHECK(ShortDelayError(L"read: connection reset by peer") == L"соединение обрывается");
  CHECK(ShortDelayError(L"unexpected EOF") == L"соединение обрывается");  // not a "блокировка": can't tell whose
  CHECK(ShortDelayError(L"lookup example.invalid: no such host") == L"имя сервера не найдено");
  CHECK(ShortDelayError(L"remote error: tls: bad certificate") == L"не прошёл TLS");
  CHECK(ShortDelayError(L"tls: failed to verify certificate: x509: certificate signed by unknown authority") ==
        L"сертификат не подошёл");
  CHECK(ShortDelayError(L"something odd happened") == L"ошибка ядра");
}

// The answer to "замерить".
void TestParsesSpeed() {
  const auto done = ParseSpeedResponse(R"({"cmd":"box_speed","tag":"nl","kbps":91234})");
  CHECK(done && !done->pending && done->kbps == 91234 && done->error.empty());
  const auto going = ParseSpeedResponse(R"({"cmd":"box_speed","tag":"nl","pending":true})");
  CHECK(going && going->pending && going->kbps == 0);
  const auto busy = ParseSpeedResponse(R"({"cmd":"box_speed","tag":"fi","error":"another run is going","kbps":-5})");
  CHECK(busy && busy->error == "another run is going" && busy->kbps == 0);
  CHECK(!ParseSpeedResponse(R"({"cmd":"box_sites"})") && !ParseSpeedResponse("junk"));
}

// The servers page's columns and its folded servers' line.
void TestWays() {
  UiDelay way{.state = UiDelay::State::Ok, .ms = 180, .connect = 194, .udpMs = 182, .udpJitter = 3};
  CHECK(WayToneOf(way) == WayTone::Ok && WayNote(way, true).empty());
  CHECK(OpenText(way) == L"195 мс" && GamesText(way) == L"±3 мс" && !GamesWarn(way));
  way.udpJitter = 0;
  CHECK(GamesText(way) == L"<1 мс");  // the core's whole milliseconds said 0: steadier than it tells
  way.udpJitter = 3;
  CHECK(SpeedText(way).empty());  // nothing seen: the page offers "замерить"
  way.seenDownKbps = 60'000;
  CHECK(SpeedText(way).empty());  // what it carried isn't a speed: still "замерить", the hour's in its tip
  way.measuredKbps = 140'000;
  CHECK(SpeedText(way) == L"140 Мбит/с");  // the run's figure
  way.measuring = true;
  CHECK(SpeedText(way) == L"140 Мбит/с…");  // the figure so far, growing while it runs
  way.measuredKbps = 0;
  CHECK(SpeedText(way) == L"меряю…");  // nothing heard from the run yet
  way.udpJitter = 24;
  CHECK(GamesWarn(way));
  way.failedRecently = true;
  CHECK(WayToneOf(way) == WayTone::Warn && WayNote(way, false) == L"не открыл соединение — взял другой");
  // The UDP way: said under it in "Подробно" (off it, no games column to go with); through a stream
  // (UDP inside TCP) it stutters on a lossy line.
  UiDelay games{.state = UiDelay::State::Ok, .ms = 60, .connect = 300, .udpWay = true};
  CHECK(WayNote(games, true) == L"игры и звонки идут через него" && WayNote(games, false).empty());
  games.udpInTcp = true;
  CHECK(WayNote(games, true) == L"игры через него, при потерях подвисают");
  const UiDelay naive{.state = UiDelay::State::Ok, .ms = 190, .connect = 1'204, .udpError = L"no udp"};
  CHECK(GamesText(naive) == L"нет UDP" && OpenText(naive) == L"1,2 с");
  const UiDelay dead{.state = UiDelay::State::Failed, .error = L"connection refused"};
  CHECK(WayToneOf(dead) == WayTone::Bad && WayNote(dead, false) == L"сервер не принимает соединение" &&
        OpenText(dead).empty());
  CHECK(WayToneOf(UiDelay{}) == WayTone::Idle);
  CHECK(std::wstring(WaysWord(1)) == L"способ" && std::wstring(WaysWord(3)) == L"способа" &&
        std::wstring(WaysWord(5)) == L"способов" && std::wstring(WaysWord(12)) == L"способов");
  UiContent c;
  c.delays = {UiDelay{.state = UiDelay::State::Ok, .ms = 185, .connect = 412},
              UiDelay{.state = UiDelay::State::Ok, .ms = 186, .connect = 350}, dead};
  // Listed by what ОТКРЫТИЕ says, not by the latency the page doesn't show; then the ones known by the
  // latency alone, the not measured, the failed (20.11.2026).
  c.protocols = {L"a", L"b", L"dead", L"new", L"old"};
  c.delays.push_back(UiDelay{});
  c.delays.push_back(UiDelay{.state = UiDelay::State::Ok, .ms = 40});
  CHECK(ServerOrder(c) == (std::vector<std::size_t>{1, 0, 4, 3, 2}));
  // Auto on one server: "a" and "b" are one server's ways, its auto the last option - not listed
  // itself, and picked it is an auto as the one over all is.
  c.protocols.push_back(L"sov-host:203.0.113.7");
  c.delays.push_back(UiDelay{});
  c.hostAuto = {5, 5, -1, -1, -1, 5};
  CHECK(HostAutoOf(c, 0) == 5 && HostAutoOf(c, 2) == -1 && HostAutoOf(c, 9) == -1);
  CHECK(IsHostAutoOption(c, 5) && !IsHostAutoOption(c, 0) && !IsHostAutoOption(c, 9));
  CHECK(ServerOrder(c) == (std::vector<std::size_t>{1, 0, 4, 3, 2}));
  c.protocol = 5;
  CHECK(PickIsAuto(c));
  c.protocol = 0;
  CHECK(!PickIsAuto(c));
  c.autoOption = 0;
  CHECK(PickIsAuto(c));
  c.protocol = -1;
  CHECK(!PickIsAuto(c));
}

// ---- The servers page redesigned (wf-spec 11-27): its words, before the page draws them.

std::wstring Nb(const wchar_t* left, const wchar_t* right) { return std::wstring(left) + kNbsp + right; }

UiDelay Answers(int connect) { return {.state = UiDelay::State::Ok, .ms = connect / 2, .connect = connect}; }

UiDelay Fails(const wchar_t* error, std::int64_t since = 0) {
  return {.state = UiDelay::State::Failed, .error = error, .failedSince = since};
}

// One server of the mockup's frame 6: three ways on 443 (two TCP, Hysteria 2 on UDP), one on 2053,
// one hopping over 20000-20100.
UiContent PortCard() {
  UiContent c;
  c.display = Display::On;
  c.protocols = {L"a", L"v", L"hy", L"x", L"hop"};
  c.protocolTitles = {L"AnyTLS + REALITY", L"VLESS + Vision + REALITY", L"Hysteria 2", L"VLESS + gRPC + TLS",
                      L"Hysteria 2"};
  c.protocolAddresses = {{.host = L"203.0.113.7", .port = L"443", .udp = false},
                         {.host = L"203.0.113.7", .port = L"443", .udp = false},
                         {.host = L"203.0.113.7", .port = L"443", .udp = true},
                         {.host = L"203.0.113.7", .port = L"2053", .udp = false},
                         {.host = L"203.0.113.7", .port = L"20000–20100", .udp = true}};
  c.delays = {Fails(L"context deadline exceeded", 1'797'000'600), Fails(L"i/o timeout", 1'797'000'000),
              Fails(L"context deadline exceeded", 1'797'000'300), Answers(190), Answers(240)};
  return c;
}

std::vector<std::size_t> PortWays() { return {0, 1, 2, 3, 4}; }

void TestWayFacts() {
  CHECK(WayPortText({.host = L"h", .port = L"20000–20100", .udp = true}) == Nb(L"UDP", L"20000–20100"));
  CHECK(WayPortText({.host = L"h", .port = L"2053", .udp = false}) == Nb(L"TCP", L"2053"));
  CHECK(WayPortText({.host = L"h", .port = {}, .udp = false}).empty());
  UiContent c = PortCard();
  c.protocolAddresses[3].host = L"de.example.com";
  c.protocolOwnNotes = {L"", L"4G", L"", L"", L""};
  CHECK(CardHost(c, PortWays()) == L"203.0.113.7");
  CHECK(WayFacts(c, 1, L"203.0.113.7") == Nb(L"TCP", L"443") + L" · 4G");
  CHECK(WayFacts(c, 2, L"203.0.113.7") == Nb(L"UDP", L"443"));
  CHECK(WayFacts(c, 3, L"203.0.113.7") == Nb(L"TCP", L"2053") + L" · de.example.com");  // not the card's host
  CHECK(WayFacts(c, 9, L"203.0.113.7").empty());  // no address, no note: nothing
}

void TestPortDiagnoses() {
  UiContent c = PortCard();
  auto found = PortDiagnoses(c, PortWays(), true);
  CHECK(found.size() == 1);
  if (found.size() != 1) {
    return;
  }
  const UiPortDiagnosis& d = found.front();
  CHECK(d.port == L"443" && d.host == L"203.0.113.7" && d.ways == (std::vector<std::size_t>{0, 1, 2}));
  CHECK(d.others == (std::vector<std::wstring>{L"2053", L"20000–20100"}) && d.own);
  CHECK(d.since == 1'797'000'000);  // the earliest of them
  // Their errors differ ("deadline" and "timeout" are one word on the page): one per way.
  CHECK(d.errors.size() == 3 && d.errors[1] == L"VLESS + Vision + REALITY: i/o timeout");
  CHECK(RunsText(DiagnosisTitle(d, false)) == Nb(L"Порт", L"443 не проходит") &&
        DiagnosisTitle(d, false).back().ink == UiInk::Bad);
  CHECK(RunsText(DiagnosisTitle(d, true)) == Nb(L"Порт", L"443 не проходил"));
  CHECK(DiagnosisSummary(false) == L"на других портах сервер отвечает" &&
        DiagnosisSummary(true) == L"на других портах сервер отвечал");
  CHECK(DiagnosisGuess(d) == L"похоже, режут по дороге: на 2053 и 20000–20100 этот же сервер отвечает");
  CHECK(DiagnosisWayText(c, 0) == L"AnyTLS + REALITY · TCP" && DiagnosisWayText(c, 2) == L"Hysteria 2 · UDP");
  CHECK(!DiagnosisPast(c, d));
  c.delays[1].stale = true;  // being tested again
  CHECK(DiagnosisPast(c, d));
  c.delays[1].stale = false;
  // A subscription's: no guess - it could be its provider's doing.
  CHECK(DiagnosisGuess(PortDiagnoses(c, PortWays(), false).front()).empty());
  // The same words in all: one line.
  c.delays[1].error = L"context deadline exceeded";
  CHECK(PortDiagnoses(c, PortWays(), true).front().errors == (std::vector<std::wstring>{L"context deadline exceeded"}));
  // UDP 443 answers: TCP 443 is a port of its own, and UDP 443 is one that answers.
  c.delays[2] = Answers(200);
  found = PortDiagnoses(c, PortWays(), true);
  CHECK(found.size() == 1 && found.front().port == Nb(L"TCP", L"443") &&
        found.front().ways == (std::vector<std::size_t>{0, 1}) &&
        found.front().others == (std::vector<std::wstring>{Nb(L"UDP", L"443"), L"2053", L"20000–20100"}));
  // Failed apart (refused and a timeout): not one cause.
  c.delays[1] = Fails(L"connection refused");
  CHECK(PortDiagnoses(c, PortWays(), true).empty());
  // One way on the port: it may be the way, not the port.
  c.delays[1] = Answers(210);
  CHECK(PortDiagnoses(c, PortWays(), true).empty());
  // Nothing of the host answers: the server, not a port.
  c = PortCard();
  c.delays[3] = Fails(L"i/o timeout");
  c.delays[4] = Fails(L"i/o timeout");
  CHECK(PortDiagnoses(c, PortWays(), true).empty());
}

void TestCardSummary() {
  UiContent c = PortCard();
  c.nextCheckAt = 1'797'004'000;
  UiRuns runs = CardSummary(c, PortWays());
  CHECK(RunsText(runs) == L"работают 2 из 5 · 443 не проходит" && runs.back().ink == UiInk::Bad &&
        runs.front().ink == UiInk::Plain);
  CHECK(RunsText(CardSummary(c, {3, 4})) == L"2 способа, оба работают");
  c.delays[0] = Answers(300);
  CHECK(RunsText(CardSummary(c, {0, 3, 4})) == L"3 способа, все работают");
  CHECK(RunsText(CardSummary(c, {0, 1, 3})) == L"работают 2 из 3");  // one way down on 443: no diagnosis
  // A way with trouble answers: "работают" with the rest - its colour and its row say the trouble.
  c.delays[3].loss = 12;
  CHECK(RunsText(CardSummary(c, {3, 4})) == L"2 способа, оба работают");
  CHECK(RunsText(CardSummary(c, {3})) == L"теряет 12% запросов" && CardSummary(c, {3}).front().ink == UiInk::Warn);
  CHECK(CardSummary(c, {4}).empty());  // one way that works: the head's figures say it
  // None answers: since when, and the next check.
  runs = CardSummary(c, {1, 2});
  CHECK(RunsText(runs) == FailedSinceText(false, 1'797'000'000, 1'797'004'000));
  CHECK(runs.size() == 2 && runs[0].text == L"не отвечает" && runs[0].ink == UiInk::Bad && runs[1].ink == UiInk::Plain);
  // Ways not tried yet (just added, the VPN off since): not ones that fail - out of the count.
  c.delays[0].state = UiDelay::State::None;
  CHECK(CardSummary(c, {0, 3, 4}).empty());
  CHECK(RunsText(CardSummary(c, {0, 1, 3})) == L"работает 1 из 2");
  c.delays[3].state = UiDelay::State::None;
  CHECK(CardSummary(c, {0, 3}).empty());
  c.delays[4].state = UiDelay::State::Pending;
  CHECK(RunsText(CardSummary(c, {3, 4})) == L"проверяю…");
  CHECK(CardSummary(c, {}).empty());
}

void TestClockAndSince() {
  CHECK(ClockText(0).empty());
  const std::wstring at = ClockText(1'797'000'000);
  CHECK(at.size() == 5 && at[2] == L':');
  CHECK(FailedSinceText(false, 1'797'000'000, 1'797'004'000) ==
        L"не отвечает с " + at + L" · проверка около " + ClockText(1'797'004'000));
  CHECK(FailedSinceText(true, 1'797'000'000, 0) == L"не отвечают с " + at);
  CHECK(FailedSinceText(false, 0, 0) == L"не отвечает");
  CHECK(JoinAnd({}).empty() && JoinAnd({L"a"}) == L"a" && JoinAnd({L"a", L"b", L"c"}) == L"a, b и c");
}

// A speed with the Russian comma, a name with "&" in a menu.
void TestFigureAndMenuText() {
  CHECK(FormatRate(0) == L"0 Б/с" && FormatRate(1023) == L"1023 Б/с");
  CHECK(FormatRate(1536) == L"1,5 КБ/с");
  CHECK(FormatRate(2.5 * 1024 * 1024) == L"2,5 МБ/с");
  CHECK(MenuText(L"A&B\tC") == L"A&&B C");
  CHECK(MenuText(L"Германия 1") == L"Германия 1" && MenuText({}).empty());
}

void TestAddFact() {
  UiRuns facts;
  AddFact(facts, {});
  CHECK(facts.empty());
  AddFact(facts, {{.text = L"свой сервер"}});
  AddFact(facts, {});
  AddFact(facts, {{.text = L"не отвечает", .ink = UiInk::Bad}});
  CHECK(RunsText(facts) == L"свой сервер" + std::wstring{kNbsp} + L"· не отвечает");
  CHECK(facts.size() == 3 && facts[1].ink == UiInk::Plain && facts[2].ink == UiInk::Bad);
}

void TestSitesText() {
  using State = SiteCheck::State;
  std::vector<UiSite> sites = {{.label = L"YT", .state = State::Blocked, .name = L"YouTube", .logo = "youtube"},
                               {.label = L"TG", .state = State::Ok, .name = L"Telegram", .logo = "telegram"},
                               {.label = L"IG", .state = State::Fail, .name = L"Instagram", .logo = "instagram"}};
  CHECK(RunsText(SitesText(sites)) == L"не открываются YouTube и Instagram");
  CHECK(SitesText(sites).front().ink == UiInk::Bad && SitesText(sites).back().ink == UiInk::Plain);
  sites[2].state = State::Ok;
  CHECK(RunsText(SitesText(sites)) == L"не открывается YouTube");
  sites[0].state = State::Ok;
  CHECK(SitesText(sites).empty() && SitesText({}).empty());
}

void TestGroupFacts() {
  UiRuns runs = GroupFacts(6, 27);
  CHECK(RunsText(runs) == L"подписка · 6 серверов · осталось 27 дней" && runs.back().ink == UiInk::Plain);
  CHECK(GroupFacts(2, 7).back().ink == UiInk::Warn && GroupFacts(2, 3).back().ink == UiInk::Bad);
  runs = GroupFacts(1, 0);
  CHECK(RunsText(runs) == L"подписка · 1 сервер · закончилась" && runs.back().ink == UiInk::Bad);
  CHECK(RunsText(GroupFacts(3, -1)) == L"подписка · 3 сервера");
}

void TestGamesNews() {
  UiDelay way{.state = UiDelay::State::Ok, .ms = 60, .udpMs = 62, .udpJitter = 14};
  CHECK(GamesNews(way).empty());  // below the threshold: nothing
  way.udpJitter = 20;
  UiRuns runs = GamesNews(way);
  CHECK(RunsText(runs) == Nb(L"игры и звонки дёргаются · ±20", L"мс") && runs.front().ink == UiInk::Warn &&
        runs.back().ink == UiInk::Plain);
  way.udpLoss = 12;
  CHECK(RunsText(GamesNews(way)) == L"игры и звонки теряют 12%");  // the loss before the stutter
  way.udpMs = 0;
  way.udpError = L"i/o timeout";
  CHECK(RunsText(GamesNews(way)) == L"игры и звонки не проходят");
  way.udpError = L"no udp";
  CHECK(GamesNews(way).empty());  // said as it is, grey
  CHECK(GamesNews(UiDelay{}).empty());
}

void TestProvenMs() {
  CHECK(ProvenMs({.state = UiDelay::State::Ok, .ms = 81, .jitter = 11, .samples = 15}) == 80);
  CHECK(ProvenMs({.state = UiDelay::State::Ok, .ms = 53, .jitter = 1, .samples = 5}) == 53);
  CHECK(ProvenMs({.state = UiDelay::State::Ok, .ms = 186, .jitter = 0, .samples = 9}) == 186);
  CHECK(ProvenMs({.state = UiDelay::State::Ok, .ms = 345, .jitter = 400, .samples = 4}) == 300);
}

void TestOpenCellAndSeam() {
  CHECK(OpenCellText(UiDelay{}) == L"ждёт" && OpenCellText({.state = UiDelay::State::Pending}) == L"ждёт");
  CHECK(OpenCellText(Answers(190)) == Nb(L"190", L"мс") && OpenCellText(Fails(L"i/o timeout")).empty());
  UiContent c = PortCard();
  c.delays[3].measuredAt = 1'797'000'100;
  c.delays[4].measuredAt = 1'797'000'200;
  CHECK(SeamText(c, PortWays()) == L"замер в " + ClockText(1'797'000'200));
  c.delaysTesting = true;
  c.delays[0].stale = true;
  c.delays[1].state = UiDelay::State::Pending;
  CHECK(SeamText(c, PortWays()) == L"идёт замер · 3 из 5");
  // A first round under Auto: nothing from before.
  c.protocols.push_back(L"auto");
  c.autoOption = 5;
  c.protocol = 5;
  c.delays[0].stale = false;
  c.delays[0].state = UiDelay::State::Pending;
  CHECK(SeamText(c, PortWays()) == L"первый замер · Авто выберет после него");
  c.display = Display::Off;
  CHECK(SeamText(c, PortWays()).empty());
}

void TestHeadAndBanner() {
  UiContent c = PortCard();
  CHECK(FastestWay(c, PortWays()) == 3 && FastestWay(c, {0, 1}) == -1);
  CHECK(HoldNews(c, true).empty());  // not under Auto
  c.protocols.push_back(L"auto");
  c.autoOption = 5;
  c.protocol = 5;
  c.autoIsBest = false;
  CHECK(HoldNews(c, true) == L"другой сервер чуть быстрее, но разница мала" && HoldNews(c, false).empty());
  c.delays[3].measuredAt = 1'797'000'100;
  c.autoServer = L"x";
  UiLocation us;
  us.country = L"US";
  us.countryName = L"США";
  c.locations = {{}, {}, {}, us};
  CHECK(BannerFacts(c) == L"цифры на " + ClockText(1'797'000'100) + L" · в прошлый раз Авто выбрало США");
  // A feminine name in the accusative; the rest as they are.
  c.locations[3].countryName = L"Германия";
  CHECK(BannerFacts(c).ends_with(L"в прошлый раз Авто выбрало Германию"));
  c.locations[3].countryName = L"Польша";
  CHECK(BannerFacts(c).ends_with(L"в прошлый раз Авто выбрало Польшу"));
  c.locations[3].countryName = L"Нидерланды";
  CHECK(BannerFacts(c).ends_with(L"в прошлый раз Авто выбрало Нидерланды"));
  c.locations.clear();
  CHECK(BannerFacts(c) == L"цифры на " + ClockText(1'797'000'100) + L" · в прошлый раз Авто выбрало VLESS + gRPC + TLS");
  c.protocol = 3;
  c.delays[3].measuredAt = 0;
  CHECK(BannerFacts(c).empty());
}

// The user's own network, judged by the way around the proxy.
void TestLocalNetwork() {
  Delay direct{.state = Delay::State::Ok, .ms = 12};
  CHECK(JudgeLocalNetwork(direct, 0, 12, false).state == LocalNetwork::State::Fine);
  direct.ms = 190;
  const LocalNetwork slow = JudgeLocalNetwork(direct, 0, 15, false);
  CHECK(slow.state == LocalNetwork::State::Slow && slow.forUser.find("190 мс (обычно 15)") != std::string::npos);
  CHECK(!slow.forSupport.empty());
  CHECK(JudgeLocalNetwork(direct, 0, std::nullopt, false).state == LocalNetwork::State::Slow);  // no best seen yet
  // A far ISP: 110 where it's usually 90 - not slow for it.
  direct.ms = 110;
  CHECK(JudgeLocalNetwork(direct, 0, 90, false).state == LocalNetwork::State::Fine);
  direct.ms = 20;
  direct.loss = 40;
  CHECK(JudgeLocalNetwork(direct, 0, 15, false).state == LocalNetwork::State::Lossy);
  const Delay failed{.state = Delay::State::Failed, .error = "timeout"};
  CHECK(JudgeLocalNetwork(failed, 1, 15, true).state == LocalNetwork::State::Down);
  // Directly not, the servers yes (a whitelist network): nothing said.
  CHECK(JudgeLocalNetwork(failed, 3, 15, false).state == LocalNetwork::State::Fine);
}

// The next test by itself: a few servers' as often as asked, hundreds of servers' a fifth of the time at most.
void TestPeriods() {
  using std::chrono::minutes;
  using std::chrono::seconds;
  CHECK(TestPeriod(minutes(10), seconds(0)) == minutes(10));   // refused, or none yet
  CHECK(TestPeriod(minutes(10), seconds(15)) == minutes(10));
  CHECK(TestPeriod(seconds(75), seconds(45)) == seconds(75));  // a failing server's, 30 s after it
  CHECK(TestPeriod(minutes(10), minutes(1)) == minutes(10));
  CHECK(TestPeriod(minutes(10), minutes(10)) == minutes(50));
  CHECK(TestPeriod(seconds(150), minutes(2)) == minutes(10));
}

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestParsesResults();
    TestRejectsWhatIsNotAnAnswer();
    TestJudgeAuto();
    TestNextWarpServer();
    TestLocalNetwork();
    TestParsesSites();
    TestLookupTries();
    TestParsesUdpAndSeen();
    TestParsesAutoState();
    TestDelayWords();
    TestWays();
    TestParsesSpeed();
    TestWayFacts();
    TestPortDiagnoses();
    TestCardSummary();
    TestClockAndSince();
    TestAddFact();
    TestFigureAndMenuText();
    TestSitesText();
    TestGroupFacts();
    TestGamesNews();
    TestProvenMs();
    TestOpenCellAndSeam();
    TestHeadAndBanner();
    TestPeriods();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
