// Where a way that doesn't connect is cut (src/tray/way_trace.h): the service's answer, what it shows, its words.

#include <exception>
#include <initializer_list>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "check.h"
#include "ui_content.h"
#include "way_trace.h"

namespace {

using namespace sovereign::tray;

TraceStep Ok(std::string id, int port = 0) { return {.id = std::move(id), .ok = true, .ms = 40, .port = port}; }
TraceStep Bad(std::string id, std::string kind = "silent", int port = 0) {
  return {.id = std::move(id), .kind = std::move(kind), .port = port};
}
WayTrace Tcp(std::initializer_list<TraceStep> steps, bool tls = true) {
  return {.port = 443, .tls = tls, .steps = steps};
}
WayTrace Udp(std::initializer_list<TraceStep> steps, bool hidden = false) {
  return {.udp = true, .port = 443, .tls = true, .hidden = hidden, .steps = steps};
}
bool Has(const std::wstring& text, std::wstring_view part) { return text.contains(part); }

void TestParses() {
  const auto t = ParseTraceResponse(
      R"({"cmd":"box_trace","tag":"nl","pending":true,"net":"udp","port":443,"tls":true,"hidden":true,"steps":[)"
      R"({"id":"line","ok":true,"ms":12},{"id":"port","ok":false,"kind":"refused","port":80,"tries":2,"error":"x"},)"
      R"({"id":"way","ok":false,"kind":"stalled","bytes":16384}]})");
  CHECK(t.has_value());
  if (!t) {
    return;
  }
  CHECK(t->pending && t->udp && t->port == 443 && t->tls && t->hidden && t->error.empty());
  CHECK(t->steps.size() == 3);
  if (t->steps.size() == 3) {
    CHECK(t->steps[0].ok && t->steps[0].ms == 12);
    CHECK(!t->steps[1].ok && t->steps[1].kind == "refused" && t->steps[1].port == 80 && t->steps[1].tries == 2);
    CHECK(t->steps[2].bytes == 16384);
  }
}

void TestWrongShapes() {
  CHECK(!ParseTraceResponse("not json"));
  CHECK(!ParseTraceResponse("[]"));
  CHECK(!ParseTraceResponse(R"({"cmd":"error","message":"box not running"})"));
  const auto failed = ParseTraceResponse(R"({"cmd":"box_trace","error":"no such outbound"})");
  CHECK(failed && failed->steps.empty() && failed->error == "no such outbound" && TraceKnown(*failed));
  const auto odd = ParseTraceResponse(
      R"({"cmd":"box_trace","port":99999999,"steps":["junk",7,null,{"ok":true},{"id":5},{"id":"tcp","ms":-4,"port":"80"}]})");
  CHECK(odd && odd->port == 65535 && odd->steps.size() == 1);
  CHECK(odd && !odd->steps.empty() && odd->steps[0].ms == 0 && odd->steps[0].port == 0);
  const auto none = ParseTraceResponse(R"({"cmd":"box_trace","steps":{}})");
  CHECK(none && !TraceKnown(*none));
  std::string many = R"({"cmd":"box_trace","steps":[)";
  for (int i = 0; i < 200; ++i) {
    many += (i > 0 ? "," : "") + std::string(R"({"id":"port","ok":true})");
  }
  const auto capped = ParseTraceResponse(many + "]}");
  CHECK(capped && capped->steps.size() == 32);
}

void TestTcp() {
  using enum TraceFinding;
  // It connects: nothing else matters, whatever a step of the check said.
  CHECK(JudgeTrace(Tcp({Bad("tcp"), Ok("way")})) == Works);
  WayTrace again = Tcp({Ok("tcp"), Ok("way")});
  again.steps[1].tries = 2;
  CHECK(JudgeTrace(again) == WorksAgain);
  WayTrace stops = Tcp({Ok("tcp"), Ok("tls"), Bad("way", "stalled")});
  stops.steps[2].bytes = 16384;
  CHECK(JudgeTrace(stops) == DataStops);
  CHECK(Has(TraceVerdict(stops), L"16 КБ"));
  // The line first, but only if the server wasn't heard.
  CHECK(JudgeTrace(Tcp({Bad("line"), Bad("abroad"), Bad("tcp"), Bad("way")})) == NoInternet);
  CHECK(JudgeTrace(Tcp({Ok("line"), Bad("abroad"), Bad("tcp"), Bad("way")})) == HomeOnly);
  CHECK(JudgeTrace(Tcp({Bad("line"), Bad("abroad"), Ok("tcp"), Bad("tls"), Bad("way")})) == TlsSilent);
  CHECK(JudgeTrace(Tcp({Ok("line"), Ok("abroad"), Bad("dns", "error"), Bad("way")})) == NoName);
  // The port.
  CHECK(JudgeTrace(Tcp({Bad("tcp"), Ok("through"), Bad("way")})) == PortCut);
  CHECK(JudgeTrace(Tcp({Bad("tcp", "refused"), Bad("way")})) == PortClosed);
  CHECK(JudgeTrace(Tcp({Bad("tcp"), Bad("port", "refused", 80), Ok("port", 22), Bad("way")})) == PortElsewhere);
  CHECK(JudgeTrace(Tcp({Bad("tcp"), Bad("port", "silent", 80), Bad("through"), Bad("way")})) == ServerSilent);
  CHECK(JudgeTrace(Tcp({Bad("tcp", "error"), Bad("way")})) == Unknown);
  // TLS.
  CHECK(JudgeTrace(Tcp({Ok("tcp"), Bad("tls", "reset"), Ok("sni"), Ok("through"), Bad("way")})) == NameCut);
  CHECK(JudgeTrace(Tcp({Ok("tcp"), Bad("tls"), Bad("sni"), Ok("through"), Bad("way")})) == TlsCut);
  CHECK(JudgeTrace(Tcp({Ok("tcp"), Bad("tls"), Bad("sni"), Bad("way")})) == TlsSilent);
  CHECK(JudgeTrace(Tcp({Ok("tcp"), Bad("tls", "answered"), Bad("way")})) == Refused);
  CHECK(JudgeTrace(Tcp({Ok("tcp"), Ok("tls"), Bad("way")})) == Beyond);
  CHECK(JudgeTrace(Tcp({Ok("tcp"), Bad("way")}, false)) == ProtocolSilent);
  CHECK(JudgeTrace(Tcp({})) == Unknown);
}

void TestUdp() {
  using enum TraceFinding;
  CHECK(JudgeTrace(Udp({Ok("version"), Bad("quic"), Bad("way")})) == QuicCut);
  CHECK(JudgeTrace(Udp({Bad("version"), Bad("quic"), Bad("quicany"), Ok("udp"), Bad("way")})) == QuicLineCut);
  CHECK(JudgeTrace(Udp({Bad("version"), Bad("quic"), Bad("quicany"), Bad("udp"), Bad("way")})) == UdpLineCut);
  CHECK(JudgeTrace(Udp({Bad("version"), Bad("quic"), Ok("quicany"), Ok("through"), Bad("way")})) == PortCut);
  CHECK(JudgeTrace(Udp({Bad("version"), Bad("quic"), Ok("quicany"), Bad("way")})) == ServerSilent);
  CHECK(JudgeTrace(Udp({Bad("version"), Bad("quic"), Ok("quicany"), Ok("port", 80), Bad("way")})) == PortElsewhere);
  CHECK(JudgeTrace(Udp({Bad("version"), Ok("quicany"), Bad("way")}, true)) == HiddenSilent);
  CHECK(JudgeTrace(Udp({Ok("version"), Bad("quic", "answered"), Bad("way")})) == Refused);
  CHECK(JudgeTrace(Udp({Ok("version"), Ok("quic"), Bad("way")})) == Beyond);
  CHECK(JudgeTrace(Udp({Ok("way")})) == Works);
}

// Every finding has words of its own, and only a trouble is one.
void TestWords() {
  WayTrace t = Tcp({Bad("tcp"), Ok("through"), Bad("way")});
  CHECK(Has(TraceVerdict(t), L"режут по дороге: через другой сервер"));
  t.viaSameHost = true;  // its firewall isn't on that road: not a certain cut
  CHECK(Has(TraceVerdict(t), L"файрволе сервера"));
  t.pending = true;
  CHECK(Has(TraceVerdict(t), L"Проверяю"));
  t = {.error = "no server of its own"};
  CHECK(Has(TraceVerdict(t), L"нет своего сервера"));
  t = {.error = "something of the core's"};
  CHECK(Has(TraceVerdict(t), L"Проверка не вышла"));
  CHECK(Has(TraceVerdict(Tcp({})), L"не видно"));
}

// A certificate that doesn't pass is the server's own trouble, not a cut nor a key.
void TestCertificate() {
  const auto with = [](std::string error, bool udp = false) {
    TraceStep hello = Bad(udp ? "quic" : "tls", "answered");
    hello.error = std::move(error);
    return udp ? Udp({Ok("version"), hello, Bad("way")}) : Tcp({Ok("tcp"), hello, Bad("way")});
  };
  const WayTrace name = with("tls: failed to verify certificate: x509: cannot validate certificate for 203.0.113.7 "
                             "because it doesn't contain any IP SANs");
  CHECK(JudgeTrace(name) == TraceFinding::Certificate);
  CHECK(Has(TraceVerdict(name), L"на другое имя"));
  CHECK(Has(TraceVerdict(with("x509: certificate is valid for a.example, not b.example")), L"на другое имя"));
  CHECK(Has(TraceVerdict(with("x509: certificate signed by unknown authority")), L"никем не заверен"));
  CHECK(Has(TraceVerdict(with("x509: certificate has expired or is not yet valid: current time")), L"вышел срок"));
  CHECK(Has(TraceVerdict(with("x509: something new")), L"не прошёл проверку"));
  CHECK(JudgeTrace(with("CRYPTO_ERROR 0x12a (local): x509: certificate signed by unknown authority", true)) ==
        TraceFinding::Certificate);
  CHECK(JudgeTrace(with("remote error: tls: bad certificate")) == TraceFinding::Refused);
  const auto facts = TraceFacts(name);
  CHECK(facts.size() == 2);
  if (facts.size() == 2) {
    CHECK(facts[1].text == L"TLS не прошёл: сертификат" && facts[1].bad);
  }
}

// The way's short reason names the step once a walk has seen it.
void TestReason() {
  CHECK(TraceReason(Tcp({Bad("tcp"), Bad("way")})) == L"не прошёл TCP");
  CHECK(TraceReason(Tcp({Ok("tcp"), Bad("tls", "answered"), Bad("way")})) == L"не прошёл TLS");
  CHECK(TraceReason(Udp({Ok("version"), Bad("quic"), Bad("way")})) == L"не прошёл QUIC");
  CHECK(TraceReason(Tcp({Bad("dns"), Bad("way")})) == L"имя сервера не найдено");
  CHECK(TraceReason(Tcp({Ok("tcp"), Ok("tls"), Bad("way")})).empty());
  UiContent c;
  c.delays.resize(1);
  c.delays[0] = {.state = UiDelay::State::Failed, .error = L"context deadline exceeded"};
  CHECK(FailedReason(c, 0) == L"не отвечает");
  c.traces = {Tcp({Bad("tcp"), Bad("way")})};
  CHECK(FailedReason(c, 0) == L"не прошёл TCP");
  c.traces[0].pending = true;
  CHECK(FailedReason(c, 0) == L"не отвечает");
  CHECK(FailedReason(c, 5).empty());
}

void TestFacts() {
  // In the road's order, whatever order the steps ended in.
  const auto facts = TraceFacts(Tcp({Bad("way"), Bad("tls", "reset"), Ok("abroad"), Ok("tcp"), Ok("line"), Ok("through")}));
  CHECK(facts.size() == 4);  // that the VPN fails is what was asked: not said
  if (facts.size() == 4) {
    CHECK(facts[0].text == L"интернет без VPN есть" && !facts[0].bad);
    CHECK(facts[1].text == L"TCP 443 проходит" && !facts[1].bad);
    CHECK(facts[2].text == L"TLS сбрасывают" && facts[2].bad);
    CHECK(facts[3].text == L"через другой способ отвечает" && !facts[3].bad);
  }
  const auto works = TraceFacts(Tcp({Ok("tcp"), Ok("way")}));
  CHECK(works.size() == 2 && works[1].text == L"VPN подключается" && !works[1].bad);
  // By way of another it may fail for reasons of its own: not said. Half the line's check: not yet.
  const auto few = TraceFacts(Tcp({Ok("line"), Bad("through"), Bad("port", "refused", 80)}));
  CHECK(few.size() == 1);
  CHECK(!few.empty() && few[0].text == L"TCP 80 отклоняет");
  const auto udp = TraceFacts(Udp({Bad("version"), Bad("quic"), Ok("quicany")}));
  CHECK(udp.size() == 3 && udp[0].text == L"UDP 443 молчит" && udp[2].text == L"QUIC до других серверов проходит");
}

// Shown for a way that fails; one that answers again needs none.
void TestShown() {
  UiContent c;
  c.delays.resize(3);
  c.delays[0].state = UiDelay::State::Failed;
  c.delays[1].state = UiDelay::State::Ok;
  c.traces = {Tcp({Bad("tcp")}), Tcp({Bad("tcp")})};
  CHECK(ShownTrace(c, 0) != nullptr);
  CHECK(ShownTrace(c, 1) == nullptr);
  CHECK(ShownTrace(c, 2) == nullptr && ShownTrace(c, 9) == nullptr);
  CHECK(!TraceGoing(c));
  c.traces[1].pending = true;
  CHECK(TraceGoing(c));
  // One click walks the first over TCP and the first over UDP.
  c.protocolAddresses.resize(4);
  c.protocolAddresses[1].udp = true;
  UiPortDiagnosis d;
  d.ways = {0, 2, 3};
  CHECK(TracedWays(c, d) == std::vector<std::size_t>{0});
  d.ways = {1, 2, 3};
  CHECK((TracedWays(c, d) == std::vector<std::size_t>{1, 2}));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestParses();
    TestWrongShapes();
    TestTcp();
    TestUdp();
    TestWords();
    TestCertificate();
    TestReason();
    TestFacts();
    TestShown();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
