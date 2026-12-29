#include "way_trace.h"

#include <algorithm>
#include <format>
#include <utility>

#include <nlohmann/json.hpp>

#include "json_field.h"

namespace sovereign::tray {

namespace {

constexpr std::size_t kMaxSteps = 32;  // the core says about a dozen

const TraceStep* StepOf(const WayTrace& t, std::string_view id) {
  const auto it = std::ranges::find(t.steps, id, &TraceStep::id);
  return it == t.steps.end() ? nullptr : &*it;
}
bool Passed(const WayTrace& t, std::string_view id) {
  const TraceStep* step = StepOf(t, id);
  return step != nullptr && step->ok;
}
bool Failed(const WayTrace& t, std::string_view id) {
  const TraceStep* step = StepOf(t, id);
  return step != nullptr && !step->ok;
}
bool FailedAs(const WayTrace& t, std::string_view id, std::string_view kind) {
  const TraceStep* step = StepOf(t, id);
  return step != nullptr && !step->ok && step->kind == kind;
}
// Its answer began and didn't end.
bool Midway(const TraceStep& s) { return !s.ok && (s.kind == "stalled" || s.kind == "cut"); }
bool BrokeOff(const WayTrace& t, std::string_view id) {
  const TraceStep* step = StepOf(t, id);
  return step != nullptr && Midway(*step);
}
// The handshake broke off on our side: the server's certificate wouldn't do (Go's own words for it).
bool BadCertificate(const TraceStep& s) { return !s.ok && s.error.contains("x509:"); }
TraceFinding JudgeAnswered(const WayTrace& t, std::string_view id) {
  const TraceStep* step = StepOf(t, id);
  return step != nullptr && BadCertificate(*step) ? TraceFinding::Certificate : TraceFinding::Refused;
}
// Which way it wouldn't do, and who can mend it.
std::wstring CertificateText(const WayTrace& t) {
  const TraceStep* step = StepOf(t, t.udp ? "quic" : "tls");
  const std::string_view error = step == nullptr ? std::string_view() : std::string_view(step->error);
  if (error.contains("expired")) {  // "has expired or is not yet valid": this computer's clock may be the one
    return L"Не режут: у сертификата сервера вышел срок. Обновить его может хозяин сервера; проверь и часы на компьютере";
  }
  if (error.contains("unknown authority")) {
    return L"Сервер отвечает, но его сертификат никем не заверен: самоподписанный или подменён по дороге. Способ починит "
           L"только хозяин сервера";
  }
  if (error.contains("is valid for") || error.contains("SANs") || error.contains("not valid for any names")) {
    return L"Не режут: сертификат сервера выписан на другое имя. Поправить имя или сертификат может хозяин сервера";
  }
  return L"Не режут: сертификат сервера не прошёл проверку. Поправить его может хозяин сервера";
}
// One of the server's other ports takes a connection: 0 - none.
int OpenPort(const WayTrace& t) {
  const auto it = std::ranges::find_if(t.steps, [](const TraceStep& s) { return s.id == "port" && s.ok; });
  return it == t.steps.end() ? 0 : it->port;
}
// The server itself was heard from, however it went on: the line reaches it.
bool Heard(const WayTrace& t) {
  return std::ranges::any_of(t.steps, [](const TraceStep& s) {
    const bool server = s.id == "tcp" || s.id == "tls" || s.id == "sni" || s.id == "version" || s.id == "quic" || s.id == "port";
    return server && (s.ok || s.kind == "answered" || Midway(s));
  });
}

TraceFinding JudgeTcp(const WayTrace& t) {
  const bool through = Passed(t, "through");
  if (Failed(t, "tcp")) {
    return through                       ? TraceFinding::PortCut
           : FailedAs(t, "tcp", "refused") ? TraceFinding::PortClosed
           : FailedAs(t, "tcp", "error")   ? TraceFinding::Unknown
           : OpenPort(t) > 0             ? TraceFinding::PortElsewhere
                                         : TraceFinding::ServerSilent;
  }
  if (!Passed(t, "tcp")) {
    return TraceFinding::Unknown;
  }
  if (!t.tls) {
    return Failed(t, "way") ? TraceFinding::ProtocolSilent : TraceFinding::Unknown;
  }
  if (Passed(t, "tls")) {
    return Failed(t, "way") ? TraceFinding::Beyond : TraceFinding::Unknown;
  }
  if (!Failed(t, "tls") || FailedAs(t, "tls", "error")) {
    return TraceFinding::Unknown;
  }
  return FailedAs(t, "tls", "answered") ? JudgeAnswered(t, "tls")
         : BrokeOff(t, "tls")           ? TraceFinding::AnswerCut
         : Passed(t, "sni")             ? TraceFinding::NameCut
         : through                      ? TraceFinding::TlsCut
                                        : TraceFinding::TlsSilent;
}

TraceFinding JudgeUdp(const WayTrace& t) {
  if (Passed(t, "quic")) {
    return Failed(t, "way") ? TraceFinding::Beyond : TraceFinding::Unknown;
  }
  if (FailedAs(t, "quic", "answered")) {
    return JudgeAnswered(t, "quic");
  }
  if (FailedAs(t, "quic", "error")) {
    return TraceFinding::Unknown;
  }
  if (BrokeOff(t, "quic")) {
    return TraceFinding::AnswerCut;
  }
  if (Passed(t, "version")) {
    return Failed(t, "quic") ? TraceFinding::QuicCut : TraceFinding::Unknown;
  }
  if (Failed(t, "quicany")) {
    return Passed(t, "udp") ? TraceFinding::QuicLineCut : TraceFinding::UdpLineCut;
  }
  if (!Passed(t, "quicany")) {
    return TraceFinding::Unknown;
  }
  return Passed(t, "through") ? TraceFinding::PortCut
         : t.hidden           ? TraceFinding::HiddenSilent
         : OpenPort(t) > 0    ? TraceFinding::PortElsewhere
                              : TraceFinding::ServerSilent;
}

// How a step failed, one word after its name.
std::wstring KindText(const TraceStep& s) {
  return BadCertificate(s)         ? L"не прошёл: сертификат"
         : s.kind == "refused"     ? L"отклоняет"
         : s.kind == "reset"       ? L"сбрасывают"
         : s.kind == "closed"      ? L"обрывается"
         : s.kind == "unreachable" ? L"не достать"
         : s.kind == "answered"    ? L"отвечает отказом"
         : s.kind == "stalled"     ? L"встаёт на полпути"
         : s.kind == "cut"         ? L"обрывается на полпути"
         : s.kind == "error"       ? L"не проверить"
                                   : L"молчит";
}

std::wstring KbText(std::int64_t bytes) { return std::format(L"{} КБ", std::max<std::int64_t>(1, bytes / 1024)); }

// How the VPN's data ended, before how much of it came.
const wchar_t* StopsText(const TraceStep* way) {
  return way != nullptr && way->kind == "cut" ? L"обрываются после " : L"встают после ";
}

std::wstring ErrorText(const std::string& error) {
  return error == "no server of its own"           ? L"У этого способа нет своего сервера — проверять нечего"
         : error == "box not running"              ? L"VPN выключен — включи, чтобы проверить"
         : error == "no such outbound"             ? L"VPN запущен ещё без этого способа — переподключись и попробуй снова"
         : error == "the service did not answer"   ? L"Служба не ответила"
         : error.starts_with("not supported by")   ? L"Служба старше приложения и этого не умеет"
                                                   : L"Проверка не вышла: ошибка ядра";
}

}  // namespace

std::optional<WayTrace> ParseTraceResponse(std::string_view response) {
  const auto json = nlohmann::json::parse(response, nullptr, /*allow_exceptions=*/false);
  if (Field<std::string>(json, "cmd", {}) != "box_trace") {
    return std::nullopt;
  }
  const auto number = [](const nlohmann::json& object, const char* key, std::int64_t most) {
    return std::clamp<std::int64_t>(Field<std::int64_t>(object, key, 0), 0, most);
  };
  WayTrace t;
  t.pending = Field<bool>(json, "pending", false);
  t.udp = Field<std::string>(json, "net", {}) == "udp";
  t.port = static_cast<int>(number(json, "port", 65535));
  t.tls = Field<bool>(json, "tls", false);
  t.hidden = Field<bool>(json, "hidden", false);
  t.error = Field<std::string>(json, "error", {});
  if (const auto steps = json.find("steps"); steps != json.end() && steps->is_array()) {
    for (const auto& item : *steps) {
      TraceStep step{.id = Field<std::string>(item, "id", {}),
                     .ok = Field<bool>(item, "ok", false),
                     .kind = Field<std::string>(item, "kind", {}),
                     .ms = static_cast<int>(number(item, "ms", 600'000)),
                     .port = static_cast<int>(number(item, "port", 65535)),
                     .bytes = number(item, "bytes", 1'000'000'000),
                     .tries = static_cast<int>(number(item, "tries", 100)),
                     .error = Field<std::string>(item, "error", {})};
      if (!step.id.empty() && t.steps.size() < kMaxSteps) {
        t.steps.push_back(std::move(step));
      }
    }
  }
  return t;
}

TraceFinding JudgeTrace(const WayTrace& t) {
  if (const TraceStep* way = StepOf(t, "way")) {
    if (way->ok) {
      return way->tries > 1 ? TraceFinding::WorksAgain : TraceFinding::Works;
    }
    if (way->bytes > 0) {
      return way->kind == "slow" ? TraceFinding::Slow : TraceFinding::DataStops;
    }
  }
  // The line's own trouble only when the server wasn't heard: an address of the check may be down itself.
  if (!Heard(t) && Failed(t, "abroad")) {
    if (Failed(t, "line")) {
      return TraceFinding::NoInternet;
    }
    if (Passed(t, "line")) {
      return TraceFinding::HomeOnly;
    }
  }
  if (Failed(t, "dns")) {
    return TraceFinding::NoName;
  }
  if (!Heard(t) && Failed(t, "ipv6")) {
    return TraceFinding::NoIpv6;
  }
  return t.udp ? JudgeUdp(t) : JudgeTcp(t);
}

std::wstring TraceVerdict(const WayTrace& t) {
  if (t.pending) {
    return L"Проверяю, где режут…";
  }
  if (!t.error.empty()) {
    return ErrorText(t.error);
  }
  const std::wstring net = t.udp ? L"UDP" : L"TCP";
  const std::wstring port = std::format(L"{}\u00A0{}", net, t.port);
  switch (JudgeTrace(t)) {
    case TraceFinding::Works: return L"Сейчас подключается — обрыва нет";
    case TraceFinding::WorksAgain: return L"Подключается со второго раза: связь с сервером рвётся";
    case TraceFinding::DataStops: {
      const TraceStep* way = StepOf(t, "way");
      return std::wstring(L"Подключается, но данные ") + StopsText(way) + KbText(way == nullptr ? 0 : way->bytes) +
             L": похоже, соединение душат по дороге";
    }
    case TraceFinding::Slow: {
      const TraceStep* way = StepOf(t, "way");
      return L"Подключается, но данные еле идут: " + KbText(way == nullptr ? 0 : way->bytes) +
             L" за 15 секунд. Обрыва нет — перегружен сервер или линия до него";
    }
    case TraceFinding::NoInternet: return L"Интернета нет и без VPN — дело не в сервере";
    case TraceFinding::HomeOnly:
      return L"Без VPN отвечают только российские адреса: похоже, включён белый список";
    case TraceFinding::NoName: return L"Имя сервера не находится: такого имени нет или DNS не отвечает";
    case TraceFinding::NoIpv6:
      return L"У сервера адрес IPv6, а у твоего интернета IPv6 нет: на этой линии способ не заработает";
    case TraceFinding::PortClosed: return L"Порт закрыт: " + port + L" сразу отклоняет соединение";
    case TraceFinding::PortCut:
      // Asked by a way that ends on the same server, the server's own firewall is not on that road.
      return t.viaSameHost ? port + L" напрямую не достать, хотя сервер на нём отвечает: режут по дороге или закрыто "
                                    L"в файрволе сервера"
                           : port + L" режут по дороге: через другой сервер он отвечает, напрямую — нет";
    case TraceFinding::PortElsewhere:
      return port + std::format(L" не достать, а TCP\u00A0{} этого же сервера отвечает: порт режут по дороге или он закрыт",
                                OpenPort(t));
    case TraceFinding::ServerSilent:
      return t.udp ? port + L" молчит, до других серверов QUIC доходит: порт закрыт или режут именно его"
                   : std::wstring(L"Сервер молчит: выключен или его адрес режут — отсюда не отличить");
    case TraceFinding::NameCut:
      return L"Режут по имени сайта (SNI): с другим именем сервер отвечает. Поможет другое имя в настройках сервера";
    case TraceFinding::TlsCut:
      return L"Режут TLS по дороге: соединение открывается, но ответ на TLS приходит только через другой способ";
    case TraceFinding::TlsSilent:
      return L"TCP проходит, а на TLS ответа нет: похоже, режут по содержимому";
    case TraceFinding::AnswerCut:
      return !t.udp && Passed(t, "through")
                 ? std::wstring(L"Режут TLS по дороге: ответ сервера обрывается на полпути, а через другой способ "
                                L"доходит целиком")
                 : std::wstring(L"Сервер начинает отвечать на ") + (t.udp ? L"QUIC" : L"TLS") +
                       L", но ответ обрывается на полпути: похоже, режут по дороге";
    case TraceFinding::ProtocolSilent:
      return L"TCP проходит, а протокол не отвечает: неверный пароль или режут по содержимому";
    case TraceFinding::Certificate: return CertificateText(t);
    case TraceFinding::Refused:
      return L"Не режут: сервер отвечает, но не принимает — похоже, не подходит ключ или имя сайта";
    case TraceFinding::Beyond:
      return std::wstring(t.udp ? L"QUIC" : L"TLS") +
             L" проходит, а VPN не отвечает: похоже, дело в ключе или в самом сервере, не в дороге";
    case TraceFinding::QuicCut: return L"Режут QUIC: сам " + port + L" отвечает, а на подключение ответа нет";
    case TraceFinding::QuicLineCut:
      return L"Режут QUIC целиком: он не доходит и до других серверов, хотя UDP проходит";
    case TraceFinding::UdpLineCut: return L"UDP не проходит совсем, и до других серверов: режут на твоей линии";
    case TraceFinding::HiddenSilent:
      return port + L" молчит, до других серверов QUIC доходит. Точнее не узнать: Hysteria с маскировкой (obfs) не "
                    L"отвечает на чужие пакеты";
    case TraceFinding::Unknown: break;
  }
  return L"Где режут, не видно: проверки не сошлись. Попробуй ещё раз";
}

std::wstring TraceReason(const WayTrace& t) {
  if (t.pending || Passed(t, "way")) {
    return {};
  }
  if (Failed(t, "dns")) {
    return L"имя сервера не найдено";
  }
  if (JudgeTrace(t) == TraceFinding::Certificate) {
    return L"сертификат не подошёл";
  }
  if (JudgeTrace(t) == TraceFinding::NoIpv6) {
    return L"у тебя нет IPv6";
  }
  return Failed(t, "tcp")    ? L"не прошёл TCP"
         : Failed(t, "tls")  ? L"не прошёл TLS"
         : Failed(t, "quic") ? L"не прошёл QUIC"
                             : L"";
}

std::vector<TraceFact> TraceFacts(const WayTrace& t) {
  std::vector<TraceFact> facts;
  const auto add = [&](const TraceStep* step, const std::wstring& name, const std::wstring& good) {
    if (step != nullptr) {
      facts.push_back({.text = name + L" " + (step->ok ? good : KindText(*step)), .bad = !step->ok});
    }
  };
  // The line in one: both answer, neither, or the home alone.
  const TraceStep* home = StepOf(t, "line");
  const TraceStep* abroad = StepOf(t, "abroad");
  if (home != nullptr && abroad != nullptr) {
    facts.push_back(home->ok == abroad->ok
                        ? TraceFact{.text = home->ok ? L"интернет без VPN есть" : L"интернета без VPN нет", .bad = !home->ok}
                        : TraceFact{.text = home->ok ? L"без VPN зарубежные адреса молчат" : L"без VPN российские адреса молчат",
                                    .bad = true});
  }
  if (Failed(t, "dns")) {
    facts.push_back({.text = L"имя сервера не находится", .bad = true});
  }
  if (Failed(t, "ipv6") && !Heard(t)) {  // that it's there is no news
    facts.push_back({.text = L"IPv6 без VPN нет", .bad = true});
  }
  const std::wstring port = std::format(L"{}", t.port);
  add(StepOf(t, "tcp"), L"TCP " + port, L"проходит");
  add(StepOf(t, "tls"), L"TLS", L"проходит");
  add(StepOf(t, "sni"), L"TLS с другим именем", L"проходит");
  // The server named its versions: its UDP port is reached. A silent one is said by "QUIC" when it is, too.
  if (Passed(t, "version") || (Failed(t, "version") && !Passed(t, "quic"))) {
    add(StepOf(t, "version"), L"UDP " + port, L"проходит");
  }
  add(StepOf(t, "quic"), L"QUIC", L"проходит");
  add(StepOf(t, "quicany"), L"QUIC до других серверов", L"проходит");
  add(StepOf(t, "udp"), L"UDP до других серверов", L"проходит");
  for (const TraceStep& step : t.steps) {
    if (step.id == "port") {
      add(&step, std::format(L"TCP {}", step.port), L"проходит");
    }
  }
  if (Passed(t, "through")) {  // only an answer counts: by way of another it may fail for reasons of its own
    facts.push_back({.text = L"через другой способ отвечает", .bad = false});
  }
  // That the VPN itself fails is what was asked about: only its other ends are news.
  if (const TraceStep* way = StepOf(t, "way"); way != nullptr && (way->ok || way->bytes > 0)) {
    facts.push_back(way->ok ? TraceFact{.text = L"VPN подключается", .bad = false}
                        : way->kind == "slow"
                            ? TraceFact{.text = L"данные еле идут: " + KbText(way->bytes) + L" за 15 секунд", .bad = true}
                            : TraceFact{.text = std::wstring(L"данные ") + StopsText(way) + KbText(way->bytes), .bad = true});
  }
  return facts;
}

}  // namespace sovereign::tray
