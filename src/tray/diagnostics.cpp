#include "diagnostics.h"

#include "tray_model.h"
#include "web_address.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <set>

namespace sovereign::tray {

namespace {

constexpr std::uint32_t kStunCookie = 0x2112A442;

std::string_view Trim(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\r' || text.front() == '\n' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\r' || text.back() == '\n' || text.back() == '\t')) {
    text.remove_suffix(1);
  }
  return text;
}

std::string Lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; });
  return out;
}

std::string Upper(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c; });
  return out;
}

std::uint16_t Be16(std::string_view b, std::size_t at) {
  return static_cast<std::uint16_t>((static_cast<std::uint8_t>(b[at]) << 8) | static_cast<std::uint8_t>(b[at + 1]));
}

std::uint32_t Be32(std::string_view b, std::size_t at) {
  return (static_cast<std::uint32_t>(Be16(b, at)) << 16) | Be16(b, at + 2);
}

bool EndsWithLabel(std::string_view host, std::string_view suffix) {
  return host == suffix ||
         (host.size() > suffix.size() && host.ends_with(suffix) && host[host.size() - suffix.size() - 1] == '.');
}

const char* ActionText(RouteRule::Action action) {
  return action == RouteRule::Action::Direct  ? "напрямую"
         : action == RouteRule::Action::Proxy ? "через VPN"
         : action == RouteRule::Action::Warp  ? "через WARP"
                                              : "блокировать";
}

std::string_view Plural(int n, std::string_view one, std::string_view few, std::string_view many) {
  const int tens = n % 100;
  const int last = n % 10;
  return tens > 10 && tens < 20 ? many : last == 1 ? one : last > 1 && last < 5 ? few : many;
}

// The Russian sites' way in force: through WARP while it's off is none (routing.h).
std::optional<RouteRule::Action> RussiaWay(const RoutingSettings& routing) {
  return routing.russia == RouteRule::Action::Warp && !WarpReady(routing) ? std::nullopt : routing.russia;
}

// An address with its country, as the checks show it: "203.0.113.7 · DE".
std::string Seen(const std::string& ip, const std::string& country) {
  return country.empty() ? ip : std::format("{} · {}", ip, country);
}

// The way a check's own request went; nullopt: the core doesn't say.
std::optional<RouteRule::Action> Went(const std::optional<RouteWay>& way) {
  if (!way || way->outbound.empty()) {
    return std::nullopt;
  }
  return static_cast<RouteRule::Action>(WayAction(*way));
}

// Whether `ip` is what sites see through one of the user's servers, the one in use first.
bool OfServer(const std::string& ip, const ExitFacts& facts) {
  return (!facts.vpnIp.empty() && ip == facts.vpnIp) ||
         std::find(facts.serverExits.begin(), facts.serverExits.end(), ip) != facts.serverExits.end();
}

}  // namespace

std::optional<Trace> ParseTrace(std::string_view body) {
  Trace trace;
  while (!body.empty()) {
    const std::size_t end = body.find('\n');
    const std::string_view line = Trim(body.substr(0, end));
    if (line.starts_with("ip=")) {
      trace.ip = std::string(line.substr(3));
    } else if (line.starts_with("loc=")) {
      trace.loc = std::string(line.substr(4));
    }
    if (end == std::string_view::npos) {
      break;
    }
    body.remove_prefix(end + 1);
  }
  if (!LooksLikeIp(trace.ip)) {
    return std::nullopt;
  }
  if (trace.loc.size() != 2 || !std::all_of(trace.loc.begin(), trace.loc.end(), [](char c) { return c >= 'A' && c <= 'Z'; })) {
    trace.loc.clear();
  }
  return trace;
}

std::optional<std::string> ParseQuotedIp(std::string_view body) {
  body = Trim(body);
  if (body.size() >= 2 && body.front() == '"' && body.back() == '"') {
    body = body.substr(1, body.size() - 2);
  }
  if (!LooksLikeIp(body)) {
    return std::nullopt;
  }
  return std::string(body);
}

bool LooksLikeIp(std::string_view text) {
  if (text.empty() || text.size() > 45) {
    return false;
  }
  if (text.find(':') != std::string_view::npos) {
    return std::all_of(text.begin(), text.end(), [](char c) {
      return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
    });
  }
  int parts = 0;
  while (true) {
    const std::size_t dot = text.find('.');
    const std::string_view part = text.substr(0, dot);
    int value = -1;
    const auto [end, error] = std::from_chars(part.data(), part.data() + part.size(), value);
    if (part.empty() || part.size() > 3 || error != std::errc{} || end != part.data() + part.size() || value > 255) {
      return false;
    }
    ++parts;
    if (dot == std::string_view::npos) {
      break;
    }
    text.remove_prefix(dot + 1);
  }
  return parts == 4;
}

std::string StunRequest(const StunId& id) {
  std::string message(20, '\0');
  message[1] = 0x01;  // Binding Request; length 0
  message[4] = static_cast<char>((kStunCookie >> 24) & 0xFF);
  message[5] = static_cast<char>((kStunCookie >> 16) & 0xFF);
  message[6] = static_cast<char>((kStunCookie >> 8) & 0xFF);
  message[7] = static_cast<char>(kStunCookie & 0xFF);
  for (std::size_t i = 0; i < id.size(); ++i) {
    message[8 + i] = static_cast<char>(id[i]);
  }
  return message;
}

std::optional<std::string> ParseStunResponse(std::string_view b, const StunId& id) {
  if (b.size() < 20 || Be16(b, 0) != 0x0101 || Be32(b, 4) != kStunCookie) {
    return std::nullopt;
  }
  for (std::size_t i = 0; i < id.size(); ++i) {
    if (static_cast<std::uint8_t>(b[8 + i]) != id[i]) {
      return std::nullopt;
    }
  }
  const std::size_t end = std::min<std::size_t>(b.size(), 20 + std::size_t{Be16(b, 2)});
  std::optional<std::string> mapped;
  for (std::size_t at = 20; at + 4 <= end;) {
    const std::uint16_t type = Be16(b, at);
    const std::uint16_t length = Be16(b, at + 2);
    const std::size_t value = at + 4;
    if (value + length > end) {
      break;
    }
    const bool xored = type == 0x0020;
    if ((xored || type == 0x0001) && length >= 8) {
      const auto family = static_cast<std::uint8_t>(b[value + 1]);
      if (family == 0x01) {
        std::uint32_t address = Be32(b, value + 4);
        if (xored) {
          address ^= kStunCookie;
        }
        std::string ip = std::format("{}.{}.{}.{}", (address >> 24) & 0xFF, (address >> 16) & 0xFF,
                                     (address >> 8) & 0xFF, address & 0xFF);
        if (xored) {
          return ip;  // XOR-MAPPED wins
        }
        mapped = std::move(ip);
      } else if (family == 0x02 && length >= 20) {
        std::array<std::uint8_t, 16> address{};
        for (std::size_t i = 0; i < 16; ++i) {
          address[i] = static_cast<std::uint8_t>(b[value + 4 + i]);
          if (xored) {
            address[i] ^= i < 4 ? static_cast<std::uint8_t>((kStunCookie >> (24 - 8 * i)) & 0xFF) : id[i - 4];
          }
        }
        std::string ip;
        for (std::size_t i = 0; i < 16; i += 2) {
          ip += std::format("{}{:x}", i == 0 ? "" : ":", (address[i] << 8) | address[i + 1]);
        }
        if (xored) {
          return ip;
        }
        mapped = std::move(ip);
      }
    }
    at = value + ((length + 3) & ~std::size_t{3});
  }
  return mapped;
}

std::vector<DnsResolverSeen> ParseDnsLeak(std::string_view json) {
  std::vector<DnsResolverSeen> seen;
  const auto list = nlohmann::json::parse(json, nullptr, /*allow_exceptions=*/false);
  if (!list.is_array()) {
    return seen;
  }
  const auto text = [](const nlohmann::json& o, const char* key) {
    const auto it = o.find(key);
    return it != o.end() && it->is_string() ? it->get<std::string>() : std::string();
  };
  for (const auto& entry : list) {
    if (!entry.is_object() || text(entry, "type") != "dns") {
      continue;
    }
    DnsResolverSeen resolver{.ip = text(entry, "ip"), .country = Lower(text(entry, "country")), .org = text(entry, "org")};
    if (resolver.org.empty()) {
      resolver.org = text(entry, "asn");
    }
    if (LooksLikeIp(resolver.ip)) {
      seen.push_back(std::move(resolver));
    }
  }
  return seen;
}

bool RoundVpn(const Trace& trace, const ExitFacts& facts) {
  if (OfServer(trace.ip, facts)) {
    return false;
  }
  if (!facts.ownIp.empty() && trace.ip == facts.ownIp) {
    return true;  // whatever the country: the VPN's may be the user's own
  }
  if (facts.vpnIp.empty() || (!trace.loc.empty() && trace.loc == facts.vpnCountry)) {
    return false;
  }
  return trace.ip.find(':') == std::string::npos || facts.nativeIpv6;
}

CheckResult JudgeExit(const std::optional<Trace>& trace, const std::optional<RouteWay>& way, const ExitFacts& facts) {
  using Status = CheckResult::Status;
  using Action = RouteRule::Action;
  CheckResult r;
  const std::optional<Action> went = Went(way);
  const bool aside = went ? *went != Action::Proxy : facts.selective;
  if (!trace) {
    if (aside) {
      r.status = Status::Warn;
      r.summary = "сайт проверки не ответил";
      r.detail = "Он идёт мимо VPN, так что о самом VPN это не говорит: молчит интернет или сайт закрыл провайдер.";
      return r;
    }
    r.status = Status::Fail;
    r.summary = "нет ответа";
    r.detail = "Зарубежный сайт недоступен: подключение не работает или сервер не отвечает.";
    r.fix = CheckFix::Reconnect;
    return r;
  }
  const std::string seen = Seen(trace->ip, trace->loc);
  if (aside || facts.selective) {
    // What this site saw isn't what the VPN's programs and sites show: that address is the core's to know.
    const bool through = went == Action::Proxy;
    if (facts.vpnIp.empty() && !through) {
      r.status = Status::Warn;
      r.summary = "VPN ещё не ответил";
      r.detail = "Адрес VPN пока не известен — проверь снова через пару секунд после подключения.";
      return r;
    }
    r.status = Status::Ok;
    r.summary = facts.vpnIp.empty() ? seen : Seen(facts.vpnIp, facts.vpnCountry);
    if (facts.selective) {
      r.detail = "Через VPN идёт не всё: то, что идёт, выходит с этого адреса.";
      if (went == Action::Direct || (!went && !OfServer(trace->ip, facts))) {
        r.detail += std::format(" Остальные сайты видят твой: {}.", seen);
      }
    } else if (went == Action::Direct) {
      r.detail = std::format("С этого адреса выходит всё, что идёт через VPN. Сам сайт проверки по твоим правилам идёт "
                             "напрямую и видит твой: {}.",
                             seen);
    } else {
      r.detail = "С этого адреса выходит всё, что идёт через VPN. Сам сайт проверки по твоим правилам идёт через WARP.";
    }
    return r;
  }
  r.summary = seen;
  // Everything through the VPN: a site sees its exit - another address is the traffic going round it. Unless
  // the core let it out through a server and it isn't the user's own: a server with several ways out.
  const bool servers = went == Action::Proxy && !facts.ownIp.empty() && trace->ip != facts.ownIp &&
                       trace->ip.find(':') == std::string::npos;
  if (!servers && RoundVpn(*trace, facts)) {
    r.status = Status::Fail;
    r.detail = trace->ip == facts.ownIp
                   ? std::string("Сайты видят твой настоящий адрес — трафик идёт мимо VPN.")
                   : std::format("Сайты видят {}, а не адрес VPN ({}) — трафик идёт мимо VPN.", seen,
                                 Seen(facts.vpnIp, facts.vpnCountry));
    r.fix = CheckFix::KillSwitch;
    return r;
  }
  if (facts.vpnIp.empty() && !went) {
    r.status = Status::Warn;
    r.detail = "Этот адрес видят сайты, а какой он у VPN, пока не известно — сравнить не с чем. Проверь ещё раз.";
    return r;
  }
  r.status = Status::Ok;
  const bool same = facts.vpnIp.empty() || trace->ip == facts.vpnIp;
  const bool server6 = trace->ip.find(':') != std::string::npos && (trace->loc.empty() || trace->loc != facts.vpnCountry);
  r.detail = !same && OfServer(trace->ip, facts) ? "Сайты видят адрес другого твоего сервера — трафик идёт через VPN."
             : !same && server6 ? "Сайты видят IPv6-адрес сервера: своего IPv6 у компьютера нет, мимо VPN выйти нечем."
             : !same && servers ? "Трафик идёт через VPN: у сервера несколько адресов, и этот — не твой."
                                : "Этот адрес видят зарубежные сайты.";
  return r;
}

CheckResult JudgeWebRtc(const std::optional<std::string>& mapped, const std::optional<RouteWay>& way,
                        const ExitFacts& facts) {
  using Status = CheckResult::Status;
  using Action = RouteRule::Action;
  CheckResult r;
  if (!mapped) {
    r.status = Status::Warn;
    r.summary = "UDP не проходит";
    r.detail = "STUN не ответил: звонки в браузере и игры через UDP могут не работать (утечки при этом нет).";
    return r;
  }
  r.summary = *mapped;
  r.status = Status::Ok;
  const std::optional<Action> went = Went(way);
  const bool own = !facts.ownIp.empty() && *mapped == facts.ownIp;
  if (OfServer(*mapped, facts)) {
    r.detail = "WebRTC видит адрес VPN — утечки нет.";
  } else if ((own || went == Action::Direct) && facts.selective) {
    r.detail = "Через VPN идёт не всё, и проверка прошла напрямую: она видит твой адрес. Программы, которым ты дал VPN, "
               "показывают через WebRTC адрес VPN. А сайт, который идёт через VPN по правилу, может узнать твой: "
               "WebRTC в браузере идёт отдельно от самого сайта.";
  } else if (went == Action::Direct) {
    r.status = Status::Fail;
    r.detail = "Утечка: сервер, через который браузер узнаёт свой адрес для WebRTC, по твоим правилам идёт напрямую — "
               "сайты увидят твой настоящий адрес.";
    r.fix = CheckFix::Routing;
  } else if (own) {
    r.status = Status::Fail;
    r.detail = "Утечка: через WebRTC сайты увидят твой настоящий адрес.";
    r.fix = CheckFix::KillSwitch;
  } else if (went == Action::Warp) {
    r.detail = "WebRTC видит адрес WARP, а не твой — утечки нет.";
  } else if (went == Action::Proxy) {
    r.detail = facts.vpnIp.empty() ? "WebRTC идёт через VPN — утечки нет."
                                   : "WebRTC идёт через VPN: у сервера для UDP другой адрес, но он не твой — утечки нет.";
  } else {
    r.status = Status::Warn;
    r.detail = facts.vpnIp.empty()
                   ? "Этот адрес видит WebRTC, а какой он у VPN, пока не известно — сравнить не с чем. Проверь ещё раз."
               : facts.ownIp.empty()
                   ? "WebRTC видит не адрес VPN. Твой ли это адрес, узнать не вышло — проверь ещё раз."
                   : "WebRTC видит не адрес VPN, но и не твой: скорее всего, у сервера для UDP другой выход.";
  }
  return r;
}

CheckResult JudgeIpv6(const std::optional<Trace>& trace, bool own, const ExitFacts& facts) {
  using Status = CheckResult::Status;
  CheckResult r;
  r.status = Status::Ok;
  if (!trace) {
    r.summary = "не используется";
    r.detail = "Трафик по IPv6 не уходит — мимо VPN тоже.";
    return r;
  }
  r.summary = Seen(trace->ip, trace->loc);
  if (own) {
    r.status = facts.selective ? Status::Ok : Status::Fail;
    r.detail = facts.selective ? "IPv6 идёт напрямую — как всё, чему не выбран путь через VPN."
                               : "IPv6 уходит мимо VPN — сайты могут увидеть твой адрес.";
    r.fix = facts.selective ? CheckFix::None : CheckFix::KillSwitch;
  } else if (OfServer(trace->ip, facts) || (!trace->loc.empty() && trace->loc == facts.vpnCountry)) {
    r.detail = "IPv6 идёт через VPN.";
  } else if (!facts.nativeIpv6) {
    // Nothing can leave but through the tunnel (its own addresses are private).
    r.detail = "IPv6 идёт через VPN: у компьютера нет своего IPv6, выйти мимо туннеля ему некуда.";
  } else if (facts.selective) {
    r.detail = "Этот IPv6-адрес не твой: утечки не видно.";
  } else {
    // Neither the computer's nor the VPN's by country: the server's IPv6 where the country databases
    // disagree - to look at, not an alarm (29.10.2026, false alarms).
    r.status = Status::Warn;
    r.detail = "Этот IPv6-адрес не твой, но и страна не как у VPN — скорее всего, адрес сервера. Утечки не видно.";
  }
  return r;
}

CheckResult JudgeDnsLeak(const std::vector<DnsResolverSeen>& resolvers, std::string_view vpnCountry, bool ownDns) {
  using Status = CheckResult::Status;
  CheckResult result;
  if (resolvers.empty()) {
    result.status = Status::Warn;
    result.summary = "DNS-серверы не увиделись";
    result.detail = "Тестовые имена не дошли до сервиса проверки — попробуй ещё раз позже.";
    return result;
  }
  std::vector<std::string> names;
  std::set<std::string> seenNames;
  bool russian = false;
  for (const DnsResolverSeen& r : resolvers) {
    const std::string name = std::format("{} ({})", r.org.empty() ? r.ip : r.org, Upper(r.country));
    if (seenNames.insert(name).second) {
      names.push_back(name);
    }
    russian = russian || r.country == "ru";
  }
  std::string list;
  for (std::size_t i = 0; i < names.size() && i < 3; ++i) {
    list += (i > 0 ? ", " : "") + names[i];
  }
  if (names.size() > 3) {
    list += std::format(" и ещё {}", names.size() - 3);
  }
  result.summary = list;
  if (!russian) {
    result.status = Status::Ok;
    result.detail = "Зарубежные имена спрашиваются через VPN — провайдер их не видит.";
  } else if (vpnCountry == "RU") {
    result.status = Status::Warn;
    result.detail = "Имена спрашивает DNS-сервер в России, но и VPN выходит в России: его это сервер или провайдера, по "
                    "стране не отличить.";
  } else if (ownDns) {
    result.status = Status::Warn;
    result.detail = "Имена спрашивает DNS-сервер в России. Если его выбрал ты сам, всё как задумано; если нет — "
                    "провайдер видит, куда ты ходишь.";
  } else {
    result.status = Status::Fail;
    result.detail = "Зарубежные имена спрашивает DNS-сервер в России — скорее всего, провайдера: он видит, куда ты ходишь.";
    result.fix = CheckFix::Dns;
  }
  return result;
}

std::optional<RouteWay> ParseRouteAnswer(std::string_view json) {
  const auto answer = nlohmann::json::parse(json, nullptr, /*allow_exceptions=*/false);
  if (!answer.is_object() || answer.value("cmd", nlohmann::json()) != "box_route") {
    return std::nullopt;
  }
  const auto text = [&](const char* key) {
    const auto it = answer.find(key);
    return it != answer.end() && it->is_string() ? it->get<std::string>() : std::string();
  };
  RouteWay way{.outbound = text("outbound"),
               .type = text("type"),
               .chain = {},
               .rule = text("rule"),
               .blocked = text("blocked")};
  if (const auto program = answer.find("program"); program != answer.end() && program->is_object()) {
    for (const auto& [tag, count] : program->items()) {
      if (count.is_number_integer() && count.get<std::int64_t>() > 0) {
        way.program.emplace_back(tag, static_cast<int>(std::min<std::int64_t>(count.get<std::int64_t>(), 1'000'000)));
      }
    }
  }
  if (way.outbound.empty() && way.blocked.empty() && way.program.empty()) {
    return std::nullopt;
  }
  if (const auto chain = answer.find("chain"); chain != answer.end() && chain->is_array()) {
    for (const auto& tag : *chain) {
      if (tag.is_string()) {
        way.chain.push_back(tag.get<std::string>());
      }
    }
  }
  return way;
}

std::string WayText(const RouteWay& way) {
  if (way.type == "direct") {
    return "напрямую";
  }
  if (way.type == "block") {
    return "заблокировано";
  }
  // The WARP endpoint: kWarpTag, or "warp 2" when a config had its own "warp".
  if (way.type == "wireguard" && way.outbound.starts_with(kWarpTag)) {
    return "через WARP";
  }
  return "через VPN";
}

int WayAction(const RouteWay& way) {
  if (way.type == "direct") {
    return static_cast<int>(RouteRule::Action::Direct);
  }
  if (way.type == "block") {
    return static_cast<int>(RouteRule::Action::Block);
  }
  if (way.type == "wireguard" && way.outbound.starts_with(kWarpTag)) {
    return static_cast<int>(RouteRule::Action::Warp);
  }
  return static_cast<int>(RouteRule::Action::Proxy);
}

namespace {

// Whose switch closed it, as the "Фильтры" stop names it; empty: a list not known by that.
std::string FilterName(std::string_view category) {
  return category == "ads"        ? "Реклама"
         : category == "trackers" ? "Трекеры"
         : category == "cookies"  ? "Окна cookie"
         : category == "malware"  ? "Опасные"
                                  : "";
}

// The service whose list the core's rule went by ("rule_set=sov-svc-youtube", or several in brackets): the one
// the host is named after, or the only one there; null when it can't be told, or the rule isn't services'.
const ServiceInfo* ServiceIn(std::string_view rule, std::string_view host) {
  constexpr std::string_view kList = "sov-svc-";
  const ServiceInfo* named = ServiceOfSite(host);
  const ServiceInfo* only = nullptr;
  bool several = false;
  for (std::size_t at = rule.find(kList); at != std::string_view::npos; at = rule.find(kList, at + 1)) {
    std::string_view id = rule.substr(at + kList.size());
    id = id.substr(0, id.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-"));
    if (FindService(id) == nullptr && id.ends_with("-ip")) {
      id.remove_suffix(3);  // its addresses' list
    }
    const ServiceInfo* service = FindService(id);
    if (service == nullptr) {
      continue;
    }
    if (service == named) {
      return service;
    }
    several = several || (only != nullptr && only != service);
    only = service;
  }
  return several ? nullptr : only;
}

// The user's rule as a reason: "По твоему правилу «google.com»".
std::string ByRule(const SiteRule& rule) {
  return std::format("По твоему правилу «{}{}»", rule.word ? "в имени: " : "", rule.entry);
}

// The user's way for a service; null: none chosen.
const ServiceRoute* ChosenFor(const ServiceInfo& service, const RoutingSettings& routing) {
  const auto it = std::find_if(routing.services.begin(), routing.services.end(),
                               [&](const ServiceRoute& route) { return route.id == service.id; });
  return it == routing.services.end() ? nullptr : &*it;
}

// Why what a service takes along goes its way: `part` is "Он часть «YouTube»", `chosen` - the user's way for the
// service, null where "В обход блокировок" sends it through the VPN by itself.
std::string WhyByService(const std::string& part, const ServiceRoute* chosen, const RoutingSettings& routing) {
  if (chosen == nullptr) {
    return part + ": в режиме «В обход блокировок» он идёт через VPN.";
  }
  switch (chosen->way) {
    case ServiceRoute::Way::Warp:
      if (!WarpReady(routing)) {
        return part + (routing.warp ? ", а он ждёт, когда включится WARP" : ", а он ждёт выключенный WARP") +
               (WaitsViaVpn(routing, *chosen) ? ". Пока идёт через VPN." : ". Пока идёт, как всё остальное.");
      }
      break;
    case ServiceRoute::Way::Block: return part + ", а он у тебя закрыт.";
    case ServiceRoute::Way::Country: return part + ", а ему ты выбрал путь через " + CountryNameVia(chosen->country) + ".";
    case ServiceRoute::Way::Direct:
    case ServiceRoute::Way::Proxy: break;
  }
  return part + ", а этот путь ему выбрал ты.";
}

// What would send a site through WARP were it up, and what it does meanwhile; empty: nothing would.
std::string WaitsForWarp(const SiteWay& site, const RoutingSettings& routing) {
  if (WarpReady(routing)) {
    return {};
  }
  const std::string state = routing.warp ? "ещё не включился" : "выключен";
  RoutingSettings up = routing;
  up.warp = true;
  up.warpAccount.emplace();
  if (const auto rule = RuleOfSite(up, site.host, site.addresses)) {
    return rule->action == RouteRule::Action::Warp
               ? ByRule(*rule) + " он ждёт WARP, а тот " + state + ". Пока идёт, как всё остальное."
               : std::string();
  }
  if (const ServiceInfo* service = ServiceOfSite(site.host)) {
    if (const ServiceRoute* chosen = ChosenFor(*service, routing);
        chosen != nullptr && chosen->way == ServiceRoute::Way::Warp) {
      return WhyByService(std::format("Он часть «{}»", service->name), chosen, routing);
    }
  }
  if (routing.russia == RouteRule::Action::Warp && !RussianZoneOf(site.host).empty()) {
    return "«Российские сайты» ждут WARP, а он " + state + ". Пока идут, как всё остальное.";
  }
  return {};
}

// The service a site goes along with, not being a part of it: google.com with Gemini (ServiceCompanions).
const ServiceInfo* ServiceTaking(std::string_view host, const RoutingSettings& routing) {
  const auto takes = [&](std::string_view id) {
    const std::span<const std::string_view> names = ServiceCompanions(id);
    return std::any_of(names.begin(), names.end(), [&](std::string_view name) { return EndsWithLabel(host, name); });
  };
  for (const ServiceRoute& route : routing.services) {
    if (takes(route.id)) {
      return FindService(route.id);
    }
  }
  for (const std::string_view id : SmartViaVpnServices(routing)) {
    if (takes(id)) {
      return FindService(id);
    }
  }
  return nullptr;
}

// Why the core sent a host this way, in the user's words: the rule it went by (RouteWay::rule) found among the
// user's settings, in the order the core asks them (routing.cpp ApplyRouting).
std::string WhyThisWay(const SiteWay& site, const RoutingSettings& routing) {
  const RouteWay& way = *site.way;
  const auto by = [&](std::string_view part) { return way.rule.find(part) != std::string::npos; };
  if (const auto rule = RuleOfSite(routing, site.host, site.addresses);
      rule && static_cast<int>(rule->action) == WayAction(way)) {
    return ByRule(*rule) + ".";
  }
  if (by("sov-svc-")) {
    const ServiceInfo* service = ServiceIn(way.rule, site.host);
    return service == nullptr
               ? "Он часть сервиса, у которого свой путь."
               : WhyByService(std::format("Он часть «{}»", service->name), ChosenFor(*service, routing), routing);
  }
  if (by("sov-geosite-ru") || by("sov-geosite-gov-ru")) {
    return "Он в списке «Российские сайты».";
  }
  if (by("sov-geoip-ru")) {
    return "Его адрес в России — это «Российские сайты».";
  }
  if (by("ip_is_private")) {
    return "Это адрес домашней сети: он всегда идёт напрямую.";
  }
  if (by("domain_suffix")) {
    if (const ServiceInfo* service = ServiceTaking(site.host, routing)) {
      return WhyByService(std::format("Через него входят в «{}»", service->name), ChosenFor(*service, routing), routing);
    }
    if (const std::string_view zone = RussianZoneOf(site.host); !zone.empty() && RussiaWay(routing)) {
      return zone.starts_with("xn--") ? std::string("Его зона — это «Российские сайты».")
                                      : std::format("Зона .{} — это «Российские сайты».", zone);
    }
  }
  const bool smart = std::find(way.chain.begin(), way.chain.end(), kSmartTag) != way.chain.end();
  if (!way.rule.empty() && !smart) {
    return "Сработало правило ядра: " + way.rule + ".";
  }
  if (std::string waits = WaitsForWarp(site, routing); !waits.empty()) {
    return waits;
  }
  if (smart) {
    return "Так решил режим «В обход блокировок».";
  }
  return routing.appsMode == AppsMode::Include && !routing.apps.empty()
             ? "Через VPN идут только программы из списка: в них он откроется через VPN, в остальных — так."
             : "Своего правила у него нет: идёт, как всё остальное.";
}

// What a program has open now, its own way (`own`) first: "Сейчас у неё 14 соединений: 12 напрямую, 2 через
// VPN, к адресам со своим путём." Empty: nothing seen.
std::string OpenNow(const std::vector<std::pair<std::string, int>>& open, RouteRule::Action own) {
  std::array<int, 3> by{};  // directly, through the VPN, through WARP
  static constexpr std::array<std::string_view, 3> kWays = {"напрямую", "через VPN", "через WARP"};
  const std::size_t first = own == RouteRule::Action::Direct ? 0 : own == RouteRule::Action::Warp ? 2 : 1;
  int all = 0;
  for (const auto& [tag, count] : open) {
    const FlowWay way = FlowWayOf(tag);
    if (way != FlowWay::None && count > 0) {
      by.at(way == FlowWay::Direct ? 0 : way == FlowWay::Vpn ? 1 : 2) += count;
      all += count;
    }
  }
  if (all == 0) {
    return {};
  }
  std::string ways;
  int several = 0;
  for (std::size_t n = 0; n < by.size(); ++n) {
    const std::size_t i = n == 0 ? first : n <= first ? n - 1 : n;
    if (by.at(i) > 0) {
      ways += (ways.empty() ? "" : ", ") + (by.at(i) == all ? std::string() : std::format("{} ", by.at(i))) +
              std::string(kWays.at(i));
      ++several;
    }
  }
  return std::format("Сейчас у неё {} {}{}{}{}.", all, Plural(all, "соединение", "соединения", "соединений"),
                     several > 1 ? ": " : all > 1 ? ", все " : ", ", ways,
                     several > 1 ? ", к адресам со своим путём" : "");
}

}  // namespace

std::string HostIn(std::string_view typed) {
  typed = Trim(typed);
  if (IsIpv6(typed)) {
    return HostName(WideText(typed));  // its colons are no port's
  }
  typed = typed.substr(0, typed.find_first_of(" \t\r\n"));
  // A scheme stands ahead of everything: "a.com/?to=https://b.com" is a.com.
  if (const std::size_t scheme = typed.find("://"); scheme != std::string_view::npos && typed.find_first_of("/?#") > scheme) {
    typed.remove_prefix(scheme + 3);
  }
  if (std::string host = UrlHostName(L"https://" + WideText(typed)); !host.empty()) {
    return host;
  }
  return Lower(typed.substr(0, typed.find_first_of("/:?#")));
}

std::string ProgramIn(std::string_view typed, const RoutingSettings& routing, std::span<const std::string> known) {
  typed = Trim(typed);
  if (typed.size() > 1 && typed.front() == '"' && typed.back() == '"') {  // the Explorer's "Copy as path"
    typed = Trim(typed.substr(1, typed.size() - 2));
  }
  if (typed.find("://") != std::string_view::npos) {
    return {};
  }
  const bool path = typed.find('\\') != std::string_view::npos ||
                    (typed.size() > 2 && typed[1] == ':' && typed[2] == '/');
  if (path) {
    typed.remove_prefix(typed.find_last_of("\\/") + 1);
  }
  std::string name(typed);
  const auto program = [](const std::string& n) { return ProgramRule(n, RouteRule::Action::Direct).has_value(); };
  const bool exe = program(name);
  if (!exe) {
    if (path || name.empty() || name.find('.') != std::string::npos) {
      return {};
    }
    name += ".exe";  // "telegram": a program only if there's one of that name
    if (!program(name)) {
      return {};
    }
  }
  const std::string wanted = Lower(name);
  std::string found;
  const auto look = [&](std::span<const std::string> names) {
    if (const auto it = std::find_if(names.begin(), names.end(), [&](const std::string& n) { return Lower(n) == wanted; });
        found.empty() && it != names.end()) {
      found = *it;
    }
  };
  for (const RouteRule& rule : routing.rules) {
    look(rule.processes);
  }
  look(routing.apps);
  look(known);
  for (const ServiceRoute& route : routing.services) {
    if (const ServiceInfo* service = FindService(route.id)) {
      look(ServiceApps(*service));
    }
  }
  return !found.empty() ? found : exe ? name : std::string();
}

CheckResult JudgeProgram(const ProgramWay& program, const RoutingSettings& routing, bool up, bool held) {
  using Action = RouteRule::Action;
  CheckResult r;
  r.site = program.name;
  r.program = true;
  r.exe = program.path;
  r.status = CheckResult::Status::Ok;
  r.siteEnd = SiteEnd::Went;
  const std::string name = Lower(program.name);
  const auto among = [&](std::span<const std::string> names) {
    return std::any_of(names.begin(), names.end(), [&](const std::string& n) { return Lower(n) == name; });
  };
  const auto own = [&](bool block) {
    return std::find_if(routing.rules.begin(), routing.rules.end(), [&](const RouteRule& rule) {
      return (rule.action == Action::Block) == block && among(rule.processes);
    });
  };
  const auto byRule = [](const RouteRule& rule) {
    return rule.name.empty() ? std::string("По твоему правилу") : "По твоему правилу «" + rule.name + "»";
  };
  const auto none = routing.rules.end();
  const bool warp = WarpReady(routing);
  const bool onlyApps = routing.appsMode == AppsMode::Include && !routing.apps.empty();
  const bool smart = routing.finalDirect && routing.smart && !onlyApps;

  // What's left when nothing names it.
  Action way = routing.finalDirect || onlyApps ? Action::Direct : Action::Proxy;
  const std::string rest = onlyApps ? "Через VPN идут только программы из списка, её там нет."
                           : smart  ? "Своего правила у неё нет: что открывается напрямую, идёт напрямую, остальное — "
                                     "через VPN."
                                   : "Своего правила у неё нет: идёт, как всё остальное.";
  std::string why;
  if (const auto rule = own(true); rule != none) {
    way = Action::Block;
    why = byRule(*rule) + ": в сеть она не выйдет совсем, и в домашнюю тоже.";
  } else if (among(routing.apps)) {
    way = onlyApps ? Action::Proxy : Action::Direct;
    why = onlyApps ? "Она в списке программ, которые идут через VPN." : "Она в списке программ, которые идут мимо VPN.";
  } else if (const auto other = own(false); other != none) {
    if (other->action != Action::Warp || warp) {
      way = other->action;
      why = byRule(*other) + ".";
    } else {
      why = byRule(*other) + " она ждёт WARP, а он " + (routing.warp ? "ещё не включился" : "выключен") +
            ". Пока идёт, как всё остальное.";
    }
  } else {
    // A service sent its own way takes its programs along, and its games by where they lie.
    const ServiceInfo* of = nullptr;
    const ServiceRoute* chosen = nullptr;
    bool game = false;
    for (const ServiceRoute& route : routing.services) {
      const ServiceInfo* service = FindService(route.id);
      if (service == nullptr || of != nullptr) {
        continue;
      }
      const bool app = among(ServiceApps(*service));
      if (app || IsGameOf(*service, program.path)) {
        of = service;
        chosen = &route;
        game = !app;
      }
    }
    if (of == nullptr) {
      for (const std::string_view id : SmartViaVpnServices(routing)) {
        if (const ServiceInfo* service = FindService(id); of == nullptr && service != nullptr && among(ServiceApps(*service))) {
          of = service;
        }
      }
    }
    if (of == nullptr) {
      why = rest;
      if (!program.running) {
        why += " Среди запущенных её нет — проверь имя.";
      }
    } else {
      const std::string part = std::string(game ? "Это игра из «" : "Она часть «") + std::string(of->name) + "»";
      if (chosen == nullptr) {
        way = Action::Proxy;
        why = part + ": в режиме «В обход блокировок» он идёт через VPN.";
      } else if (chosen->way == ServiceRoute::Way::Warp && !warp) {
        const bool viaVpn = smart && WaitsViaVpn(routing, *chosen);
        way = viaVpn ? Action::Proxy : way;
        why = part + (routing.warp ? ", а он ждёт, когда включится WARP" : ", а он ждёт выключенный WARP") +
              (viaVpn ? ". Пока идёт через VPN." : ". Пока идёт, как всё остальное.");
      } else if (chosen->way == ServiceRoute::Way::Block) {
        way = Action::Block;
        why = part + ", а он у тебя закрыт.";
      } else {
        way = chosen->way == ServiceRoute::Way::Warp     ? Action::Warp
              : chosen->way == ServiceRoute::Way::Direct ? Action::Direct
                                                         : Action::Proxy;
        why = chosen->way == ServiceRoute::Way::Country
                  ? part + ", а ему ты выбрал путь через " + CountryNameVia(chosen->country) + "."
                  : part + ", а этот путь ему выбрал ты.";
      }
    }
  }

  r.siteWay = static_cast<int>(way);
  if (way == Action::Block) {
    r.siteEnd = SiteEnd::Blocked;
    r.status = CheckResult::Status::Warn;
    r.summary = program.name + " закрыта «Блоком»";
    r.detail = why;
    return r;
  }
  if (!up) {
    r.status = CheckResult::Status::Warn;
    if (held) {
      r.siteEnd = SiteEnd::Held;
      r.siteWay = -1;
      r.summary = program.name + " не выйдет в сеть";
      r.detail = "VPN не отвечает, а Kill switch ничего не пускает мимо него.";
    } else {
      r.siteWay = static_cast<int>(Action::Direct);
      r.summary = program.name + " пока идёт напрямую";
      r.detail = "VPN ещё не подключился: маршруты пока не действуют.";
    }
    return r;
  }
  r.summary = program.name + " пойдёт " + ActionText(way);
  r.detail = why;
  if (const std::string now = OpenNow(program.open, way); !now.empty()) {
    r.detail += " " + now;
  }
  return r;
}

CheckResult JudgeSite(const SiteWay& site, const RoutingSettings& routing, bool up, bool held) {
  using Action = RouteRule::Action;
  CheckResult r;
  r.site = site.host;
  r.status = CheckResult::Status::Warn;
  if (site.way && !site.way->outbound.empty() && site.way->type != "block") {
    r.status = CheckResult::Status::Ok;
    r.siteEnd = SiteEnd::Went;
    r.siteWay = WayAction(*site.way);
    r.summary = site.host + " пойдёт " + WayText(*site.way);
    r.detail = WhyThisWay(site, routing);
    if (r.siteWay == static_cast<int>(Action::Proxy)) {
      r.detail += " Сервер — " + site.way->outbound + ".";
    }
    return r;
  }
  if (!up) {
    if (held) {
      r.siteEnd = SiteEnd::Held;
      r.summary = site.host + " не откроется";
      r.detail = "VPN не отвечает, а Kill switch ничего не пускает мимо него.";
    } else {
      r.siteEnd = SiteEnd::Went;
      r.siteWay = static_cast<int>(Action::Direct);
      r.summary = site.host + " пока идёт напрямую";
      r.detail = "VPN ещё не подключился: маршруты пока не действуют.";
    }
    return r;
  }

  // Nothing went out: what closed it, in the order the core asks its rules.
  const auto closed = [&](std::string why) {
    r.siteEnd = SiteEnd::Blocked;
    r.siteWay = static_cast<int>(Action::Block);
    r.summary = site.host + " закрыт «Блоком»";
    r.detail = std::move(why);
    return r;
  };
  const bool refused = site.way.has_value() || !site.blocked.empty();
  const auto rule = RuleOfSite(routing, site.host, site.addresses);
  if (rule && rule->action == Action::Block) {
    return closed(ByRule(*rule) + ".");
  }
  if (!site.blocked.empty() && site.blocked != "russia") {
    const std::string filter = FilterName(site.blocked);
    r.siteEnd = SiteEnd::Filter;
    r.siteFilter = site.blocked;
    r.summary = site.host + (filter.empty() ? std::string(" закрыт фильтром") : " закрыт фильтром «" + filter + "»");
    r.detail = site.blocked == "malware" ? "Он в списках вирусов и подделок. Нужен всё равно — фильтр выключается на «Фильтрах»."
                                         : "Он в списке фильтра. Нужен — выбери ему путь, фильтр его пропустит.";
    return r;
  }
  if (!rule && ClosedAsDoh(routing, site.host)) {
    r.siteEnd = SiteEnd::Filter;
    r.siteFilter = "doh";
    r.summary = site.host + " закрыт вместе с чужим DNS";
    r.detail = "Это чужой защищённый DNS: через него программы обходят фильтры, поэтому «Фильтры» его закрывают. Нужен — "
               "выбери ему путь, и он откроется.";
    return r;
  }
  const ServiceInfo* service = rule ? nullptr : ServiceOfSite(site.host);
  const ServiceRoute* chosen = service != nullptr ? ChosenFor(*service, routing) : nullptr;
  if (chosen != nullptr && chosen->way == ServiceRoute::Way::Block && (refused || site.name == NameAnswer::NoAddress)) {
    return closed(WhyByService(std::format("Он часть «{}»", service->name), chosen, routing));
  }
  if (site.blocked == "russia" || (!rule && chosen == nullptr && RussiaWay(routing) == Action::Block &&
                                   (site.way || !RussianZoneOf(site.host).empty()))) {
    return closed("«Российские сайты» стоят на «Блок».");
  }
  if (site.way) {
    return closed("Его закрыло правило ядра" + (site.way->rule.empty() ? std::string(".") : ": " + site.way->rule + "."));
  }

  switch (site.name) {
    case NameAnswer::Failed:
      r.siteEnd = SiteEnd::Silent;
      r.summary = site.host + " не ответил";
      r.detail = "Его адрес узнать не вышло: DNS не ответил. Проверь ещё раз — если так со всеми сайтами, выбери другой DNS.";
      return r;
    case NameAnswer::NoAddress:
      r.siteEnd = SiteEnd::NoName;
      r.summary = "У " + site.host + " нет адреса";
      r.detail = "Такого сайта нет — проверь, нет ли опечатки, — или его имя закрыл фильтр либо сервис на «Блоке».";
      return r;
    case NameAnswer::Found: break;
  }
  r.siteEnd = SiteEnd::Silent;
  r.summary = site.host + " не ответил";
  r.detail = "Адрес у него есть, но соединения не видно. Проверь ещё раз: сайт мог просто не ответить вовремя.";
  return r;
}

CheckResult JudgeExposure(const ExposureFacts& facts) {
  using Status = CheckResult::Status;
  CheckResult r;
  const bool off = std::any_of(facts.profiles.begin(), facts.profiles.end(),
                               [](const ExposureFacts::Profile& p) { return !p.firewallOn; });
  const bool open = std::any_of(facts.profiles.begin(), facts.profiles.end(), [](const ExposureFacts::Profile& p) {
    return p.firewallOn && !p.inboundBlocked;
  });
  std::string services;
  for (const auto& name : facts.sharingServices) {
    services += (services.empty() ? "" : ", ") + name;
  }
  if (!facts.firewallRuns) {
    r.status = Status::Fail;
    r.summary = "брандмауэр не работает";
    r.detail = "Служба «Брандмауэр Защитника Windows» остановлена: всё, что слушает порт, открыто для локальной сети. "
               "Запусти её в «Службах».";
    return r;
  }
  if (off || open) {
    r.status = Status::Fail;
    r.summary = off ? "брандмауэр выключен" : "входящие не блокируются";
    r.detail = off ? "Брандмауэр Windows выключен хотя бы в одном профиле сети: всё, что слушает порт, открыто для "
                     "локальной сети. Включи его в параметрах Windows."
                   : "Брандмауэр разрешает входящие соединения, которых нет в правилах. Верни для профиля действие "
                     "по умолчанию «Блокировать».";
    return r;
  }
  if (!services.empty() && facts.lanClosed) {
    r.status = Status::Ok;
    r.summary = "закрыт фильтром Sovereign";
    const std::string but =
        facts.lanAllowed == 0 ? std::string() : std::format(", кроме разрешённых адресов ({})", facts.lanAllowed);
    r.detail = facts.lanClosedAlways
                   ? std::format("Работают службы: {}. «Закрыть от локальной сети» не пускает к ним никого из сети{} — и "
                                 "без VPN, пока запущен Sovereign. Если не нужны, отключи их в «Службах».",
                                 services, but)
                   : std::format("Работают службы: {}. Пока VPN включён, «Закрыть от локальной сети» не пускает к ним "
                                 "никого из сети{}. Без VPN они снова открыты для неё: если не нужны, отключи их в "
                                 "«Службах».",
                                 services, but);
    return r;
  }
  if (!services.empty()) {
    r.status = Status::Warn;
    r.summary = std::format("работает: {}", services);
    r.detail = "Эти службы пускают в компьютер из локальной сети. Если они не нужны, отключи их в «Службах».";
    return r;
  }
  r.status = Status::Ok;
  r.summary = facts.openPorts == 0 ? std::string("закрыт") : std::format("закрыт · портов слушается: {}", facts.openPorts);
  r.detail = "Брандмауэр включён и блокирует входящие, служб общего доступа нет. Из сети открыто только то, что "
             "разрешено в его правилах.";
  return r;
}

}  // namespace sovereign::tray
