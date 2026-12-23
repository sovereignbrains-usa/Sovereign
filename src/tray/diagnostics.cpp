#include "diagnostics.h"

#include <nlohmann/json.hpp>

#include <algorithm>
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

// The Russian sites' way in force: through WARP while it's off is none (routing.h).
std::optional<RouteRule::Action> RussiaWay(const RoutingSettings& routing) {
  return routing.russia == RouteRule::Action::Warp && !WarpReady(routing) ? std::nullopt : routing.russia;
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

CheckResult JudgeDnsLeak(const std::vector<DnsResolverSeen>& resolvers) {
  CheckResult result;
  if (resolvers.empty()) {
    result.status = CheckResult::Status::Warn;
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
  if (russian) {
    result.status = CheckResult::Status::Fail;
    result.detail = "Зарубежные имена спрашивает DNS-сервер в России — скорее всего, провайдера: он видит, куда ты ходишь.";
    result.fix = CheckFix::Dns;
  } else {
    result.status = CheckResult::Status::Ok;
    result.detail = "Зарубежные имена спрашиваются через VPN — провайдер их не видит.";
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
  if (way.outbound.empty() && way.blocked.empty()) {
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

std::string SiteLine(const SiteWay& site, const RoutingSettings& routing) {
  std::string line = site.host + " — ";
  if (!site.resolved) {
    line += "имя не находится: заблокировано DNS-правилом (реклама) или сайта нет";
  } else if (!site.way) {
    line += "соединения не видно: заблокировано правилом или сайт не ответил";
  } else {
    line += WayText(*site.way);
    if (site.way->type != "direct" && site.way->type != "block") {
      line += " (" + site.way->outbound + ")";
    }
  }
  if (const std::string rule = ClientRuleFor(site.host, routing); !rule.empty()) {
    line += "; " + rule;
  } else if (site.way) {
    line += site.way->rule.empty() ? std::string("; ни одно правило не подошло — «остальное»")
                                   : "; правило ядра: " + site.way->rule;
  }
  return line;
}

CheckResult JudgeRoutes(const std::vector<SiteWay>& sites, const RoutingSettings& routing, bool selective) {
  CheckResult result;
  result.status = CheckResult::Status::Ok;
  // The summary by outcome, in the sites' order, by what they stand for:
  // "Россия → напрямую · Европа, США → через VPN" (16.10.2026: the domains
  // alone told him nothing).
  std::vector<std::pair<std::string, std::string>> groups;
  std::string lines;
  std::string why;
  const std::optional<RouteRule::Action> russia = RussiaWay(routing);
  for (const SiteWay& site : sites) {
    // Blocked: no address for its name, or no connection seen.
    const bool blocked = site.russian && russia == RouteRule::Action::Block && (!site.resolved || !site.way);
    const std::string outcome = blocked          ? std::string("заблокировано")
                                : !site.resolved ? std::string("не находится")
                                : !site.way      ? std::string("не видно")
                                                 : WayText(*site.way);
    const std::string& name = site.where.empty() ? site.host : site.where;
    const auto group = std::find_if(groups.begin(), groups.end(), [&](const auto& g) { return g.first == outcome; });
    if (group == groups.end()) {
      groups.emplace_back(outcome, name);
    } else {
      group->second += ", " + name;
    }
    lines += std::format("{}{}", lines.empty() ? "" : "\n", SiteLine(site, routing));

    const bool direct = site.way && site.way->type == "direct";
    if (direct && !site.russian && !selective && ClientRuleFor(site.host, routing).empty()) {
      result.status = CheckResult::Status::Fail;
      result.fix = CheckFix::Routing;
      why = std::format("{} идёт мимо VPN: заблокированные сайты не откроются, а сайт видит твой адрес.", site.host);
    } else if (result.status == CheckResult::Status::Ok && !blocked) {
      if (!site.way) {
        result.status = CheckResult::Status::Warn;
        why = std::format("{}: не удалось проверить.", site.host);
      } else if (site.russian && russia == RouteRule::Action::Block) {
        result.status = CheckResult::Status::Warn;
        why = std::format("{} идёт {}, хотя российские сайты в блоке.", site.host, outcome);
      } else if (site.russian && russia && outcome != ActionText(*russia)) {
        result.status = CheckResult::Status::Warn;
        why = std::format("{} идёт {}, а российским сайтам задан путь {}.", site.host, outcome, ActionText(*russia));
      }
    }
  }
  for (const auto& [outcome, names] : groups) {
    result.summary += std::format("{}{} → {}", result.summary.empty() ? "" : " · ", names, outcome);
  }
  if (result.status == CheckResult::Status::Ok) {
    why = selective                              ? "Через VPN идут только выбранные программы и сайты, остальные — напрямую."
          : russia == RouteRule::Action::Direct  ? "Российские сайты идут напрямую, зарубежные — через VPN."
          : russia == RouteRule::Action::Warp    ? "Российские сайты идут через WARP, зарубежные — через VPN."
          : russia == RouteRule::Action::Block   ? "Российские сайты заблокированы, зарубежные идут через VPN."
                                                 : "Сайты идут через VPN.";
  }
  result.detail = why + "\n" + lines;
  return result;
}

namespace {

// The client's rule that names a host: what it's called, and where it sends.
struct NamedRule {
  std::string name;  // the rule's text; the zone for the Russian sites'
  std::string entry;  // the one of its things that took the host, as the scheme names it
  RouteRule::Action action = RouteRule::Action::Direct;
  bool russia = false;
};

std::optional<NamedRule> RuleNaming(std::string_view host, const RoutingSettings& routing) {
  const std::string name = Lower(Trim(host));
  for (const RouteRule& rule : routing.rules) {
    const auto domain = std::find_if(rule.domains.begin(), rule.domains.end(),
                                     [&](const std::string& d) { return EndsWithLabel(name, d); });
    const auto keyword = std::find_if(rule.keywords.begin(), rule.keywords.end(),
                                      [&](const std::string& k) { return name.find(k) != std::string::npos; });
    const bool ip = std::any_of(rule.ips.begin(), rule.ips.end(), [&](const std::string& cidr) {
      return cidr == name + "/32" || cidr == name + "/128";
    });
    if (domain != rule.domains.end() || keyword != rule.keywords.end() || ip) {
      std::string text = RuleText(rule);
      if (text.size() > 40) {
        text = text.substr(0, 40) + "...";
      }
      std::string entry = domain != rule.domains.end()     ? *domain
                          : keyword != rule.keywords.end() ? "в имени: " + *keyword
                                                           : name;
      return NamedRule{.name = std::move(text), .entry = std::move(entry), .action = rule.action, .russia = false};
    }
  }
  // google.ru and the like: in a Russian zone, but going as google.com does (routing.h NotRussian).
  const std::span<const std::string_view> notRussian = NotRussian();
  const bool foreign =
      std::any_of(notRussian.begin(), notRussian.end(), [&](std::string_view n) { return EndsWithLabel(name, n); });
  if (const auto russia = RussiaWay(routing); russia && !foreign) {
    for (const std::string_view zone : {"ru", "su", "xn--p1ai", "xn--p1acf", "xn--80adxhks", "moscow", "tatar",
                                        "xn--d1acj3b", "xn--80asehdb", "xn--80aswg", "xn--c1avg"}) {
      if (EndsWithLabel(name, zone)) {
        return NamedRule{.name = std::string(zone), .entry = {}, .action = *russia, .russia = true};
      }
    }
  }
  return std::nullopt;
}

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

// Why the core sent a host this way, in the user's words.
std::string WhyThisWay(const SiteWay& site, const RoutingSettings& routing) {
  const RouteWay& way = *site.way;
  if (const auto rule = RuleNaming(site.host, routing); rule && static_cast<int>(rule->action) == WayAction(way)) {
    return rule->russia ? std::format("Зона .{} — это «Российские сайты».", rule->name)
                        : std::format("По твоему правилу «{}».", rule->entry);
  }
  if (way.rule.find("sov-svc-") != std::string::npos) {
    const ServiceInfo* service = ServiceIn(way.rule, site.host);
    return service != nullptr ? std::format("Он часть «{}», а этот путь ему выбрал ты.", service->name)
                              : "Он часть сервиса, которому ты выбрал этот путь.";
  }
  if (way.rule.find("sov-geosite-ru") != std::string::npos || way.rule.find("sov-geosite-gov-ru") != std::string::npos ||
      way.rule.find("sov-geoip-ru") != std::string::npos) {
    return "Он в списке «Российские сайты».";
  }
  if (std::find(way.chain.begin(), way.chain.end(), kSmartTag) != way.chain.end()) {
    return "Так решил режим «В обход блокировок».";
  }
  if (way.rule.empty()) {
    return "Своего правила у него нет: идёт, как всё остальное.";
  }
  return "Сработало правило ядра: " + way.rule + ".";
}

}  // namespace

std::string ClientRuleFor(std::string_view host, const RoutingSettings& routing) {
  const auto rule = RuleNaming(host, routing);
  if (!rule) {
    return {};
  }
  return rule->russia ? std::format("российская зона .{} → {}", rule->name, ActionText(rule->action))
                      : std::format("твоё правило «{}» → {}", rule->name, ActionText(rule->action));
}

std::string HostIn(std::string_view typed) {
  typed = Trim(typed);
  if (const std::size_t scheme = typed.find("://"); scheme != std::string_view::npos) {
    typed.remove_prefix(scheme + 3);
  }
  return Lower(typed.substr(0, typed.find_first_of("/:?# ")));
}

CheckResult JudgeSite(const SiteWay& site, const RoutingSettings& routing, bool up, bool held) {
  CheckResult r;
  r.site = site.host;
  r.status = CheckResult::Status::Warn;
  const auto rule = RuleNaming(site.host, routing);
  if (site.way && site.way->type != "block") {
    r.status = CheckResult::Status::Ok;
    r.siteEnd = SiteEnd::Went;
    r.siteWay = WayAction(*site.way);
    r.summary = site.host + " пойдёт " + WayText(*site.way);
    r.detail = WhyThisWay(site, routing);
    if (r.siteWay == static_cast<int>(RouteRule::Action::Proxy)) {
      r.detail += " Сервер — " + site.way->outbound + ".";
    }
    return r;
  }
  const std::string filter = FilterName(site.blocked);
  // The user's own block: the core says so, or its rule names a site that got no address or no connection.
  if (site.blocked == "russia" || site.way ||
      (filter.empty() && rule && rule->action == RouteRule::Action::Block)) {
    r.siteEnd = SiteEnd::Blocked;
    r.siteWay = static_cast<int>(RouteRule::Action::Block);
    r.summary = site.host + " закрыт твоим «Блоком»";
    r.detail = rule && !rule->russia ? std::format("По твоему правилу «{}».", rule->entry)
                                     : std::string("«Российские сайты» стоят на «Блок».");
    return r;
  }
  if (!site.blocked.empty()) {
    r.siteEnd = SiteEnd::Filter;
    r.siteFilter = site.blocked;
    r.summary = site.host + (filter.empty() ? std::string(" закрыт фильтром") : " закрыт фильтром «" + filter + "»");
    r.detail = site.blocked == "malware" ? "Он в списках вирусов и подделок. Нужен всё равно — фильтр выключается на «Фильтрах»."
                                         : "Он в списке фильтра. Нужен — выбери ему путь, фильтр его пропустит.";
    return r;
  }
  if (!up) {
    r.siteEnd = held ? SiteEnd::Held : SiteEnd::Silent;
    r.summary = site.host + " не откроется";
    r.detail = held ? "VPN не отвечает, а Kill switch ничего не пускает мимо него." : "VPN ещё не подключился.";
    return r;
  }
  if (!site.resolved) {
    r.siteEnd = SiteEnd::NoName;
    r.summary = site.host + " не найден";
    r.detail = "DNS не знает такого адреса. Проверь, нет ли опечатки.";
    return r;
  }
  r.siteEnd = SiteEnd::Silent;
  r.summary = site.host + " не ответил";
  r.detail = "Адрес у него есть, но соединения не видно: сайт лежит или не пускает.";
  return r;
}

double StreamMbps(const std::vector<float>& samples) {
  constexpr std::size_t kWarmUp = 1000 / kSpeedSampleMs;
  const auto from = samples.size() > kWarmUp ? samples.begin() + static_cast<std::ptrdiff_t>(kWarmUp) : samples.begin();
  if (from == samples.end()) {
    return 0;
  }
  double sum = 0;
  for (auto it = from; it != samples.end(); ++it) {
    sum += *it;
  }
  return sum / static_cast<double>(samples.end() - from);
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
    r.detail = std::format("Работают службы: {}. Пока VPN включён, «Закрыть от локальной сети» не пускает к ним никого "
                           "из сети{}. Без VPN они снова открыты для неё: если не нужны, отключи их в «Службах».",
                           services,
                           facts.lanAllowed == 0 ? std::string()
                                                 : std::format(", кроме разрешённых адресов ({})", facts.lanAllowed));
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
  r.detail = "Брандмауэр включён и блокирует входящие, служб общего доступа нет. Слушающие порты закрыты им от сети.";
  return r;
}

double Mbps(std::uint64_t bytes, double seconds) {
  return seconds <= 0 ? 0 : static_cast<double>(bytes) * 8.0 / seconds / 1e6;
}

}  // namespace sovereign::tray
