#include "protocol_choice.h"

#include "json_field.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <string_view>
#include <system_error>
#include <iterator>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace sovereign::tray {

namespace {

using Json = nlohmann::json;

bool IsSelector(const Json& o) { return Field<std::string>(o, "type", {}) == "selector"; }

// The selector to use: the one route.final names, else the first one.
Json* FindSelector(Json& config) {
  if (!config.is_object() || !config.contains("outbounds") || !config["outbounds"].is_array()) {
    return nullptr;
  }
  Json& outbounds = config["outbounds"];
  std::string final;
  if (config.contains("route") && config["route"].is_object() && config["route"].contains("final") &&
      config["route"]["final"].is_string()) {
    final = config["route"]["final"].get<std::string>();
  }
  Json* first = nullptr;
  for (Json& o : outbounds) {
    if (!IsSelector(o)) {
      continue;
    }
    if (!final.empty() && Field<std::string>(o, "tag", {}) == final) {
      return &o;
    }
    if (first == nullptr) {
      first = &o;
    }
  }
  return first;
}

}  // namespace

ProtocolChoices FindProtocolChoices(std::string_view config) {
  Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  const Json* selector = FindSelector(json);
  ProtocolChoices choices;
  if (selector == nullptr) {
    return choices;
  }
  choices.selector = Field<std::string>(*selector, "tag", {});
  if (selector->contains("outbounds") && (*selector)["outbounds"].is_array()) {
    for (const Json& o : (*selector)["outbounds"]) {
      if (o.is_string()) {
        choices.options.push_back(o.get<std::string>());
      }
    }
  }
  choices.configDefault = Field<std::string>(*selector, "default", choices.options.empty() ? std::string{} : choices.options[0]);
  const auto isOption = [&](const std::string& tag) {
    return std::find(choices.options.begin(), choices.options.end(), tag) != choices.options.end();
  };
  for (const Json& o : json["outbounds"]) {
    const std::string tag = Field<std::string>(o, "tag", {});
    if (Field<std::string>(o, "type", {}) != "urltest" || !isOption(tag) || !o.contains("outbounds") ||
        !o["outbounds"].is_array()) {
      continue;
    }
    std::vector<std::string>& servers = choices.groups[tag];
    for (const Json& server : o["outbounds"]) {
      if (server.is_string() && isOption(server.get<std::string>())) {
        servers.push_back(server.get<std::string>());
      }
    }
  }
  return choices;
}

namespace {

// A protocol's name as its authors write it; empty for what isn't a server.
std::string_view ProtocolName(std::string_view type) {
  static constexpr std::pair<std::string_view, std::string_view> kNames[] = {
      {"anytls", "AnyTLS"},       {"vless", "VLESS"},       {"vmess", "VMess"},
      {"trojan", "Trojan"},       {"shadowsocks", "Shadowsocks"}, {"shadowsocksr", "ShadowsocksR"},
      {"hysteria", "Hysteria"},   {"hysteria2", "Hysteria 2"},    {"tuic", "TUIC"},
      {"wireguard", "WireGuard"}, {"naive", "NaïveProxy"},        {"shadowtls", "ShadowTLS"},
      {"ssh", "SSH"},             {"http", "HTTP"},               {"socks", "SOCKS"},
      {"tor", "Tor"},
  };
  for (const auto& [t, name] : kNames) {
    if (t == type) {
      return name;
    }
  }
  return {};
}

// The ones that are TLS themselves: "+ TLS" would say nothing.
bool TlsOfItsOwn(std::string_view type) {
  return type == "anytls" || type == "trojan" || type == "hysteria" || type == "hysteria2" || type == "tuic" ||
         type == "naive" || type == "shadowtls";
}

std::string_view TransportName(std::string_view type) {
  return type == "ws"            ? "WebSocket"
         : type == "grpc"        ? "gRPC"
         : type == "http"        ? "HTTP/2"
         : type == "httpupgrade" ? "HTTPUpgrade"
         : type == "quic"        ? "QUIC"
                                 : std::string_view();
}

int Port(std::int64_t port) { return port > 0 && port <= 65535 ? static_cast<int>(port) : 0; }

// Hysteria's server_ports as the page says them: ["20000:20100", "443"] - "20000–20100, 443" (an en
// dash); a string the core would refuse - empty, the one port stands.
std::string HopPorts(const Json& o) {
  if (!o.contains("server_ports")) {
    return {};
  }
  std::vector<std::string> entries;
  if (o["server_ports"].is_string()) {
    entries.push_back(o["server_ports"].get<std::string>());
  } else if (o["server_ports"].is_array()) {
    for (const Json& entry : o["server_ports"]) {
      if (entry.is_string()) {
        entries.push_back(entry.get<std::string>());
      }
    }
  }
  const auto number = [](std::string_view text) {
    int value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    return error == std::errc() && end == text.data() + text.size() ? Port(value) : 0;
  };
  std::string out;
  for (const std::string& entry : entries) {
    const auto colon = entry.find(':');
    const int from = number(std::string_view(entry).substr(0, colon));
    const int to = colon == std::string::npos ? from : number(std::string_view(entry).substr(colon + 1));
    if (from == 0 || to == 0) {
      return {};
    }
    out += (out.empty() ? "" : ", ") + std::to_string(from) +
           (to != from ? "\xE2\x80\x93" + std::to_string(to) : std::string());
  }
  return out;
}

bool Enabled(const Json& o, const char* key) {
  return o.contains(key) && o[key].is_object() && Field<bool>(o[key], "enabled", false);
}

// `viaType`: the type of the server `o` goes through, if it's one of the config's.
std::optional<ServerTitle> TitleOf(const Json& o, std::string_view viaType = {}) {
  const auto type = Field<std::string>(o, "type", {});
  if (type == "urltest") {
    return ServerTitle{.title = "Авто", .host = {}, .port = 0, .ports = {}, .udp = false};
  }
  std::string name(ProtocolName(type));
  if (name.empty()) {
    return std::nullopt;
  }
  if (type == "shadowsocks" && Field<std::string>(o, "method", {}).starts_with("2022-")) {
    name = "Shadowsocks 2022";
  }
  std::vector<std::string> parts = {name};
  if (viaType == "shadowtls") {
    parts.emplace_back("ShadowTLS");  // Shadowsocks wrapped in it: "Shadowsocks 2022 + ShadowTLS"
  }
  if (Field<std::string>(o, "flow", {}) == "xtls-rprx-vision") {
    parts.emplace_back("Vision");
  }
  if (o.contains("transport") && o["transport"].is_object()) {
    if (const auto transport = TransportName(Field<std::string>(o["transport"], "type", {})); !transport.empty()) {
      parts.emplace_back(transport);
    }
  }
  if (Enabled(o, "tls")) {
    const Json& tls = o["tls"];
    if (Enabled(tls, "reality")) {
      parts.emplace_back("REALITY");
    } else if (Enabled(tls, "ech")) {
      parts.emplace_back("ECH");
    } else if (type == "http") {
      parts.front() = "HTTPS";
    } else if (!TlsOfItsOwn(type)) {
      parts.emplace_back("TLS");
    }
  }
  ServerTitle title;
  for (const std::string& part : parts) {
    title.title += (title.title.empty() ? "" : " + ") + part;
  }
  title.host = Field<std::string>(o, "server", {});
  title.port = Port(Field<std::int64_t>(o, "server_port", 0));
  if (title.host.empty() && o.contains("peers") && o["peers"].is_array() && !o["peers"].empty()) {
    title.host = Field<std::string>(o["peers"][0], "address", {});  // a WireGuard endpoint
    title.port = Port(Field<std::int64_t>(o["peers"][0], "port", 0));
  }
  title.ports = HopPorts(o);
  const bool quic = (o.contains("transport") && o["transport"].is_object() &&
                     Field<std::string>(o["transport"], "type", {}) == "quic") ||
                    (type == "naive" && Field<bool>(o, "quic", false));
  title.udp = type == "hysteria" || type == "hysteria2" || type == "tuic" || type == "wireguard" || quic;
  return title;
}

// A name's letters and digits, lower case: "Hysteria 2" and "hysteria2" alike.
std::string Letters(std::string_view text) {
  std::string out;
  for (const char c : text) {
    const auto u = static_cast<unsigned char>(c);
    if (std::isalnum(u) != 0 || u >= 0x80) {
      out += static_cast<char>(std::tolower(u));
    }
  }
  return out;
}

// What a name of protocol words is made of: a title's own words, lower case.
constexpr std::string_view kProtocolWords[] = {
    "anytls", "vless", "vmess", "trojan", "shadowsocks", "ss", "ssr", "shadowsocksr", "hysteria", "hysteria2",
    "hy2",    "tuic",  "wireguard", "wg", "naive", "naiveproxy", "shadowtls", "reality", "vision", "tls",
    "ws",     "grpc",  "ech",       "tcp", "udp", "quic", "http", "https", "socks", "ssh", "tor",
    "hop",  // a ShadowTLS under Shadowsocks, port hopping: the config's word, not a name ("ShadowTLS-hop", 06.11.2026)
};

bool IsProtocolWord(std::string_view word) {
  return std::find(std::begin(kProtocolWords), std::end(kProtocolWords), word) != std::end(kProtocolWords);
}

}  // namespace

bool NameIsTitle(std::string_view name, std::string_view title) {
  const std::string a = Letters(name);
  if (a.empty()) {
    return false;
  }
  if (a == Letters(title)) {
    return true;
  }
  // Or nothing but protocol words, a country's two letters and numbers
  // ("NL-Naive", "REALITY", "AnyTLS-REALITY 2"): what the title already says,
  // and the number the host tells apart. A name with any word of its own
  // ("4G | Whitelist №2", "Германия") says more.
  std::string word;
  bool own = false;
  int emoji = 0;  // the continuation bytes of a flag or another emoji still to skip
  const auto endWord = [&] {
    const bool digits = std::all_of(word.begin(), word.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; });
    const bool country = word.size() == 2 && std::all_of(word.begin(), word.end(), [](char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; });
    own = own || (!word.empty() && !digits && !country && !IsProtocolWord(word));
    word.clear();
  };
  for (const char c : name) {
    const auto u = static_cast<unsigned char>(c);
    if (emoji > 0 && (u & 0xC0) == 0x80) {
      --emoji;
    } else if (u >= 0xF0) {
      emoji = 3;
      endWord();
    } else if (std::isalnum(u) != 0 || u >= 0x80) {
      word += static_cast<char>(std::tolower(u));
    } else {
      endWord();
    }
  }
  endWord();
  return !own;
}

std::string NoteWithoutTitle(std::string_view name, std::string_view title) {
  // Its words: ASCII letters and digits, and the code points past ASCII but the separators a name
  // is written with - "·", "•", "–", "—" - and emoji (a flag), which aren't words either.
  struct Word {
    std::size_t begin = 0;
    std::size_t end = 0;
  };
  std::vector<Word> words;
  std::size_t i = 0;
  while (i < name.size()) {
    const auto u = static_cast<unsigned char>(name[i]);
    const std::size_t length = u < 0x80 ? 1 : u >= 0xF0 ? 4 : u >= 0xE0 ? 3 : 2;
    const std::string_view point = name.substr(i, length);
    const bool separator = u < 0x80 ? std::isalnum(u) == 0
                                    : u >= 0xF0 || point == "\xC2\xB7" || point == "\xE2\x80\xA2" ||
                                          point == "\xE2\x80\x93" || point == "\xE2\x80\x94";
    if (!separator) {
      if (words.empty() || words.back().end != i) {
        words.push_back({i, i});
      }
      words.back().end = std::min(i + length, name.size());
    }
    i += length;
  }
  const std::string full = Letters(title);
  std::string run;       // the dropped words' letters: "hysteria", then "hysteria2"
  std::size_t kept = 0;  // the first word kept
  for (std::size_t w = 0; w < words.size(); ++w) {
    std::string word;
    for (std::size_t b = words[w].begin; b < words[w].end; ++b) {
      word += static_cast<char>(std::tolower(static_cast<unsigned char>(name[b])));
    }
    const bool digits = std::all_of(word.begin(), word.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; });
    // A number is the title's where it reads on with it ("Hysteria" "2"); else it tells one way from another.
    if (IsProtocolWord(word) || (digits && !run.empty() && full.find(run + word) != std::string::npos)) {
      run += word;
      kept = w + 1;
      continue;
    }
    // A country's two letters first ("DE-Hysteria2"): the card says it - gone if protocol words follow.
    const bool country = w == 0 && word.size() == 2 &&
                         std::all_of(word.begin(), word.end(), [](char c) { return std::isalpha(static_cast<unsigned char>(c)) != 0; });
    if (!country) {
      break;
    }
  }
  if (kept == 0) {
    return std::string(name);
  }
  if (kept >= words.size()) {
    return {};
  }
  std::size_t from = words[kept].begin;
  if (from > 0 && (name[from - 1] == '(' || name[from - 1] == '[')) {
    --from;  // "(резерв)" whole
  }
  return std::string(name.substr(from));
}

namespace {

// What a name says of its server, by its words.
struct NameSays {
  bool protocol = false;  // which protocol it is
  bool more = false;      // something the title and the port don't
};

NameSays WhatNameSays(std::string_view name, const ServerTitle& title, std::string_view port) {
  // Words that go with a protocol but don't name one: "Германия TCP" still needs it said.
  static constexpr std::string_view kNotOne[] = {"vision", "tls",  "ws",   "grpc",  "ech", "tcp",
                                                 "udp",    "quic", "http", "https", "hop"};
  static constexpr std::string_view kPortWords[] = {"порт", "порты", "port", "ports"};
  const auto among = [](const auto& list, std::string_view word) {
    return std::find(std::begin(list), std::end(list), word) != std::end(list);
  };
  const std::string full = Letters(title.title);
  NameSays says;
  std::string word;
  std::string run;  // the protocol's words so far: "hysteria", then "2" reads on with it
  const auto endWord = [&] {
    if (word.empty()) {
      return;
    }
    const bool digits =
        std::all_of(word.begin(), word.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; });
    if (IsProtocolWord(word)) {
      says.protocol = says.protocol || !among(kNotOne, word);
      run += word;
    } else if (digits && !run.empty() && full.find(run + word) != std::string::npos) {
      run += word;
    } else if (digits) {
      // A number is the port's only if it is the port: "REALITY 2" is another REALITY.
      const auto digitAt = [&](std::size_t i) {
        return i < port.size() && std::isdigit(static_cast<unsigned char>(port[i])) != 0;
      };
      bool ofPort = false;
      for (std::size_t at = port.find(word); at != std::string_view::npos; at = port.find(word, at + 1)) {
        ofPort = ofPort || ((at == 0 || !digitAt(at - 1)) && !digitAt(at + word.size()));
      }
      says.more = says.more || !ofPort;
    } else {
      says.more = says.more || !among(kPortWords, word);
    }
    word.clear();
  };
  for (std::size_t i = 0; i < name.size();) {
    const auto u = static_cast<unsigned char>(name[i]);
    const std::size_t length = u < 0x80 ? 1 : u >= 0xF0 ? 4 : u >= 0xE0 ? 3 : 2;
    const std::string_view point = name.substr(i, length);
    i += length;
    if (u >= 0xF0) {  // a flag, an emoji
      endWord();
      says.more = true;
    } else if (u < 0x80 ? std::isalnum(u) == 0
                        : point == "\xC2\xA0" || point == "\xC2\xB7" || point == "\xE2\x80\xA2" ||
                              point == "\xE2\x80\x93" || point == "\xE2\x80\x94") {
      endWord();
    } else {
      for (const char c : point) {
        word += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
      }
    }
  }
  endWord();
  return says;
}

}  // namespace

std::vector<ServerLine> ServerLines(const std::vector<NamedServer>& servers,
                                    const std::map<std::string, ServerTitle>& titles) {
  std::vector<ServerLine> lines;
  std::map<std::pair<std::string, std::string>, int> alike;
  for (const NamedServer& server : servers) {
    ServerLine line{.name = server.tag, .detail = server.label};
    if (const auto it = titles.find(server.tag); it != titles.end()) {
      const ServerTitle& title = it->second;
      const std::string port = !title.ports.empty() ? title.ports
                               : title.port > 0     ? std::to_string(title.port)
                                                    : std::string();
      const NameSays says = WhatNameSays(server.tag, title, port);
      if (says.protocol && !port.empty()) {
        line.detail = (title.udp ? "UDP\xC2\xA0" : "TCP\xC2\xA0") + port;
        if (const auto through = server.label.find(" · через "); through != std::string::npos) {
          line.detail += server.label.substr(through);  // a server behind another one: said nowhere else
        }
        if (!says.more) {
          line.name = title.title;
        }
      }
    }
    ++alike[{line.name, line.detail}];
    lines.push_back(std::move(line));
  }
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (alike[{lines[i].name, lines[i].detail}] > 1) {
      lines[i].name = servers[i].tag;
    }
  }
  return lines;
}

std::map<std::string, ServerTitle> ServerTitles(std::string_view config) {
  std::map<std::string, ServerTitle> titles;
  const Json c = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!c.is_object()) {
    return titles;
  }
  std::map<std::string, std::string> types;  // tag -> type, to see what a "detour" goes through
  std::map<std::string, int> ports;          // and the port it's on
  for (const char* list : {"outbounds", "endpoints"}) {
    if (!c.contains(list) || !c[list].is_array()) {
      continue;
    }
    for (const Json& o : c[list]) {
      if (const auto tag = o.is_object() ? Field<std::string>(o, "tag", {}) : std::string(); !tag.empty()) {
        types[tag] = Field<std::string>(o, "type", {});
        ports[tag] = Port(Field<std::int64_t>(o, "server_port", 0));
      }
    }
  }
  for (const char* list : {"outbounds", "endpoints"}) {
    if (!c.contains(list) || !c[list].is_array()) {
      continue;
    }
    for (const Json& o : c[list]) {
      const auto tag = o.is_object() ? Field<std::string>(o, "tag", {}) : std::string();
      if (tag.empty()) {
        continue;
      }
      const auto via = types.find(Field<std::string>(o, "detour", {}));
      if (auto title = TitleOf(o, via != types.end() ? std::string_view(via->second) : std::string_view())) {
        if (title->port == 0 && title->ports.empty() && via != types.end() && via->second == "shadowtls") {
          title->port = ports[via->first];  // the pair is one server, on its outer link's port
        }
        titles[tag] = std::move(*title);
      }
    }
  }
  return titles;
}

std::string ApplyProtocolChoice(std::string_view config, const std::string& choice) {
  Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    return std::string(config);
  }
  Json* selector = FindSelector(json);
  if (selector != nullptr && !choice.empty() && selector->contains("outbounds") && (*selector)["outbounds"].is_array()) {
    const Json& options = (*selector)["outbounds"];
    if (std::find(options.begin(), options.end(), Json(choice)) != options.end()) {
      (*selector)["default"] = choice;
    }
  }
  return json.dump();
}

std::string ApplyCoreAuto(std::string_view config) {
  Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    return std::string(config);
  }
  const Json* selector = FindSelector(json);
  if (selector == nullptr || !selector->contains("outbounds") || !(*selector)["outbounds"].is_array()) {
    return std::string(config);
  }
  const Json options = (*selector)["outbounds"];
  const auto titles = ServerTitles(config);
  bool changed = false;
  for (Json& o : json["outbounds"]) {
    const std::string tag = Field<std::string>(o, "tag", {});
    if (Field<std::string>(o, "type", {}) != "urltest" || std::find(options.begin(), options.end(), Json(tag)) == options.end() ||
        !o.contains("outbounds") || !o["outbounds"].is_array() || o["outbounds"].empty()) {
      continue;
    }
    Json hosts = Json::object();
    for (const Json& member : o["outbounds"]) {
      if (!member.is_string()) {
        continue;
      }
      const auto title = titles.find(member.get<std::string>());
      if (title != titles.end() && !title->second.host.empty()) {
        hosts[member.get<std::string>()] = title->second.host;
      }
    }
    Json auto_ = Json::object();
    auto_["type"] = "sov-auto";
    auto_["tag"] = tag;
    auto_["outbounds"] = o["outbounds"];
    auto_["hosts"] = std::move(hosts);
    o = std::move(auto_);
    changed = true;
  }
  return changed ? json.dump() : std::string(config);
}

bool IsHostAuto(std::string_view tag) { return tag.starts_with(kHostAutoPrefix); }

HostList AutoHosts(const ProtocolChoices& choices, const std::map<std::string, ServerTitle>& titles) {
  std::set<std::string> inAuto;  // what auto picks from: not a chain's inner links, not another group
  for (const auto& [tag, members] : choices.groups) {
    if (!IsHostAuto(tag)) {
      inAuto.insert(members.begin(), members.end());
    }
  }
  HostList hosts;
  for (const std::string& option : choices.options) {
    const auto title = titles.find(option);
    if (!inAuto.contains(option) || choices.groups.contains(option) || title == titles.end() ||
        title->second.host.empty()) {
      continue;
    }
    const auto host = std::find_if(hosts.begin(), hosts.end(),
                                   [&](const auto& h) { return h.first == title->second.host; });
    if (host == hosts.end()) {
      hosts.emplace_back(title->second.host, std::vector<std::string>{option});
    } else {
      host->second.push_back(option);
    }
  }
  return hosts;
}

std::string AddHostAuto(std::string_view config) {
  Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  Json* selector = FindSelector(json);
  if (selector == nullptr || !selector->contains("outbounds") || !(*selector)["outbounds"].is_array()) {
    return std::string(config);
  }
  const HostList hosts = AutoHosts(FindProtocolChoices(config), ServerTitles(config));
  // One server: Auto over its ways is the config's own auto already - a copy of it would only say
  // "сервер закреплён" where there is nothing else to take.
  if (hosts.size() < 2) {
    return std::string(config);
  }
  std::set<std::string> taken;  // a group made before, or a name of the config's own
  for (const char* list : {"outbounds", "endpoints"}) {
    if (json.contains(list) && json[list].is_array()) {
      for (const Json& o : json[list]) {
        taken.insert(Field<std::string>(o, "tag", {}));
      }
    }
  }
  std::vector<Json> made;
  for (const auto& [host, ways] : hosts) {
    std::string tag = std::string(kHostAutoPrefix) + host;
    if (ways.size() < 2 || taken.contains(tag)) {
      continue;
    }
    (*selector)["outbounds"].push_back(tag);
    made.push_back(Json{{"type", "urltest"}, {"tag", std::move(tag)}, {"outbounds", ways}});
  }
  if (made.empty()) {
    return std::string(config);
  }
  // After the selector's own list grew: `selector` points into this one.
  for (Json& group : made) {
    json["outbounds"].push_back(std::move(group));
  }
  return json.dump(2, ' ', false, Json::error_handler_t::replace);
}

std::vector<std::string> HostWays(std::string_view config, std::string_view host) {
  if (host.empty()) {
    return {};
  }
  HostList hosts = AutoHosts(FindProtocolChoices(config), ServerTitles(config));
  const auto it = std::find_if(hosts.begin(), hosts.end(), [&](const auto& h) { return h.first == host; });
  return it == hosts.end() ? std::vector<std::string>() : std::move(it->second);
}

}  // namespace sovereign::tray
