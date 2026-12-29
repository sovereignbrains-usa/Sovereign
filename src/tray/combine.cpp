#include "combine.h"

#include "config_sync.h"
#include "server_check.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <iterator>
#include <map>
#include <set>
#include <utility>

namespace sovereign::tray {

namespace {

using Json = nlohmann::ordered_json;

constexpr std::array<const char*, 2> kLists = {"outbounds", "endpoints"};

std::string Str(const Json& object, const char* key) {
  if (!object.is_object()) {
    return {};
  }
  const auto it = object.find(key);
  return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

std::string Tag(const Json& o) { return Str(o, "tag"); }

bool IsGroup(const Json& o) {
  const std::string type = Str(o, "type");
  return type == "selector" || type == "urltest";
}

bool IsServer(const Json& o) {
  const std::string type = Str(o, "type");
  return !type.empty() && type != "selector" && type != "urltest" && type != "direct" && type != "block" &&
         type != "dns";
}

Json* List(Json& config, const char* name) {
  if (!config.is_object()) {
    return nullptr;
  }
  const auto it = config.find(name);
  return it != config.end() && it->is_array() ? &*it : nullptr;
}

std::vector<std::string> Members(const Json& group) {
  std::vector<std::string> members;
  if (const auto it = group.find("outbounds"); it != group.end() && it->is_array()) {
    for (const Json& m : *it) {
      if (m.is_string()) {
        members.push_back(m.get<std::string>());
      }
    }
  }
  return members;
}

// The servers other servers go through ("detour"): a chain's inner links, a
// ShadowTLS under Shadowsocks. They carry nothing of their own, so they're
// never offered (selector, "Авто", lists) - they only stay in the config.
std::set<std::string> HopTags(Json& config) {
  std::set<std::string> servers;
  std::set<std::string> detours;
  for (const char* name : kLists) {
    if (Json* list = List(config, name)) {
      for (const Json& o : *list) {
        if (IsServer(o) && !Tag(o).empty()) {
          servers.insert(Tag(o));
          if (const std::string detour = Str(o, "detour"); !detour.empty() && detour != Tag(o)) {
            detours.insert(detour);
          }
        }
      }
    }
  }
  std::set<std::string> hops;
  for (const std::string& detour : detours) {
    if (servers.contains(detour)) {
      hops.insert(detour);
    }
  }
  return hops;
}

// Takes `removed`'s outbounds and endpoints out, and with them whatever can't
// work without them: outbounds chained through one (detour) and groups left
// empty - and whatever is left without them: a chain's inner link nothing
// goes through any more (a ShadowTLS whose Shadowsocks is off would be
// offered as a server of its own, one that can never answer, 05.12.2026).
// `removed` grows by those.
void Remove(Json& config, std::set<std::string>& removed) {
  const std::set<std::string> hops = HopTags(config);
  for (bool changed = true; changed;) {
    changed = false;
    for (const char* name : kLists) {
      Json* list = List(config, name);
      if (list == nullptr) {
        continue;
      }
      for (Json& o : *list) {
        const std::string tag = Tag(o);
        if (tag.empty() || removed.contains(tag)) {
          continue;
        }
        if (removed.contains(Str(o, "detour"))) {
          removed.insert(tag);
          changed = true;
          continue;
        }
        if (IsGroup(o) && o.contains("outbounds") && o["outbounds"].is_array()) {
          Json& members = o["outbounds"];
          const std::size_t before = members.size();
          Json kept = Json::array();
          for (const Json& m : members) {
            if (!m.is_string() || !removed.contains(m.get<std::string>())) {
              kept.push_back(m);
            }
          }
          if (kept.size() != before) {
            members = std::move(kept);
          }
          if (members.empty()) {
            removed.insert(tag);
            changed = true;
          } else if (removed.contains(Str(o, "default"))) {
            o.erase("default");
          }
        }
      }
    }
    // Inner links still used: something left goes through it, or a group
    // offers it as it is (then the config meant it as a server too).
    std::set<std::string> used;
    for (const char* name : kLists) {
      if (const Json* list = List(config, name)) {
        for (const Json& o : *list) {
          if (removed.contains(Tag(o))) {
            continue;
          }
          if (const std::string detour = Str(o, "detour"); !detour.empty()) {
            used.insert(detour);
          }
          if (IsGroup(o)) {
            for (const std::string& member : Members(o)) {
              used.insert(member);
            }
          }
        }
      }
    }
    for (const std::string& hop : hops) {
      if (!used.contains(hop) && removed.insert(hop).second) {
        changed = true;
      }
    }
  }
  for (const char* name : kLists) {
    if (Json* list = List(config, name)) {
      Json kept = Json::array();
      for (Json& o : *list) {
        if (!removed.contains(Tag(o))) {
          kept.push_back(std::move(o));
        }
      }
      *list = std::move(kept);
    }
  }
}

// References to removed outbounds outside the outbound lists - route.final,
// route rules, DNS servers' detours, rule sets' download_detour, inbounds' -
// to `replacement`; a route rule pointing at one is dropped if there's none.
void Repoint(Json& node, const std::set<std::string>& removed, const std::string& replacement, int depth) {
  if (depth > kMaxConfigDepth) {
    return;
  }
  if (node.is_array()) {
    Json kept = Json::array();
    for (Json& item : node) {
      if (replacement.empty() && item.is_object() && removed.contains(Str(item, "outbound"))) {
        continue;  // a rule with nowhere to send its traffic
      }
      Repoint(item, removed, replacement, depth + 1);
      kept.push_back(std::move(item));
    }
    node = std::move(kept);
    return;
  }
  if (!node.is_object()) {
    return;
  }
  for (const char* key : {"outbound", "detour", "download_detour", "final"}) {
    if (const std::string target = Str(node, key); !target.empty() && removed.contains(target)) {
      if (replacement.empty()) {
        node.erase(key);
      } else {
        node[key] = replacement;
      }
    }
  }
  for (auto it = node.begin(); it != node.end(); ++it) {
    if (depth == 0 && (it.key() == "outbounds" || it.key() == "endpoints")) {
      continue;  // done by Remove
    }
    Repoint(it.value(), removed, replacement, depth + 1);
  }
}

// The selector the traffic goes through: the one route.final names, else
// the first; its index in outbounds, or npos.
std::size_t MainSelector(Json& config) {
  Json* outbounds = List(config, "outbounds");
  if (outbounds == nullptr) {
    return std::string::npos;
  }
  const std::string final = config.contains("route") ? Str(config["route"], "final") : std::string();
  std::size_t first = std::string::npos;
  for (std::size_t i = 0; i < outbounds->size(); ++i) {
    const Json& o = (*outbounds)[i];
    if (Str(o, "type") != "selector") {
      continue;
    }
    if (!final.empty() && Tag(o) == final) {
      return i;
    }
    if (first == std::string::npos) {
      first = i;
    }
  }
  return first;
}

std::set<std::string> AllTags(Json& config) {
  std::set<std::string> tags;
  for (const char* name : kLists) {
    if (Json* list = List(config, name)) {
      for (const Json& o : *list) {
        if (const std::string tag = Tag(o); !tag.empty()) {
          tags.insert(tag);
        }
      }
    }
  }
  return tags;
}

// The servers to offer; `withHops`: the chains' inner links too.
std::vector<std::string> ServerTags(Json& config, bool withHops = false) {
  std::vector<std::string> tags;
  const std::set<std::string> hops = withHops ? std::set<std::string>{} : HopTags(config);
  for (const char* name : kLists) {
    if (Json* list = List(config, name)) {
      for (const Json& o : *list) {
        if (IsServer(o) && !Tag(o).empty() && !hops.contains(Tag(o))) {
          tags.push_back(Tag(o));
        }
      }
    }
  }
  return tags;
}

std::set<std::string> DnsServerTags(const Json& config) {
  std::set<std::string> tags;
  if (config.contains("dns") && config["dns"].is_object() && config["dns"].contains("servers") &&
      config["dns"]["servers"].is_array()) {
    for (const Json& s : config["dns"]["servers"]) {
      if (const std::string tag = Tag(s); !tag.empty()) {
        tags.insert(tag);
      }
    }
  }
  return tags;
}

std::optional<Json> Parse(const ProfileConfig& part, std::string& error) {
  if (NestingDepth(part.config) > kMaxConfigDepth) {
    error = part.name + ": конфиг слишком глубоко вложен";
    return std::nullopt;
  }
  Json json = Json::parse(part.config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    error = part.name + ": config.json - не JSON-объект";
    return std::nullopt;
  }
  return json;
}

// A server left out of what runs, and why.
struct LeftOut {
  std::string tag;
  std::string why;
};

// "Ключи, сервер «NL»: неверный ключ REALITY (pbk)"; several are counted, the
// first one's reason said.
std::string Note(const std::string& part, const std::vector<LeftOut>& out) {
  const LeftOut& first = out.front();
  return out.size() == 1 ? std::format("{}, сервер «{}»: {}", part, first.tag, first.why)
                         : std::format("{}, серверов: {}. «{}»: {}", part, out.size(), first.tag, first.why);
}

// ServerKey's text. The port a WireGuard listens on goes with its way: a
// chained one has none (MakeChains).
std::string Key(const Json& server) {
  Json bare = server;
  for (const char* key : {"tag", "detour", "domain_resolver", "listen_port"}) {
    bare.erase(key);
  }
  return bare.dump(-1, ' ', false, Json::error_handler_t::replace);
}

// The servers of `part` that would keep the box from starting - and with it
// every other server - into `off`; the rest put right where the core spells a
// thing its own way.
std::vector<LeftOut> Sift(Json& part, const RefusedServers& refused, std::set<std::string>& off) {
  std::vector<LeftOut> out;
  for (const char* name : kLists) {
    Json* list = List(part, name);
    if (list == nullptr) {
      continue;
    }
    for (Json& o : *list) {
      std::string tag = Tag(o);
      if (!IsServer(o) || tag.empty() || off.contains(tag)) {
        continue;
      }
      MendServer(o);
      std::string why = ServerTrouble(o);
      if (why.empty() && !refused.empty()) {
        if (const auto known = refused.find(Key(o)); known != refused.end()) {
          why = known->second;
        }
      }
      if (!why.empty()) {
        off.insert(tag);
        out.push_back({std::move(tag), std::move(why)});
      }
    }
  }
  return out;
}

// A part's servers, ready to go into the frame: renamed where their tag is
// taken, chains within the part kept, the ones whose chain the frame can't
// have left out.
struct Moved {
  Json outbounds = Json::array();
  Json endpoints = Json::array();
  std::vector<std::string> tags;
  std::vector<LeftOut> out;
};

Moved TakeServers(Json& part, const std::string& partName, std::set<std::string>& taken,
                  const std::set<std::string>& frameDns) {
  struct Server {
    bool endpoint = false;
    std::string fresh;  // its tag in the frame
    Json json;
  };
  std::map<std::string, std::string> renamed;  // the part's tag -> its tag in the frame
  std::vector<Server> servers;
  std::vector<ChainLink> chain;
  std::set<std::string> direct;  // the part's plain ways out: through one of them is directly
  for (const char* name : kLists) {
    if (Json* list = List(part, name)) {
      for (Json& o : *list) {
        const std::string tag = Tag(o);
        if (Str(o, "type") == "direct" && o.size() == 2 && !tag.empty()) {
          direct.insert(tag);
        }
        if (!IsServer(o) || tag.empty()) {
          continue;
        }
        std::string fresh = tag;
        if (taken.contains(fresh)) {
          // "NL · <configuration>"; a configuration named after its only
          // server (a key's) would say the name twice - "AnyTLS-REALITY ·
          // AnyTLS-REALITY" - so then it's numbered: "AnyTLS-REALITY 2".
          const bool same = partName.empty() || partName == tag;
          fresh = same ? std::format("{} 2", tag) : std::format("{} · {}", tag, partName);
          for (int n = same ? 3 : 2; taken.contains(fresh); ++n) {
            fresh = same ? std::format("{} {}", tag, n) : std::format("{} · {} {}", tag, partName, n);
          }
        }
        taken.insert(fresh);
        renamed.emplace(tag, fresh);  // a tag twice in the part: a chain means the first
        servers.push_back({std::string_view(name) == "endpoints", std::move(fresh), std::move(o)});
      }
    }
  }
  chain.reserve(servers.size());
  for (Server& server : servers) {
    std::string detour = Str(server.json, "detour");
    if (direct.contains(detour)) {
      server.json.erase("detour");  // sing-box takes it for a mistake and doesn't start
      detour.clear();
    }
    chain.push_back({Tag(server.json), std::move(detour)});
  }
  // Chains: through another server of the part (renamed with it), or left out.
  std::vector<std::string> troubles = ChainTroubles(chain);
  Moved moved;
  for (std::size_t i = 0; i < servers.size(); ++i) {
    Json& o = servers[i].json;
    if (!troubles[i].empty()) {
      taken.erase(servers[i].fresh);
      moved.out.push_back({std::move(chain[i].tag), std::move(troubles[i])});
      continue;
    }
    o["tag"] = servers[i].fresh;
    if (!chain[i].through.empty()) {
      o["detour"] = renamed[chain[i].through];
    }
    // Its DNS server names are the part's: the frame's own resolver serves it
    // unless the frame has one by that name.
    if (o.contains("domain_resolver")) {
      const Json& resolver = o["domain_resolver"];
      const std::string server = resolver.is_string() ? resolver.get<std::string>() : Str(resolver, "server");
      if (!frameDns.contains(server)) {
        o.erase("domain_resolver");
      }
    }
    moved.tags.push_back(std::move(servers[i].fresh));
    (servers[i].endpoint ? moved.endpoints : moved.outbounds).push_back(std::move(o));
  }
  return moved;
}

// Chains (ProfileConfig::via): each part connecting through another gets
// that part's servers as a URL test of their own, and its own servers -
// those not already chained within it - that test as their detour. A chain
// that can't be made drops the part's servers: never directly instead.
// `tags[i]`: part i's servers in the frame.
void MakeChains(Json& frame, const std::vector<ProfileConfig>& parts, const std::vector<std::vector<std::string>>& tags,
                const std::string& replacement, std::vector<std::string>& notes) {
  std::map<std::string, std::size_t> byId;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (!parts[i].id.empty()) {
      byId.emplace(parts[i].id, i);
    }
  }
  std::set<std::string> taken = AllTags(frame);
  std::map<std::size_t, std::string> groups;  // a part chained through -> its URL test's tag
  std::set<std::string> dropped;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (parts[i].via.empty() || tags[i].empty()) {
      continue;
    }
    const auto target = byId.find(parts[i].via);
    if (target == byId.end() || target->second == i || !parts[target->second].via.empty() ||
        tags[target->second].empty()) {
      dropped.insert(tags[i].begin(), tags[i].end());
      notes.push_back(parts[i].name +
                      ": подключается через другую конфигурацию, а та выключена, пуста или сама идёт цепочкой — "
                      "серверы пропущены, чтобы не подключаться напрямую");
      continue;
    }
    std::string& group = groups[target->second];
    if (group.empty()) {
      const std::string& name = parts[target->second].name;
      group = std::format("«{}»", name);
      for (int n = 2; taken.contains(group); ++n) {
        group = std::format("«{}» {}", name, n);
      }
      taken.insert(group);
      std::vector<std::string> members;  // not the inner links: they're only reached through the others
      const std::set<std::string> hops = HopTags(frame);
      for (const std::string& tag : tags[target->second]) {
        if (!hops.contains(tag)) {
          members.push_back(tag);
        }
      }
      if (Json* outbounds = List(frame, "outbounds")) {
        outbounds->push_back(Json{{"type", "urltest"}, {"tag", group}, {"outbounds", members}});
      }
    }
    const std::set<std::string> mine(tags[i].begin(), tags[i].end());
    for (const char* name : kLists) {
      if (Json* list = List(frame, name)) {
        for (Json& o : *list) {
          if (mine.contains(Tag(o)) && Str(o, "detour").empty()) {
            o["detour"] = group;
            MendServer(o);  // a WireGuard with a port of its own to listen on: not through another
          }
        }
      }
    }
  }
  if (!dropped.empty()) {
    Remove(frame, dropped);
    Repoint(frame, dropped, replacement, 0);
  }
}

// `viaType`: the type of the server `o` goes through, if it's one of the config's.
std::string Label(const Json& o, std::string_view viaType = {}) {
  if (viaType == "shadowtls") {
    return "ShadowTLS";  // Shadowsocks under it: the pair is one server, named for its outer link
  }
  static const std::map<std::string, std::string, std::less<>> kNames = {
      {"vless", "VLESS"},         {"vmess", "VMess"},       {"trojan", "Trojan"},   {"shadowsocks", "Shadowsocks"},
      {"hysteria2", "Hysteria2"}, {"hysteria", "Hysteria"}, {"tuic", "TUIC"},       {"anytls", "AnyTLS"},
      {"wireguard", "WireGuard"}, {"naive", "Naive"},       {"socks", "SOCKS"},     {"http", "HTTP"},
      {"ssh", "SSH"},             {"shadowtls", "ShadowTLS"}, {"snell", "Snell"}, {"tor", "Tor"},
      {"tailscale", "Tailscale"}};
  const std::string type = Str(o, "type");
  const auto known = kNames.find(type);
  std::string label = known != kNames.end() ? known->second : type;
  if (o.contains("tls") && o["tls"].is_object()) {
    const Json& tls = o["tls"];
    if (tls.contains("reality") && tls["reality"].is_object() && tls["reality"].contains("enabled") &&
        tls["reality"]["enabled"] == true) {
      label += " · REALITY";
    }
  }
  if (o.contains("transport") && o["transport"].is_object()) {
    std::string transport = Str(o["transport"], "type");
    std::transform(transport.begin(), transport.end(), transport.begin(),
                   [](char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c; });
    if (!transport.empty()) {
      label += " · " + transport;
    }
  }
  if (!Str(o, "detour").empty()) {
    label += " · через " + Str(o, "detour");
  }
  return label;
}

}  // namespace

bool IsRenamedTag(std::string_view combined, std::string_view tag, std::string_view partName) {
  if (combined == tag) {
    return true;
  }
  // A number at the end: " N", N >= 2.
  const auto numbered = [](std::string_view rest) {
    return rest.size() >= 2 && rest.front() == ' ' &&
           std::all_of(rest.begin() + 1, rest.end(), [](char c) { return c >= '0' && c <= '9'; }) && rest != " 0" &&
           rest != " 1";
  };
  if (!combined.starts_with(tag)) {
    return false;
  }
  std::string_view rest = combined.substr(tag.size());
  if (partName.empty() || partName == tag) {
    return numbered(rest);
  }
  const std::string named = std::format(" · {}", partName);
  if (!rest.starts_with(named)) {
    return false;
  }
  rest.remove_prefix(named.size());
  return rest.empty() || numbered(rest);
}

std::string ServerKey(std::string_view config, std::string_view tag) {
  if (NestingDepth(config) > kMaxConfigDepth) {
    return {};
  }
  Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  for (const char* name : kLists) {
    if (const Json* list = List(json, name)) {
      for (const Json& o : *list) {
        if (IsServer(o) && Tag(o) == tag) {
          return Key(o);
        }
      }
    }
  }
  return {};
}

CombinedConfig CombineConfigs(const std::vector<ProfileConfig>& parts, const std::optional<std::string>& ownFrame,
                              const RefusedServers& refused) {
  CombinedConfig result;
  if (parts.empty()) {
    result.error = "ни одна конфигурация не включена";
    return result;
  }
  if (!ownFrame && parts.size() == 1 && parts[0].disabled.empty() && parts[0].via.empty()) {
    result.config = parts[0].config;
    return result;
  }
  // The frame: the client's own, every part giving servers - or the first
  // part's, less its servers switched off.
  std::size_t first = 0;
  std::set<std::string> removed;
  std::optional<Json> frame;
  if (ownFrame) {
    frame = Parse({.name = "Sovereign", .config = *ownFrame, .disabled = {}, .id = {}, .via = {}}, result.error);
  } else {
    frame = Parse(parts[0], result.error);
    first = 1;
    removed.insert(parts[0].disabled.begin(), parts[0].disabled.end());
  }
  if (!frame) {
    return result;
  }
  std::string unfit;  // the first server left out as unfit: what there's nothing to run for
  const auto leftOut = [&](const std::string& part, const std::vector<LeftOut>& out) {
    if (out.empty()) {
      return;
    }
    result.notes.push_back(Note(part, out));
    if (unfit.empty()) {
      unfit = std::format("«{}»: {}", out.front().tag, out.front().why);
    }
  };
  if (!ownFrame) {
    leftOut(parts[0].name, Sift(*frame, refused, removed));
    Remove(*frame, removed);  // the own frame's groups are empty until the servers come
  }

  // Servers from the others go into a selector: the frame's, or one made for
  // them around what the frame's route went to.
  std::size_t selector = MainSelector(*frame);
  const bool adding = parts.size() > first;
  if (selector == std::string::npos && adding) {
    std::set<std::string> taken = AllTags(*frame);
    std::string tag = "proxy";
    for (int n = 2; taken.contains(tag); ++n) {
      tag = std::format("proxy {}", n);
    }
    Json made = {{"type", "selector"}, {"tag", tag}, {"outbounds", ServerTags(*frame)}};
    // Every key the frame needs first: an ordered_json object keeps its
    // values in a vector, so adding a key moves the others - references
    // are taken only after the last one is added (found by fuzz-tray-input).
    if (!frame->contains("route") || !(*frame)["route"].is_object()) {
      (*frame)["route"] = Json::object();
    }
    if (!frame->contains("outbounds") || !(*frame)["outbounds"].is_array()) {
      (*frame)["outbounds"] = Json::array();
    }
    Json& route = (*frame)["route"];
    Json& outbounds = (*frame)["outbounds"];
    if (const std::string final = Str(route, "final"); !final.empty() && !removed.contains(final)) {
      made["default"] = final;
    }
    outbounds.insert(outbounds.begin(), std::move(made));
    route["final"] = tag;
    selector = 0;
  }
  std::string replacement;
  if (selector != std::string::npos) {
    replacement = Tag((*frame)["outbounds"][selector]);
  } else if (const auto servers = ServerTags(*frame); !servers.empty()) {
    replacement = servers.front();
  }
  Repoint(*frame, removed, replacement, 0);

  std::set<std::string> taken = AllTags(*frame);
  const std::set<std::string> frameDns = DnsServerTags(*frame);
  std::vector<std::vector<std::string>> partTags(parts.size());  // each part's servers in the frame (chains)
  if (first == 1) {
    partTags[0] = ServerTags(*frame, /*withHops=*/true);  // chains need the inner links too
  }
  for (std::size_t i = first; i < parts.size(); ++i) {
    std::string error;
    auto part = Parse(parts[i], error);
    if (!part) {
      result.notes.push_back(error);
      continue;
    }
    std::set<std::string> off(parts[i].disabled.begin(), parts[i].disabled.end());
    std::vector<LeftOut> out = Sift(*part, refused, off);
    Remove(*part, off);
    Moved moved = TakeServers(*part, parts[i].name, taken, frameDns);
    out.insert(out.end(), std::make_move_iterator(moved.out.begin()), std::make_move_iterator(moved.out.end()));
    leftOut(parts[i].name, out);
    partTags[i] = moved.tags;
    // A key added to the frame moves its other values: endpoints first, the
    // reference to outbounds after.
    if (!moved.endpoints.empty() && (!frame->contains("endpoints") || !(*frame)["endpoints"].is_array())) {
      (*frame)["endpoints"] = Json::array();
    }
    for (Json& e : moved.endpoints) {
      (*frame)["endpoints"].push_back(std::move(e));
    }
    Json& outbounds = (*frame)["outbounds"];
    for (Json& o : moved.outbounds) {
      outbounds.push_back(std::move(o));
    }
    // Into the selector, and into the URL tests it offers ("auto") - the
    // chains' inner links (ShadowTLS under Shadowsocks) stay out of both.
    const std::set<std::string> hops = HopTags(*frame);
    Json& main = outbounds[selector];
    const std::vector<std::string> offered = Members(main);
    for (const std::string& tag : moved.tags) {
      if (!hops.contains(tag)) {
        main["outbounds"].push_back(tag);
      }
    }
    for (Json& o : outbounds) {
      if (Str(o, "type") == "urltest" &&
          std::find(offered.begin(), offered.end(), Tag(o)) != offered.end()) {
        for (const std::string& tag : moved.tags) {
          if (!hops.contains(tag)) {
            o["outbounds"].push_back(tag);
          }
        }
      }
    }
  }

  MakeChains(*frame, parts, partTags, replacement, result.notes);

  if (ServerTags(*frame).empty()) {
    result.error = unfit.empty() ? "все серверы выключены" : "ни один сервер не подошёл. " + unfit;
    return result;
  }
  if (selector != std::string::npos && Members((*frame)["outbounds"][selector]).empty()) {
    result.error = "в общем списке не осталось серверов";
    return result;
  }
  result.config = frame->dump(2, ' ', false, Json::error_handler_t::replace);
  return result;
}

namespace {

// Every server of a config, the provider's balancers too.
std::vector<ServerInfo> AllServers(std::string_view config) {
  std::vector<ServerInfo> servers;
  if (NestingDepth(config) > kMaxConfigDepth) {
    return servers;
  }
  Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  std::map<std::string, std::string> types;  // every server's tag -> its type (what a "detour" points at)
  for (const char* name : kLists) {
    if (Json* list = List(json, name)) {
      for (const Json& o : *list) {
        if (IsServer(o) && !Tag(o).empty()) {
          types[Tag(o)] = Str(o, "type");
        }
      }
    }
  }
  for (const char* name : kLists) {
    if (Json* list = List(json, name)) {
      for (const Json& o : *list) {
        if (IsServer(o) && !Tag(o).empty()) {
          const auto via = types.find(Str(o, "detour"));
          servers.push_back({Tag(o), Str(o, "type"), Label(o, via != types.end() ? via->second : std::string_view()),
                             Str(o, "server")});
        }
      }
    }
  }
  return servers;
}

// `text` in lower case: ASCII and the Russian letters (UTF-8); the rest as it is.
std::string LowerRu(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  const auto put = [&](unsigned a, unsigned b) {
    out.push_back(static_cast<char>(a));
    out.push_back(static_cast<char>(b));
  };
  for (std::size_t i = 0; i < text.size(); ++i) {
    const auto c = static_cast<unsigned char>(text[i]);
    const unsigned next = i + 1 < text.size() ? static_cast<unsigned char>(text[i + 1]) : 0U;
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else if (c == 0xD0 && next >= 0x90 && next <= 0x9F) {  // А..П -> а..п
      put(0xD0, next + 0x20);
      ++i;
    } else if (c == 0xD0 && next >= 0xA0 && next <= 0xAF) {  // Р..Я -> р..я
      put(0xD1, next - 0x20);
      ++i;
    } else if (c == 0xD0 && next == 0x81) {  // Ё -> ё
      put(0xD1, 0x91);
      ++i;
    } else {
      out.push_back(text[i]);
    }
  }
  return out;
}

}  // namespace

bool IsProviderBalancer(std::string_view tag) {
  const std::string lower = LowerRu(tag);
  // Words: runs of letters and digits (the bytes of non-ASCII letters among them).
  std::size_t at = 0;
  while (at < lower.size()) {
    const auto letter = [&](std::size_t i) {
      const auto c = static_cast<unsigned char>(lower[i]);
      return c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    };
    while (at < lower.size() && !letter(at)) {
      ++at;
    }
    std::size_t end = at;
    while (end < lower.size() && letter(end)) {
      ++end;
    }
    const std::string_view word(lower.data() + at, end - at);
    if (word == "авто" || word == "auto" || word == "автовыбор" || word.starts_with("балансир") ||
        word.starts_with("balanc") || word.starts_with("loadbalanc")) {
      return true;
    }
    at = end;
  }
  return false;
}

std::vector<std::string> ProviderBalancers(std::string_view config) {
  std::vector<std::string> balancers;
  const std::vector<ServerInfo> servers = AllServers(config);
  for (const ServerInfo& s : servers) {
    if (IsProviderBalancer(s.tag)) {
      balancers.push_back(s.tag);
    }
  }
  if (balancers.size() == servers.size()) {
    balancers.clear();  // only balancers: they're all there is to run
  }
  return balancers;
}

std::vector<ServerInfo> ListServers(std::string_view config) {
  std::vector<ServerInfo> servers = AllServers(config);
  const std::vector<std::string> balancers = ProviderBalancers(config);
  Json json = Json::parse(config, nullptr, /*allow_exceptions=*/false);
  const std::set<std::string> hops = HopTags(json);  // chains' inner links aren't servers of their own
  std::erase_if(servers, [&](const ServerInfo& s) {
    return std::find(balancers.begin(), balancers.end(), s.tag) != balancers.end() || hops.contains(s.tag);
  });
  return servers;
}

}  // namespace sovereign::tray
