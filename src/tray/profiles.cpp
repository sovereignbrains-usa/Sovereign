#include "profiles.h"

#include "share_links.h"
#include "subscription.h"
#include "web_address.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <format>

namespace sovereign::tray {

namespace {

bool IsIdChar(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; }

std::string_view Trim(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) {
    text.remove_suffix(1);
  }
  return text;
}

}  // namespace

bool IsProfileId(std::string_view id) {
  if (id.empty() || id.size() > kMaxProfileId || !std::all_of(id.begin(), id.end(), IsIdChar)) {
    return false;
  }
  // Windows' device names can't be folders, with or without a number.
  static constexpr std::array<std::string_view, 6> kDevices = {"con", "prn", "aux", "nul", "com", "lpt"};
  const std::string_view stem = id.size() == 4 && id[3] >= '0' && id[3] <= '9' ? id.substr(0, 3) : id;
  return std::find(kDevices.begin(), kDevices.end(), stem) == kDevices.end();
}

std::string NewProfileId(const std::vector<Profile>& profiles, std::int64_t seed) {
  std::string id = std::format("p{}", seed < 0 ? -seed : seed);
  for (int n = 2; FindProfile(profiles, id) != nullptr; ++n) {
    id = std::format("p{}-{}", seed < 0 ? -seed : seed, n);
  }
  return id;
}

std::string UniqueProfileName(const std::vector<Profile>& profiles, std::string_view base) {
  const auto taken = [&](const std::string& name) {
    return std::any_of(profiles.begin(), profiles.end(), [&](const Profile& p) { return p.name == name; });
  };
  std::string name(base);
  for (int n = 2; taken(name); ++n) {
    name = std::format("{} {}", base, n);
  }
  return name;
}

std::string CleanProfileName(std::string_view name) {
  std::string out;
  std::size_t characters = 0;
  for (const char c : Trim(name)) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x20 || byte == 0x7F) {
      continue;
    }
    const bool starts = (byte & 0xC0) != 0x80;  // not a continuation byte
    if (starts && ++characters > kMaxProfileName) {
      break;
    }
    out.push_back(c);
  }
  return std::string(Trim(out));
}

std::optional<std::string> ParseProfileTitle(std::string_view header) {
  header = Trim(header);
  std::string text(header);
  if (header.size() >= 7) {
    std::string prefix(header.substr(0, 7));
    std::transform(prefix.begin(), prefix.end(), prefix.begin(),
                   [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; });
    if (prefix == "base64:") {
      const auto decoded = DecodeBase64(header.substr(7));
      if (!decoded) {
        return std::nullopt;
      }
      text = *decoded;
    }
  }
  std::string clean = CleanProfileName(text);
  if (clean.empty()) {
    return std::nullopt;
  }
  return clean;
}

std::string DefaultProfileName(std::string_view url) {
  const std::size_t scheme = url.find("://");
  if (scheme == std::string_view::npos) {
    return "Мой конфиг";
  }
  std::string_view host = url.substr(scheme + 3);
  host = host.substr(0, host.find_first_of("/?#"));
  if (const std::size_t at = host.rfind('@'); at != std::string_view::npos) {
    host.remove_prefix(at + 1);
  }
  std::string name = CleanProfileName(host);
  return name.empty() ? std::string("Подписка") : name;
}

const Profile* FindProfile(const std::vector<Profile>& profiles, std::string_view id) {
  const auto it = std::find_if(profiles.begin(), profiles.end(), [&](const Profile& p) { return p.id == id; });
  return it == profiles.end() ? nullptr : &*it;
}

Profile* FindProfile(std::vector<Profile>& profiles, std::string_view id) {
  const auto it = std::find_if(profiles.begin(), profiles.end(), [&](const Profile& p) { return p.id == id; });
  return it == profiles.end() ? nullptr : &*it;
}

const Profile* FindProfileByUrl(const std::vector<Profile>& profiles, std::string_view url) {
  if (url.empty()) {
    return nullptr;
  }
  const auto it = std::find_if(profiles.begin(), profiles.end(), [&](const Profile& p) { return p.url == url; });
  return it == profiles.end() ? nullptr : &*it;
}

void SetServerEnabled(Profile& profile, const std::string& tag, bool enabled) {
  std::erase(profile.disabled, tag);
  if (!enabled) {
    profile.disabled.push_back(tag);
  }
}

bool IsServerEnabled(const Profile& profile, std::string_view tag) {
  return std::find(profile.disabled.begin(), profile.disabled.end(), tag) == profile.disabled.end();
}

bool IsHwid(std::string_view hwid) {
  return hwid.size() == 32 && std::all_of(hwid.begin(), hwid.end(), [](char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
         });
}

bool IsOwnHost(std::string_view host) {
  return !host.empty() && host.size() <= 253 && host.front() != '-' &&
         std::all_of(host.begin(), host.end(), [](char c) {
           return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                  c == '-' || c == ':';
         });
}

std::optional<OwnServer> ParseOwnAddress(std::string_view text) {
  text = Trim(text);
  if (text.starts_with("ssh ")) {
    text = Trim(text.substr(4));
  }
  OwnServer own;
  if (const std::size_t at = text.rfind('@'); at != std::string_view::npos) {
    own.sshUser = std::string(text.substr(0, at));
    text.remove_prefix(at + 1);
  }
  std::string_view port;
  if (text.starts_with('[')) {  // [2001:db8::1]:22
    const std::size_t close = text.find(']');
    if (close == std::string_view::npos) {
      return std::nullopt;
    }
    std::string_view rest = text.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':') {
        return std::nullopt;
      }
      port = rest.substr(1);
    }
    text = text.substr(1, close - 1);
  } else if (std::count(text.begin(), text.end(), ':') == 1) {  // host:port; more colons: a bare IPv6
    const std::size_t colon = text.find(':');
    port = text.substr(colon + 1);
    text = text.substr(0, colon);
  }
  if (!port.empty()) {
    int number = 0;
    const auto [end, error] = std::from_chars(port.data(), port.data() + port.size(), number);
    if (error != std::errc{} || end != port.data() + port.size() || number < 1 || number > 65535) {
      return std::nullopt;
    }
    own.sshPort = number;
  }
  own.host = std::string(text);
  if (!IsOwnHost(own.host) || !IsOwnHost(own.sshUser) || own.sshUser.find(':') != std::string::npos) {
    return std::nullopt;
  }
  return own;
}

bool TurnsOffWithNothing(const std::vector<Profile>& profiles, bool byUser) {
  // (A config of the user's own is there from its making; a subscription's from its first refresh.)
  return byUser || std::none_of(profiles.begin(), profiles.end(), [](const Profile& p) {
           return p.enabled && (p.url.empty() || p.lastRefresh != 0);
         });
}

std::vector<std::string> SubscriptionHosts(const std::vector<Profile>& profiles) {
  std::vector<std::string> hosts;
  const auto add = [&hosts](const std::string& host) {
    if (!host.empty() && std::find(hosts.begin(), hosts.end(), host) == hosts.end()) {
      hosts.push_back(host);
    }
  };
  for (const Profile& p : profiles) {
    if (p.url.empty()) {
      continue;
    }
    add(UrlHostName(WideText(p.url)));
    std::for_each(p.redirectHosts.begin(), p.redirectHosts.end(), add);
  }
  return hosts;
}

bool LearnRedirectHosts(Profile& profile, const std::vector<std::string>& hosts) {
  const auto known = SubscriptionHosts({profile});
  for (const std::string& host : hosts) {
    if (host.empty() || std::find(known.begin(), known.end(), host) != known.end() ||
        std::find(profile.redirectHosts.begin(), profile.redirectHosts.end(), host) != profile.redirectHosts.end()) {
      continue;
    }
    if (profile.redirectHosts.size() >= kMaxRedirectHosts) {
      return false;
    }
    profile.redirectHosts.push_back(host);
  }
  return true;
}

nlohmann::json ProfilesToJson(const std::vector<Profile>& profiles) {
  nlohmann::json list = nlohmann::json::array();
  for (const Profile& p : profiles) {
    auto entry = nlohmann::json({{"id", p.id},
                    {"name", p.name},
                    {"userNamed", p.userNamed},
                    {"url", p.url},
                    {"enabled", p.enabled},
                    {"lastRefresh", p.lastRefresh},
                    {"updateHours", p.updateHours},
                    {"autoUpdate", p.autoUpdate},
                    {"userHours", p.userHours},
                    {"disabled", p.disabled},
                    {"hwid", p.hwid},
                    {"redirectHosts", p.redirectHosts},
                    {"via", p.via},
                    {"supportUrl", p.supportUrl},
                    {"webPageUrl", p.webPageUrl},
                    {"trafficUsed", p.trafficUsed},
                    {"trafficTotal", p.trafficTotal},
                    {"expire", p.expire},
                    {"paidTill", p.paidTill}});
    if (p.own) {
      entry["own"] = {{"host", p.own->host}, {"sshPort", p.own->sshPort}, {"sshUser", p.own->sshUser},
                       {"keyRef", p.own->keyRef}, {"protocols", p.own->protocols}};
    }
    list.push_back(std::move(entry));
  }
  return list;
}

std::vector<Profile> ProfilesFromJson(const nlohmann::json& json, std::string_view legacyActive) {
  std::vector<Profile> profiles;
  if (!json.is_array()) {
    return profiles;
  }
  const auto text = [](const nlohmann::json& entry, const char* key) -> std::optional<std::string> {
    const auto it = entry.find(key);
    if (it == entry.end()) {
      return std::string();
    }
    return it->is_string() ? std::optional<std::string>(it->get<std::string>()) : std::nullopt;
  };
  const auto flag = [](const nlohmann::json& entry, const char* key, bool fallback) {
    const auto it = entry.find(key);
    return it != entry.end() && it->is_boolean() ? it->get<bool>() : fallback;
  };
  const auto number = [](const nlohmann::json& entry, const char* key) -> std::optional<std::int64_t> {
    const auto it = entry.find(key);
    return it != entry.end() && it->is_number_integer() ? std::optional(it->get<std::int64_t>()) : std::nullopt;
  };
  for (const auto& entry : json) {
    if (!entry.is_object()) {
      continue;
    }
    const auto id = text(entry, "id");
    const auto name = text(entry, "name");
    const auto url = text(entry, "url");
    if (!id || !name || !url || !IsProfileId(*id) || FindProfile(profiles, *id) != nullptr) {
      continue;
    }
    Profile p;
    p.id = *id;
    p.name = CleanProfileName(*name);
    p.url = *url;
    p.enabled = flag(entry, "enabled", legacyActive.empty() || *id == legacyActive);
    p.userNamed = flag(entry, "userNamed", false);
    p.lastRefresh = number(entry, "lastRefresh").value_or(0);
    if (const auto hours = number(entry, "updateHours")) {
      p.updateHours = static_cast<int>(std::clamp<std::int64_t>(*hours, 1, 24 * std::int64_t{7}));
    }
    p.autoUpdate = flag(entry, "autoUpdate", true);
    if (const auto hours = number(entry, "userHours")) {
      p.userHours = static_cast<int>(std::clamp<std::int64_t>(*hours, 0, kMaxRefreshHours));
    }
    if (const auto it = entry.find("disabled"); it != entry.end() && it->is_array()) {
      for (const auto& tag : *it) {
        if (tag.is_string() && IsServerEnabled(p, tag.get<std::string>())) {  // each once
          p.disabled.push_back(tag.get<std::string>());
        }
      }
    }
    if (const auto hwid = text(entry, "hwid"); hwid && IsHwid(*hwid)) {
      p.hwid = *hwid;  // anything else: a new one at the next fetch
    }
    // (Checked again: these become a rule of the box.)
    if (const auto it = entry.find("redirectHosts"); it != entry.end() && it->is_array()) {
      for (const auto& host : *it) {
        if (host.is_string() && HostName(WideText(host.get<std::string>())) == host.get<std::string>() &&
            !LearnRedirectHosts(p, {host.get<std::string>()})) {
          break;
        }
      }
    }
    if (const auto via = text(entry, "via"); via && IsProfileId(*via) && *via != p.id) {
      p.via = *via;  // one that's gone by now is left to the combine: its servers dropped, not direct
    }
    // tray.json is a file on disk: the links checked again before anything opens them.
    for (auto [key, into] : {std::pair{"supportUrl", &p.supportUrl}, std::pair{"webPageUrl", &p.webPageUrl}}) {
      if (const auto link = text(entry, key); link && !link->empty()) {
        *into = ParseLinkHeader(*link).value_or(std::string());
      }
    }
    if (const auto it = entry.find("trafficUsed"); it != entry.end() && it->is_number_unsigned()) {
      p.trafficUsed = it->get<std::uint64_t>();
    }
    if (const auto it = entry.find("trafficTotal"); it != entry.end() && it->is_number_unsigned()) {
      p.trafficTotal = it->get<std::uint64_t>();
    }
    p.expire = std::max<std::int64_t>(0, number(entry, "expire").value_or(0));
    p.paidTill = std::max<std::int64_t>(0, number(entry, "paidTill").value_or(0));
    if (const auto it = entry.find("own"); it != entry.end() && it->is_object()) {
      OwnServer own;
      const auto host = text(*it, "host");
      const auto user = text(*it, "sshUser");
      const auto key = text(*it, "keyRef");
      // A host that wouldn't be safe in a command line makes the entry a plain config, not a server.
      if (host && IsOwnHost(*host)) {
        own.host = *host;
        if (user && !user->empty() && IsOwnHost(*user)) {
          own.sshUser = *user;
        }
        own.keyRef = key && IsProfileId(*key) ? *key : std::string();
        own.sshPort = static_cast<int>(std::clamp<std::int64_t>(number(*it, "sshPort").value_or(22), 1, 65535));
        if (const auto list = it->find("protocols"); list != it->end() && list->is_array()) {
          for (const auto& item : *list) {
            if (item.is_string() && IsOwnHost(item.get<std::string>()) &&
                std::find(own.protocols.begin(), own.protocols.end(), item.get<std::string>()) == own.protocols.end()) {
              own.protocols.push_back(item.get<std::string>());
            }
          }
        }
        p.own = std::move(own);
      }
    }
    if (p.name.empty()) {
      p.name = UniqueProfileName(profiles, "Конфиг");
    }
    profiles.push_back(std::move(p));
  }
  return profiles;
}
}  // namespace sovereign::tray
