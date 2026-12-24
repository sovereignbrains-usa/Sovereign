#include "settings_file.h"

#include "app_rules.h"
#include "base64.h"
#include "config_sync.h"
#include "json_field.h"
#include "subscription.h"

#ifndef NOMINMAX  // clang-tidy reads this file without the target's own
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <map>
#include <span>
#include <utility>

namespace sovereign::tray {

namespace {

constexpr std::string_view kMagic = "sovereign-settings/";
constexpr std::string_view kHeader = "sovereign-settings/1\n";
constexpr std::size_t kIterationBytes = 4;
constexpr std::size_t kSaltBytes = 16;
constexpr std::size_t kNonceBytes = 12;
constexpr std::size_t kTagBytes = 16;
constexpr std::size_t kKeyBytes = 32;
constexpr std::size_t kPrefixBytes = kIterationBytes + kSaltBytes + kNonceBytes + kTagBytes;
// Fewer is a file made easy to guess at, more a file made to hang the window.
constexpr std::uint32_t kLeastIterations = 100'000;
constexpr std::uint32_t kMostIterations = 10'000'000;

// CNG takes its inputs as PUCHAR and changes none of them.
PUCHAR Input(std::string_view bytes) {
  return reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data()));
}

PUCHAR Output(std::string& bytes, std::size_t at = 0) { return reinterpret_cast<PUCHAR>(bytes.data() + at); }

std::string Random(std::size_t size) {
  std::string bytes(size, '\0');
  THROW_IF_NTSTATUS_FAILED(
      BCryptGenRandom(nullptr, Output(bytes), static_cast<ULONG>(size), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
  return bytes;
}

wil::unique_bcrypt_key KeyOf(std::string_view password, std::string_view salt, std::uint32_t iterations) {
  std::array<UCHAR, kKeyBytes> derived{};
  const auto wipe = wil::scope_exit([&] { SecureZeroMemory(derived.data(), derived.size()); });
  THROW_IF_NTSTATUS_FAILED(BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA512_ALG_HANDLE, Input(password),
                                                 static_cast<ULONG>(password.size()), Input(salt),
                                                 static_cast<ULONG>(salt.size()), iterations, derived.data(),
                                                 static_cast<ULONG>(derived.size()), 0));
  wil::unique_bcrypt_key key;
  THROW_IF_NTSTATUS_FAILED(BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &key, nullptr, 0, derived.data(),
                                                      static_cast<ULONG>(derived.size()), 0));
  return key;
}

std::string BigEndian(std::uint32_t n) {
  std::string out;
  for (int shift = 24; shift >= 0; shift -= 8) {
    out += static_cast<char>((n >> shift) & 0xFF);
  }
  return out;
}

std::uint32_t FromBigEndian(std::string_view bytes) {
  std::uint32_t n = 0;
  for (const char c : bytes) {
    n = (n << 8) | static_cast<std::uint8_t>(c);
  }
  return n;
}

BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO Gcm(std::string_view nonce, std::string_view authenticated, PUCHAR tag) {
  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info{};
  BCRYPT_INIT_AUTH_MODE_INFO(info);
  info.pbNonce = Input(nonce);
  info.cbNonce = static_cast<ULONG>(nonce.size());
  info.pbAuthData = Input(authenticated);
  info.cbAuthData = static_cast<ULONG>(authenticated.size());
  info.pbTag = tag;
  info.cbTag = static_cast<ULONG>(kTagBytes);
  return info;
}

void Wipe(std::string& secret) {
  SecureZeroMemory(secret.data(), secret.size());
  secret.clear();
}

nlohmann::json ToJson(const SettingsFile& file) {
  nlohmann::json json;
  json["sovereign"] = 1;
  json["version"] = file.version;
  json["saved"] = file.saved;
  json["autostart"] = file.autostart;
  json["settings"] = SettingsToJson(file.settings);
  json["settings"].erase("wantOn");  // this moment's and this screen's, not the user's choices
  json["settings"].erase("pageSizes");
  json["configs"] = nlohmann::json::object();
  for (const ProfileFiles& files : file.configs) {
    nlohmann::json& entry = json["configs"][files.id];
    entry = nlohmann::json::object();
    if (files.config) {
      entry["config"] = *files.config;
    }
    if (files.original) {
      entry["subscription"] = *files.original;
    }
  }
  return json;
}

std::optional<std::string> ConfigIn(const nlohmann::json& entry, const char* key) {
  std::string text = Field<std::string>(entry, key, {});
  return CheckSubscriptionConfig(text).ok ? std::optional(std::move(text)) : std::nullopt;
}

SettingsFile FromJson(const nlohmann::json& json) {
  SettingsFile file;
  file.version = Field<std::string>(json, "version", {});
  file.saved = Field<std::int64_t>(json, "saved", 0);
  file.autostart = Field<bool>(json, "autostart", false);
  file.settings = SettingsFromJson(json["settings"]);
  file.settings.wantOn = false;
  file.settings.pageSizes.clear();
  const auto configs = json.find("configs");
  std::erase_if(file.settings.profiles, [&](Profile& profile) {
    const std::wstring url(profile.url.begin(), profile.url.end());  // a link is ASCII: what isn't isn't https
    if (!profile.url.empty() && !IsHttpsUrl(url)) {
      return true;
    }
    ProfileFiles files{.id = profile.id, .config = {}, .original = {}};
    if (configs != json.end() && configs->is_object()) {
      if (const auto entry = configs->find(profile.id); entry != configs->end()) {
        files.config = ConfigIn(*entry, "config");
        files.original = profile.url.empty() ? std::nullopt : ConfigIn(*entry, "subscription");
      }
    }
    if (!files.config) {
      if (profile.url.empty() && !profile.own) {
        return true;  // keys of the user's own with no keys: nothing is left of it
      }
      files.original.reset();
      profile.lastRefresh = 0;  // a subscription: fetched again, now
    }
    if (files.config) {
      file.configs.push_back(std::move(files));
    }
    return false;
  });
  return file;
}

const ProfileFiles* FilesOf(const std::vector<ProfileFiles>& files, std::string_view id) {
  const auto it = std::find_if(files.begin(), files.end(), [&](const ProfileFiles& f) { return f.id == id; });
  return it == files.end() ? nullptr : &*it;
}

// The configuration here that `theirs` is already: the same link, the same
// server of the user's own, or the same keys. Null: a new one.
const Profile* Known(const Profile& theirs, const ProfileFiles* files, const TraySettings& now,
                     const std::vector<ProfileFiles>& nowFiles) {
  if (!theirs.url.empty()) {
    return FindProfileByUrl(now.profiles, theirs.url);
  }
  for (const Profile& ours : now.profiles) {
    if (theirs.own) {
      if (ours.own && ours.own->host == theirs.own->host) {
        return &ours;
      }
      continue;
    }
    const ProfileFiles* here = ours.url.empty() && !ours.own ? FilesOf(nowFiles, ours.id) : nullptr;
    if (here != nullptr && here->config && files != nullptr && files->config &&
        SameConfig(*here->config, *files->config)) {
      return &ours;
    }
  }
  return nullptr;
}

// The file's routing next to ours: a rule for what has one here, a service
// that has its way here stay as they are here.
void AddRouting(RoutingSettings& ours, const RoutingSettings& theirs) {
  for (const RouteRule& rule : theirs.rules) {
    std::vector<RouteRule> with = ours.rules;
    AddRule(with, rule);  // takes the place of one for the same things
    if (with.size() > ours.rules.size()) {
      ours.rules = std::move(with);
    }
  }
  for (const ServiceRoute& service : theirs.services) {
    if (std::none_of(ours.services.begin(), ours.services.end(),
                     [&](const ServiceRoute& s) { return s.id == service.id; })) {
      ours.services.push_back(service);
    }
  }
  if (!ours.warp && theirs.warp) {
    ours.warp = true;  // what was added may go through it...
    ours.warp = WarpWanted(ours);  // ...or nothing does
  }
  if (!ours.warpAccount) {
    ours.warpAccount = theirs.warpAccount;
  }
}

}  // namespace

std::optional<SettingsFileTrouble> LooksLikeSettingsFile(std::string_view bytes) {
  if (bytes.starts_with(kHeader)) {
    return std::nullopt;
  }
  if (!bytes.starts_with(kMagic)) {
    return SettingsFileTrouble::NotOurs;
  }
  const std::string_view rest = bytes.substr(kMagic.size());
  const std::string_view number = rest.substr(0, rest.find('\n'));
  const bool numbered = !number.empty() && number.size() < rest.size() && number.size() <= 4 &&
                        std::all_of(number.begin(), number.end(), [](char c) { return c >= '0' && c <= '9'; });
  return numbered ? SettingsFileTrouble::Newer : SettingsFileTrouble::NotOurs;
}

std::string SealSettingsFile(const SettingsFile& file, std::string_view password, std::uint32_t iterations) {
  THROW_HR_IF(E_INVALIDARG, password.empty() || iterations < kLeastIterations || iterations > kMostIterations);
  // Names came from subscription servers: not UTF-8 must not throw.
  std::string plain = ToJson(file).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
  const auto wipe = wil::scope_exit([&] { Wipe(plain); });
  THROW_HR_IF(E_OUTOFMEMORY, plain.size() > kMaxSettingsFile / 2);  // base64 of it still fits

  const std::string count = BigEndian(iterations);
  const std::string salt = Random(kSaltBytes);
  const std::string nonce = Random(kNonceBytes);
  const std::string authenticated = std::string(kHeader) + count + salt;
  std::string sealed(kPrefixBytes + plain.size(), '\0');
  std::copy(count.begin(), count.end(), sealed.begin());
  std::copy(salt.begin(), salt.end(), sealed.begin() + kIterationBytes);
  std::copy(nonce.begin(), nonce.end(), sealed.begin() + kIterationBytes + kSaltBytes);
  const wil::unique_bcrypt_key key = KeyOf(password, salt, iterations);
  auto info = Gcm(nonce, authenticated, Output(sealed, kPrefixBytes - kTagBytes));
  ULONG written = 0;
  THROW_IF_NTSTATUS_FAILED(BCryptEncrypt(key.get(), Input(plain), static_cast<ULONG>(plain.size()), &info, nullptr, 0,
                                         Output(sealed, kPrefixBytes), static_cast<ULONG>(plain.size()), &written, 0));
  THROW_HR_IF(E_UNEXPECTED, written != plain.size());
  std::string out(kHeader);
  out += base64::Encode(sealed);
  out += '\n';
  return out;
}

std::expected<SettingsFile, SettingsFileTrouble> OpenSettingsFile(std::string_view bytes, std::string_view password) {
  if (const auto trouble = LooksLikeSettingsFile(bytes)) {
    return std::unexpected(*trouble);
  }
  std::string_view body = bytes.substr(kHeader.size());
  while (body.ends_with('\n') || body.ends_with('\r') || body.ends_with(' ')) {  // an editor, a mail: not a loss
    body.remove_suffix(1);
  }
  const auto sealed = base64::Decode(body);
  if (!sealed || sealed->size() <= kPrefixBytes || sealed->size() > kMaxSettingsFile) {
    return std::unexpected(SettingsFileTrouble::Password);
  }
  const std::string_view all(*sealed);
  const std::uint32_t iterations = FromBigEndian(all.substr(0, kIterationBytes));
  if (iterations < kLeastIterations || iterations > kMostIterations || password.empty()) {
    return std::unexpected(SettingsFileTrouble::Password);
  }
  const std::string authenticated = std::string(kHeader) + std::string(all.substr(0, kIterationBytes + kSaltBytes));
  const wil::unique_bcrypt_key key = KeyOf(password, all.substr(kIterationBytes, kSaltBytes), iterations);
  std::string tag(all.substr(kPrefixBytes - kTagBytes, kTagBytes));
  auto info = Gcm(all.substr(kIterationBytes + kSaltBytes, kNonceBytes), authenticated, Output(tag));
  const std::string_view cipher = all.substr(kPrefixBytes);
  std::string plain(cipher.size(), '\0');
  const auto wipe = wil::scope_exit([&] { Wipe(plain); });
  ULONG written = 0;
  if (!BCRYPT_SUCCESS(BCryptDecrypt(key.get(), Input(cipher), static_cast<ULONG>(cipher.size()), &info, nullptr, 0,
                                    Output(plain), static_cast<ULONG>(plain.size()), &written, 0))) {
    return std::unexpected(SettingsFileTrouble::Password);
  }
  const auto json = nlohmann::json::parse(plain, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("settings") || !json["settings"].is_object()) {
    return std::unexpected(SettingsFileTrouble::Broken);
  }
  return FromJson(json);
}

std::string WhatsInside(const SettingsFile& file) {
  const RoutingSettings& routing = file.settings.routing;
  std::size_t rules = 0;
  std::vector<std::string> programs = file.settings.apps;
  for (const RouteRule& rule : routing.rules) {
    if (!rule.domains.empty() || !rule.keywords.empty() || !rule.ips.empty()) {
      ++rules;
    }
    programs.insert(programs.end(), rule.processes.begin(), rule.processes.end());
  }
  std::sort(programs.begin(), programs.end());
  programs.erase(std::unique(programs.begin(), programs.end()), programs.end());

  std::string said;
  const auto say = [&](std::size_t n, const char* one, const char* few, const char* many) {
    if (n == 0) {
      return;
    }
    const std::size_t tens = n % 100;
    const std::size_t last = n % 10;
    const bool teen = tens >= 11 && tens <= 14;
    const char* word = !teen && last == 1 ? one : !teen && last >= 2 && last <= 4 ? few : many;
    said += std::format("{}{} {}", said.empty() ? "" : ", ", n, word);
  };
  say(file.settings.profiles.size(), "конфигурация", "конфигурации", "конфигураций");
  say(rules, "правило", "правила", "правил");
  say(programs.size(), "приложение", "приложения", "приложений");
  say(routing.services.size(), "сервис", "сервиса", "сервисов");
  return said;
}

bool TellsDevice(const SettingsFile& file, const TraySettings& now) {
  if (file.settings.routing.warpAccount &&
      (!now.routing.warpAccount || now.routing.warpAccount->privateKey != file.settings.routing.warpAccount->privateKey)) {
    return true;
  }
  return std::any_of(file.settings.profiles.begin(), file.settings.profiles.end(), [&](const Profile& theirs) {
    return !theirs.hwid.empty() && std::none_of(now.profiles.begin(), now.profiles.end(), [&](const Profile& ours) {
      return ours.hwid == theirs.hwid;
    });
  });
}

RestorePlan PlanRestore(const TraySettings& now, const std::vector<ProfileFiles>& nowFiles, SettingsFile file,
                        RestoreMode mode, bool secondPc, std::int64_t seed) {
  TraySettings& theirs = file.settings;
  if (secondPc) {
    theirs.routing.warpAccount.reset();
    for (Profile& profile : theirs.profiles) {
      profile.hwid.clear();
    }
  }
  RestorePlan plan;
  const bool replace = mode == RestoreMode::Replace;
  std::vector<Profile> taken = now.profiles;  // every id there is: a new folder is never an old one
  std::map<std::string, std::string> ids;     // in the file -> here
  std::vector<Profile> added;
  std::vector<Profile> named = replace ? std::vector<Profile>() : now.profiles;
  for (Profile& profile : theirs.profiles) {
    const ProfileFiles* files = FilesOf(file.configs, profile.id);
    if (!replace) {
      if (const Profile* known = Known(profile, files, now, nowFiles)) {
        ids[profile.id] = known->id;
        continue;
      }
    }
    std::string id = NewProfileId(taken, seed);
    if (files != nullptr) {
      plan.files.push_back({.id = id, .config = files->config, .original = files->original});
    }
    ids[profile.id] = id;
    profile.id = std::move(id);
    profile.name = UniqueProfileName(named, profile.name);
    taken.push_back(profile);
    named.push_back(profile);
    added.push_back(std::move(profile));
  }
  for (Profile& profile : added) {
    if (!profile.via.empty()) {
      const auto to = ids.find(profile.via);
      // Through one that isn't in the file: through none there is, never
      // directly - its servers would see the address it hides (combine.h).
      profile.via = to != ids.end() ? to->second : "gone";
    }
  }
  plan.added = added.size();
  if (replace) {
    for (const Profile& profile : now.profiles) {
      plan.removed.push_back(profile.id);
    }
    plan.settings = std::move(theirs);
    plan.settings.profiles = std::move(added);
    plan.settings.wantOn = now.wantOn;
    plan.settings.pageSizes = now.pageSizes;
    return plan;
  }
  plan.settings = now;
  TraySettings& ours = plan.settings;
  ours.profiles.insert(ours.profiles.end(), std::make_move_iterator(added.begin()), std::make_move_iterator(added.end()));
  AddRouting(ours.routing, theirs.routing);
  // "Only these through the VPN" on both sides: both lists. Else ours is
  // another idea of what goes where, and it stays (the rest are rules).
  if (ours.appsMode == AppsMode::Include && theirs.appsMode == AppsMode::Include) {
    for (const std::string& app : theirs.apps) {
      if (std::find(ours.apps.begin(), ours.apps.end(), app) == ours.apps.end()) {
        ours.apps.push_back(app);
      }
    }
  }
  for (const auto& [app, path] : theirs.appPaths) {
    if (AppPath(ours, app) == nullptr) {
      SetAppPath(ours, app, path);
    }
  }
  for (const LanHost& host : theirs.lanAllowed) {
    if (ours.lanAllowed.size() < kMaxLanAllowed &&
        std::none_of(ours.lanAllowed.begin(), ours.lanAllowed.end(),
                     [&](const LanHost& h) { return h.address == host.address; })) {
      ours.lanAllowed.push_back(host);
    }
  }
  if (ours.relayUrl.empty()) {
    ours.relayUrl = theirs.relayUrl;
    ours.relayKey = theirs.relayKey;
  }
  return plan;
}

}  // namespace sovereign::tray
