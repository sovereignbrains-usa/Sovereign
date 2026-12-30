#include "settings.h"

#include "base64.h"
#include "json_field.h"
#include "log_level.h"
#include "relay.h"
#include "sealing.h"
#include "share_links.h"
#include "warp.h"

#ifndef NOMINMAX  // clang-tidy reads this file without the target's own
#define NOMINMAX
#endif
#include <windows.h>
#include <dpapi.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <ctime>
#include <format>
#include <map>
#include <mutex>
#include <system_error>
#include <vector>

namespace sovereign::tray {

namespace {

// A file's bytes; nullopt: there's no such file. Throws FileBusy: there is,
// and it can't be read just now.
std::optional<std::string> ReadText(const std::filesystem::path& path) {
  const wil::unique_hfile file(CreateFileW(path.c_str(), GENERIC_READ,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
  if (!file) {
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
      return std::nullopt;
    }
    throw FileBusy(error);
  }
  std::string text;
  std::array<char, 8192> part{};
  for (;;) {
    DWORD read = 0;
    if (!ReadFile(file.get(), part.data(), static_cast<DWORD>(part.size()), &read, nullptr)) {
      throw FileBusy(GetLastError());
    }
    if (read == 0) {
      return text;
    }
    text.append(part.data(), read);
  }
}

// The same for what's read once, at the start: waited for a little.
std::optional<std::string> ReadTextPatiently(const std::filesystem::path& path) {
  constexpr auto kPatience = std::chrono::seconds(3);
  const auto until = std::chrono::steady_clock::now() + kPatience;
  for (;;) {
    try {
      return ReadText(path);
    } catch (const FileBusy&) {
      if (std::chrono::steady_clock::now() >= until) {
        throw;
      }
    }
    Sleep(50);
  }
}

// What WriteWhole left when it was cut short (the power, a blue screen):
// nothing reads them, and what's in them may be in the clear.
void DropTornWrites(const std::filesystem::path& data) {
  const auto drop = [](const std::filesystem::path& dir) {
    std::error_code ec;
    const std::filesystem::directory_iterator end;
    for (auto it = std::filesystem::directory_iterator(dir, ec); !ec && it != end; it.increment(ec)) {
      const std::filesystem::path& path = it->path();
      const std::filesystem::path written = path.stem().extension();
      if (path.extension() == L".tmp" && (written == L".json" || written == L".srs")) {
        DeleteFileW(path.c_str());  // one that stays is tried again at the next start
      }
    }
  };
  drop(data);
  drop(data / L"history");
  drop(data / L"rules");
  std::error_code ec;
  const std::filesystem::directory_iterator end;
  for (auto it = std::filesystem::directory_iterator(data / L"profiles", ec); !ec && it != end; it.increment(ec)) {
    drop(it->path());
    drop(it->path() / L"history");
  }
}

constexpr const wchar_t* kSettingsName = L"tray.json";
constexpr const wchar_t* kCopyName = L"tray.bak.json";

// Sealing (settings.h). A file: the header, base64 of the service's blob, a
// newline. A tray.json field: the prefix, base64.
constexpr std::string_view kSealedHeader = "sovereign-sealed/1\n";
constexpr std::string_view kSealedField = "sealed:";
constexpr std::string_view kLockedUrlPrefix = "url:";  // TraySettings::locked

struct SealState {
  Sealer sealer;  // set before any thread (SetSealer): read without the lock
  std::mutex mutex;
  // What each file read held on disk, and what it opened to (nullopt:
  // refused) - the tray reads its configs every poll, the service opens
  // each once. Only the configurations' own three files are kept.
  std::map<std::filesystem::path, std::pair<std::string, std::optional<std::string>>> files;
  std::map<std::string, std::string> fields;  // a field's clear text -> as stored: tray.json stays the same
  bool plainLeft = false;
  int refused = 0;
};

SealState& Seal() {
  static SealState state;
  return state;
}

bool CanSeal() { return static_cast<bool>(Seal().sealer.seal); }

void MarkPlain() {
  if (CanSeal()) {
    const std::scoped_lock lock(Seal().mutex);
    Seal().plainLeft = true;
  }
}

void CountRefused() {
  const std::scoped_lock lock(Seal().mutex);
  ++Seal().refused;
}

// `text` sealed, as a file holds it; nullopt: not now (no service, too big).
std::optional<std::string> SealedFile(std::string_view text) {
  if (!CanSeal() || text.size() > ipc::kMaxSealBytes) {
    return std::nullopt;
  }
  const auto blob = Seal().sealer.seal(text);
  if (!blob || blob->empty()) {
    return std::nullopt;
  }
  return std::string(kSealedHeader) + base64::Encode(*blob) + "\n";
}

// A sealed body (base64, maybe a newline after it) opened.
std::expected<std::string, SealError> Open(std::string_view body) {
  if (body.ends_with('\n')) {
    body.remove_suffix(1);
  }
  const auto blob = base64::Decode(body);
  if (!blob || blob->empty()) {
    return std::unexpected(SealError::Refused);  // not ours: never opens
  }
  if (!Seal().sealer.unseal) {
    return std::unexpected(SealError::Unavailable);
  }
  return Seal().sealer.unseal(*blob);
}

// A configuration file's text: as it is, or opened. nullopt: none, or one
// that never opens here (counted). Throws SealedLocked: sealed, and the
// service isn't answering; FileBusy: ReadText's.
std::optional<std::string> ReadSecret(const std::filesystem::path& path) {
  auto stored = ReadText(path);
  if (!stored) {
    return std::nullopt;
  }
  if (!stored->starts_with(kSealedHeader)) {
    if (stored->size() <= ipc::kMaxSealBytes) {
      MarkPlain();
    }
    return stored;
  }
  SealState& state = Seal();
  {
    const std::scoped_lock lock(state.mutex);
    if (const auto it = state.files.find(path); it != state.files.end() && it->second.first == *stored) {
      return it->second.second;
    }
  }
  auto opened = Open(std::string_view(*stored).substr(kSealedHeader.size()));
  if (!opened && opened.error() == SealError::Unavailable) {
    throw SealedLocked();
  }
  std::optional<std::string> plain;
  if (opened) {
    plain = std::move(*opened);
  } else {
    LOG_HR_MSG(HRESULT_FROM_WIN32(ERROR_INVALID_DATA), "a sealed file doesn't open here: %ls", path.c_str());
    CountRefused();
  }
  const std::scoped_lock lock(state.mutex);
  state.files.insert_or_assign(path, std::pair(std::move(*stored), plain));
  return plain;
}

// Written sealed; in the clear if the service doesn't seal just now (sealed
// later: PlainLeft). `remember`: read again soon, keep it opened.
void WriteSecret(const std::filesystem::path& path, const std::string& text, bool remember) {
  auto sealed = SealedFile(text);
  WriteWhole(path, sealed ? *sealed : text);
  SealState& state = Seal();
  const std::scoped_lock lock(state.mutex);
  if (sealed && remember) {
    state.files.insert_or_assign(path, std::pair(std::move(*sealed), std::optional(text)));
  } else {
    state.files.erase(path);
  }
  if (!sealed && CanSeal() && text.size() <= ipc::kMaxSealBytes) {
    state.plainLeft = true;
  }
}

void ForgetFile(const std::filesystem::path& path) {
  const std::scoped_lock lock(Seal().mutex);
  Seal().files.erase(path);
}

// A tray.json field sealed; nullopt: not now.
std::optional<std::string> SealField(const std::string& plain) {
  SealState& state = Seal();
  {
    const std::scoped_lock lock(state.mutex);
    if (const auto it = state.fields.find(plain); it != state.fields.end()) {
      return it->second;
    }
  }
  if (!CanSeal() || plain.size() > ipc::kMaxSealBytes) {
    return std::nullopt;
  }
  const auto blob = state.sealer.seal(plain);
  if (!blob || blob->empty()) {
    return std::nullopt;
  }
  std::string stored = std::string(kSealedField) + base64::Encode(*blob);
  const std::scoped_lock lock(state.mutex);
  state.fields.insert_or_assign(plain, stored);
  return stored;
}

// A sealed field (`stored` starts with kSealedField) opened; refusals counted.
std::expected<std::string, SealError> OpenField(const std::string& stored) {
  auto opened = Open(std::string_view(stored).substr(kSealedField.size()));
  if (opened) {
    const std::scoped_lock lock(Seal().mutex);
    Seal().fields.insert_or_assign(*opened, stored);
  } else if (opened.error() == SealError::Refused) {
    LOG_HR_MSG(HRESULT_FROM_WIN32(ERROR_INVALID_DATA), "a sealed tray.json field doesn't open here");
    CountRefused();
  }
  return opened;
}

const std::string* LockedValue(const TraySettings& settings, std::string_view key) {
  const auto it = std::find_if(settings.locked.begin(), settings.locked.end(),
                               [&](const auto& entry) { return entry.first == key; });
  return it == settings.locked.end() ? nullptr : &it->second;
}

// tray.json as it's stored holds no secret in the clear, nor one this user's
// programs open (the relay's key under the user's DPAPI).
bool AllSealed(const nlohmann::json& stored) {
  const auto sealed = [](const std::string& secret) { return secret.empty() || secret.starts_with(kSealedField); };
  if (stored.contains("subscriptionUrl")) {
    return false;  // from before profiles
  }
  if (const auto profiles = stored.find("profiles"); profiles != stored.end() && profiles->is_array()) {
    for (const auto& entry : *profiles) {
      if (!sealed(Field<std::string>(entry, "url", {}))) {
        return false;
      }
    }
  }
  if (const auto relay = stored.find("relay"); relay != stored.end() && !sealed(Field<std::string>(*relay, "key", {}))) {
    return false;
  }
  const auto routing = stored.find("routing");
  if (routing == stored.end() || !routing->is_object()) {
    return true;
  }
  const auto warp = routing->find("warpAccount");
  return warp == routing->end() || warp->is_null() || (warp->is_string() && sealed(warp->get<std::string>()));
}

// tray.json's copy (settings.h): `text`, which `stored` is, when nothing in it
// is in the clear - else the one there stays. One that isn't written is no
// loss yet: the next save tries again.
void KeepCopy(const nlohmann::json& stored, const std::string& text) {
  if (!AllSealed(stored)) {
    return;
  }
  try {
    const std::filesystem::path copy = DataDir() / kCopyName;
    if (ReadText(copy) != text) {
      WriteWhole(copy, text);
    }
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("keeping tray.json's copy failed");
  }
}

}  // namespace

void WriteWhole(const std::filesystem::path& path, std::string_view bytes, Flush how) {
  const std::filesystem::path temp = path.wstring() + L".tmp";
  // Not left behind by a failure: nothing would seal what's in it (SealLeftovers looks at the files themselves).
  auto drop = wil::scope_exit([&] { DeleteFileW(temp.c_str()); });
  {
    const wil::unique_hfile file(
        CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    THROW_LAST_ERROR_IF(!file);
    constexpr std::size_t kPart = std::size_t{1} << 20;
    for (std::string_view left = bytes; !left.empty();) {
      DWORD written = 0;
      THROW_IF_WIN32_BOOL_FALSE(
          WriteFile(file.get(), left.data(), static_cast<DWORD>(std::min(left.size(), kPart)), &written, nullptr));
      THROW_HR_IF(E_FAIL, written == 0);
      left.remove_prefix(written);
    }
    // A disk that has no such thing (a mounted cloud, for a file saved there) isn't a failure.
    THROW_LAST_ERROR_IF(how == Flush::Now && !FlushFileBuffers(file.get()) &&
                        GetLastError() != ERROR_INVALID_FUNCTION);
  }
  THROW_IF_WIN32_BOOL_FALSE(
      MoveFileExW(temp.c_str(), path.c_str(),
                  MOVEFILE_REPLACE_EXISTING | (how == Flush::Now ? MOVEFILE_WRITE_THROUGH : 0)));
  drop.release();
}

void SetSealer(Sealer sealer) {
  SealState& state = Seal();
  const std::scoped_lock lock(state.mutex);
  state.sealer = std::move(sealer);
  state.files.clear();
  state.fields.clear();
  state.plainLeft = static_cast<bool>(state.sealer.seal);
  state.refused = 0;
}

bool PlainLeft() {
  const std::scoped_lock lock(Seal().mutex);
  return Seal().plainLeft;
}

int TakeRefused() {
  const std::scoped_lock lock(Seal().mutex);
  return std::exchange(Seal().refused, 0);
}

std::string LockedUrlKey(std::string_view profileId) { return std::string(kLockedUrlPrefix) + std::string(profileId); }

bool IsLocked(const TraySettings& settings, std::string_view key) { return LockedValue(settings, key) != nullptr; }

void DropLocked(TraySettings& settings, std::string_view key) {
  std::erase_if(settings.locked, [&](const auto& entry) { return entry.first == key; });
}

namespace {

// %LOCALAPPDATA%\Sovereign, there or not.
std::filesystem::path DataPath() {
  wchar_t localAppData[MAX_PATH]{};
  const DWORD n = ExpandEnvironmentStringsW(L"%LOCALAPPDATA%", localAppData, MAX_PATH);
  THROW_LAST_ERROR_IF(n == 0 || n > MAX_PATH);
  // No such variable: left as it's written, and a folder of that name would be made wherever the tray runs.
  THROW_HR_IF(HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND), localAppData[0] == L'%');
  return std::filesystem::path(localAppData) / L"Sovereign";
}

// `dir`, made if missing. Looked at first: create_directories opens every folder on the way from the disk's root,
// and the worker asks for the configurations' folders every second - ninety opens of a hundred were these.
std::filesystem::path Made(std::filesystem::path dir) {
  std::error_code ec;
  if (!std::filesystem::is_directory(dir, ec)) {
    std::filesystem::create_directories(dir, ec);
    THROW_HR_IF(HRESULT_FROM_WIN32(ec.value()), ec.operator bool());
  }
  return dir;
}

}  // namespace

std::filesystem::path DataDir() { return Made(DataPath()); }

const std::string* AppPath(const TraySettings& settings, const std::string& app) {
  const auto it = std::find_if(settings.appPaths.begin(), settings.appPaths.end(),
                               [&](const auto& entry) { return entry.first == app; });
  return it == settings.appPaths.end() ? nullptr : &it->second;
}

void SetAppPath(TraySettings& settings, const std::string& app, std::string path) {
  const auto it = std::find_if(settings.appPaths.begin(), settings.appPaths.end(),
                               [&](const auto& entry) { return entry.first == app; });
  if (it != settings.appPaths.end()) {
    it->second = std::move(path);
  } else {
    settings.appPaths.emplace_back(app, std::move(path));
  }
}

namespace {

// The same program to Windows: its file names' case doesn't matter.
bool SameProgram(std::string_view a, std::string_view b) {
  const auto wide = [](std::string_view utf8) {
    std::wstring out(utf8.size(), L'\0');
    out.resize(static_cast<std::size_t>(std::max(
        MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), static_cast<int>(out.size())),
        0)));
    return out;
  };
  return CompareStringOrdinal(wide(a).c_str(), -1, wide(b).c_str(), -1, TRUE) == CSTR_EQUAL;
}

}  // namespace

void ApplyAppsChange(TraySettings& settings, const AppsChange& change) {
  settings.appsMode = change.mode.value_or(settings.appsMode);
  for (const std::string& name : change.remove) {
    std::erase_if(settings.apps, [&](const std::string& app) { return SameProgram(app, name); });
  }
  for (const auto& [name, path] : change.add) {
    if (name.empty() || std::any_of(settings.apps.begin(), settings.apps.end(),
                                    [&](const std::string& app) { return SameProgram(app, name); })) {
      continue;
    }
    settings.apps.push_back(name);
    if (!path.empty()) {
      SetAppPath(settings, name, path);
    }
  }
}

bool SpellPrograms(TraySettings& settings) {
  std::vector<std::pair<std::string, std::string>> spelled;  // as typed, as it is
  for (const auto& [name, path] : settings.appPaths) {
    std::string exe = path.substr(path.find_last_of("\\/") + 1);
    if (exe != name && SameProgram(exe, name)) {
      spelled.emplace_back(name, std::move(exe));
    }
  }
  if (spelled.empty()) {
    return false;
  }
  const auto fix = [&](std::vector<std::string>& names) {
    for (const auto& [typed, exe] : spelled) {
      const auto at = std::find(names.begin(), names.end(), typed);
      if (at == names.end()) {
        continue;
      }
      if (std::find(names.begin(), names.end(), exe) != names.end()) {
        names.erase(at);
      } else {
        *at = exe;
      }
    }
  };
  fix(settings.apps);
  for (RouteRule& rule : settings.routing.rules) {
    fix(rule.processes);
  }
  for (const auto& [typed, exe] : spelled) {
    const auto old = std::find_if(settings.appPaths.begin(), settings.appPaths.end(),
                                  [&](const auto& entry) { return entry.first == typed; });
    std::string path = std::move(old->second);
    settings.appPaths.erase(old);
    SetAppPath(settings, exe, std::move(path));
  }
  return true;
}

namespace {

// A config.json in the folder itself - a tray's one configuration from
// before profiles, or one put there by hand - becomes a profile: its files
// move into the profile's folder. `legacy` is tray.json from before profiles
// (its subscription and choices go with the config), or null. True: one is -
// tray.json is to know it, or its files are nobody's.
bool AdoptRootConfig(TraySettings& settings, const nlohmann::json& legacy) {
  const std::filesystem::path root = DataDir();
  std::error_code ec;
  const bool hasConfig = std::filesystem::is_regular_file(root / L"config.json", ec);
  const auto field = [&](const char* key) {
    const auto v = legacy.is_object() ? legacy.find(key) : legacy.end();
    return legacy.is_object() && v != legacy.end() ? *v : nlohmann::json();
  };
  const std::string url = field("subscriptionUrl").is_string() ? field("subscriptionUrl").get<std::string>() : "";
  if (!hasConfig && url.empty()) {
    return false;
  }
  Profile profile;
  profile.id = legacy.is_object() && FindProfile(settings.profiles, "p1") == nullptr
                   ? std::string("p1")
                   : NewProfileId(settings.profiles, std::time(nullptr));
  profile.url = url;
  profile.name = UniqueProfileName(settings.profiles, DefaultProfileName(url));
  if (field("lastRefresh").is_number_integer()) {
    profile.lastRefresh = field("lastRefresh").get<std::int64_t>();
  }
  if (field("updateHours").is_number_integer()) {
    profile.updateHours = std::clamp(field("updateHours").get<int>(), 1, 24 * 7);
  }
  if (field("protocol").is_string() && settings.protocol.empty()) {
    settings.protocol = field("protocol").get<std::string>();
  }
  // Moved from before profiles: the one there was. Dropped in by hand: on
  // only if nothing else is - it doesn't join a running set by surprise.
  profile.enabled = legacy.is_object() || std::none_of(settings.profiles.begin(), settings.profiles.end(),
                                                       [](const Profile& p) { return p.enabled; });
  try {
    const std::filesystem::path dir = ProfileDir(profile.id);
    for (const wchar_t* name : {L"config.json", L"subscription.json", L"subscription.new.json"}) {
      const std::filesystem::path from = root / name;
      if (std::filesystem::is_regular_file(from, ec)) {
        THROW_IF_WIN32_BOOL_FALSE(MoveFileExW(from.c_str(), (dir / name).c_str(),
                                              MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED));
      }
    }
    // The old history goes with the old configuration.
    if (legacy.is_object() && std::filesystem::is_directory(root / L"history", ec) &&
        !std::filesystem::exists(dir / L"history", ec)) {
      std::filesystem::rename(root / L"history", dir / L"history", ec);
    }
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("moving the configuration into its profile failed");
    return false;  // tried again on the next start
  }
  settings.profiles.push_back(profile);
  return true;
}

}  // namespace

namespace {

// A secret for tray.json: encrypted for this Windows user (DPAPI), base64.
// Another user, or a copy of the file on another machine, can't read it.
std::string ProtectSecret(std::string_view secret) {
  DATA_BLOB in{.cbData = static_cast<DWORD>(secret.size()),
               .pbData = reinterpret_cast<BYTE*>(const_cast<char*>(secret.data()))};
  DATA_BLOB out{};
  if (secret.empty() || !CryptProtectData(&in, L"Sovereign", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
    return {};
  }
  const wil::unique_hlocal_ptr<BYTE> owned(out.pbData);
  return EncodeBase64(std::string_view(reinterpret_cast<const char*>(out.pbData), out.cbData));
}

std::string UnprotectSecret(std::string_view stored) {
  const auto blob = DecodeBase64(stored);
  if (!blob || blob->empty()) {
    return {};
  }
  DATA_BLOB in{.cbData = static_cast<DWORD>(blob->size()),
               .pbData = reinterpret_cast<BYTE*>(const_cast<char*>(blob->data()))};
  DATA_BLOB out{};
  if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
    return {};
  }
  const wil::unique_hlocal_ptr<BYTE> owned(out.pbData);
  return {reinterpret_cast<const char*>(out.pbData), out.cbData};
}

// tray.json's fields that are neither a configuration nor a secret. Field by
// field: one wrong type doesn't cost the others.
void ReadSimpleFields(TraySettings& settings, const nlohmann::json& json) {
  if (const auto v = json.find("appsMode"); v != json.end() && v->is_string()) {
    settings.appsMode = ParseAppsMode(v->get<std::string>());
  }
  if (const auto v = json.find("apps"); v != json.end() && v->is_array()) {
    for (const auto& app : *v) {
      if (app.is_string() && !app.get<std::string>().empty()) {
        settings.apps.push_back(app.get<std::string>());
      }
    }
  }
  if (const auto v = json.find("appPaths"); v != json.end() && v->is_object()) {
    for (const auto& [name, path] : v->items()) {
      if (path.is_string() && !path.get<std::string>().empty()) {
        SetAppPath(settings, name, path.get<std::string>());
      }
    }
  }

  if (const auto v = json.find("hideExitIp"); v != json.end() && v->is_boolean()) {
    settings.hideExitIp = v->get<bool>();
  }
  if (const auto v = json.find("delaysDetailed"); v != json.end() && v->is_boolean()) {
    settings.delaysDetailed = v->get<bool>();
  }
  if (const auto v = json.find("routeDetailed"); v != json.end() && v->is_boolean()) {
    settings.routeDetailed = v->get<bool>();
  }
  if (const auto v = json.find("serversByDelay"); v != json.end() && v->is_boolean()) {
    settings.serversByDelay = v->get<bool>();
  }
  if (const auto v = json.find("connectAtStartup"); v != json.end() && v->is_boolean()) {
    settings.connectAtStartup = v->get<bool>();
  }
  if (const auto v = json.find("pageSizes"); v != json.end() && v->is_object()) {
    for (const auto& [name, size] : v->items()) {
      if (!size.is_object()) {
        continue;
      }
      // DIPs a window can have: a broken file doesn't open one off every screen.
      const auto dip = [&size](const char* key) {
        const auto it = size.find(key);
        const int n = it != size.end() && it->is_number_integer() ? it->get<int>() : 0;
        return n >= 200 && n <= 10000 ? n : 0;
      };
      const TraySettings::PageSize page{dip("width"), dip("height")};
      if ((page.width != 0 || page.height != 0) &&
          std::ranges::none_of(settings.pageSizes, [&name](const auto& p) { return p.first == name; })) {
        settings.pageSizes.emplace_back(name, page);
      }
    }
  }
  if (const auto v = json.find("updates"); v != json.end() && v->is_string()) {
    settings.updates = ParseUpdateMode(v->get<std::string>());
  }
  if (const auto v = json.find("updateQuietMinutes"); v != json.end() && v->is_number_integer()) {
    settings.updateQuietMinutes = ClampQuietMinutes(v->get<int>());
  }
  // What the file says; nothing - a tray.json from before it was the default - off.
  bool killSwitch = false;
  if (const auto v = json.find("killSwitch"); v != json.end() && v->is_boolean()) {
    killSwitch = v->get<bool>();
  }
  if (const auto v = json.find("killSwitchChosen"); v != json.end() && v->is_boolean()) {
    settings.killSwitchChosen = v->get<bool>();
  }
  // Off, and not the user's doing: an update's leftover - the traffic went
  // around a dropped connection unasked. On, once; the user can say off again.
  settings.killSwitch = killSwitch || !settings.killSwitchChosen;
  settings.killSwitchTurnedOn = settings.killSwitch && !killSwitch;
  if (const auto v = json.find("lanClosed"); v != json.end() && v->is_boolean()) {
    settings.lanClosed = v->get<bool>();
  } else if (const auto old = json.find("killSwitchLan"); old != json.end() && old->is_boolean()) {
    // Before: the kill switch without the local network - the same wish.
    settings.lanClosed = killSwitch && !old->get<bool>();
  }
  if (const auto v = json.find("lanClosedAlways"); v != json.end() && v->is_boolean()) {
    settings.lanClosedAlways = v->get<bool>();
  }
  if (const auto v = json.find("lanAllowed"); v != json.end() && v->is_array()) {
    for (const auto& host : *v) {
      std::string address = Field<std::string>(host, "address", {});
      if (!address.empty() && settings.lanAllowed.size() < kMaxLanAllowed) {
        settings.lanAllowed.push_back({.address = std::move(address), .name = Field<std::string>(host, "name", {})});
      }
    }
  }
  if (const auto v = json.find("logLevel"); v != json.end() && v->is_string() && IsLogLevel(v->get<std::string>())) {
    settings.logLevel = v->get<std::string>();
  }
  if (const auto v = json.find("sharedRelay"); v != json.end() && v->is_boolean()) {
    settings.sharedRelay = v->get<bool>();
  }
}

// tray.json's own fields into `settings`. True: a configuration was adopted
// on the way (AdoptRootConfig), and tray.json is to be written.
bool ReadSettings(TraySettings& settings, const nlohmann::json& json) {
  if (!json.is_object()) {
    return AdoptRootConfig(settings, nlohmann::json());
  }
  // Field by field: one wrong type doesn't cost the others.
  if (const auto v = json.find("wantOn"); v != json.end() && v->is_boolean()) {
    settings.wantOn = v->get<bool>();
  }
  // 0.4.3 had one configuration in use ("activeProfile") and the server
  // pick in it; now all that are on run together, and the pick is one.
  std::string legacyActive;
  if (const auto v = json.find("activeProfile"); v != json.end() && v->is_string()) {
    legacyActive = v->get<std::string>();
  }
  const auto profiles = json.find("profiles");
  if (profiles != json.end()) {
    settings.profiles = ProfilesFromJson(*profiles, legacyActive);
  }
  // A subscription's address is its servers to anyone who has it: sealed.
  bool away = false;  // the service didn't answer for one: the rest aren't asked either
  for (Profile& profile : settings.profiles) {
    if (!profile.url.starts_with(kSealedField)) {
      if (!profile.url.empty()) {
        MarkPlain();  // from before sealing: the next save seals it
      }
      continue;
    }
    std::string stored = std::exchange(profile.url, {});
    std::expected<std::string, SealError> opened = std::unexpected(SealError::Unavailable);
    if (!away) {
      opened = OpenField(stored);
    }
    if (opened) {
      profile.url = std::move(*opened);
    } else if (opened.error() == SealError::Unavailable) {
      away = true;
      settings.locked.emplace_back(LockedUrlKey(profile.id), std::move(stored));
    }
  }
  if (const auto v = json.find("protocol"); v != json.end() && v->is_string()) {
    settings.protocol = v->get<std::string>();
  } else if (profiles != json.end() && profiles->is_array()) {
    for (const auto& entry : *profiles) {
      if (entry.is_object() && entry.value("id", nlohmann::json()) == legacyActive && entry.contains("protocol") &&
          entry["protocol"].is_string()) {
        settings.protocol = entry["protocol"].get<std::string>();
      }
    }
  }
  ReadSimpleFields(settings, json);
  if (const auto v = json.find("relay"); v != json.end() && v->is_object()) {
    const std::string url = Field<std::string>(*v, "url", {});
    const std::string stored = Field<std::string>(*v, "key", {});
    std::string key;
    if (stored.starts_with(kSealedField)) {
      if (auto opened = OpenField(stored)) {
        key = std::move(*opened);
      } else if (opened.error() == SealError::Unavailable && IsRelayUrl(url)) {
        settings.relayUrl = url;  // the key waits for the service (UnlockSettings)
        settings.locked.emplace_back(std::string(kLockedRelayKey), stored);
      }
    } else {
      key = UnprotectSecret(stored);  // this user's DPAPI: before sealing, or the service didn't answer
      if (!key.empty()) {
        MarkPlain();
      }
    }
    if (IsRelayUrl(url) && IsRelayKey(key)) {
      settings.relayUrl = url;
      settings.relayKey = key;
    }
  }
  const bool adopted = AdoptRootConfig(settings, profiles == json.end() ? json : nlohmann::json());
  if (const auto v = json.find("routing"); v != json.end()) {
    settings.routing = RoutingFromJson(*v);
    // The WARP device: sealed whole (a string), or an object from before sealing.
    if (const auto warp = v->find("warpAccount"); warp != v->end() && warp->is_string()) {
      if (const std::string stored = warp->get<std::string>(); stored.starts_with(kSealedField)) {
        if (auto opened = OpenField(stored)) {
          settings.routing.warpAccount = WarpFromJson(nlohmann::json::parse(*opened, nullptr, false));
        } else if (opened.error() == SealError::Unavailable) {
          settings.locked.emplace_back(std::string(kLockedWarpAccount), stored);  // UnlockSettings
        }
      }
    } else if (settings.routing.warpAccount) {
      MarkPlain();  // from before sealing: the next save seals it
    }
  } else {
    // Routing is the client's now: its defaults, and the rules the
    // configurations had (a subscription's "these sites directly").
    for (const Profile& profile : settings.profiles) {
      try {
        if (const auto config = LoadConfig(ProfileDir(profile.id))) {
          MergeRules(settings.routing.rules, ImportRules(*config));
        }
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("reading a configuration's rules failed");
      }
    }
  }
  MoveAppsToRules(settings);
  return adopted;
}

}  // namespace

TraySettings LoadSettings() {
  const std::filesystem::path data = DataDir();
  DropTornWrites(data);
  const auto parsed = [](const std::optional<std::string>& text) {
    return text ? nlohmann::json::parse(*text, nullptr, /*allow_exceptions=*/false) : nlohmann::json();
  };
  TraySettings settings;
  const auto text = ReadTextPatiently(data / kSettingsName);
  auto json = parsed(text);
  if (json.is_object()) {
    KeepCopy(json, *text);  // the first start with one; or the copy is what got damaged
  } else {
    json = parsed(ReadTextPatiently(data / kCopyName));
    if (json.is_object()) {
      settings.loaded = TraySettings::Loaded::FromCopy;
    } else if (text) {
      settings.loaded = TraySettings::Loaded::Lost;
    }
  }
  if (ReadSettings(settings, json)) {
    try {
      // tray.json knows the profile now: nothing is moved twice. After all of
      // it is read: written before its routing was, it lost the rules and WARP
      // to a tray that didn't get to its next save.
      SaveSettings(settings);
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("saving tray.json after moving the configuration failed");
    }
  }
  return settings;
}

void MoveAppsToRules(TraySettings& settings) {
  if (settings.appsMode != AppsMode::Exclude) {
    return;  // only the listed through the proxy: a mode of its own, kept as it is
  }
  for (std::string& app : settings.apps) {
    MergeRules(settings.routing.rules,
               {RouteRule{.domains = {}, .keywords = {}, .ips = {}, .processes = {std::move(app)},
                          .action = RouteRule::Action::Direct, .name = {}}});
  }
  settings.apps.clear();
}

nlohmann::json SettingsToJson(const TraySettings& settings) {
  nlohmann::json json;
  json["wantOn"] = settings.wantOn;
  json["profiles"] = ProfilesToJson(settings.profiles);
  json["protocol"] = settings.protocol;
  json["routing"] = RoutingToJson(settings.routing);
  json["appsMode"] = std::string(AppsModeName(settings.appsMode));
  json["apps"] = settings.apps;
  json["appPaths"] = nlohmann::json::object();
  for (const auto& [app, path] : settings.appPaths) {
    json["appPaths"][app] = path;
  }

  json["hideExitIp"] = settings.hideExitIp;
  json["delaysDetailed"] = settings.delaysDetailed;
  json["routeDetailed"] = settings.routeDetailed;
  json["serversByDelay"] = settings.serversByDelay;
  json["connectAtStartup"] = settings.connectAtStartup;
  if (!settings.pageSizes.empty()) {
    json["pageSizes"] = nlohmann::json::object();
    for (const auto& [name, size] : settings.pageSizes) {
      json["pageSizes"][name] = {{"width", size.width}, {"height", size.height}};
    }
  }
  json["updates"] = std::string(UpdateModeName(settings.updates));
  json["updateQuietMinutes"] = settings.updateQuietMinutes;
  json["logLevel"] = settings.logLevel;
  json["killSwitch"] = settings.killSwitch;
  json["killSwitchChosen"] = settings.killSwitchChosen;
  json["lanClosed"] = settings.lanClosed;
  json["lanClosedAlways"] = settings.lanClosedAlways;
  json["lanAllowed"] = nlohmann::json::array();
  for (const LanHost& host : settings.lanAllowed) {
    json["lanAllowed"].push_back({{"address", host.address}, {"name", host.name}});
  }
  if (settings.sharedRelay) {
    json["sharedRelay"] = true;
  }
  if (!settings.relayUrl.empty() && !settings.relayKey.empty()) {
    json["relay"] = {{"url", settings.relayUrl}, {"key", settings.relayKey}};
  }
  return json;
}

TraySettings SettingsFromJson(const nlohmann::json& json) {
  TraySettings settings;
  if (!json.is_object()) {
    return settings;
  }
  if (const auto v = json.find("wantOn"); v != json.end() && v->is_boolean()) {
    settings.wantOn = v->get<bool>();
  }
  if (const auto v = json.find("profiles"); v != json.end()) {
    settings.profiles = ProfilesFromJson(*v, {});
  }
  settings.protocol = Field<std::string>(json, "protocol", {});
  ReadSimpleFields(settings, json);
  settings.killSwitchTurnedOn = false;  // an update's doing: only a load of this PC's own says it
  if (const auto v = json.find("relay"); v != json.end() && v->is_object()) {
    std::string url = Field<std::string>(*v, "url", {});
    std::string key = Field<std::string>(*v, "key", {});
    if (IsRelayUrl(url) && IsRelayKey(key)) {
      settings.relayUrl = std::move(url);
      settings.relayKey = std::move(key);
    }
  }
  if (const auto v = json.find("routing"); v != json.end()) {
    settings.routing = RoutingFromJson(*v);
  }
  MoveAppsToRules(settings);
  return settings;
}

void SaveSettings(const TraySettings& settings, Flush how) {
  nlohmann::json json = SettingsToJson(settings);
  for (auto& entry : json["profiles"]) {
    const std::string url = Field<std::string>(entry, "url", {});
    if (url.empty()) {
      if (const std::string* locked = LockedValue(settings, LockedUrlKey(Field<std::string>(entry, "id", {})))) {
        entry["url"] = *locked;  // as it was: the service will open it
      }
    } else if (auto sealed = SealField(url)) {
      entry["url"] = std::move(*sealed);
    } else {
      MarkPlain();
    }
  }
  if (settings.routing.warpAccount) {
    if (auto sealed = SealField(json["routing"]["warpAccount"].dump())) {
      json["routing"]["warpAccount"] = std::move(*sealed);
    } else {
      MarkPlain();
    }
  } else if (const std::string* locked = LockedValue(settings, kLockedWarpAccount)) {
    json["routing"]["warpAccount"] = *locked;  // as it was: the service will open it
  }
  if (!settings.relayUrl.empty() && !settings.relayKey.empty()) {
    auto key = SealField(settings.relayKey);
    if (!key) {
      key = ProtectSecret(settings.relayKey);  // this user's DPAPI meanwhile
      MarkPlain();
    }
    json["relay"]["key"] = std::move(*key);
  } else if (const std::string* locked = LockedValue(settings, kLockedRelayKey);
             locked != nullptr && !settings.relayUrl.empty()) {
    json["relay"] = {{"url", settings.relayUrl}, {"key", *locked}};
  }
  // Names came from subscription servers: not UTF-8 must not throw.
  const std::string text = json.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
  WriteWhole(DataDir() / kSettingsName, text, how);
  if (how == Flush::Now) {
    KeepCopy(json, text);
  }
}

std::filesystem::path RuleSetPath(const std::string& tag, std::string_view extension) {
  THROW_HR_IF(E_INVALIDARG, !IsProfileId(tag));  // the same safe-name rule: [a-z0-9-]
  return Made(DataPath() / L"rules") / std::filesystem::path(tag + std::string(extension));
}

void SaveRuleSet(const std::string& tag, const std::string& bytes, std::string_view extension) {
  WriteWhole(RuleSetPath(tag, extension), bytes);
}

std::optional<std::chrono::hours> RuleSetAge(const std::string& tag, std::string_view extension) {
  std::error_code ec;
  const auto written = std::filesystem::last_write_time(RuleSetPath(tag, extension), ec);
  if (ec) {
    return std::nullopt;
  }
  const auto age =
      std::chrono::duration_cast<std::chrono::hours>(std::filesystem::file_time_type::clock::now() - written);
  // Written by a clock that was ahead and has been set right: how old it is isn't known, and it
  // wouldn't be fetched again until that day comes.
  return age < std::chrono::hours(0) ? std::chrono::hours::max() : age;
}

std::string LoadWayHistory() { return ReadTextPatiently(DataDir() / L"way-history.json").value_or(std::string()); }

void SaveWayHistory(const std::string& text) { WriteWhole(DataDir() / L"way-history.json", text); }

std::filesystem::path ProfileDir(const std::string& id) {
  THROW_HR_IF(E_INVALIDARG, !IsProfileId(id));
  return Made(DataPath() / L"profiles" / std::filesystem::path(id));
}

void RemoveProfileDir(const std::string& id) {
  THROW_HR_IF(E_INVALIDARG, !IsProfileId(id));
  std::error_code ec;
  const std::filesystem::path dir = DataDir() / L"profiles" / std::filesystem::path(id);
  std::filesystem::remove_all(dir, ec);
  THROW_HR_IF(HRESULT_FROM_WIN32(ec.value()), ec.operator bool());
  const std::scoped_lock lock(Seal().mutex);
  std::erase_if(Seal().files, [&](const auto& entry) { return entry.first.parent_path() == dir; });
}

std::optional<std::string> LoadConfig(const std::filesystem::path& dir) { return ReadSecret(dir / L"config.json"); }

void SaveConfig(const std::filesystem::path& dir, const std::string& text) {
  WriteSecret(dir / L"config.json", text, /*remember=*/true);
}

std::optional<std::string> LoadOriginal(const std::filesystem::path& dir) {
  return ReadSecret(dir / L"subscription.json");
}

void SaveOriginal(const std::filesystem::path& dir, const std::string& text) {
  WriteSecret(dir / L"subscription.json", text, /*remember=*/true);
}

std::optional<std::string> LoadPending(const std::filesystem::path& dir) {
  return ReadSecret(dir / L"subscription.new.json");
}

void SavePending(const std::filesystem::path& dir, const std::string& text) {
  WriteSecret(dir / L"subscription.new.json", text, /*remember=*/true);
}

void ClearPending(const std::filesystem::path& dir) {
  std::error_code ec;
  std::filesystem::remove(dir / L"subscription.new.json", ec);  // no file: false, not an error
  THROW_HR_IF(HRESULT_FROM_WIN32(ec.value()), ec.operator bool());
  ForgetFile(dir / L"subscription.new.json");
}

void ClearOriginal(const std::filesystem::path& dir) {
  std::error_code ec;
  std::filesystem::remove(dir / L"subscription.json", ec);  // no file: false, not an error
  THROW_HR_IF(HRESULT_FROM_WIN32(ec.value()), ec.operator bool());
  ForgetFile(dir / L"subscription.json");
}

namespace {

// `stored` - sealed already, or not - as base\history\<UTC time>.json; the
// oldest beyond kHistoryKeep dropped.
void WriteHistory(const std::filesystem::path& base, const std::string& stored) {
  const std::filesystem::path dir = base / L"history";
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  THROW_HR_IF(HRESULT_FROM_WIN32(ec.value()), ec.operator bool());
  // The name is the time to a millisecond, and several removed at once (a
  // restore) come faster than that: the next one free, not one over another.
  std::filesystem::path path;
  for (auto time = std::chrono::floor<std::chrono::milliseconds>(std::chrono::system_clock::now());;
       time += std::chrono::milliseconds(1)) {
    const auto day = std::chrono::floor<std::chrono::days>(time);
    const std::chrono::year_month_day date(day);
    const std::chrono::hh_mm_ss ofDay(time - day);
    path = dir / std::format(L"{:04}{:02}{:02}-{:02}{:02}{:02}-{:03}.json", static_cast<int>(date.year()),
                             static_cast<unsigned>(date.month()), static_cast<unsigned>(date.day()),
                             ofDay.hours().count(), ofDay.minutes().count(), ofDay.seconds().count(),
                             ofDay.subseconds().count());
    if (!std::filesystem::exists(path, ec)) {
      break;
    }
  }
  WriteWhole(path, stored);

  // The names sort by time: drop the oldest - never the one just written, which
  // a clock set back makes the oldest. A file that won't go stays for the next
  // time.
  std::vector<std::filesystem::path> others;
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    if (entry.path().extension() == L".json" && entry.path().filename() != path.filename()) {
      others.push_back(entry.path());
    }
  }
  std::sort(others.begin(), others.end());
  for (std::size_t i = 0; i + (kHistoryKeep - 1) < others.size(); ++i) {
    std::filesystem::remove(others[i], ec);
  }
}

}  // namespace

void SaveHistory(const std::filesystem::path& base, const std::string& text) {
  const auto sealed = SealedFile(text);
  WriteHistory(base, sealed ? *sealed : text);
  if (!sealed && text.size() <= ipc::kMaxSealBytes) {
    MarkPlain();
  }
}

std::vector<std::filesystem::path> ListHistory(const std::filesystem::path& dir) {
  std::vector<std::filesystem::path> files;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(dir / L"history", ec)) {
    if (entry.path().extension() == L".json") {
      files.push_back(entry.path());
    }
  }
  std::sort(files.rbegin(), files.rend());  // the names sort by time
  return files;
}

std::optional<std::string> LoadPast(const std::filesystem::path& path) {
  auto text = ReadSecret(path);
  ForgetFile(path);
  return text;
}

void ArchiveConfig(const std::filesystem::path& dir) {
  const auto stored = ReadTextPatiently(dir / L"config.json");  // what isn't kept now is gone with its folder
  if (!stored) {
    return;
  }
  WriteHistory(DataDir(), *stored);
  if (!stored->starts_with(kSealedHeader) && stored->size() <= ipc::kMaxSealBytes) {
    MarkPlain();
  }
}

bool SealLeftovers() {
  if (!CanSeal()) {
    return true;
  }
  SealState& state = Seal();
  {
    const std::scoped_lock lock(state.mutex);
    state.plainLeft = false;
  }
  bool sealedAll = true;
  // One file, if it's in the clear; `remember` as WriteSecret's.
  const auto sealOne = [&](const std::filesystem::path& path, bool remember) {
    std::optional<std::string> text;
    try {
      text = ReadText(path);
    } catch (const FileBusy&) {
      sealedAll = false;  // whether it's in the clear isn't known: looked at again
      return;
    }
    if (!text || text->starts_with(kSealedHeader) || text->size() > ipc::kMaxSealBytes) {
      return;
    }
    auto sealed = SealedFile(*text);
    if (!sealed) {
      sealedAll = false;
      return;
    }
    try {
      WriteWhole(path, *sealed);
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("sealing a configuration file failed");
      sealedAll = false;
      return;
    }
    if (remember) {
      const std::scoped_lock lock(state.mutex);
      state.files.insert_or_assign(path, std::pair(std::move(*sealed), std::optional(*text)));
    }
  };
  const auto sealHistory = [&](const std::filesystem::path& base) {
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(base / L"history", ec)) {
      if (entry.path().extension() == L".json") {
        sealOne(entry.path(), false);
      }
    }
  };
  const std::filesystem::path data = DataDir();
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(data / L"profiles", ec)) {
    if (!entry.is_directory(ec)) {
      continue;
    }
    for (const wchar_t* name : {L"config.json", L"subscription.json", L"subscription.new.json"}) {
      sealOne(entry.path() / name, true);
    }
    sealHistory(entry.path());
  }
  sealHistory(data);
  if (!sealedAll) {
    const std::scoped_lock lock(state.mutex);
    state.plainLeft = true;
  }
  return sealedAll;
}

bool UnlockSettings(TraySettings& settings) {
  bool changed = false;
  for (auto it = settings.locked.begin(); it != settings.locked.end();) {
    auto opened = OpenField(it->second);
    if (!opened && opened.error() == SealError::Unavailable) {
      break;  // still not answering: the rest wait too
    }
    if (opened && it->first == kLockedRelayKey) {
      if (settings.relayKey.empty() && IsRelayUrl(settings.relayUrl) && IsRelayKey(*opened)) {
        settings.relayKey = std::move(*opened);
      }
    } else if (opened && it->first == kLockedWarpAccount) {
      if (!settings.routing.warpAccount) {
        settings.routing.warpAccount = WarpFromJson(nlohmann::json::parse(*opened, nullptr, false));
      }
    } else if (opened && it->first.starts_with(kLockedUrlPrefix)) {
      Profile* profile = FindProfile(settings.profiles, std::string_view(it->first).substr(kLockedUrlPrefix.size()));
      if (profile != nullptr && profile->url.empty()) {
        profile->url = std::move(*opened);
      }
    }
    it = settings.locked.erase(it);  // opened, or refused: gone either way
    changed = true;
  }
  return changed;
}

}  // namespace sovereign::tray
