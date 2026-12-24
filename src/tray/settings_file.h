#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "settings.h"

// "Сохранить в файл" and "Восстановить из файла" (Settings, the Computer): all
// that Sovereign is to its user in one file - after a reinstall of Windows, or
// on another PC. A copy of %LOCALAPPDATA%\Sovereign doesn't do for it: what's
// secret there is sealed to this Windows (settings.h).
//
// In it: the configurations with their links and configs, the pick, the
// routing, the programs, the protection, the relay with its key, the WARP
// device, the start at sign-in. Not in it: the journal, what was measured,
// the lists (fetched again), the windows' sizes, and a server's ssh key - it
// can't leave this PC's TPM.
//
// All of that is keys, and the file goes about on sticks and in clouds: it is
// always encrypted, with a password the user makes up. Text, one line of
// header and one of base64:
//
//   sovereign-settings/1
//   [iterations, u32 big-endian][salt 16][nonce 12][tag 16][ciphertext]
//
// AES-256-GCM, its key PBKDF2-HMAC-SHA512 of the password; the header, the
// iterations and the salt are authenticated with it. Inside is JSON:
//
//   {"sovereign": 1, "version": "0.6.96", "saved": <unix>, "autostart": true,
//    "settings": {tray.json, the secrets in the clear},
//    "configs": {"<id>": {"config": "...", "subscription": "..."}}}
//
// Unit-tested in tests/unit/settings_file_test.cpp.

namespace sovereign::tray {

// A configuration's files (settings.h ProfileDir): config.json and the
// subscription it's based on.
struct ProfileFiles {
  std::string id;
  std::optional<std::string> config;
  std::optional<std::string> original;
};

struct SettingsFile {
  std::string version;     // the Sovereign that wrote it
  std::int64_t saved = 0;  // unix seconds
  bool autostart = false;  // started at sign-in there
  TraySettings settings;
  std::vector<ProfileFiles> configs;
};

enum class SettingsFileTrouble : std::uint8_t {
  NotOurs,   // no such file
  Newer,     // a later Sovereign's: this one can't read it
  Password,  // the password is wrong - or the file is damaged: no telling which
  Broken,    // it opened, and what's inside isn't settings
};

inline constexpr std::size_t kMinFilePassword = 8;  // characters
inline constexpr std::uint32_t kFileIterations = 1'000'000;  // about half a second here
inline constexpr std::size_t kMaxSettingsFile = std::size_t{256} * 1024 * 1024;

// Whose file it is by its first line, before any password is asked: nullopt
// is one this version reads.
[[nodiscard]] std::optional<SettingsFileTrouble> LooksLikeSettingsFile(std::string_view bytes);

// The file's bytes. `password` in UTF-8. Throws if the system's cryptography fails.
[[nodiscard]] std::string SealSettingsFile(const SettingsFile& file, std::string_view password,
                                           std::uint32_t iterations = kFileIterations);
// And back. What's inside is checked as anything from outside: a link that
// isn't https goes, a config that isn't one goes with its configuration (a
// subscription's is fetched again).
[[nodiscard]] std::expected<SettingsFile, SettingsFileTrouble> OpenSettingsFile(std::string_view bytes,
                                                                                std::string_view password);

// Whether it matters if this PC is the same one moved or a second one: the
// file has what a server tells devices by - a subscription's device id, the
// WARP device - and this PC doesn't have it already.
[[nodiscard]] bool TellsDevice(const SettingsFile& file, const TraySettings& now);

// What's in it, for the question before it's taken: "3 конфигурации, 12
// правил, 8 приложений" - only what there is; "" for none of that.
[[nodiscard]] std::string WhatsInside(const SettingsFile& file);

enum class RestoreMode : std::uint8_t {
  Replace,  // this PC becomes what's in the file
  Add,      // what isn't here yet is added; what is stays as it is
};

struct RestorePlan {
  TraySettings settings;              // to save
  std::vector<ProfileFiles> files;    // to write first, under ids nothing has
  std::vector<std::string> removed;   // configurations to archive and remove last
  std::size_t added = 0;              // configurations taken from the file
};
// What restoring `file` over `now` (with its configurations' files) comes to.
// `secondPc`: the other PC goes on - the subscriptions' device ids and the
// WARP device stay its own, new ones are made here. `seed`: the time, for the ids.
[[nodiscard]] RestorePlan PlanRestore(const TraySettings& now, const std::vector<ProfileFiles>& nowFiles,
                                      SettingsFile file, RestoreMode mode, bool secondPc, std::int64_t seed);

}  // namespace sovereign::tray
