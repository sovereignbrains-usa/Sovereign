#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

// The tray's files at rest - the configs with the servers' passwords and keys,
// the subscription links - sealed so that only this service opens them again
// (seal/unseal on the control pipe, control.h).
//
// Why not the tray's own DPAPI: a file encrypted for the Windows user opens
// for every program that user runs - a stealer started from Downloads calls
// CryptUnprotectData and has it, like Chrome's passwords before App-Bound
// Encryption (2024). Here the key is SYSTEM's: the file opens only through the
// service, and the service answers only the installed tray or an elevated
// process (pipe_access.h) - the same line WireGuard draws (its configs are
// SYSTEM's alone, the tray asks the service).
//
// What it doesn't stop: code running inside the tray (injected into it, or
// the tray started under a debugger), and an administrator.
//
// A blob is bound to the Windows user it was sealed for (`owner`, a SID
// string): another account's tray, or the same files copied to another user,
// gets nothing - nor does another machine (SYSTEM's DPAPI key is this
// Windows installation's).

namespace sovereign::service {

// Why a blob didn't open. The tray gives up a file that is Refused, so only
// what trying again can't change is that.
enum class UnsealError : std::uint8_t {
  Refused,  // not a blob, altered, another owner's or another machine's
  NotNow,   // Windows couldn't just now: no memory, its key service not answering
};

class ISealer {
 public:
  ISealer() = default;
  virtual ~ISealer() = default;
  ISealer(const ISealer&) = delete;
  ISealer& operator=(const ISealer&) = delete;
  ISealer(ISealer&&) = delete;
  ISealer& operator=(ISealer&&) = delete;

  // `data` sealed for `owner`; nullopt if it couldn't be.
  [[nodiscard]] virtual std::optional<std::string> Seal(std::string_view data, std::string_view owner) = 0;
  // What Seal(data, owner) sealed, or why it didn't open.
  [[nodiscard]] virtual std::expected<std::string, UnsealError> Unseal(std::string_view blob,
                                                                       std::string_view owner) = 0;
};

// What CryptUnprotectData's `error` (GetLastError) says: of the blob, or only
// of the moment.
[[nodiscard]] UnsealError UnsealErrorOf(unsigned long error);

// DPAPI under the service's account (LocalSystem), in its user scope - not
// CRYPTPROTECT_LOCAL_MACHINE, which any process on the machine can open. The
// owner's SID is mixed into the entropy. In tests, run as an ordinary user,
// it is that user's key instead: the same code, a different master key.
class DpapiSealer final : public ISealer {
 public:
  [[nodiscard]] std::optional<std::string> Seal(std::string_view data, std::string_view owner) override;
  [[nodiscard]] std::expected<std::string, UnsealError> Unseal(std::string_view blob, std::string_view owner) override;
};

}  // namespace sovereign::service
