#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "seal.h"

#include <windows.h>
#include <dpapi.h>

#include <wil/resource.h>

#include <cstddef>
#include <string>

namespace sovereign::service {

namespace {

// Mixed with the owner's SID into the encryption: another program's DPAPI blob
// of the same account isn't taken for ours, nor one user's for another's.
constexpr std::string_view kEntropy = "sovereign seal v1";

DATA_BLOB Blob(const void* data, std::size_t size) {
  return DATA_BLOB{.cbData = static_cast<DWORD>(size), .pbData = static_cast<BYTE*>(const_cast<void*>(data))};
}

// An owner is a SID string ("S-1-5-21-..."): nothing else is sealed for.
bool IsOwner(std::string_view owner) {
  if (owner.size() < 4 || owner.size() > 200 || !owner.starts_with("S-1-")) {
    return false;
  }
  for (const char c : owner) {
    if ((c < '0' || c > '9') && c != '-' && c != 'S') {
      return false;
    }
  }
  return true;
}

std::string Entropy(std::string_view owner) {
  std::string entropy(kEntropy);
  entropy += '\0';
  entropy += owner;
  return entropy;
}

}  // namespace

std::optional<std::string> DpapiSealer::Seal(std::string_view data, std::string_view owner) {
  if (!IsOwner(owner) || data.size() > 0x7FFF'FFFF) {
    return std::nullopt;
  }
  const std::string entropyText = Entropy(owner);
  DATA_BLOB in = Blob(data.data(), data.size());
  DATA_BLOB entropy = Blob(entropyText.data(), entropyText.size());
  DATA_BLOB out{};
  if (!CryptProtectData(&in, L"Sovereign", &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
    return std::nullopt;
  }
  const wil::unique_hlocal sealed(out.pbData);
  return std::string(reinterpret_cast<const char*>(out.pbData), out.cbData);
}

// Listed are the errors of the moment, not the refusals: DPAPI names a refusal
// in too many ways (ERROR_INVALID_DATA, NTE_BAD_KEY_STATE, a master key that
// isn't there...), and one taken for "not now" would be asked again for ever.
UnsealError UnsealErrorOf(unsigned long error) {
  switch (error) {
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
    case ERROR_NO_SYSTEM_RESOURCES:
    case ERROR_NOT_ENOUGH_QUOTA:
    case ERROR_COMMITMENT_LIMIT:
    case ERROR_TOO_MANY_OPEN_FILES:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
    case ERROR_BUSY:
    case ERROR_IO_DEVICE:
    case ERROR_NOT_READY:
    case ERROR_SHUTDOWN_IN_PROGRESS:
    case ERROR_TIMEOUT:
    // LSA's side of it, over RPC.
    case RPC_S_SERVER_UNAVAILABLE:
    case RPC_S_SERVER_TOO_BUSY:
    case RPC_S_CALL_FAILED:
    case RPC_S_CALL_FAILED_DNE:
    case RPC_S_OUT_OF_RESOURCES:
    case RPC_S_UNKNOWN_IF:
    case RPC_S_NOT_LISTENING:
      return UnsealError::NotNow;
    default:
      return UnsealError::Refused;
  }
}

std::expected<std::string, UnsealError> DpapiSealer::Unseal(std::string_view blob, std::string_view owner) {
  if (!IsOwner(owner) || blob.empty() || blob.size() > 0x7FFF'FFFF) {
    return std::unexpected(UnsealError::Refused);
  }
  const std::string entropyText = Entropy(owner);
  DATA_BLOB in = Blob(blob.data(), blob.size());
  DATA_BLOB entropy = Blob(entropyText.data(), entropyText.size());
  DATA_BLOB out{};
  if (!CryptUnprotectData(&in, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
    return std::unexpected(UnsealErrorOf(GetLastError()));
  }
  const wil::unique_hlocal opened(out.pbData);
  // Wiped before it goes back to the heap: the caller keeps its own copy.
  std::string data(reinterpret_cast<const char*>(out.pbData), out.cbData);
  SecureZeroMemory(out.pbData, out.cbData);
  return data;
}

}  // namespace sovereign::service
