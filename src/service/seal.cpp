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

std::optional<std::string> DpapiSealer::Unseal(std::string_view blob, std::string_view owner) {
  if (!IsOwner(owner) || blob.empty() || blob.size() > 0x7FFF'FFFF) {
    return std::nullopt;
  }
  const std::string entropyText = Entropy(owner);
  DATA_BLOB in = Blob(blob.data(), blob.size());
  DATA_BLOB entropy = Blob(entropyText.data(), entropyText.size());
  DATA_BLOB out{};
  if (!CryptUnprotectData(&in, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
    return std::nullopt;
  }
  const wil::unique_hlocal opened(out.pbData);
  // Wiped before it goes back to the heap: the caller keeps its own copy.
  std::string data(reinterpret_cast<const char*>(out.pbData), out.cbData);
  SecureZeroMemory(out.pbData, out.cbData);
  return data;
}

}  // namespace sovereign::service
