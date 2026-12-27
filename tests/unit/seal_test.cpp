// DpapiSealer (src/service/seal.h) with the real DPAPI - as the user running
// the test, where the service has SYSTEM's key: a sealed file opens again for
// its owner, and for no one else, and not once altered.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <exception>
#include <iostream>
#include <optional>
#include <string>

#include "check.h"
#include "seal.h"

namespace {

using sovereign::service::DpapiSealer;

constexpr char kOwner[] = "S-1-5-21-1004336348-1177238915-682003330-1001";
constexpr char kOther[] = "S-1-5-21-1004336348-1177238915-682003330-1002";

void TestRoundTrip() {
  DpapiSealer sealer;
  const std::string secret = R"({"outbounds":[{"type":"vless","uuid":"0b1a7c2e-...","password":"hunter2"}]})";
  const auto blob = sealer.Seal(secret, kOwner);
  CHECK(blob.has_value());
  if (!blob) {
    return;
  }
  CHECK(blob->find("hunter2") == std::string::npos);
  CHECK(sealer.Unseal(*blob, kOwner) == secret);

  // Twice the same text: two different blobs (DPAPI salts each), both open.
  const auto again = sealer.Seal(secret, kOwner);
  CHECK(again.has_value() && *again != *blob && sealer.Unseal(*again, kOwner) == secret);

  // Bytes, not only text.
  std::string bytes;
  for (int i = 0; i < 256; ++i) {
    bytes += static_cast<char>(i);
  }
  const auto binary = sealer.Seal(bytes, kOwner);
  CHECK(binary.has_value() && sealer.Unseal(binary.value_or(""), kOwner) == bytes);
}

void TestRefused() {
  DpapiSealer sealer;
  const auto blob = sealer.Seal("secret", kOwner);
  CHECK(blob.has_value());
  if (!blob) {
    return;
  }
  // Sealed for another user: doesn't open for this one.
  CHECK(!sealer.Unseal(*blob, kOther).has_value());

  // Altered anywhere - the header, the middle, the MAC at the end: nothing.
  for (const std::size_t at : {std::size_t{0}, blob->size() / 2, blob->size() - 1}) {
    std::string altered = *blob;
    altered[at] = static_cast<char>(altered[at] ^ 0x01);
    CHECK(!sealer.Unseal(altered, kOwner).has_value());
  }
  CHECK(!sealer.Unseal(blob->substr(0, blob->size() - 1), kOwner).has_value());
  CHECK(!sealer.Unseal("", kOwner).has_value());
  CHECK(!sealer.Unseal("not a blob at all", kOwner).has_value());

  // An owner must be a SID: no sealing for "" or anything else.
  CHECK(!sealer.Seal("secret", "").has_value());
  CHECK(!sealer.Seal("secret", "Everyone").has_value());
  CHECK(!sealer.Unseal(*blob, "").has_value());

  // Each of them for good, whatever words DPAPI has for it.
  using sovereign::service::UnsealError;
  CHECK(sealer.Unseal(*blob, kOther).error_or(UnsealError::NotNow) == UnsealError::Refused);
  CHECK(sealer.Unseal("not a blob at all", kOwner).error_or(UnsealError::NotNow) == UnsealError::Refused);
  CHECK(sealer.Unseal(blob->substr(0, blob->size() - 1), kOwner).error_or(UnsealError::NotNow) == UnsealError::Refused);
}

// An error of the moment isn't a refusal: the tray gives a refused file up.
void TestNotNow() {
  using sovereign::service::UnsealError;
  using sovereign::service::UnsealErrorOf;
  for (const DWORD error : {ERROR_NOT_ENOUGH_MEMORY, ERROR_OUTOFMEMORY, ERROR_NO_SYSTEM_RESOURCES,
                            ERROR_SHARING_VIOLATION, ERROR_SHUTDOWN_IN_PROGRESS}) {
    CHECK(UnsealErrorOf(error) == UnsealError::NotNow);
  }
  CHECK(UnsealErrorOf(RPC_S_SERVER_UNAVAILABLE) == UnsealError::NotNow);
  CHECK(UnsealErrorOf(RPC_S_CALL_FAILED) == UnsealError::NotNow);
  for (const DWORD error : {ERROR_INVALID_DATA, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER}) {
    CHECK(UnsealErrorOf(error) == UnsealError::Refused);
  }
  CHECK(UnsealErrorOf(static_cast<DWORD>(NTE_BAD_KEY_STATE)) == UnsealError::Refused);
}
}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestRoundTrip();
    TestRefused();
    TestNotNow();
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 2;
  }
  if (sovereign::test::Failures() != 0) {
    return 1;
  }
  std::cout << "OK\n";
  return 0;
}
