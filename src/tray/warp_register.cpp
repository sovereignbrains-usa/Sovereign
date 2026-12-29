#include "warp_register.h"

// windows.h's min/max macros break std::min/max (clang-tidy in CI doesn't see
// the global NOMINMAX for every file).
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <random>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>

#include "fetch.h"
#include "share_links.h"
#include "x25519.h"

namespace sovereign::tray {

namespace {

constexpr std::size_t kMaxAnswer = std::size_t{64} * 1024;

// The API's words are ASCII: its address, a device's id and token.
std::wstring Wide(std::string_view ascii) {
  std::wstring out;
  out.reserve(ascii.size());
  for (const char c : ascii) {
    out += static_cast<wchar_t>(static_cast<unsigned char>(c));
  }
  return out;
}

std::string Base64(const X25519Key& key) { return EncodeBase64(std::string(key.begin(), key.end())); }

X25519Key RandomKey() {
  std::random_device random;  // the system's CSPRNG with MSVC (rand_s)
  X25519Key key{};
  for (std::size_t i = 0; i < key.size(); i += 4) {
    const unsigned int word = random();
    for (std::size_t b = 0; b < 4; ++b) {
      key[i + b] = static_cast<std::uint8_t>(word >> (8 * b));
    }
  }
  return key;
}

std::wstring Headers() {
  return L"Content-Type: application/json; charset=UTF-8\r\nCF-Client-Version: " + Wide(kWarpClientVersion);
}

// A request about a device there is already, signed with its token.
int SendAbout(const WarpAccount& account, const wchar_t* method, std::string_view body, const std::stop_token& stop = {}) {
  const auto answer = HttpsSend(Wide(kWarpRegisterUrl) + L"/" + Wide(account.id), Wide(kWarpUserAgent), method, body,
                                Headers() + L"\r\nAuthorization: Bearer " + Wide(account.token), kMaxAnswer, stop);
  return answer ? answer->status : 0;
}

}  // namespace

std::expected<WarpAccount, int> RegisterWarpDevice(const std::stop_token& stop) {
  const X25519Key privateKey = RandomKey();
  SYSTEMTIME now{};
  GetSystemTime(&now);
  const std::string tos = std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", now.wYear, now.wMonth, now.wDay,
                                      now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);
  const auto answer = HttpsSend(Wide(kWarpRegisterUrl), Wide(kWarpUserAgent), L"POST",
                                WarpRegisterBody(Base64(X25519Public(privateKey)), tos), Headers(), kMaxAnswer, stop);
  if (!answer) {
    return std::unexpected(0);
  }
  const bool took = answer->status >= 200 && answer->status <= 299;
  auto account = took ? ParseWarpRegistration(answer->body, Base64(privateKey)) : std::nullopt;
  if (!account) {
    // Made all the same, and no use to us: off the books again, or every try would leave another one there.
    if (const auto made = took ? WarpDeviceIn(answer->body) : std::nullopt) {
      [[maybe_unused]] const int deleted = DeleteWarpDevice(*made, stop);
    }
    return std::unexpected(answer->status);
  }
  // Switched on, as the official client does next; a failure here isn't
  // fatal (a new device works without it too).
  if (!account->id.empty() && !account->token.empty()) {
    [[maybe_unused]] const int enabled = SendAbout(*account, L"PATCH", R"({"warp_enabled":true})", stop);
  }
  return std::move(*account);
}

int AskWarpDevice(const WarpAccount& account, const std::stop_token& stop) {
  return account.id.empty() ? 0 : SendAbout(account, L"GET", {}, stop);  // (without it: the registrations' own address)
}

int DeleteWarpDevice(const WarpAccount& account, const std::stop_token& stop) {
  return account.id.empty() ? 0 : SendAbout(account, L"DELETE", {}, stop);
}

}  // namespace sovereign::tray
