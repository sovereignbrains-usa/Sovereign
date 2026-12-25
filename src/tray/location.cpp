#include "location.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <array>
#include <string>

namespace sovereign::tray {

namespace {

constexpr wchar_t kConsentKey[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location";
constexpr wchar_t kDesktopKey[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location\\NonPackaged";
constexpr wchar_t kPolicyKey[] = L"SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors";

std::wstring ReadSwitch(HKEY root, const wchar_t* key) {
  std::array<wchar_t, 32> value{};
  DWORD size = sizeof(value);
  if (RegGetValueW(root, key, L"Value", RRF_RT_REG_SZ, nullptr, value.data(), &size) != ERROR_SUCCESS) {
    return {};
  }
  return value.data();
}

}  // namespace

LocationAccess ReadLocationAccess() {
  const std::wstring computer = ReadSwitch(HKEY_LOCAL_MACHINE, kConsentKey);
  const std::wstring user = ReadSwitch(HKEY_CURRENT_USER, kConsentKey);
  const std::wstring desktop = ReadSwitch(HKEY_CURRENT_USER, kDesktopKey);
  DWORD disabled = 0;
  DWORD size = sizeof(disabled);
  const bool policy = RegGetValueW(HKEY_LOCAL_MACHINE, kPolicyKey, L"DisableLocation", RRF_RT_REG_DWORD, nullptr,
                                   &disabled, &size) == ERROR_SUCCESS &&
                      disabled != 0;
  return JudgeLocation({.computer = computer, .user = user, .desktop = desktop, .policyOff = policy});
}

}  // namespace sovereign::tray
