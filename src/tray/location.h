#pragma once

#include <cstdint>
#include <string_view>

namespace sovereign::tray {

// Windows' own location: it finds the computer by the Wi-Fi around it, so a VPN hides nothing of it. Sovereign only
// tells that it's on - where it's switched off is Windows' settings (UiCommand::OpenLocationSettings).

// Who may learn where the computer is.
enum class LocationAccess : std::uint8_t {
  Off,        // nobody, or Windows doesn't say
  StoreApps,  // the Store's apps only: the desktop programs, browsers among them, are kept out
  Everyone,   // the programs too, and through a browser the sites
};

// Windows' switches as the registry holds them: "Allow", "Deny", empty when there's none.
struct LocationSwitches {
  std::wstring_view computer = {};  // the whole computer's
  std::wstring_view user = {};      // this user's apps
  std::wstring_view desktop = {};   // this user's desktop programs
  bool policyOff = false;      // off by the administrator's policy
};

// No word of the computer's own switch: nothing is claimed. The user's ones missing are as Windows takes them, on.
constexpr LocationAccess JudgeLocation(const LocationSwitches& s) {
  if (s.policyOff || s.computer != L"Allow" || s.user == L"Deny") {
    return LocationAccess::Off;
  }
  return s.desktop == L"Deny" ? LocationAccess::StoreApps : LocationAccess::Everyone;
}

// As it is now: a few registry reads.
LocationAccess ReadLocationAccess();

}  // namespace sovereign::tray
