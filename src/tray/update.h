#pragma once

#include <array>
#include <chrono>
#include <compare>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "version.h"

// The updater's pure rules, apart from WinHTTP and the installer launch
// (updater.h) so they can be unit-tested (tests/unit/update_test.cpp): which
// release is newer, whether its description is ours (signed), what its installer must be.

namespace sovereign::tray {

// Where a release is described: update.json (tools/release/sign-update.ps1), the same file in every
// place - this repository's GitHub releases and our own mirror (tools/mirror). Whoever serves it, it
// is taken only signed by one of kUpdateKeys, so a place lost (an account, a domain) loses no client:
// the others still serve it, and each release names the places of the next one (Release::sources),
// which the updater remembers.
inline constexpr std::array<std::string_view, 2> kUpdateSources{
    "https://github.com/sovereignbrains-usa/Sovereign/releases/latest/download/update.json",
    "https://updates.packetlab.tech/update.json"};
// The release keys' public halves: ECDSA P-256, X then Y, hex. The first signs in the release
// workflow (the secret UPDATE_SIGNING_KEY); the second is kept offline, for when the first is lost or
// leaked - a release signed by it can carry a client with new keys.
inline constexpr std::array<std::string_view, 2> kUpdateKeys{
    "8e2407a56afcc8f33edd87411a0c2d637541163c583a97ae112276ad5ddbda0f38dbcf24a83f24eb944261adccd7c0911a6cb1dfe0934e3147e3b5d3d89fc7a5",
    "c470fd7636c973f205a8701b9a7a2b7097765f8b0741c9928e7d46f2e25529cde8c917507523bf0515eeb997e1f6c1093fcba35a649e25c631452b6d5c938034"};

// What the updater does unasked (tray.json "updates", the settings' row):
// Check looks a minute after start and every 12 hours and says what it
// found; Install also downloads it and has the service install it once the
// computer is quiet (QuietForUpdate) - no UAC; Off looks only when the user
// asks.
enum class UpdateMode : std::uint8_t { Off, Check, Install };
std::string_view UpdateModeName(UpdateMode mode);  // "off" / "check" / "install"
UpdateMode ParseUpdateMode(std::string_view name);  // unknown -> Check

// The installer a release carries: Sovereign-Setup-1.2.3.exe; and the version such a name is of,
// nullopt for any other file.
std::string InstallerName(const Version& version);
std::optional<Version> InstallerVersion(std::string_view name);

// How long after a check or a download that failed the next one goes, `failures` in a row so far:
// 5 minutes, 15, an hour, three - then as often as it looks anyway (kCheckEvery). The PC just woke
// up with no network yet, or a site was down for a moment: neither is worth half a day.
inline constexpr std::chrono::hours kCheckEvery{12};
std::chrono::minutes RetryAfter(int failures);

// What the tray does about an update, given what the updater has and what is going on.
enum class UpdateStep : std::uint8_t {
  None,      // nothing: there is none, a click is waited for, or the installer runs already
  Download,  // fetch the installer
  Wait,      // it is here: look again in a minute
  Launch,    // it is here: now
};
struct UpdateScene {
  UpdateMode mode = UpdateMode::Check;
  bool available = false;   // a newer version is known, its installer isn't here
  bool ready = false;       // its installer is here, checked
  bool failed = false;      // it didn't download, or didn't start: said by the key, a click tries again
  bool asked = false;       // the user pressed the key
  bool tried = false;       // the installer of this version has run already, and this is still the old one
  bool launched = false;    // the installer is on its way
  bool installing = false;  // a server of the user's own is being set up: the tray is needed for it
  bool quiet = false;       // nobody would notice (QuietForUpdate)
};
// Asked for, it goes at once. Unasked (UpdateMode::Install), once a version - an installer that
// failed would take the connection away again and again, all night - and when the computer is quiet.
// In any other mode a downloaded installer waits for the click: the mode may have been turned from
// Install while it waited, and that is no word to install it now.
UpdateStep NextUpdateStep(const UpdateScene& scene);

// Whether nobody would miss the connection for the half a minute an update
// takes it away (the service stops, the box with it): nobody at the mouse or
// the keyboard for kQuietInput, nothing full screen (a game, a film, a
// presentation), and next to no traffic for kQuietFor (a download left
// running overnight).
// Nobody at the keyboard: short - someone who is at the computer all day would never see 10 quiet
// minutes - but traffic (a film, a download) is a person watching or a job running: longer.
inline constexpr std::chrono::minutes kQuietInput{2};
inline constexpr std::chrono::minutes kQuietFor{10};
inline constexpr double kBusyBytesPerSecond = 64.0 * 1024;
// The minutes without input the user can choose (the settings' row): kQuietInput is the
// default; anything else a tray.json says is taken for it.
inline constexpr std::array<int, 5> kQuietChoices{1, 2, 5, 10, 30};
int ClampQuietMinutes(int minutes);

// A download's percent (0-100; -1 when the total is unknown) and the seconds left at the speed so far
// (-1 when there is no speed yet or no total).
int DownloadPercent(std::uint64_t downloaded, std::uint64_t total);
int DownloadSecondsLeft(std::uint64_t downloaded, std::uint64_t total, double bytesPerSecond);
bool QuietForUpdate(std::chrono::milliseconds sinceInput, bool fullScreen, std::chrono::seconds sinceTraffic,
                    std::chrono::minutes quietInput = kQuietInput);

struct Release {
  Version version;
  std::vector<std::string> urls;     // where the installer is, tried in order
  std::string sha256;                // the installer's, lowercase hex
  std::uint64_t installerSize = 0;   // its size in bytes
  std::string pageUrl;               // the release's page, for "what's new"; may be empty
  std::vector<std::string> sources;  // where the next update.json is (kUpdateSources)
  std::string signedText;            // the whole update.json it came in, for the service to check again
};

// A release's description, the text update.json signs: {"version","size","sha256","page","urls",
// "sources"}. nullopt unless it has a plain version, a size, a sha256 and at least one https
// address of the installer; addresses that aren't plain https ones are left out, fields it doesn't
// know are ignored (a newer release may say more). Takes it on its word: ParseSignedRelease checks it.
std::optional<Release> ParseReleaseDescription(std::string_view json);

// update.json, {"signed":"<the description>","signature":"<hex: ECDSA P-256 over SHA-256, r then s>"}:
// the release, if the signature is one of keys' over exactly that text. nullopt otherwise.
std::optional<Release> ParseSignedRelease(std::string_view text, std::span<const std::string_view> keys = kUpdateKeys);

// Whether signatureHex (r then s, 128 hex) is keyHex's (X then Y, 128 hex) over SHA-256 of message.
bool VerifyEcdsaP256(std::string_view message, std::string_view signatureHex, std::string_view keyHex);

// An address the updater may fetch: https, no spaces or control characters, not absurdly long.
bool IsUpdateUrl(std::string_view url);

// sing-box's own latest stable release (/latest skips prereleases): whether
// the sing-box inside is the newest - the mark by the version line.
inline constexpr std::string_view kSingBoxReleasesApi = "https://api.github.com/repos/SagerNet/sing-box/releases/latest";

// The version of that API's answer; nullopt for a draft, a prerelease or no
// plain vX.Y.Z tag.
std::optional<Version> ParseUpstreamRelease(std::string_view json);

}  // namespace sovereign::tray
