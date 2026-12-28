// The updater's pure rules (src/tray/update.h).

#include <array>
#include <chrono>
#include <exception>
#include <iostream>
#include <string>
#include <string_view>

#include "check.h"
#include "signed_samples.h"
#include "update.h"

namespace {

using namespace sovereign::tray;
using namespace sovereign::test;
using sovereign::ParseVersion;
using sovereign::ToString;
using sovereign::Version;

void TestVersions() {
  CHECK((ParseVersion("1.2.3") == Version{1, 2, 3}));
  CHECK((ParseVersion("v0.10.0") == Version{0, 10, 0}));
  CHECK(!ParseVersion("1.2"));
  CHECK(!ParseVersion("1.2.3-rc1"));  // pre-releases aren't followed
  CHECK(!ParseVersion("1.2.3.4"));
  CHECK(!ParseVersion("01.2.3"));
  CHECK(!ParseVersion("1..3"));
  CHECK(!ParseVersion("v"));
  CHECK(!ParseVersion(""));
  CHECK(!ParseVersion("1.2.999999999999"));
  CHECK((Version{0, 10, 0} > Version{0, 9, 9}));
  CHECK((Version{1, 0, 0} > Version{0, 99, 99}));
  CHECK((!(Version{0, 2, 0} > Version{0, 2, 0})));
  CHECK(ToString({1, 20, 3}) == "1.20.3");
  CHECK(InstallerName({0, 2, 0}) == "Sovereign-Setup-0.2.0.exe");
}

void TestModes() {
  for (const UpdateMode mode : {UpdateMode::Off, UpdateMode::Check, UpdateMode::Install}) {
    CHECK(ParseUpdateMode(UpdateModeName(mode)) == mode);
  }
  CHECK(UpdateModeName(UpdateMode::Install) == "install");
  // A tray.json from before the setting, or a word it doesn't know: as it always was.
  CHECK(ParseUpdateMode("") == UpdateMode::Check);
  CHECK(ParseUpdateMode("Install") == UpdateMode::Check);
}

void CheckSample(const std::optional<Release>& release, std::string_view file) {
  CHECK(release.has_value());
  if (!release) {
    return;
  }
  CHECK((release->version == Version{0, 2, 0}));
  CHECK(release->installerSize == 9);
  CHECK(release->sha256 == "9c0d294c05fc1d88d698034609bb81c0c69196327594e4c69d2915c80fd9850c");
  CHECK(release->urls.size() == 2);
  CHECK(release->urls.front() ==
        "https://github.com/sovereignbrains-usa/Sovereign/releases/download/v0.2.0/Sovereign-Setup-0.2.0.exe");
  CHECK(release->urls.back() == "https://updates.packetlab.tech/v0.2.0/Sovereign-Setup-0.2.0.exe");
  CHECK(release->sources.size() == 2);
  CHECK(release->pageUrl == "https://github.com/sovereignbrains-usa/Sovereign/releases/tag/v0.2.0");
  CHECK(release->signedText == file);
  CHECK(!file.empty() && file.back() == '\n');
}

// A description with the fields filled in as text, so a size can be a number or not one.
std::string Description(const std::string& version, const std::string& size, const std::string& sha256,
                        const std::string& urls) {
  return std::string(R"({"version":")") + version + R"(","size":)" + size + R"(,"sha256":")" + sha256 +
         R"(","urls":)" + urls + "}";
}

void TestSignedRelease() {
  const std::string sha = "9c0d294c05fc1d88d698034609bb81c0c69196327594e4c69d2915c80fd9850c";
  const std::string urls = R"(["https://updates.packetlab.tech/v0.2.0/Sovereign-Setup-0.2.0.exe"])";
  CheckSample(ParseSignedRelease(kSignedByPrimary), kSignedByPrimary);
  CheckSample(ParseSignedRelease(kSignedBySpare), kSignedBySpare);

  std::string tampered(kSignedByPrimary);
  const auto at = tampered.rfind("0694e708");
  CHECK(at != std::string::npos);
  if (at != std::string::npos) {
    tampered[at] = '1';
  }
  CHECK(!ParseSignedRelease(tampered));
  CHECK(!ParseSignedRelease(kSignedByTest));
  const std::array<std::string_view, 1> testKeys{kTestKey};
  CheckSample(ParseSignedRelease(kSignedByTest, testKeys), kSignedByTest);

  const auto plain = ParseReleaseDescription(Description("0.2.0", "9", sha, urls));
  CHECK(plain.has_value());
  if (plain) {
    CHECK(plain->urls.size() == 1 && plain->sha256 == sha);
  }
  CHECK(!ParseReleaseDescription(Description("v0.2.0", "9", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "9", sha, "[]")));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "9", sha.substr(1), urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "9", "zz" + sha.substr(2), urls)));
  CHECK(!ParseReleaseDescription("not json"));
  CHECK(!ParseReleaseDescription(R"({"version":"0.2.0"})"));

  // An address that is not plain https is left out; a field the client doesn't know is ignored.
  const auto mixed = ParseReleaseDescription(Description(
      "0.2.0", "9", sha,
      R"(["http://updates.packetlab.tech/a.exe","https://updates.packetlab.tech/a.exe","https://updates.packetlab.tech/a.exe"])"));
  CHECK(mixed.has_value());
  if (mixed) {
    CHECK(mixed->urls.size() == 1);
  }
  CHECK(!ParseReleaseDescription(Description("0.2.0", "9", sha, R"(["http://updates.packetlab.tech/a.exe"])")));
  std::string noted = Description("0.2.0", "9", sha, urls);
  noted.insert(noted.size() - 1, R"(,"note":"later")");
  CHECK(ParseReleaseDescription(noted).has_value());
  const auto upper = ParseReleaseDescription(Description("0.2.0", "9", "9C0D294C05FC1D88D698034609BB81C0C69196327594E4C69D2915C80FD9850C", urls));
  CHECK(upper.has_value());
  if (upper) {
    CHECK(upper->sha256 == sha);
  }

  const auto capped = ParseReleaseDescription(Description(
      "0.2.0", "9", sha,
      R"(["https://updates.packetlab.tech/0.exe","https://updates.packetlab.tech/1.exe","https://updates.packetlab.tech/2.exe","https://updates.packetlab.tech/3.exe","https://updates.packetlab.tech/4.exe","https://updates.packetlab.tech/5.exe","https://updates.packetlab.tech/6.exe","https://updates.packetlab.tech/7.exe","https://updates.packetlab.tech/8.exe"])"));
  CHECK(capped.has_value());
  if (capped) {
    CHECK(capped->urls.size() == 8 && capped->urls.back() == "https://updates.packetlab.tech/7.exe");
  }

  // A size that is not a byte count is refused, and none of these may throw.
  CHECK(ParseReleaseDescription(Description("0.2.0", "536870912", sha, urls)).has_value());
  CHECK(!ParseReleaseDescription(Description("0.2.0", "536870913", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "0", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "-1", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "\"9\"", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "9.5", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "9.0", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "1e30", sha, urls)));
  CHECK(!ParseReleaseDescription(Description("0.2.0", "18446744073709551615", sha, urls)));

  CHECK(IsUpdateUrl("https://evil.example/Sovereign-Setup-0.2.0.exe"));
  CHECK(!IsUpdateUrl("http://updates.packetlab.tech/update.json"));
  CHECK(!IsUpdateUrl("https://"));
  CHECK(!IsUpdateUrl("https:///x"));
  CHECK(!IsUpdateUrl("https://updates.packetlab.tech/a b.exe"));
  CHECK(!IsUpdateUrl("https://updates.packetlab.tech/a\n.exe"));
  CHECK(!IsUpdateUrl("https://updates.packetlab.tech/a\r.exe"));
  const std::string longUrl = std::string("https://") + std::string(2040, 'a');
  CHECK(longUrl.size() == 2048 && IsUpdateUrl(longUrl));
  CHECK(!IsUpdateUrl(longUrl + "a"));
}

void TestInstallerNames() {
  CHECK((InstallerVersion("Sovereign-Setup-0.6.113.exe") == Version{0, 6, 113}));
  CHECK(InstallerVersion(InstallerName({1, 20, 3})) == ParseVersion("1.20.3"));
  for (const std::string_view other : {"", ".exe", "Sovereign-Setup-.exe", "Sovereign-Setup-v0.6.113.exe",
                                       "Sovereign-Setup-0.6.113.exe.sha256", "Sovereign-Setup-0.6.113", "x.exe",
                                       "Sovereign-Setup-0.6.exe", "sovereign-setup-0.6.113.exe"}) {
    CHECK(!InstallerVersion(other));
  }
}

void TestRetries() {
  using std::chrono::minutes;
  CHECK(RetryAfter(1) == minutes(5));
  CHECK(RetryAfter(2) == minutes(15));
  CHECK(RetryAfter(3) == minutes(60));
  CHECK(RetryAfter(4) == minutes(180));
  CHECK(RetryAfter(5) == minutes(kCheckEvery));
  CHECK(RetryAfter(1000) == minutes(kCheckEvery));
  CHECK(RetryAfter(0) == minutes(5));
}

void TestSteps() {
  using enum UpdateStep;
  const UpdateScene found{.mode = UpdateMode::Install, .available = true};
  const UpdateScene here{.mode = UpdateMode::Install, .ready = true};
  const auto with = [](UpdateScene scene, const auto& change) {
    change(scene);
    return NextUpdateStep(scene);
  };
  CHECK(NextUpdateStep({}) == None);

  // Installing unasked: fetched, then the quiet moment.
  CHECK(NextUpdateStep(found) == Download);
  CHECK(NextUpdateStep(here) == Wait);
  CHECK(with(here, [](UpdateScene& s) { s.quiet = true; }) == Launch);
  // The mode turned to another one while the installer waits is no word to install it now.
  for (const UpdateMode mode : {UpdateMode::Check, UpdateMode::Off}) {
    CHECK(with(found, [&](UpdateScene& s) { s.mode = mode; }) == None);
    CHECK(with(here, [&](UpdateScene& s) { s.mode = mode; }) == None);
    CHECK(with(here, [&](UpdateScene& s) { s.mode = mode; s.quiet = true; }) == None);
    CHECK(with(here, [&](UpdateScene& s) { s.mode = mode; s.asked = true; }) == Launch);
  }
  // Asked for: at once, in any mode, tried before or not.
  CHECK(with(here, [](UpdateScene& s) { s.asked = true; }) == Launch);
  CHECK(with(here, [](UpdateScene& s) { s.asked = s.tried = true; }) == Launch);
  // A newer one found while the asked for one waited: that one, then.
  CHECK(with(found, [](UpdateScene& s) { s.asked = true; s.mode = UpdateMode::Check; }) == Download);
  // A server being set up needs this tray: wait, asked or not.
  CHECK(with(here, [](UpdateScene& s) { s.installing = s.asked = true; }) == Wait);
  CHECK(with(here, [](UpdateScene& s) { s.installing = s.quiet = true; }) == Wait);
  // Its installer ran and this is still the old version: not again on its own.
  CHECK(with(found, [](UpdateScene& s) { s.tried = true; }) == None);
  CHECK(with(here, [](UpdateScene& s) { s.tried = s.quiet = true; }) == None);
  // A failure waits: a download's for the next check, a launch's for a click.
  CHECK(with(found, [](UpdateScene& s) { s.failed = true; }) == None);
  // One installer at a time.
  CHECK(with(here, [](UpdateScene& s) { s.launched = s.asked = s.quiet = true; }) == None);
  CHECK(with(found, [](UpdateScene& s) { s.launched = true; }) == None);
}

void TestUpstream() {
  CHECK((ParseUpstreamRelease(R"({"tag_name":"v1.14.5","draft":false,"prerelease":false})") == Version{1, 14, 5}));
  CHECK(!ParseUpstreamRelease(R"({"tag_name":"v1.15.0-alpha.3","prerelease":true})"));
  CHECK(!ParseUpstreamRelease(R"({"tag_name":"v1.14.5","draft":true})"));
  CHECK(!ParseUpstreamRelease(R"({"message":"API rate limit exceeded"})"));
  CHECK(!ParseUpstreamRelease("not json"));
}

void TestQuiet() {
  using std::chrono::minutes;
  using std::chrono::seconds;
  CHECK(QuietForUpdate(minutes(2), false, minutes(10)));
  CHECK(QuietForUpdate(minutes(60), false, minutes(30)));
  CHECK(!QuietForUpdate(seconds(119), false, minutes(60)));  // at the computer
  CHECK(!QuietForUpdate(minutes(60), true, minutes(60)));   // a game in full screen, no input
  CHECK(!QuietForUpdate(minutes(60), false, seconds(30)));  // downloading
  CHECK(QuietForUpdate(minutes(5), false, minutes(10), minutes(5)));  // the user's own wait
  CHECK(!QuietForUpdate(minutes(4), false, minutes(10), minutes(5)));
  CHECK(ClampQuietMinutes(10) == 10 && ClampQuietMinutes(7) == 2 && ClampQuietMinutes(-1) == 2 && ClampQuietMinutes(30) == 30);
}

void TestDownloadProgress() {
  CHECK(DownloadPercent(0, 0) == -1);
  CHECK(DownloadPercent(50, 200) == 25);
  CHECK(DownloadPercent(300, 200) == 100);
  CHECK(DownloadSecondsLeft(50, 200, 0) == -1);   // no speed yet
  CHECK(DownloadSecondsLeft(50, 0, 10) == -1);    // no total
  CHECK(DownloadSecondsLeft(50, 200, 10) == 15);  // 150 bytes at 10 a second
  CHECK(DownloadSecondsLeft(200, 200, 10) == 0);
  CHECK(DownloadSecondsLeft(51, 200, 10) == 15);  // rounded up: never "0 s" while bytes are left
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestVersions();
    TestModes();
    TestSignedRelease();
    TestInstallerNames();
    TestRetries();
    TestSteps();
    TestQuiet();
    TestUpstream();
    TestDownloadProgress();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
