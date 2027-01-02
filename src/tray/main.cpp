// sovereign-tray: the user's side of Sovereign. A notification-area icon that
// turns the proxy on and off through the service's control pipe, shows state
// and speed, and keeps the config fresh from a subscription URL; a click on
// it opens the window (main_window.h), a right click a short menu. Decisions live in
// TrayModel and subscription.h (both unit-tested); this file is Win32 glue: a
// hidden window on the UI thread, and a worker thread that owns the settings
// and does everything that blocks (the pipe, WinHTTP) once a second or when
// the UI asks.
//
// Started by hand the tray opens its window; from the Run key (--background)
// it stays in the notification area. A second start shows the first one's
// window and exits.
//
// Quitting the tray doesn't stop the box - the service runs it, the tray only
// steers. The next tray start picks the saved on/off intent up again.

// winsock2 first: WIN32_LEAN_AND_MEAN leaves it out, iphlpapi.h needs it.
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>

#include <wil/com.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <span>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <deque>
#include <expected>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <regex>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "app_rules.h"
#include "autostart.h"
#include "base64.h"
#include "capture.h"
#include "clipboard.h"
#include "combine.h"
#include "diagnose.h"
#include "config_sync.h"
#include "config_text.h"
#include "delays.h"
#include "dns_fallback.h"
#include "dns_times.h"
#include "effective_config.h"
#include "exit_ip.h"
#include "errand.h"
#include "fetch.h"
#include "own_flow.h"
#include "ssh_agent.h"
#include "ssh_probe.h"
#include "ssh_run.h"
#include "ssh_wire.h"
#include "protocol_choice.h"
#include "icons.h"
#include "other_vpn.h"
#include "json_field.h"
#include "lan.h"
#include "location.h"
#include "log_lines.h"
#include "main_window.h"
#include "network_watch.h"
#include "pipe_client.h"
#include "profiles.h"
#include "relay.h"
#include "sealing.h"
#include "server_check.h"
#include "settings.h"
#include "settings_file.h"
#include "share_links.h"
#include "sha256.h"
#include "sni_scan.h"
#include "subscription.h"
#include "problem_report.h"
#include "support_report.h"
#include "tray_model.h"
#include "ui_content.h"
#include "update.h"
#include "updater.h"
#include "warp.h"
#include "warp_register.h"
#include "warp_watch.h"
#include "way_history.h"
#include "web_address.h"

namespace {

using sovereign::tray::Action;
using sovereign::tray::AppsMode;
using sovereign::tray::Display;
using sovereign::tray::Profile;
using sovereign::tray::FormatRate;
using sovereign::tray::UiCommand;
using sovereign::tray::UiContent;
using sovereign::tray::UiPage;
using sovereign::tray::UiPlace;
using sovereign::tray::TraySettings;
using sovereign::tray::TrayModel;

constexpr UINT kTrayCallbackMessage = WM_APP + 1;
constexpr UINT kViewChangedMessage = WM_APP + 2;
constexpr UINT kUpdateChangedMessage = WM_APP + 3;
// The worker to the window: the protection's quiet check after a connect is due (StartChecks quiet).
constexpr UINT kAutoCheckMessage = WM_APP + 4;
constexpr WPARAM kAutoCheckExposure = 1;  // kAutoCheckMessage's wParam: the exposure alone
// The service's answer to update_install (LaunchUpdate): wParam 1 - it runs.
constexpr UINT kUpdateLaunchedMessage = WM_APP + 5;
// "Свой сервер": a flow moved on (OwnFlows) - one queued at a time, however many lines the install says.
constexpr UINT kOwnChangedMessage = WM_APP + 6;
// "Восстановить из файла": the file is opened, or isn't (SettingsFileSlot).
constexpr UINT kSettingsFileMessage = WM_APP + 7;
// While an install runs: its clocks move once a second.
constexpr UINT_PTR kOwnTimer = 2;
// While a downloaded update waits for the computer to be quiet: a look a minute.
constexpr UINT_PTR kUpdateTimer = 1;
// While a balloon of the worker's is up: the next one waits for it (ShowNextNotice).
constexpr UINT_PTR kNoticeTimer = 3;
// An installer launched closes this tray within seconds. Still here after that long, it isn't going to.
constexpr UINT_PTR kUpdateStuckTimer = 4;
constexpr UINT kUpdateStuckMs = 5 * 60 * 1000;
constexpr UINT kNoticeMs = 6000;
constexpr wchar_t kTrayClassName[] = L"SovereignTrayWindow";
constexpr UINT kTrayIconId = 1;
constexpr UINT kMenuAddRunning = 400;  // + index in RunningApps()
// The tray icon's right-click menu.
constexpr UINT kMenuToggle = 1;
constexpr UINT kMenuOpen = 2;
constexpr UINT kMenuLogs = 3;
constexpr UINT kMenuExit = 4;
constexpr UINT kMenuOpenLan = 5;
constexpr std::size_t kMenuMaxItems = 250;

// What every server the tray talks to sees - subscription panels first: the
// core and its version, as the official sing-box apps put it, and nothing of
// Sovereign's own. A client name that only one person uses would tie that
// person together across every panel; "sing-box 1.x.y" is what panels pick
// the format by (packetlab's: the plain one, no Mieru; the version for the
// DNS format). The version is the pinned core's.
constexpr wchar_t kUserAgent[] = L"sing-box " SOVEREIGN_SINGBOX_VERSION_W;

// A subscription not fetched so its server doesn't learn the user's address.
constexpr const char* kHeldBack =
    "не скачана: подключения нет, а напрямую её сервер увидел бы твой IP. Включи VPN или «Обновлять без VPN» "
    "в «Подписках» — либо выбери «Скачать напрямую» под «Ещё»";

// After a failed refresh, when to try again (the old config keeps working).
constexpr std::chrono::minutes kRefreshRetry{30};

// How long a subscription's download waits for a VPN that's on its way up: its
// start would cut a download in the middle, and through it is the better way.
constexpr std::chrono::seconds kRefreshWaitsForVpn{20};

// Several subscriptions refreshed by the clock are taken together, each new
// config being a restart of the box; not for longer than this, though, when one
// of their servers doesn't answer.
constexpr std::chrono::seconds kRefreshesTogether{5};

// Log lines the tray keeps for its log window, and how many box_logs pages
// one poll reads at most (a flood is read on over the next seconds).
constexpr std::size_t kLogKeep = 5000;
constexpr int kLogPagesPerPoll = 20;

// A kill switch the service couldn't apply is tried again after this: short,
// the connection is up (or coming up) unprotected till it takes.
constexpr std::chrono::seconds kKillSwitchRetry{2};
// Turned on, shut by the kill switch, nothing getting through for this long:
// the window offers the way out (UpdateLockout).
constexpr std::chrono::seconds kLockout{20};
// While locked out, how often to look again for another VPN in the way.
constexpr std::chrono::seconds kOtherVpnCheck{15};

// What the ads lists blocked: how many names the tray keeps (the "Реклама"
// chip's menu lists them, to let one through).
constexpr std::size_t kBlockedKeep = 15;

// The exit IP: how often a running lookup is polled, and a known one rechecked.
constexpr std::chrono::seconds kExitIpPoll{2};
constexpr std::chrono::minutes kExitIpRecheck{5};
// The quiet protection check's round while connected (ScheduleProtectionCheck).
constexpr auto kProtectionRecheck = std::chrono::minutes(30);
// The speed run's name for the line without the VPN: the core takes it for
// the config's direct outbound, whatever that one's tag (gocore/speed.go).
constexpr const char* kDirectSpeedTag = "sov-direct";
// Where each server is, and which sites open through it: lookups in a row before a rest
// (LookupTries; QUIC-based servers drop a first connection now and then).
constexpr int kServerExitTries = 3;
constexpr int kServerSitesTries = 2;
// Of either, under way in the core at a time (it does three or four at once): each is a request to the
// service every kExitIpPoll, and a subscription may have hundreds of servers.
constexpr std::ptrdiff_t kServerLookups = 16;

// A latency test that brings nothing new for this long stops being waited for (a server takes up to 12 s,
// eight at a time: hundreds of them take minutes, and that's no reason to drop the rest).
constexpr std::chrono::seconds kUrlTestGiveUp{120};

// With an auto pick the servers are measured again this often (a test takes
// seconds and a few dozen small requests a server).
constexpr std::chrono::minutes kAutoRetest{10};
// What sov-auto learned between rounds (PollAutoState), read this often while the VPN is on.
constexpr std::chrono::seconds kAutoStatePoll{5};

// A server that failed a test is tested again: soon after a first failure (to
// tell a hiccup from a server that's down - the main screen only says so
// after two in a row), and now and then while it keeps failing (so the
// screen says it once it's back).
constexpr std::chrono::seconds kFailRecheck{30};
constexpr std::chrono::minutes kFailRetest{5};

// The local network's devices are looked at this often (lan.h).
constexpr std::chrono::seconds kLanScan{10};

// The DNS servers' times (UpdateDnsTimes): a box just started is let connect first - its silence then
// is its own, not theirs; how old they may be with the settings in sight, and with the menu opened.
constexpr std::chrono::seconds kDnsTimesSettle{5};
constexpr std::int64_t kDnsTimesOldSeconds = 300;
constexpr std::int64_t kDnsTimesMenuSeconds = 60;

// A switch of the running selector the service refused is retried this often.
constexpr std::chrono::seconds kSelectRetry{5};

// WARP's tunnel (WatchWarp) is checked this long after a box starts, then
// this often; a way just switched to after the wait (WireGuard's next
// handshake goes through it); on the core's log saying it stalls, at once -
// but not again sooner than the gap. A check that brings no result is given up
// on and asked for again: it says nothing of WARP.
constexpr std::chrono::seconds kWarpFirstCheck{10};
constexpr std::chrono::minutes kWarpRecheck{5};
constexpr std::chrono::seconds kWarpAfterSwitch{8};
constexpr std::chrono::seconds kWarpStallGap{30};
constexpr std::chrono::seconds kWarpGiveUp{40};
constexpr int kWarpTimeoutMs = 5000;
// WARP silent every way there is: whether Cloudflare still knows the device is
// asked no more often than this (RenewWarp).
constexpr std::chrono::minutes kWarpRenewGap{30};

// A second tray start asks the running one to show its window (registered:
// it crosses processes).
UINT ShowWindowMessage() {
  static const UINT message = RegisterWindowMessageW(L"Sovereign.ShowWindow");
  return message;
}

std::wstring Widen(const std::string& utf8) {
  if (utf8.empty()) {
    return {};
  }
  const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  std::wstring wide(static_cast<std::size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), n);
  return wide;
}

std::string Narrow(const std::wstring& wide) {
  if (wide.empty()) {
    return {};
  }
  const int n = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
  std::string out(static_cast<std::size_t>(n), '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), n, nullptr, nullptr);
  return out;
}

// Hosts as the user reads them: "почта.рф", not its xn-- form, which the rules keep (web_address.h).
std::wstring ShownHosts(std::string_view text) { return Widen(sovereign::tray::ReadableHosts(text)); }

// The full path of a process's exe, a long one too; empty if it can't be read (a protected or
// an elevated process, one that is gone).
std::wstring ProcessExePath(DWORD pid) {
  const wil::unique_handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
  if (!process) {
    return {};
  }
  std::wstring path(32768, L'\0');  // the longest a path can be; MAX_PATH refused a program deep in its folders
  auto size = static_cast<DWORD>(path.size());
  return QueryFullProcessImageNameW(process.get(), 0, path.data(), &size) != FALSE ? path.substr(0, size) : std::wstring();
}

// "сегодня в 23:41", "вчера в 08:10", "05.11 в 14:02" - when a configuration was last updated.
std::wstring FreshTime(std::int64_t unixSeconds) {
  const auto t = static_cast<std::time_t>(unixSeconds);
  const std::time_t now = std::time(nullptr);
  const std::time_t yesterday = now - (std::time_t{24} * 60 * 60);
  std::tm tm{};
  std::tm today{};
  std::tm before{};
  localtime_s(&tm, &t);
  localtime_s(&today, &now);
  localtime_s(&before, &yesterday);
  wchar_t clock[16]{};
  wcsftime(clock, 16, L"%H:%M", &tm);
  const auto sameDay = [&](const std::tm& day) { return tm.tm_year == day.tm_year && tm.tm_yday == day.tm_yday; };
  if (sameDay(today)) {
    return std::wstring(L"сегодня в ") + clock;
  }
  if (sameDay(before)) {
    return std::wstring(L"вчера в ") + clock;
  }
  wchar_t date[16]{};
  wcsftime(date, 16, L"%d.%m", &tm);
  return std::wstring(date) + L" в " + clock;
}

// "05:07:30  ERROR  outbound/naive[Naive]: ..." - a line of the log window; a
// line the service folded repeats into starts with their number: "×766 dial ...".
std::wstring FormatLogLine(const sovereign::tray::LogLine& line) {
  std::wstring time = L"--:--:--";
  if (line.timeMs > 0) {
    const auto t = static_cast<std::time_t>(line.timeMs / 1000);
    std::tm tm{};
    localtime_s(&tm, &t);
    wchar_t text[16]{};
    wcsftime(text, 16, L"%H:%M:%S", &tm);
    time = text;
  }
  std::wstring level = Widen(line.level);
  std::transform(level.begin(), level.end(), level.begin(),
                 [](wchar_t c) { return c >= L'a' && c <= L'z' ? static_cast<wchar_t>(c - L'a' + L'A') : c; });
  if (line.repeats > 0) {
    return std::format(L"{}  {:<5}  ×{} {}", time, level, line.repeats, Widen(line.message));
  }
  return std::format(L"{}  {:<5}  {}", time, level, Widen(line.message));
}

// What the UI thread draws; the worker publishes a fresh copy after each poll.
struct View {
  // Before the worker's first poll nothing is known: "connecting", not "the
  // service isn't running" (TrayModel says that only after kServiceGrace).
  Display display = Display::Starting;
  bool wantOn = false;
  std::int64_t onSince = 0;  // unix seconds connected since; 0: not connected
  // Bytes per second by stream (tray_model.h FlowWay): the window's live traffic.
  double flowVpn = 0;
  double flowDirect = 0;
  double flowWarp = 0;
  std::uint64_t blockedCount = 0;  // ads blocked since the tray started: a spark each new one
  double down = 0;
  double up = 0;
  std::int64_t connections = 0;
  std::string error;
  std::optional<std::wstring> pipeStranger;  // the service is down and another program is on its pipe (pipe_client.h)
  bool hasConfig = false;          // the configurations that are on make a config
  std::string combineError;        // why they don't
  std::vector<std::string> combineNotes;  // what was left out of it
  sovereign::tray::RoutingSettings routing;  // as set (routing.h)
  // The local DNS the box runs with instead of routing's pick, which stopped answering.
  std::optional<sovereign::tray::RoutingSettings::LocalDns> dnsInstead;
  // How long the DNS servers take (dns_times.h): the last run over, the one going, and when the last was
  // started, unix s; 0: none in this box by this server.
  sovereign::tray::DnsTimes dnsKnown;
  sovereign::tray::DnsTimes dnsFresh;
  std::int64_t dnsAskedAt = 0;
  bool dnsWanted = false;  // one is to start once the box has settled: not asked for over and over
  // WARP's tunnel (WatchWarp): whether its last check got through (none yet:
  // nullopt), whether it goes directly - it answers there and through no
  // server - and whether that's the servers carrying no UDP. Its device not
  // given (RegisterWarpDue): why.
  std::optional<bool> warpAnswers;
  bool warpDirect = false;
  bool warpNoUdp = false;
  std::string warpRefusal;
  std::vector<sovereign::tray::SmartSeen> smartLearned;  // what the smart mode decided itself, newest first
  std::vector<sovereign::tray::RecentSite> recentSites;  // the names the box's connections went to lately (Stats::recent)
  bool quicBlocked = true;  // RoutingSettings::quic as it came to with the servers (QuicBlocked)
  std::vector<std::string> rulesFrom;  // the configurations with rules the user hasn't taken yet (ids)
  std::vector<std::string> blockedAds;  // what the ads lists blocked lately, newest first
  std::map<std::string, std::uint64_t> blockCounts;  // what each block category refused (box_blocked)
  sovereign::tray::BlockedPrograms blockWho;          // and for which programs, the CNAME ones (box_blocked)
  std::array<std::uint32_t, 60> blockedMinutes{};     // the total's last hour by minutes, oldest first
  std::wstring blockedSince;                          // "9:12": when the total started; empty: unknown
  std::size_t blockedKnown = 0;                       // of the hour, the last minutes counted
  std::wstring blockedFrom;                           // since when, "9:12"
  std::vector<std::string> passed;                    // what "Пропустить" let through lately; empty: none
  std::wstring passedAt;                              // when, "9:40"
  std::size_t listsReady = 0;             // the routing's lists downloaded
  std::size_t listsNeeded = 0;
  std::int64_t listsUpdated = 0;          // unix seconds of the last one downloaded
  std::vector<std::string> listsMissing;  // what needs the ones that aren't (ListUsers)
  std::string listsError;
  bool listsRetry = false;                // ...and they're fetched again by themselves
  // The checks' page (diagnose.h): written by the checks' thread, not the worker.
  std::array<sovereign::tray::CheckResult, sovereign::tray::kCheckCount> checks{};
  bool checksRunning = false;
  std::uint64_t routeRun = 0;  // which site or program is the last asked about: an older one's answer is dropped
  bool routeOn = false;        // the connection wanted when it was: the answer is of that alone
  std::int64_t protectionChecked = 0;  // unix seconds the protection's run (Exit among it) ended; 0: none yet
  // The configurations (profiles.h), in the settings' order.
  struct ServerView {
    std::string tag;
    std::string label;  // "VLESS · REALITY"
    bool enabled = true;
    sovereign::tray::ServerLine line;  // as its page's row says it
  };
  struct ProfileView {
    std::string id;
    std::string name;
    std::string url;               // for "copy the link" - the UI thread's clipboard; empty: the user's own
    bool enabled = true;
    std::int64_t lastRefresh = 0;
    int serverHours = 0;           // the server's interval (Profile-Update-Interval, or the default)
    int userHours = 0;             // the user's; 0 = the server's
    bool autoUpdate = true;
    std::string error;             // its last refresh failed with this
    bool edited = false;           // config.json differs from the subscription it's based on
    bool waiting = false;          // a newer subscription waits for the user's choice
    std::string choiceError;       // why the last choice about it didn't go through
    std::vector<std::string> mergeNotes;  // where the last carry-over met changes on both sides
    std::vector<ServerView> servers;
    bool heldBack = false;         // not fetched so its server doesn't see the user's IP
    bool refreshing = false;       // on its way (Worker::fetches_)
    std::string via;               // the configuration its servers connect through; "" = directly
    std::string supportUrl;        // what its panel said (profiles.h)
    std::uint64_t trafficUsed = 0;
    std::uint64_t trafficTotal = 0;
    std::int64_t expire = 0;
    std::int64_t paidTill = 0;     // the user's own say (profiles.h)
    std::string hwid;              // for TellsDevice (settings_file.h); never shown
    std::string ownHost;           // set: a server of the user's own (profiles.h OwnServer), at this host
    std::optional<sovereign::tray::OwnServer> own;  // ...and how to get in; its flow is the UI thread's (OwnFlows)
    std::string configError;       // why the Config page's text didn't get written
    int configSaves = 0;           // the Config page's texts written (or not) so far
  };
  std::vector<ProfileView> profiles;
  AppsMode appsMode = AppsMode::Exclude;
  std::vector<std::string> apps;
  std::vector<std::string> appPaths;   // per app, "" if not known
  std::vector<std::pair<std::string, std::string>> programPaths;  // every program's exe known, by its name
  std::vector<std::string> protocols;  // the config selector's options
  std::map<std::string, sovereign::tray::ServerTitle> serverTitles;  // what each server is, by tag
  int protocol = -1;                   // the one in use
  std::vector<std::optional<sovereign::tray::Delay>> delays;  // per protocol; nullopt: not tested
  bool delaysTesting = false;
  std::uint64_t delaysRound = 0;  // tests over so far: a new one is done once this moves on
  std::int64_t nextCheckAt = 0;   // when the next round starts by itself (unix s); 0: none planned, or held
  std::string delayError;
  int autoOption = -1;      // the protocol that is auto (a URL test), if any
  std::vector<int> hostAuto;  // per protocol: its server's own auto (AddHostAuto); -1: none
  bool autoOneHost = false;   // auto is over one server's ways alone
  std::string autoServer;   // with an auto pick, the server it runs on; "" until measured
  bool autoIsBest = true;   // the server auto runs on is the best of the last test (else it holds on, see JudgeAuto)
  std::string selectError;  // why the box couldn't be switched to the pick
  sovereign::tray::ExitIp exitIp;  // through the server in use; empty while off
  std::vector<sovereign::tray::ExitIp> locations;  // per protocol: where it is, once known
  std::vector<sovereign::tray::SiteChecks> sites;  // per protocol: which sites open through it, once known
  std::vector<sovereign::tray::SpeedRun> speeds;   // per protocol: the user's speed run through it, if any
  sovereign::tray::SpeedRun directSpeed;           // ...and through the line itself, without the VPN
  std::vector<sovereign::tray::WayTrace> traces;   // per protocol: where its road is cut, if the user asked
  std::vector<sovereign::tray::WayWeek> weeks;     // per protocol: how it did over the last week
  std::optional<sovereign::tray::Delay> directDelay;  // the line itself in the latency round; nullopt: not in it
  bool hideExitIp = false;
  bool delaysDetailed = false;
  bool routeDetailed = false;
  sovereign::tray::UiPageSizes pageSizes{};  // tray.json's, by page
  bool connectAtStartup = true;
  // Turned on, shut by the kill switch, nothing getting through for a while
  // (UpdateLockout): why, for the window's way out.
  bool lockedOut = false;
  std::string lockoutReason;
  std::string localNetwork;         // the user's network bad around the proxy too: for the user
  std::string localNetworkSupport;  // and for the support report
  std::string logLevel;
  bool killSwitch = false;
  bool lanClosed = false;
  bool lanClosedAlways = false;
  bool lanGuard = false;      // the local network shut now with the VPN off (Stats)
  std::string lanGuardError;  // why it couldn't be
  std::vector<sovereign::tray::LanHost> lanAllowed;
  std::vector<sovereign::tray::LanDevice> lanDevices;  // around now (while the window may show them)
  bool killSwitchActive = false;
  std::string killSwitchError;
  std::string directTag;  // the config's way around the proxy; empty: none
  std::string relayUrl;  // the subscription relay's address; never its key

  bool relayKeySet = false;
  bool sharedRelay = false;
};

// What to do with the config when a newer subscription meets the user's
// edits (config_sync.h), or to drop the edits.
enum class ConfigChoice : std::uint8_t {
  TakeNew,   // the new subscription replaces the config; the edits go to history
  KeepMine,  // the config stays; the new subscription becomes its base
  CarryOver, // the edits, merged into the new subscription
  Revert,    // back to the subscription as it arrived (the newest, if one waits)
};

// A change to one configuration from the window.
struct ProfileChange {
  enum class What : std::uint8_t {
    Enabled,     // on: its servers are in the config
    Name,        // text: the new name
    AutoUpdate,  // on
    Hours,       // hours: the refresh interval; 0 = the server's
    Server,      // text: a server's tag, on
    Via,         // text: the configuration to connect through; "" = directly
    PaidTill,    // text: unix seconds the user paid their server till; "" = not said
    // The install went (own_flow.h): text, the client's outbounds; hours: the flow's run. Off: it still
    // goes, and only this config may get the client back to it (NextWay).
    OwnInstallResult,
    OwnServer,   // on: this config is a server of the user's own (its host taken from its servers); off: not
    OwnAdd,      // text: [user@]host[:port] - a new configuration for a server of the user's own, nothing on it yet
    Config,      // text: config.json anew, typed on the Config page (checked there: CheckConfigText)
  };
  std::string id;
  What what = What::Enabled;
  bool on = false;
  std::string text;
  int hours = 0;
};

// A change to the routing from its page (routing.h).
struct RoutingChange {
  enum class What : std::uint8_t {
    Russia,         // value: RouteRule::Action (WARP: turned on), -1: no way of their own
    BlockAds,       // on
    CookieWindows,  // on
    Trackers,       // on
    Malware,        // on
    CloseDoh,       // on
    Quic,           // value: RoutingSettings::Quic's number
    HysteriaMbps,   // value: Mbit/s, 0: BBR
    FinalDirect,    // on; value: 1 - "в обход блокировок" (RoutingSettings::smart)
    Ipv4Only,       // on
    RemoteDns,      // value: RoutingSettings::RemoteDns
    LocalDns,       // value: RoutingSettings::LocalDns
    AddRule,        // text: what was typed; value: RouteRule::Action (WARP: turned on); path: a program's exe
    PassNames,      // as AddRule, the names "Пропустить" let through: remembered for LetBack
    LetBack,        // what PassNames let through lately closed again: out of the rules
    Unpass,         // text: names ","-separated - out of the rules that let them through ("Не закрывать")
    SetRuleAction,  // rule; value: RouteRule::Action (WARP: turned on)
    RemoveRule,     // rule
    EditRule,       // rule; text: its sites and programs anew (routing.h EditRule)
    AddToRule,      // rule; text: a program's exe name; path: its exe, for the icon
    NameRule,       // rule; text: its name (empty: none)
    ImportFrom,     // text: a configuration's id - its rules copied
    Warp,           // on (a device registered first if there's none)
    AddService,     // text: the service's id; value: the board's bucket (WARP: turned on)
    RemoveService,  // service
    SetServiceWay,  // service; text: "warp" (WARP turned on), "direct", "proxy", "block" or a country code
  };
  What what = What::Russia;
  bool on = false;
  int value = 0;
  // Which one, by what it is and not by its place: the window's list may be a
  // round behind, and another stood in that place by then.
  unsigned rule = 0;    // RouteRule::id
  std::string service;  // ServiceRoute::id
  std::string text;
  std::string path;
};

// A service's way for a bucket of the board (ui_content.h UiChip::bucket).
sovereign::tray::ServiceRoute::Way WayOfBucket(int bucket) {
  using Way = sovereign::tray::ServiceRoute::Way;
  switch (bucket) {
    case sovereign::tray::kBucketDirect: return Way::Direct;
    case sovereign::tray::kBucketProxy: return Way::Proxy;
    case sovereign::tray::kBucketBlock: return Way::Block;
    default: return Way::Warp;
  }
}

// A config of the user's own to add as a configuration, and what to call it.
struct LocalImport {
  std::string text;
  std::string name;  // UTF-8: what it was made from ("Ключи: NL-1", a file's name)
};

// The subscription relay's settings, each part on its own: the address
// ("" = no relay, the key goes too) or the key; nullopt = unchanged.
struct RelayChange {
  std::optional<std::string> url;
  std::optional<std::string> key;
  std::optional<bool> shared;  // Sovereign's own relay on or off
};

// "Сохранить в файл" and "Восстановить из файла" (settings_file.h).
struct SettingsExport {
  std::wstring path;
  std::string password;  // UTF-8; wiped once the file is sealed
};
struct SettingsRestore {
  sovereign::tray::SettingsFile file;
  sovereign::tray::RestoreMode mode = sovereign::tray::RestoreMode::Add;
  bool secondPc = false;
};

// How often the worker looks among running processes for listed apps whose
// exe it hasn't seen yet (their icons).
constexpr std::chrono::seconds kAppPathLookup{30};

std::wstring StatusLine(const View& v) {
  switch (v.display) {
    case Display::ServiceDown: return L"служба Sovereign не запущена";
    case Display::Off: return v.lanGuard ? L"выключен · локальная сеть закрыта" : L"выключен";
    case Display::Starting: return L"подключается…";
    case Display::On:
      return std::format(L"вкл · ↓ {} ↑ {} · соединений: {}", FormatRate(v.down), FormatRate(v.up), v.connections);
    case Display::Error: return L"ошибка: " + Widen(v.error);
  }
  return {};
}

// A road to walk ("где режут?"): to which way, and by way of which working one to look at it from aside.
struct TraceAsk {
  std::string tag;
  std::string via = {};      // empty: none works
  bool viaSameHost = false;  // it ends on the same server
  bool started = false;      // the core was asked
};

// Said by the worker once (Worker::Notify).
struct Notice {
  std::wstring title;
  std::wstring text;
  bool isError = false;
  std::optional<UiPlace> page;  // what a click on the balloon opens
  std::string profile;          // the configuration it's about: its page opened, if the window is
};

// A subscription to fetch: its link, UTF-8 (a new one), or its configuration's id.
struct FetchAsk {
  std::string what;
  bool direct = false;  // whatever the way: the user said so, its server sees their IP
};

// Requests from the UI thread to the worker, and the view back. What's asked
// again before the worker took the first is another request, not one instead
// of it, except where only the last word counts. A switch is asked for as
// what it is to be, and shown so at once (RequestSwitch).
struct Shared {
  std::mutex mutex;
  std::condition_variable_any wake;
  std::optional<bool> pendingWant;
  bool errandDone = false;  // a piece of work off the worker's thread is over (Worker::WakeForErrand): it's taken
  std::vector<FetchAsk> pendingImports;       // subscriptions to add
  std::vector<LocalImport> pendingLocals;     // configs of the user's own to add (a file, the clipboard)
  std::vector<ProfileChange> pendingChanges;  // in the order they were made
  std::vector<RoutingChange> pendingRouting;  // likewise
  std::vector<std::string> pendingRemoves;    // profile ids to remove
  std::vector<FetchAsk> pendingRefreshes;     // profiles to refresh now
  std::vector<RelayChange> pendingRelay;      // in the order they were made
  bool pendingUrlTest = false;
  std::optional<std::string> pendingSpeed;  // a way to run a speed test through ("замерить")
  std::vector<TraceAsk> pendingTraces;      // ways to find where their roads are cut ("где режут?"), in order
  bool pendingDns = false;                  // the DNS servers' times wanted
  std::optional<bool> pendingHideExitIp;
  std::optional<bool> pendingDelaysDetailed;
  std::optional<bool> pendingRouteDetailed;
  std::vector<std::pair<UiPage, sovereign::tray::UiPageSize>> pendingPageSizes;  // the user's sizes, oldest first
  std::optional<bool> pendingConnectAtStartup;
  std::optional<sovereign::tray::UpdateMode> pendingUpdates;
  std::optional<int> pendingUpdateQuiet;
  std::optional<std::string> pendingLogLevel;  // "" = the config's
  std::optional<bool> pendingKillSwitch;
  bool pendingReconnect = false;
  bool pendingRecheck = false;  // the checks' way out was taken: the protection is checked again (StartChecks quiet)
  // The quiet check after a connect found something wrong: what, for the
  // worker's balloon (StartChecks quiet).
  std::optional<std::wstring> pendingProtectionAlert;
  std::wstring protectionTrouble;  // what the last quiet check found failed (said once, not every round)
  // A quiet check due while another ran (another connect, another server): asked again when that one ends,
  // for what it saw may be of the connection before. kAutoCheckMessage's wParam.
  std::optional<WPARAM> checksAgain;
  std::optional<bool> pendingLanClosed;
  std::optional<bool> pendingLanAlways;  // lanClosedAlways to be
  std::vector<sovereign::tray::LanChange> pendingLan;  // addresses let in, shut out again, named - in order
  std::vector<sovereign::tray::AppsChange> pendingApps;  // in the order they were made
  std::optional<std::string> pendingProtocol;  // a selector option; "" = the config's own default
  std::vector<std::pair<std::string, ConfigChoice>> pendingChoices;  // a profile id and what to do
  std::optional<SettingsExport> pendingExport;
  std::optional<SettingsRestore> pendingRestore;
  View view;
  std::vector<Notice> notices;  // the worker's, in order, for the UI thread to take
  HWND window = nullptr;
  // The log window's lines, newest last, and how many were ever added (the
  // UI shows what came after the count it last saw).
  std::deque<std::wstring> logs;
  std::uint64_t logsAdded = 0;

  bool HasRequests() const {
    return pendingWant.has_value() || errandDone || !pendingImports.empty() || !pendingLocals.empty() ||
           !pendingChanges.empty() || !pendingRouting.empty() || !pendingRemoves.empty() ||
           !pendingRefreshes.empty() || !pendingRelay.empty() || pendingUrlTest || pendingSpeed.has_value() ||
           !pendingTraces.empty() || pendingDns || pendingHideExitIp.has_value() ||
           pendingDelaysDetailed.has_value() || pendingRouteDetailed.has_value() || !pendingPageSizes.empty() ||
           pendingConnectAtStartup.has_value() || pendingUpdates.has_value() || pendingUpdateQuiet.has_value() ||
           pendingLogLevel.has_value() || pendingKillSwitch.has_value() || pendingReconnect || pendingRecheck ||
           pendingProtectionAlert.has_value() || pendingLanClosed.has_value() || pendingLanAlways.has_value() ||
           !pendingLan.empty() || !pendingApps.empty() || pendingProtocol.has_value() || !pendingChoices.empty() ||
           pendingExport.has_value() || pendingRestore.has_value();
  }
};

Shared& State() {
  static Shared shared;
  return shared;
}

// The toggle turned, the worker not told yet: "connecting" or off, as it will
// say itself once it carries that out. (Under the lock.)
void ShowAsked(View& view, bool on) {
  view.wantOn = on;
  if (view.display != Display::ServiceDown) {  // nobody to carry it out: that stays said
    view.display = on ? Display::Starting : Display::Off;
  }
  view.onSince = 0;
  view.error.clear();
}

// What the window's button turns off: the VPN wanted on - or shown on though
// it's wanted off (a stop that didn't go through, a box raised at the boot).
bool ShownOn(const View& view) { return view.wantOn || view.display == Display::On; }

// The settings the window's switches show, as they're kept.
void ShowSettings(View& view, const TraySettings& settings) {
  view.routing = settings.routing;
  view.routing.appsMode = settings.appsMode;  // what goes by itself depends on it (SmartViaVpnServices)
  view.routing.apps = settings.apps;
  view.hideExitIp = settings.hideExitIp;
  view.delaysDetailed = settings.delaysDetailed;
  view.routeDetailed = settings.routeDetailed;
  view.killSwitch = settings.killSwitch;
  view.lanClosed = settings.lanClosed;
  view.lanClosedAlways = settings.lanClosedAlways;
  view.sharedRelay = settings.sharedRelay;
}

// A switch turned, the worker not there yet: shown as it's to be. Else a
// second click went by what was no longer so, and asked for the same again.
void ShowAsked(sovereign::tray::RoutingSettings& routing, const RoutingChange& change) {
  switch (change.what) {
    case RoutingChange::What::BlockAds: routing.blockAds = change.on; break;
    case RoutingChange::What::CookieWindows: routing.cookieWindows = change.on; break;
    case RoutingChange::What::Trackers: routing.trackers = change.on; break;
    case RoutingChange::What::Malware: routing.malware = change.on; break;
    case RoutingChange::What::CloseDoh: routing.closeDoh = change.on; break;
    case RoutingChange::What::Ipv4Only: routing.ipv4Only = change.on; break;
    case RoutingChange::What::Warp: routing.warp = change.on; break;
    case RoutingChange::What::FinalDirect:
      routing.finalDirect = change.on;
      routing.smart = change.on && change.value == 1;
      break;
    default: break;  // what it comes to is the worker's to say
  }
}

void ShowAsked(View& view, const ProfileChange& change) {
  const auto profile = std::find_if(view.profiles.begin(), view.profiles.end(),
                                    [&](const View::ProfileView& p) { return p.id == change.id; });
  if (profile == view.profiles.end()) {
    return;
  }
  if (change.what == ProfileChange::What::Enabled) {
    profile->enabled = change.on;
  } else if (change.what == ProfileChange::What::Server) {
    for (auto& server : profile->servers) {
      if (server.tag == change.text) {
        server.enabled = change.on;
      }
    }
  }
}

void ShowAsked(View& view, const RelayChange& change) {
  view.sharedRelay = change.shared.value_or(view.sharedRelay);
}

// Everything asked for since the round began, over what it publishes. (Under the lock.)
void ShowAsked(Shared& shared) {
  View& view = shared.view;
  view.hideExitIp = shared.pendingHideExitIp.value_or(view.hideExitIp);
  view.delaysDetailed = shared.pendingDelaysDetailed.value_or(view.delaysDetailed);
  view.routeDetailed = shared.pendingRouteDetailed.value_or(view.routeDetailed);
  view.killSwitch = shared.pendingKillSwitch.value_or(view.killSwitch);
  view.lanClosed = shared.pendingLanClosed.value_or(view.lanClosed);
  view.lanClosedAlways = shared.pendingLanAlways.value_or(view.lanClosedAlways);
  for (const RoutingChange& change : shared.pendingRouting) {
    ShowAsked(view.routing, change);
  }
  for (const ProfileChange& change : shared.pendingChanges) {
    ShowAsked(view, change);
  }
  for (const RelayChange& change : shared.pendingRelay) {
    ShowAsked(view, change);
  }
}

// "Свой сервер" (own_flow.h), a flow per configuration: the UI thread starts them, ssh threads move
// them on, the page is drawn from a copy. Not the worker's: an install says lines by the hundred and
// the worker has the box to look after.
struct OwnFlows {
  std::mutex mutex;
  std::map<std::string, sovereign::tray::OwnFlow> flows;
  std::uint64_t runs = 0;
  std::atomic<bool> posted{false};
};

OwnFlows& Flows() {
  static OwnFlows flows;
  return flows;
}

void PostOwnChanged() {
  if (!Flows().posted.exchange(true)) {
    HWND window = nullptr;
    {
      const std::scoped_lock lock(State().mutex);
      window = State().window;
    }
    if (window == nullptr || !PostMessageW(window, kOwnChangedMessage, 0, 0)) {
      Flows().posted = false;
    }
  }
}

// `edit` on the flow, if it's still run `run` (0: whichever); false when a newer one took its place.
bool EditFlow(const std::string& id, std::uint64_t run, const std::function<void(sovereign::tray::OwnFlow&)>& edit) {
  {
    const std::scoped_lock lock(Flows().mutex);
    auto it = Flows().flows.find(id);
    if (it == Flows().flows.end() || (run != 0 && it->second.run != run)) {
      return false;
    }
    edit(it->second);
  }
  PostOwnChanged();
  return true;
}

// The flow anew, a new run (the old one's threads write nothing more), `edit` on it; its number.
// 0, nothing changed, while an install runs: that one is stopped, not dropped.
std::uint64_t StartFlow(const std::string& id, const std::function<void(sovereign::tray::OwnFlow&)>& edit) {
  std::uint64_t run = 0;
  {
    const std::scoped_lock lock(Flows().mutex);
    sovereign::tray::OwnFlow& flow = Flows().flows[id];
    if (flow.stage == sovereign::tray::OwnStage::Installing) {
      return 0;
    }
    run = ++Flows().runs;
    flow = sovereign::tray::OwnFlow{};
    flow.run = run;
    edit(flow);
  }
  PostOwnChanged();
  return run;
}

sovereign::tray::OwnFlow FlowOf(const std::string& id) {
  const std::scoped_lock lock(Flows().mutex);
  const auto it = Flows().flows.find(id);
  return it == Flows().flows.end() ? sovereign::tray::OwnFlow{} : it->second;
}

bool AnyInstalling() {
  const std::scoped_lock lock(Flows().mutex);
  return std::any_of(Flows().flows.begin(), Flows().flows.end(), [](const auto& entry) {
    return entry.second.stage == sovereign::tray::OwnStage::Installing;
  });
}

bool InstallingOn(const std::string& id) { return FlowOf(id).stage == sovereign::tray::OwnStage::Installing; }

// The flow gone with what it was about - the server's address changed, the configuration removed: what
// it knows (the host key, the look) is the old one's. Its threads write nothing more.
void DropFlow(const std::string& id) {
  {
    const std::scoped_lock lock(Flows().mutex);
    if (Flows().flows.erase(id) == 0) {
      return;
    }
  }
  PostOwnChanged();
}

// "Восстановить из файла": what a thread of its own made of the file - the
// password's key takes half a second to make - for the window to ask about.
struct SettingsFileAnswer {
  std::wstring path;
  // nullopt: it couldn't be read.
  std::optional<std::expected<sovereign::tray::SettingsFile, sovereign::tray::SettingsFileTrouble>> file;
};
struct SettingsFileSlot {
  std::mutex mutex;
  std::optional<SettingsFileAnswer> answer;
};
SettingsFileSlot& OpenedFile() {
  static SettingsFileSlot slot;
  return slot;
}

// "Поделиться" (UiPage::Share), a configuration's own server's links: read over ssh as the page
// opens, kept in memory only - never in a log or a file, they are all keys (10.12.2026: sharing
// one's own server took the JSON editor, "надо куар сделать и ссылку").
struct OwnShare {
  bool busy = false;
  bool read = false;
  std::string error;
  std::vector<sovereign::tray::ServerLink> links;
  std::uint64_t run = 0;
};

struct OwnShares {
  std::mutex mutex;
  std::map<std::string, OwnShare> shares;
  std::uint64_t runs = 0;
};

OwnShares& Shares() {
  static OwnShares shares;
  return shares;
}

OwnShare ShareOf(const std::string& id) {
  const std::scoped_lock lock(Shares().mutex);
  const auto it = Shares().shares.find(id);
  return it == Shares().shares.end() ? OwnShare{} : it->second;
}

// "" on success, otherwise why not - from the service's error response or ours.
std::string ServiceCall(const nlohmann::json& request, const char* successCmd,
                        std::chrono::milliseconds limit = sovereign::tray::kAnswerLimit) {
  const std::string text = request.dump();
  if (text.size() > sovereign::ipc::kMaxMessageBytes) {
    // Only a box_start gets there, by its config. It was "служба не ответила": nothing to go by (02.01.2027).
    return "конфиг больше 4 МБ, столько служба не принимает — выключи часть подписок";
  }
  const auto response = sovereign::tray::RequestService(text, limit);
  if (!response) {
    return "служба не ответила";
  }
  const auto json = nlohmann::json::parse(*response, nullptr, /*allow_exceptions=*/false);
  if (sovereign::tray::Field<std::string>(json, "cmd", {}) == successCmd) {
    return {};
  }
  if (json.is_object() && json.contains("message") && json["message"].is_string()) {
    return json["message"].get<std::string>();
  }
  return "непонятный ответ службы";
}

// Why a sealed configuration can't be read just now (settings.h).
constexpr std::string_view kSealedWait =
    "служба Sovereign не отвечает, а конфиги зашифрованы ею — откроются, как только ответит";
// Or any other one: something holds its file.
constexpr std::string_view kBusyWait =
    "файл конфига занят другой программой — откроется, как только освободится";

std::string WaitWords(const sovereign::tray::NotReadable& why) {
  return std::string(dynamic_cast<const sovereign::tray::SealedLocked*>(&why) != nullptr ? kSealedWait : kBusyWait);
}

// The configs at rest are sealed by the service, as SYSTEM and for this user
// (settings.h, src/service/seal.h): the pipe's seal and unseal.
sovereign::tray::Sealer ServiceSealer() {
  using sovereign::tray::SealError;
  const auto ask = [](const char* cmd, const char* field, std::string_view bytes) {
    const nlohmann::json request = {{"cmd", cmd}, {field, sovereign::base64::Encode(bytes)}};
    const auto response = sovereign::tray::RequestService(request.dump());
    return response ? nlohmann::json::parse(*response, nullptr, /*allow_exceptions=*/false) : nlohmann::json();
  };
  return {
      .seal = [ask](std::string_view plain) -> std::optional<std::string> {
        const nlohmann::json json = ask("seal", "data", plain);
        if (sovereign::tray::Field<std::string>(json, "cmd", {}) != "sealed") {
          return std::nullopt;  // no service, an old one, or it failed: kept in the clear for now
        }
        auto blob = sovereign::base64::Decode(sovereign::tray::Field<std::string>(json, "blob", {}));
        if (!blob || blob->empty()) {
          return std::nullopt;
        }
        return blob;
      },
      .unseal = [ask](std::string_view blob) -> std::expected<std::string, SealError> {
        const nlohmann::json json = ask("unseal", "blob", blob);
        const std::string cmd = sovereign::tray::Field<std::string>(json, "cmd", {});
        if (cmd == "unsealed") {
          if (auto data = sovereign::base64::Decode(sovereign::tray::Field<std::string>(json, "data", {}))) {
            return std::move(*data);
          }
        } else if (cmd == "error" &&
                   sovereign::tray::Field<std::string>(json, "message", {}) == sovereign::ipc::kUnsealRefused) {
          return std::unexpected(SealError::Refused);
        }
        return std::unexpected(SealError::Unavailable);
      },
  };
}

// An up sing-tun adapter that isn't ours: another sing-box client's TUN (only
// asked while our box isn't running, so it can't be ours). Two of them fight
// over the default route and the machine loses its internet.
std::optional<std::wstring> ForeignSingTun() {
  ULONG size = 16 * 1024;
  std::vector<std::byte> buffer;
  ULONG result = ERROR_BUFFER_OVERFLOW;
  for (int attempt = 0; attempt < 3 && result == ERROR_BUFFER_OVERFLOW; ++attempt) {
    buffer.resize(size);
    result = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                  nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
  }
  if (result != NO_ERROR) {
    return std::nullopt;  // can't tell - let the start try
  }
  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); a != nullptr; a = a->Next) {
    if (a->OperStatus == IfOperStatusUp && a->Description != nullptr &&
        std::wstring_view(a->Description) == L"sing-tun Tunnel") {
      return std::wstring(a->FriendlyName != nullptr ? a->FriendlyName : L"?");
    }
  }
  return std::nullopt;
}

// `config` is the effective one: config.json with the per-app rules applied.
// `atBoot`: the service keeps it and starts it itself at the next boot
// (boot_store.h), or drops what it kept.
std::string StartBox(const std::optional<std::string>& config, bool atBoot) {
  if (!config) {
    return "нет конфига: добавь или включи конфигурацию (окно → Конфигурации)";
  }
  auto parsed = nlohmann::json::parse(*config, nullptr, /*allow_exceptions=*/false);
  if (parsed.is_discarded()) {
    return "config.json: не JSON";
  }
  if (sovereign::tray::ConfigHasTun(*config)) {
    if (const auto other = ForeignSingTun()) {
      return "уже работает другой клиент sing-box с TUN (адаптер " + Narrow(*other) +
             ") — выключи его, Sovereign подключится сам";
    }
  }
  nlohmann::json request;
  request["cmd"] = "box_start";
  request["config"] = std::move(parsed);
  request["at_boot"] = atBoot;
  return ServiceCall(request, "box_started", sovereign::tray::kLongAnswerLimit);
}

// The hash box_stats reports for the effective config, were it running: the
// service hashes the config as nlohmann dumps it (objects with sorted keys),
// so the same dump gives the same hash. Empty when there is no usable
// config.json - then nothing is enforced.
std::string ExpectedConfigHash(const std::optional<std::string>& config) {
  if (!config) {
    return {};
  }
  const auto parsed = nlohmann::json::parse(*config, nullptr, /*allow_exceptions=*/false);
  return parsed.is_discarded() ? std::string{} : sovereign::Sha256Hex(parsed.dump());
}

// `restart`: a start follows at once - the service holds the internet between the two (control.h).
std::string StopBox(bool restart) {
  return ServiceCall(nlohmann::json{{"cmd", "box_stop"}, {"restart", restart}}, "box_stopped",
                     sovereign::tray::kLongAnswerLimit);
}

std::optional<sovereign::tray::Stats> PollStats() {
  const auto response = sovereign::tray::RequestService(R"({"cmd":"box_stats"})");
  if (!response) {
    return std::nullopt;
  }
  const auto json = nlohmann::json::parse(*response, nullptr, /*allow_exceptions=*/false);
  if (sovereign::tray::Field<std::string>(json, "cmd", {}) != "box_stats") {
    // "gocore not loaded" and the like: the service is up, the box can't run.
    return sovereign::tray::Stats{};
  }
  std::vector<std::string> lanAllowed;
  if (const auto it = json.find("lan_allowed"); it != json.end() && it->is_array()) {
    for (const auto& address : *it) {
      if (address.is_string()) {
        lanAllowed.push_back(address.get<std::string>());
      }
    }
  }
  // "flows": {"<tag>": [up, down]} - up and down together, a stream's.
  std::map<std::string, std::int64_t> flows;
  if (const auto it = json.find("flows"); it != json.end() && it->is_object()) {
    for (const auto& [tag, pair] : it->items()) {
      if (pair.is_array() && pair.size() == 2 && pair[0].is_number_integer() && pair[1].is_number_integer()) {
        flows[tag] = pair[0].get<std::int64_t>() + pair[1].get<std::int64_t>();
      }
    }
  }
  // "recent": [["<host>", "<tag>", "<program>"]] - the names of the last minutes (no program from a
  // service older than 0.6.85).
  std::vector<sovereign::tray::RecentSite> recent;
  if (const auto it = json.find("recent"); it != json.end() && it->is_array()) {
    for (const auto& site : *it) {
      if (site.is_array() && site.size() >= 2 && site[0].is_string() && site[1].is_string()) {
        recent.push_back({.host = site[0].get<std::string>(),
                          .tag = site[1].get<std::string>(),
                          .program = site.size() > 2 && site[2].is_string() ? site[2].get<std::string>() : std::string()});
      }
    }
  }
  return sovereign::tray::Stats{
      .running = sovereign::tray::Field<bool>(json, "running", false),
      .uplinkBytes = sovereign::tray::Field<std::int64_t>(json, "uplink", 0),
      .downlinkBytes = sovereign::tray::Field<std::int64_t>(json, "downlink", 0),
      .connections = sovereign::tray::Field<std::int64_t>(json, "connections", 0),
      .generation = sovereign::tray::Field<std::int64_t>(json, "generation", 0),
      .configSha256 = sovereign::tray::Field<std::string>(json, "config_sha256", {}),
      .killSwitch = sovereign::tray::Field<bool>(json, "kill_switch", false),
      .killSwitchLan = sovereign::tray::Field<bool>(json, "kill_switch_lan", true),
      .lanClosed = sovereign::tray::Field<bool>(json, "lan_closed", false),
      .lanGuard = sovereign::tray::Field<bool>(json, "lan_guard", false),
      .lanAllowed = std::move(lanAllowed),
      .flows = std::move(flows),
      .recent = std::move(recent),
      .atBoot = sovereign::tray::Field<bool>(json, "at_boot", false),
      .network = sovereign::tray::Field<std::string>(json, "network", {}),
  };
}

// `noConfig`: why there's no config, if not the usual - none added or on.
void Execute(TrayModel& model, Action action, const std::optional<std::string>& config, bool atBoot,
             std::string_view noConfig = {}) {
  if (action == Action::Start) {
    model.OnStartResult(!config && !noConfig.empty() ? std::string(noConfig) : StartBox(config, atBoot),
                        TrayModel::Clock::now());
  } else if (action == Action::Stop) {
    model.OnStopResult(StopBox(/*restart=*/model.WantOn()), TrayModel::Clock::now());
  }
}

// Where the box keeps its cache file (cache_file.h): the service runs it as
// SYSTEM, so a machine-wide directory it can write - the one --install makes
// for the service's logs. Empty if the folder can't be found: then no cache.
std::string CacheFilePath() {
  wil::unique_cotaskmem_string programData;
  if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &programData))) {
    return {};
  }
  return Narrow(std::wstring(programData.get()) + L"\\Sovereign\\cache.db");
}

// tray.json's sizes the user gave the window's pages, by page; a name no page has (a newer
// tray's) stays in the file, unshown.
sovereign::tray::UiPageSizes PageSizes(const TraySettings& settings) {
  sovereign::tray::UiPageSizes sizes{};
  for (const auto& [name, size] : settings.pageSizes) {
    if (const auto page = sovereign::tray::UiPageNamed(name)) {
      sizes[static_cast<std::size_t>(*page)] = {size.width, size.height};
    }
  }
  return sizes;
}

// The size the user gave `page`, replacing its last; 0s: none, the page's own.
void SetPageSize(TraySettings& settings, UiPage page, sovereign::tray::UiPageSize size) {
  const std::string_view name = sovereign::tray::kUiPageNames[static_cast<std::size_t>(page)];
  std::erase_if(settings.pageSizes, [name](const auto& p) { return p.first == name; });
  if (size.width != 0 || size.height != 0) {
    settings.pageSizes.emplace_back(std::string(name), TraySettings::PageSize{size.width, size.height});
  }
}

// Whether nobody would notice the box restart (QuietForUpdate): the input as
// Windows counts it for this session, full screen as the shell tells
// notifications to hold back for; the traffic is the caller's to have watched.
bool ComputerQuiet(std::chrono::steady_clock::time_point lastTraffic, int quietMinutes) {
  LASTINPUTINFO input{.cbSize = sizeof(LASTINPUTINFO), .dwTime = 0};
  if (!GetLastInputInfo(&input)) {
    return false;
  }
  const auto sinceInput = std::chrono::milliseconds(static_cast<DWORD>(GetTickCount64()) - input.dwTime);  // wraps right as DWORD
  QUERY_USER_NOTIFICATION_STATE shell = QUNS_ACCEPTS_NOTIFICATIONS;
  const bool fullScreen = SUCCEEDED(SHQueryUserNotificationState(&shell)) &&
                          (shell == QUNS_BUSY || shell == QUNS_RUNNING_D3D_FULL_SCREEN ||
                           shell == QUNS_PRESENTATION_MODE || shell == QUNS_APP);
  const auto sinceTraffic =
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - lastTraffic);
  return sovereign::tray::QuietForUpdate(sinceInput, fullScreen, sinceTraffic, std::chrono::minutes(quietMinutes));
}

// The worker's state besides the model: the settings it owns and saves.
void RequestProfileChange(ProfileChange change);  // below: the probe's thread answers through it

class Worker {
 public:
  explicit Worker(TraySettings settings)
      : settings_(std::move(settings)), model_(settings_.wantOn), cacheFile_(CacheFilePath()) {}

  void Run(const std::stop_token& stop) {
    auto& shared = State();
    Guarded([this] { Prepare(); });
    while (!stop.stop_requested()) {
      Guarded([this] { Round(); });
      std::unique_lock lock(shared.mutex);
      shared.wake.wait_for(lock, stop, std::chrono::seconds(1), [&] { return shared.HasRequests(); });
    }
    if (saveOwed_) {
      Save();  // the last try: what it doesn't take goes with the tray
    }
  }

 private:
  // A step that throws ends itself, not the tray: out of this thread it took the icon, the window and
  // the kill switch's upkeep with it. The next round starts from what the settings and the service say.
  // Told of once, however many rounds in a row break off.
  template <typename Step>
  void Guarded(const Step& step) {
    try {
      step();
      failing_ = false;
    } catch (...) {
      const bool first = !std::exchange(failing_, true);
      if (first) {
        LOG_CAUGHT_EXCEPTION_MSG("the worker's round broke off");
        Notify(L"Sovereign: внутренняя ошибка",
               L"Последнее действие могло не выполниться: проверь и повтори. Если это не проходит — "
               L"«Сообщить о проблеме» в окне Sovereign.",
               true);
      }
      try {
        Publish();  // the window goes by what there is
      } catch (...) {
        if (first) {
          LOG_CAUGHT_EXCEPTION_MSG("showing it failed");
        }
      }
    }
    HandOverNotices();
  }

  void Prepare() {
    for (const Profile& profile : settings_.profiles) {
      AdoptOriginal(profile);
    }
    try {
      wayHistory_ = sovereign::tray::ParseWayHistory(sovereign::tray::LoadWayHistory());
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("reading way-history.json failed");  // starts anew
    }
    if (settings_.loaded == TraySettings::Loaded::FromCopy) {
      Save();  // tray.json whole again: said once
      Notify(L"Sovereign: настройки взяты из копии",
             L"Их файл повреждён или пропал. Последнее изменение могло не попасть в копию — проверь, всё ли на месте.",
             true, UiPage::Settings);
    } else if (settings_.loaded == TraySettings::Loaded::Lost) {
      Save();
      Notify(L"Sovereign: настройки начаты заново",
             L"Их файл повреждён, а копии нет. Добавь подписки и конфиги ещё раз или восстанови всё из своего файла "
             L"в настройках.",
             true, UiPage::Subscription);
    }
    if (settings_.killSwitchTurnedOn) {
      Save();  // said once: on in the file now
      Notify(L"Sovereign: Kill switch включён",
             L"После обновления он оставался выключенным: при обрыве VPN трафик шёл бы мимо него. "
             L"Выключить можно в настройках.",
             false, UiPage::Settings);
    }
    TakeRuleFiles();  // the lists there are, before the first config is made
    PublishToggle();  // what the user left it at: a click before the first poll is over goes by it
  }

  // What was asked for since the last one, and a look at what runs.
  void Round() {
    auto& shared = State();
    std::optional<bool> want;
    std::vector<FetchAsk> imports;
    std::vector<sovereign::tray::AppsChange> apps;
    std::optional<std::string> protocol;
    std::vector<std::pair<std::string, ConfigChoice>> choices;
    std::vector<LocalImport> locals;
    std::vector<ProfileChange> changes;
    std::vector<RoutingChange> routing;
    std::vector<std::string> removes;
    std::vector<FetchAsk> refreshes;
    std::vector<RelayChange> relay;
    bool urlTest = false;
    std::optional<std::string> speed;
    std::vector<TraceAsk> traces;
    bool dnsAsked = false;
    std::optional<bool> hideExitIp;
    std::optional<bool> delaysDetailed;
    std::optional<bool> routeDetailed;
    std::vector<std::pair<UiPage, sovereign::tray::UiPageSize>> pageSizes;
    std::optional<bool> connectAtStartup;
    std::optional<sovereign::tray::UpdateMode> updates;
    std::optional<int> updateQuiet;
    std::optional<std::string> logLevel;
    std::optional<bool> killSwitch;
    bool reconnect = false;
    bool recheck = false;
    std::optional<std::wstring> protectionAlert;
    std::optional<bool> lanClosed;
    std::optional<bool> lanAlways;
    std::vector<sovereign::tray::LanChange> lan;
    std::optional<SettingsExport> saveAll;
    std::optional<SettingsRestore> restoreAll;
    {
      const std::scoped_lock lock(shared.mutex);
      want = std::exchange(shared.pendingWant, std::nullopt);
      shared.errandDone = false;  // the round takes what they brought
      apps = std::exchange(shared.pendingApps, {});
      protocol = std::exchange(shared.pendingProtocol, std::nullopt);
      choices = std::exchange(shared.pendingChoices, {});
      imports = std::exchange(shared.pendingImports, {});
      locals = std::exchange(shared.pendingLocals, {});
      changes = std::exchange(shared.pendingChanges, {});
      routing = std::exchange(shared.pendingRouting, {});
      removes = std::exchange(shared.pendingRemoves, {});
      refreshes = std::exchange(shared.pendingRefreshes, {});
      relay = std::exchange(shared.pendingRelay, {});
      urlTest = std::exchange(shared.pendingUrlTest, false);
      speed = std::exchange(shared.pendingSpeed, std::nullopt);
      traces = std::exchange(shared.pendingTraces, {});
      dnsAsked = std::exchange(shared.pendingDns, false);
      hideExitIp = std::exchange(shared.pendingHideExitIp, std::nullopt);
      delaysDetailed = std::exchange(shared.pendingDelaysDetailed, std::nullopt);
      routeDetailed = std::exchange(shared.pendingRouteDetailed, std::nullopt);
      pageSizes = std::exchange(shared.pendingPageSizes, {});
      connectAtStartup = std::exchange(shared.pendingConnectAtStartup, std::nullopt);
      updates = std::exchange(shared.pendingUpdates, std::nullopt);
      updateQuiet = std::exchange(shared.pendingUpdateQuiet, std::nullopt);
      logLevel = std::exchange(shared.pendingLogLevel, std::nullopt);
      killSwitch = std::exchange(shared.pendingKillSwitch, std::nullopt);
      reconnect = std::exchange(shared.pendingReconnect, false);
      recheck = std::exchange(shared.pendingRecheck, false);
      protectionAlert = std::exchange(shared.pendingProtectionAlert, std::nullopt);
      lanClosed = std::exchange(shared.pendingLanClosed, std::nullopt);
      lanAlways = std::exchange(shared.pendingLanAlways, std::nullopt);
      lan = std::exchange(shared.pendingLan, {});
      saveAll = std::exchange(shared.pendingExport, std::nullopt);
      restoreAll = std::exchange(shared.pendingRestore, std::nullopt);
    }
    // The user's own hand in what there is to run (TurnsOffWithNothing).
    touched_ = touched_ || want.has_value() || restoreAll.has_value() || !removes.empty() ||
               std::ranges::any_of(changes, [](const ProfileChange& change) {
                 using What = ProfileChange::What;
                 return change.what == What::Enabled || change.what == What::Server || change.what == What::Config;
               });
    if (want) {
      if (*want) {
        refused_.clear();  // asked for anew: every server gets its try
      }
      settings_.wantOn = *want;
      const Action action = model_.SetWantOn(*want, TrayModel::Clock::now());
      PublishToggle();  // the window turns now; the service's stop or start may take a moment
      // Kept first - a service that hangs mustn't lose the click - and on the disk after it's
      // done: a disk busy with something else holds that up for seconds.
      Save(sovereign::tray::Flush::Later);
      // All of the click, not its half: what followed at the round's end waited there as long as
      // the rest of it took. The computer restarted five seconds after the user turned the VPN off
      // - the service hadn't been told yet and turned it on at boot (25.12.2026).
      if (!*want) {
        SyncBoot();
      }
      if (action == Action::Start) {
        UpdateKillSwitch(PollStats());  // before the box, as below
      }
      Act(action, action == Action::Start ? EffectiveConfig() : std::nullopt, AtBoot());
      if (action == Action::Stop) {
        UpdateKillSwitch(PollStats());  // off: the internet is back with the stop
      }
      Save();
    }
    if (restoreAll) {
      RestoreSettings(std::move(*restoreAll));
    }
    if (saveAll) {
      ExportSettings(*saveAll);
    }
    for (const LocalImport& local : locals) {
      AddLocal(local.text, local.name);
    }
    for (const ProfileChange& change : changes) {
      Apply(change);
    }
    for (const RoutingChange& change : routing) {
      ChangeRouting(change);
    }
    DropBrokenRuleSet();
    UpdateRuleSets();
    for (const std::string& id : removes) {
      RemoveProfile(id);
    }
    // The relay first: a subscription added with it chosen in the same breath is fetched through it.
    for (RelayChange& change : relay) {
      if (change.url) {
        settings_.relayUrl = std::move(*change.url);
        if (settings_.relayUrl.empty()) {
          settings_.relayKey.clear();  // no address: no relay at all
          sovereign::tray::DropLocked(settings_, sovereign::tray::kLockedRelayKey);
        }
      }
      if (change.key) {
        settings_.relayKey = std::move(*change.key);
        sovereign::tray::DropLocked(settings_, sovereign::tray::kLockedRelayKey);  // a new one instead
      }
      settings_.sharedRelay = change.shared.value_or(settings_.sharedRelay);
    }
    if (!relay.empty()) {
      Save();
    }
    const auto noticed = notices_.size();
    for (const FetchAsk& added : imports) {
      AddSubscription(added.what, added.direct);
    }
    for (const FetchAsk& due : refreshes) {
      AskRefresh(due.what, RefreshReason::Asked, due.direct);
    }
    TakeFetched();
    RefreshDue();
    StartFetches();
    RegisterWarpDue();
    for (const auto& [id, choice] : choices) {
      Choose(id, choice);
    }
    if (!apps.empty()) {
      for (const sovereign::tray::AppsChange& change : apps) {
        sovereign::tray::ApplyAppsChange(settings_, change);
      }
      const std::vector<std::string> programs = Programs();
      std::erase_if(settings_.appPaths, [&](const auto& entry) {
        return std::find(programs.begin(), programs.end(), entry.first) == programs.end();
      });
      Save();  // the effective config changes: the model restarts the box
    }
    FindAppPaths();
    if (protocol) {
      // The way in use before, if the new pick is its own server's auto: it
      // stays - taking the server is no reason to drop its connections.
      std::string stay;
      if (sovereign::tray::IsHostAuto(*protocol)) {
        const auto [ways, current] = Choices();
        const auto group = ways.groups.find(*protocol);
        const std::string now = Wanted(ways, current);
        if (group != ways.groups.end() && std::find(group->second.begin(), group->second.end(), now) != group->second.end()) {
          stay = now;
        }
      }
      settings_.protocol = *protocol;
      Save();  // the running box switches to it (ApplySelection), no restart
      // A pick of auto is a request for the best now: the last test's, not
      // the server it held on to before the user went to a pick of their own.
      autoPick_ = {.server = std::move(stay)};
      PickAutoServer();
    }
    KeepSealed();
    SaveOwed();
    auto config = EffectiveConfig();
    // Nothing left to run - every configuration off, every server off: the
    // box stops rather than go on with a config that isn't wanted any more.
    // (Not one sealed while the service is away: it's there, it waits. Nor
    // the first subscription still on its way.) Only by the user's hand: a
    // subscription that came without the servers left on, a file gone from
    // the disk aren't a word to go out past the VPN - what runs runs on, and
    // the kill switch stays where it is.
    if (!configsLocked_ && !FirstOnItsWay()) {
      nothingHeld_ = false;
      if (!config && model_.WantOn()) {
        if (sovereign::tray::TurnsOffWithNothing(settings_.profiles, touched_)) {
          settings_.wantOn = false;
          Save();
          Act(model_.SetWantOn(false, TrayModel::Clock::now()), std::nullopt, false);
          if (notices_.size() == noticed) {  // else why was just said: the subscription it waited for didn't come
            Notify(L"Sovereign: подключение выключено", L"Нечего запускать: " + Widen(combineError_), true,
                   UiPage::Subscription);
          }
        } else {
          nothingHeld_ = true;
        }
      }
      touched_ = false;
      if (!nothingHeld_) {
        nothingTold_ = false;
      }
    }
    std::string expected = ExpectedHash(config);
    model_.SetExpectedConfig(expected);
    const auto stats = PollStats();
    if (configsLocked_ && stats) {
      // The service answers again: the sealed configs open now - what it
      // should run is them, not nothing. (WARP's keys too, not 5 s later.)
      if (sovereign::tray::UnlockSettings(settings_)) {
        Save();
      }
      config = EffectiveConfig();
      expected = ExpectedHash(config);
      model_.SetExpectedConfig(expected);
    }
    const Action action = model_.OnPoll(stats, TrayModel::Clock::now());
    // The kill switch stands before the box does, not after the steps that
    // follow its start: the tunnel comes up behind it. (The service puts
    // the tunnel's own addresses in at box_start, ControlHandler.)
    bool killSwitchDone = false;
    if (action == Action::Start && stats) {
      UpdateKillSwitch(stats);
      killSwitchDone = killSwitchError_.empty();
    }
    Act(action, config, AtBoot());
    // "Переподключить" whose stop failed, and it isn't being tried again this very round: said once a click.
    if (action == Action::None && stats && !reconnectTold_ && !model_.ReconnectError().empty()) {
      reconnectTold_ = true;
      Notify(L"Sovereign: не удалось переподключить",
             L"Причина: " + Widen(model_.ReconnectError()) +
                 L". VPN работает по-прежнему, Sovereign скоро попробует ещё раз сам.",
             true, UiPage::Overview);
    }
    if (nothingHeld_ && !nothingTold_ && stats) {
      nothingTold_ = true;
      Notify(L"Sovereign: нет серверов для VPN",
             L"Нечего запускать: " + Widen(combineError_) +
                 (stats->running ? L". VPN пока работает на прежнем сервере. Включи сервер или обнови подписку."
                  : settings_.killSwitch
                      ? L". VPN остаётся включённым, и Kill switch не пускает трафик мимо него. Включи сервер, а чтобы "
                        L"обновить подписку, сначала выключи VPN."
                      : L". VPN остаётся включённым, но не подключён: трафик идёт напрямую. Включи сервер или обнови "
                        L"подписку."),
             true, UiPage::Subscription);
    }
    SyncBoot();
    ScheduleProtectionCheck(stats);
    // The box runs this very config: its subscription hosts go through the VPN.
    if (stats && stats->running && !expected.empty() && stats->configSha256 == expected) {
      runningHosts_ = combinedHosts_;
    } else if (!stats || !stats->running) {
      runningHosts_.clear();
      StopFetches(/*all=*/false);
    }
    if (stats && stats->running) {
      recentSites_ = stats->recent;
    } else {
      recentSites_.clear();
    }
    WatchNetwork(stats);
    UpdateDelays(stats, urlTest);
    ApplySelection(stats);
    ApplyServiceSelections(stats);
    WatchWarp(stats);
    WatchSmart(stats);
    WatchBlockCounts(stats);
    UpdateExitIp(stats);
    UpdateServerExits(stats);
    UpdateServerSites(stats);
    UpdateServerSpeeds(stats, speed);
    UpdateTraces(stats, traces);
    UpdateDnsTimes(stats, dnsAsked);
    ReturnLocalDns(stats);
    if (hideExitIp || delaysDetailed || routeDetailed) {
      settings_.hideExitIp = hideExitIp.value_or(settings_.hideExitIp);
      settings_.delaysDetailed = delaysDetailed.value_or(settings_.delaysDetailed);
      settings_.routeDetailed = routeDetailed.value_or(settings_.routeDetailed);
      Save();
    }
    if (!pageSizes.empty()) {
      for (const auto& [page, size] : pageSizes) {
        SetPageSize(settings_, page, size);
      }
      Save();
    }
    if (connectAtStartup && *connectAtStartup != settings_.connectAtStartup) {
      settings_.connectAtStartup = *connectAtStartup;
      Save();
    }
    if (updateQuiet && *updateQuiet != settings_.updateQuietMinutes) {
      settings_.updateQuietMinutes = *updateQuiet;
      Save();
    }
    if (updates && *updates != settings_.updates) {
      settings_.updates = *updates;
      Save();
    }
    if (killSwitch) {
      settings_.killSwitch = *killSwitch;
      settings_.killSwitchChosen = true;
      killSwitchError_.clear();
      lastKillSwitchTry_.reset();
      Save();
    }
    // Stopped while wanted on: the next poll starts it again, with the config as it is now.
    if (reconnect && nothingHeld_) {
      nothingTold_ = false;  // nothing to start it with: what runs isn't given up, and why is said again
    } else if (reconnect && model_.WantOn()) {
      refused_.clear();
      reconnectTold_ = false;
      Act(model_.Reconnect(TrayModel::Clock::now()), std::nullopt, false);
    } else if (recheck) {
      // No restart to start the check after (ScheduleProtectionCheck): the
      // kill switch just switched - looked at again once it has taken hold.
      protectionCheckAt_ = TrayModel::Clock::now() + std::chrono::seconds(3);
    }
    if (protectionAlert) {
      Notify(L"Sovereign: защита под вопросом",
             L"Проверка защиты: " + *protectionAlert + L". Что сделать — на главном экране.", true,
             UiPage::Overview);
    }
    if (lanClosed || lanAlways || !lan.empty()) {
      settings_.lanClosed = lanClosed.value_or(settings_.lanClosed);
      settings_.lanClosedAlways = lanAlways.value_or(settings_.lanClosedAlways);
      for (sovereign::tray::LanChange& change : lan) {
        sovereign::tray::ApplyLanChange(settings_.lanAllowed, std::move(change));
      }
      killSwitchError_.clear();
      lanGuardError_.clear();
      lastKillSwitchTry_.reset();
      Save();
    }
    ScanLan();
    RemindPaid();
    if (!killSwitchDone) {  // else it was just done, before the start
      UpdateKillSwitch(stats);
    }
    if (logLevel && *logLevel != settings_.logLevel) {
      settings_.logLevel = *logLevel;
      Save();  // the effective config changes: the model restarts the box
    }
    CollectLogs();
    UpdateLocalNetwork();
    UpdateLockout();
    Publish();
  }

  // Why a subscription is fetched: what the user hears about it.
  enum class RefreshReason : std::uint8_t {
    Due,    // its interval passed: a balloon if it failed and it's on
    Asked,  // "Refresh": always a balloon
    Added,  // just added: whether it stays at all
  };

  // What a subscription's server answered, or why it didn't (StartFetches), on its thread.
  struct FetchedSubscription {
    std::expected<sovereign::tray::FetchResult, std::string> got =
        std::unexpected(std::string("не удалось скачать подписку"));
    // Redirected, through the VPN, to a host the box has no rule for: nothing went to it.
    std::string needsHost;
  };

  // A subscription asked for, until what came is taken. Off the worker's
  // thread: a server that didn't answer kept every click behind it for half a
  // minute (26.12.2026).
  struct SubscriptionFetch {
    RefreshReason reason = RefreshReason::Due;
    bool direct = false;      // the user lets its server see their IP
    bool throughVpn = false;  // the way it went: broken off when the VPN goes
    std::optional<TrayModel::Clock::time_point> waitsSince;  // for a VPN on its way up
    std::optional<FetchedSubscription> came;
    TrayModel::Clock::time_point cameAt{};
    sovereign::tray::Errand<FetchedSubscription> errand{WakeForErrand};
  };

  // Whose eyes a subscription's download passes, or why it doesn't start.
  enum class FetchWay : std::uint8_t { Vpn, Relay, Direct, Wait, None };

  // A WARP device asked for (RegisterWarpDue), on its thread: the account, or the status refused with.
  struct WarpRegistration {
    std::expected<sovereign::tray::WarpAccount, int> got = std::unexpected(0);
  };

  // The device asked about (RenewWarp), and the one in its place if Cloudflare knows it no more.
  struct WarpRenewal {
    std::string asked;
    std::optional<sovereign::tray::WarpAccount> fresh;
  };

  // An errand is over: the round comes now, not at the next second.
  static void WakeForErrand() {
    {
      const std::scoped_lock lock(State().mutex);
      State().errandDone = true;
    }
    State().wake.notify_all();
  }

  // What the model decided, done. What's on its way over the network goes
  // first: a stop leaves what went through the VPN to go on directly - to a
  // server that was to see the VPN's address - and a start cuts what went
  // past it. It all sets out again by the way there is then (StartFetches).
  void Act(Action action, const std::optional<std::string>& config, bool atBoot) {
    if (action == Action::None) {
      return;
    }
    if (action == Action::Stop) {
      runningHosts_.clear();
    }
    StopFetches(action == Action::Stop);
    if (action == Action::Start && !config && (configsHeld_ || FirstOnItsWay())) {
      model_.OnStartWaits();  // turns on by itself once it's here
      return;
    }
    Execute(model_, action, config, atBoot,
            configsLocked_ || nothingHeld_ ? std::string_view(combineError_) : std::string_view());
    if (action == Action::Start) {
      StartWithoutFailed(config, atBoot);
    }
    if (action == Action::Start && model_.GetDisplay() == Display::On) {
      StopFetches(/*all=*/true);
    }
  }

  // One server the core doesn't take keeps every other from starting: it's
  // left out and the rest start at once, not after kRetryAfter. Those known to
  // be bad never got this far (server_check.h); a list with many the core
  // alone can tell goes on in the next round - the clicks aren't kept waiting.
  void StartWithoutFailed(std::optional<std::string> config, bool atBoot) {
    const auto until = TrayModel::Clock::now() + std::chrono::seconds(2);
    while (config && (config = LeaveOutFailed(*config))) {
      model_.SetExpectedConfig(ExpectedHash(config));
      if (TrayModel::Clock::now() >= until) {
        model_.OnStartWaits();
        return;
      }
      Execute(model_, Action::Start, config, atBoot);
    }
  }

  // The start of `config` just failed on one of the configurations' servers:
  // the config without it, now left out (refused_). None if it failed for
  // something else, or on the last one: then the core's error is what there is
  // to say.
  std::optional<std::string> LeaveOutFailed(const std::string& config) {
    const auto failed = sovereign::tray::FailedServer(model_.LastError(), config);
    if (!failed) {
      return std::nullopt;
    }
    const std::string key = sovereign::tray::ServerKey(plainCombined_, failed->tag);
    if (key.empty() || !refused_.try_emplace(key, "ядро его не приняло: " + failed->why).second) {
      return std::nullopt;  // a group, WARP, the tray's own
    }
    auto without = EffectiveConfig();
    if (!without) {
      refused_.erase(key);
      static_cast<void>(Combined());  // what there is, as it was
    }
    return without;
  }

  // What the worker knows about a configuration besides its settings.
  struct ProfileRuntime {
    std::string error;  // the last refresh failed with this
    std::optional<TrayModel::Clock::time_point> lastFailure;
    bool heldBack = false;  // not fetched at all: no connection, no relay - its server would see the user's IP
    std::string skipped;  // the first server of the last answer that could not be made into an outbound, and why
    std::size_t skippedOf = 0;  // out of how many servers the answer had
    std::size_t taken = 0;      // and how many of them became outbounds
    std::string choiceError;              // why the last choice about a waiting version didn't go through
    std::vector<std::string> mergeNotes;  // where the last carry-over met changes on both sides
    std::optional<std::string> seenOriginal;  // the texts below were computed from
    std::optional<std::string> seenConfig;
    bool edited = false;   // config.json differs from the subscription it's based on
    bool waiting = false;  // a newer subscription waits for the user's choice
    std::vector<sovereign::tray::ServerInfo> servers;  // in config.json
    std::vector<sovereign::tray::ServerLine> serverLines;  // theirs, one each
    std::optional<TrayModel::Clock::time_point> unreadSince;  // its config.json is there and can't be read (Combined)
    std::string configError;  // why the Config page's last text didn't get written; cleared by one that did
    int configSaves = 0;      // the Config page's texts taken (written or not): the window's editor waits for it
  };

  // A configuration's folder; nullopt if it can't be made (the user's
  // profile folder is gone or read-only) - WIL has reported why.
  static std::optional<std::filesystem::path> DirOf(const std::string& id) {
    try {
      return sovereign::tray::ProfileDir(id);
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("the profile's folder can't be used");
      return std::nullopt;
    }
  }

  // How long a config.json that can't be read (settings.h FileBusy) holds the
  // rest up: an antivirus or a backup lets go in seconds. After that the
  // others go on without it. Longer while there's something that runs.
  static constexpr std::chrono::seconds kUnreadHold{60};
  static constexpr std::chrono::seconds kUnreadHoldAtStart{10};

  // All that the config put together is made of. It's asked for every second
  // for as long as the computer is on, and changes a few times a day: made
  // anew only when one of these isn't what it was.
  struct CombineInputs {
    std::vector<sovereign::tray::ProfileConfig> parts;  // `disabled`: the servers the user switched off
    sovereign::tray::RoutingSettings routing;
    sovereign::tray::RefusedServers refused;
    std::map<std::string, std::string> ruleFiles;
    std::vector<std::string> hosts;  // go through the VPN ahead of every rule
    bool nativeIpv6 = false;
    bool operator==(const CombineInputs&) const = default;
  };

  // The configurations that are on, together (combine.h): what the box runs
  // before the tray's own additions. combineError_ says why there's none.
  std::optional<std::string> Combined() {
    CombineInputs from;
    std::vector<std::string> notes;
    bool unread = false;
    configsLocked_ = false;
    configsHeld_ = false;
    if (settings_.routing.warp && sovereign::tray::IsLocked(settings_, sovereign::tray::kLockedWarpAccount)) {
      // WARP's keys are sealed too: without them its sites would go another
      // way - what ran stays until the service answers, as for a config.
      configsLocked_ = true;
      combineError_ = std::string(kSealedWait);
      return combined_;
    }
    for (const Profile& profile : settings_.profiles) {
      if (!profile.enabled) {
        continue;
      }
      std::optional<std::string> config;
      ProfileRuntime& state = runtime_[profile.id];
      try {
        config = sovereign::tray::LoadConfig(sovereign::tray::ProfileDir(profile.id));
        state.unreadSince.reset();
      } catch (const sovereign::tray::SealedLocked&) {
        // Sealed, and the service isn't there to open it: what ran stays
        // (nothing at a start before the service) until it answers - not a
        // config without this one.
        configsLocked_ = true;
        combineError_ = std::string(kSealedWait);
        return combined_;
      } catch (const std::exception& e) {
        // There, and Windows doesn't let it be read, nor its folder: likewise,
        // but not for good - a broken file must not keep the others off.
        const auto now = TrayModel::Clock::now();
        if (!state.unreadSince) {
          state.unreadSince = now;
          LOG_HR_MSG(E_FAIL, "a configuration can't be read: %hs", e.what());
        }
        if (now - *state.unreadSince < (combined_ ? kUnreadHold : kUnreadHoldAtStart)) {
          configsLocked_ = true;
          configsHeld_ = true;
          combineError_ = std::string(kBusyWait);
          return combined_;
        }
        unread = true;
        notes.push_back(profile.name + ": файл конфига не читается");
        continue;
      }
      if (!config) {
        if (!fetches_.contains(profile.id)) {  // on its way: its row says so
          notes.push_back(profile.name + ": ещё нет конфига");
        }
        continue;
      }
      from.parts.push_back({.name = profile.name,
                            .config = std::move(*config),
                            .disabled = profile.disabled,
                            .id = profile.id,
                            .via = profile.via});
    }
    if (unread && from.parts.empty()) {
      // Nothing else to run: not "nothing to run", which turns the VPN off.
      configsLocked_ = true;
      combineError_ = std::string(kBusyWait);
      return combined_;
    }
    // The frame is always the client's own: from the configurations only their
    // servers - their routing and DNS never (one client's routing for everyone,
    // services like Netflix included).
    from.routing = settings_.routing;
    if (const auto instead = DnsInstead()) {
      from.routing.localDns = *instead;  // the pick isn't answering (WatchLocalDns), or the network's closed
    }
    from.routing.lanClosed = LanClosedNow();
    from.routing.appsMode = settings_.appsMode;  // their rule in its place among the routing's (routing.h)
    from.routing.apps = settings_.apps;
    from.refused = refused_;
    from.ruleFiles = ruleFiles_;
    // The subscription servers through the VPN, ahead of every rule - a
    // Russian one too, and one the user sends directly: a panel sees the
    // VPN's address, not the user's. Where WARP's devices are registered
    // too: directly Cloudflare may be blocked, and it would see the user
    // (RegisterWarpDue).
    from.hosts = sovereign::tray::SubscriptionHosts(settings_.profiles);
    std::erase_if(from.hosts, [this](const std::string& host) { return FetchedPastBox(host); });
    from.hosts.emplace_back(sovereign::tray::kWarpRegisterHost);
    from.nativeIpv6 = sovereign::tray::HasNativeIpv6();
    const bool noFiles = from.parts.empty();
    if (from != combinedFrom_) {
      MakeCombined(from);
    }
    // What is said of it is this round's: a download begins and ends beside the files.
    combineError_ = combinedError_;
    if (noFiles && std::ranges::any_of(settings_.profiles, &Profile::enabled)) {
      combineError_ = "у включённых конфигураций нет файла конфига";  // not "none is on"
    }
    if (FirstOnItsWay()) {
      combineError_ = "подписка ещё скачивается";
    }
    notes.insert(notes.end(), combinedNotes_.begin(), combinedNotes_.end());
    combineNotes_ = std::move(notes);
    return combined_;
  }

  // combined_ and what is known of it, from `from` alone: anything more this
  // looked at, CombineInputs has to have.
  void MakeCombined(const CombineInputs& from) {
    combinedFrom_.reset();  // broken off half-way it's made again, not taken for done
    std::vector<std::string> rulesFrom;
    std::vector<sovereign::tray::ProfileConfig> parts = from.parts;
    for (sovereign::tray::ProfileConfig& part : parts) {
      // Rules of its own the user hasn't taken: "from the subscription" offered.
      std::vector<sovereign::tray::RouteRule> taken = from.routing.rules;
      const std::size_t before = taken.size();
      sovereign::tray::MergeRules(taken, sovereign::tray::ImportRules(part.config));
      if (taken.size() > before) {
        rulesFrom.push_back(part.id);
      }
      // Off: what the user switched off, and the provider's balancers - the
      // client picks the server itself (combine.h IsProviderBalancer).
      for (std::string& tag : sovereign::tray::ProviderBalancers(part.config)) {
        if (std::find(part.disabled.begin(), part.disabled.end(), tag) == part.disabled.end()) {
          part.disabled.push_back(std::move(tag));
        }
      }
    }
    sovereign::tray::RoutingSettings routing = from.routing;
    auto combined = sovereign::tray::CombineConfigs(parts, sovereign::tray::OwnFrame(routing), from.refused);
    plainCombined_ = combined.config.value_or(std::string());
    combinedError_ = std::move(combined.error);
    combinedNotes_ = std::move(combined.notes);
    rulesFrom_ = std::move(rulesFrom);
    if (combined.config) {
      combinedHosts_ = from.hosts;  // HostsRule leaves the ones the rule holds, no others (BoxCovers)
      if (auto throughVpn = sovereign::tray::HostsRule(combinedHosts_, sovereign::tray::RouteRule::Action::Proxy)) {
        routing.rules.insert(routing.rules.begin(), std::move(*throughVpn));
      }
      // The client's rules first in whatever runs (routing.h).
      quicBlocked_ = sovereign::tray::QuicBlocked(routing, *combined.config);
      routing.directIpv4Only = !from.nativeIpv6;
      combined.config = sovereign::tray::ApplyRouting(*combined.config, routing, from.ruleFiles);
      // Auto on one server: each server's own auto over its ways, picked as auto is.
      combined.config = sovereign::tray::AddHostAuto(*combined.config);
    }
    effective_.reset();
    combined_ = std::move(combined.config);
    choices_ = combined_ ? sovereign::tray::FindProtocolChoices(*combined_) : sovereign::tray::ProtocolChoices{};
    serverTitles_ = combined_ ? sovereign::tray::ServerTitles(*combined_)
                              : std::map<std::string, sovereign::tray::ServerTitle>();
    combinedFrom_ = from;
  }

  // A start failed on one of these lists (FailedRuleSet: one that downloaded fine but the core
  // can't read): its file goes, so the box starts without it - the config changes - and the
  // next round, once the box is up, fetches it again (11.11.2026, review).
  void DropBrokenRuleSet() {
    const std::string& error = model_.LastError();
    if (error == brokenChecked_) {
      return;
    }
    brokenChecked_ = error;
    if (error.find("rule-set[") == std::string::npos) {
      return;
    }
    const auto config = EffectiveConfig();
    const auto tag = config ? sovereign::tray::FailedRuleSet(error, *config) : std::nullopt;
    const auto file = tag ? ruleFiles_.find(*tag) : ruleFiles_.end();
    if (file == ruleFiles_.end()) {
      return;  // the configuration's own, not ours
    }
    const std::filesystem::path path(Widen(file->second));
    brokenLists_.Failed(*tag, FileHash(path), TrayModel::Clock::now());
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ruleFiles_.erase(file);
    // Broken again as fetched: the source's own fault (BrokenLists).
    if (brokenLists_.Shunned(*tag)) {
      rulesError_ = "список " + *tag + " не читается ядром — пропущен";
      return;
    }
    rulesDirty_ = true;
    rulesError_ = "список " + *tag + " не прочитался ядром — скачается заново";
  }

  // A file's content, hashed as a download's is (UpdateRuleSets); empty if it can't be read.
  static std::string FileHash(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    const std::string bytes{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    return bytes.empty() ? std::string() : sovereign::Sha256Hex(bytes);
  }

  static std::string_view ListExtension(const sovereign::tray::RuleSetSource& source) {
    return source.adguard ? ".json" : ".srs";
  }

  // The lists the box gets: the ones on disk, however old - a day-old list is a list. Before, a tray
  // that just started had none till its first round was over, and the round waited for the box: the
  // box went up without them - in the smart mode everything blocked went directly - and the service
  // kept that config for the boot (25.12.2026).
  void TakeRuleFiles() {
    std::map<std::string, std::string> files;
    for (const sovereign::tray::RuleSetSource& source : sovereign::tray::NeededRuleSets(settings_.routing)) {
      if (brokenLists_.Shunned(source.tag)) {
        continue;
      }
      try {
        if (sovereign::tray::RuleSetAge(source.tag, ListExtension(source))) {
          files[source.tag] = Narrow(sovereign::tray::RuleSetPath(source.tag, ListExtension(source)).wstring());
        }
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("the routing's lists folder can't be used");
      }
    }
    ruleFiles_ = std::move(files);
  }

  // What a list's download brought (listFetch_), on its thread.
  struct FetchedList {
    std::string tag;
    std::string_view extension;
    std::optional<std::string> list;  // none: why
    std::string error;
  };

  static FetchedList FetchList(const sovereign::tray::RuleSetSource& source, const std::stop_token& stop) {
    FetchedList fetched{.tag = std::string(source.tag), .extension = ListExtension(source), .list = {}, .error = {}};
    auto got = sovereign::tray::Download(Widen(source.url), kUserAgent, std::size_t{16} * 1024 * 1024, {}, stop);
    if (!got) {
      fetched.error = got.error();
      return fetched;
    }
    if (source.adguard) {
      fetched.list = sovereign::tray::AdGuardRuleSet(*got);  // text: made a source rule-set here
    } else if (sovereign::tray::IsRuleSetFile(*got)) {
      fetched.list = std::move(*got);
    }
    if (!fetched.list) {
      fetched.error = "ответ — не список правил";
    }
    return fetched;
  }

  // Whether the box runs the config it should. A change to the routing restarts it in the very round
  // that asks for the new list: the download began on the old box and lost its DNS with it - "код 12007",
  // and Steam just added had no list for ten minutes (30.12.2026). Not waited for longer than a minute:
  // one whose hash never matches (TrayModel restarts it once) still gets its lists.
  bool Settled(const sovereign::tray::Stats& stats) {
    const auto config = EffectiveConfig();
    if (!config || stats.configSha256 == ExpectedHash(config)) {
      unsettledSince_.reset();
      return true;
    }
    const auto now = TrayModel::Clock::now();
    if (!unsettledSince_) {
      unsettledSince_ = now;
    }
    return now - *unsettledSince_ > std::chrono::minutes(1);
  }

  // The routing's lists: downloaded when missing or a day old, checked every
  // ten minutes (at once after the routing changed, sooner after a failure -
  // RuleSetRest), one after another on a thread of their own (listFetch_),
  // the missing ones first: a download that
  // hangs keeps neither the window nor a click waiting. The box gets them as
  // local files - a list that can't be fetched never keeps it from starting -
  // the new ones once the round is over (RuleSetRound): one restart for them
  // all. No download while the box is wanted on but down: under the kill
  // switch the tray can't reach out, it would hang until its timeout.
  void UpdateRuleSets() {
    using sovereign::tray::RuleSetSource;
    if (const auto fetched = listFetch_.Take()) {
      try {
        if (fetched->list) {
          if (brokenLists_.Take(fetched->tag, sovereign::Sha256Hex(*fetched->list), TrayModel::Clock::now())) {
            sovereign::tray::SaveRuleSet(fetched->tag, *fetched->list, fetched->extension);
            rulesUpdated_ = std::time(nullptr);
          }
        } else {
          rulesRoundError_ = fetched->error;
          rulesRoundFailed_ = true;
        }
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("the routing's lists folder can't be used");
      }
    }
    if (listFetch_.Busy()) {
      return;  // the round goes on once it's here; the box keeps the lists it has till then
    }
    const auto now = TrayModel::Clock::now();
    if (!rulesRound_) {
      if (lastRuleCheck_ && now - *lastRuleCheck_ < sovereign::tray::RuleSetRest(rulesFailures_) && !rulesDirty_) {
        return;
      }
      rulesDirty_ = false;
      rulesRound_.emplace();
      unsettledSince_.reset();
      rulesRoundError_.clear();
      rulesRoundFailed_ = false;
    }
    sovereign::tray::RuleSetRound& round = *rulesRound_;
    const auto sources = sovereign::tray::NeededRuleSets(settings_.routing);
    std::vector<std::string> due;
    std::vector<std::string> missing;  // of them, the ones not there at all
    for (const RuleSetSource& source : sources) {
      if (brokenLists_.Shunned(source.tag)) {
        if (brokenLists_.Due(source.tag, now)) {
          due.push_back(source.tag);
        }
        continue;
      }
      try {
        const auto age = sovereign::tray::RuleSetAge(source.tag, ListExtension(source));
        if (!age || *age >= std::chrono::hours(24)) {
          due.push_back(source.tag);
        }
        if (!age) {
          missing.push_back(source.tag);
        }
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("the routing's lists folder can't be used");
      }
    }
    if (!round.Over(due)) {
      const auto stats = PollStats();
      if (model_.WantOn() && !(stats && stats->running && Settled(*stats))) {
        return;  // once the box is up, with the config as it is now
      }
      auto tag = round.Next(missing);
      if (!tag) {
        tag = round.Next(due);
      }
      const auto source = std::find_if(sources.begin(), sources.end(), [&](const RuleSetSource& s) { return s.tag == tag; });
      try {
        listFetch_.Start([wanted = *source](const std::stop_token& stop) { return FetchList(wanted, stop); });
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("a list's download didn't start");  // tried: the next round's
      }
      return;
    }
    TakeRuleFiles();
    const auto shunned = std::ranges::find_if(sources, [&](const RuleSetSource& s) { return brokenLists_.Shunned(s.tag); });
    if (rulesRoundError_.empty() && shunned != sources.end()) {
      rulesRoundError_ = "список " + shunned->tag + " не читается ядром — пропущен";
    }
    rulesFailures_ = rulesRoundFailed_ ? rulesFailures_ + 1 : 0;
    // The first failure says nothing yet: the next try is half a minute away.
    rulesError_ = rulesFailures_ == 1 ? std::string() : rulesRoundError_;
    rulesRound_.reset();
    lastRuleCheck_ = now;  // a rest (RuleSetRest)
  }

  // A change to the routing from its page.
  void ChangeRouting(const RoutingChange& change) {
    using sovereign::tray::RouteRule;
    using sovereign::tray::RoutingSettings;
    using sovereign::tray::ServiceRoute;
    RoutingSettings& r = settings_.routing;
    // Something sent through WARP: WARP on - its device registered by itself, if there's none
    // (RegisterWarpDue: now, or once the VPN is up). The device there is, sealed, and the service
    // not answering to open it: not a second device at Cloudflare for it.
    const auto warpLocked = [&] {
      if (r.warpAccount || !sovereign::tray::IsLocked(settings_, sovereign::tray::kLockedWarpAccount)) {
        return false;
      }
      Notify(L"Sovereign: WARP не включился", Widen(std::string(kSealedWait)), true, sovereign::tray::kRoutesPlace);
      return true;
    };
    const auto warpOn = [&] {
      if (warpLocked()) {
        return false;
      }
      if (!r.warpAccount) {
        ForgetWarpRefusal();  // asked for again: tried at once
      }
      r.warp = true;
      return true;
    };
    switch (change.what) {
      case RoutingChange::What::Russia: {
        if (change.value < 0) {
          r.russia.reset();
          break;
        }
        const auto action = static_cast<RouteRule::Action>(std::clamp(change.value, 0, 3));
        if (action == RouteRule::Action::Warp && !warpOn()) {
          break;
        }
        r.russia = action;
        break;
      }
      case RoutingChange::What::BlockAds: r.blockAds = change.on; break;
      case RoutingChange::What::CookieWindows: r.cookieWindows = change.on; break;
      case RoutingChange::What::Trackers: r.trackers = change.on; break;
      case RoutingChange::What::Malware: r.malware = change.on; break;
      case RoutingChange::What::CloseDoh: r.closeDoh = change.on; break;
      case RoutingChange::What::Quic:
        r.quic = static_cast<sovereign::tray::RoutingSettings::Quic>(std::clamp(change.value, 0, 2));
        break;
      case RoutingChange::What::HysteriaMbps: r.hysteriaMbps = std::clamp(change.value, 0, 10000); break;
      case RoutingChange::What::FinalDirect:
        r.finalDirect = change.on;
        r.smart = change.on && change.value == 1;
        break;
      case RoutingChange::What::Ipv4Only: r.ipv4Only = change.on; break;
      case RoutingChange::What::Warp:
        if (change.on && warpLocked()) {
          break;
        }
        r.warp = change.on;
        ForgetWarpRefusal();
        warpWatch_ = {};  // turned off and on: over the VPN again, nothing learned
        warpToldDirect_ = false;
        warpRenewed_ = false;
        warpRenewAt_.reset();
        break;
      case RoutingChange::What::AddService: {
        const bool known = sovereign::tray::FindService(change.text) != nullptr;
        const bool twice = std::any_of(r.services.begin(), r.services.end(),
                                       [&](const sovereign::tray::ServiceRoute& s) { return s.id == change.text; });
        if (!known || twice) {
          break;
        }
        const ServiceRoute::Way way = WayOfBucket(change.value);
        if (way == ServiceRoute::Way::Warp && !warpOn()) {
          break;
        }
        r.services.push_back({.id = change.text, .way = way, .country = {}});
        if (sovereign::tray::IsCountryCode(change.path)) {
          r.services.back().way = ServiceRoute::Way::Country;
          r.services.back().country = change.path;
        }
        break;
      }
      case RoutingChange::What::RemoveService:
        std::erase_if(r.services, [&](const ServiceRoute& s) { return s.id == change.service; });
        break;
      case RoutingChange::What::SetServiceWay: {
        const auto it = std::find_if(r.services.begin(), r.services.end(),
                                     [&](const ServiceRoute& known) { return known.id == change.service; });
        if (it == r.services.end()) {
          break;
        }
        ServiceRoute& s = *it;
        if (sovereign::tray::IsCountryCode(change.text)) {
          s.way = ServiceRoute::Way::Country;
          s.country = change.text;
          break;
        }
        const ServiceRoute::Way way = change.text == "direct"  ? ServiceRoute::Way::Direct
                                      : change.text == "proxy" ? ServiceRoute::Way::Proxy
                                      : change.text == "block" ? ServiceRoute::Way::Block
                                                               : ServiceRoute::Way::Warp;
        if (way == ServiceRoute::Way::Warp && !warpOn()) {
          break;
        }
        s.way = way;
        s.country.clear();
        break;
      }
      case RoutingChange::What::RemoteDns: {
        const auto pick = static_cast<RoutingSettings::RemoteDns>(std::clamp(change.value, 0, 4));
        if (pick == RoutingSettings::RemoteDns::Custom) {
          if (!sovereign::tray::ParseCustomDns(change.text)) {
            break;  // typed wrong: as it was
          }
          r.remoteDnsCustom = change.text.substr(0, 300);
        }
        r.remoteDns = pick;
        break;
      }
      case RoutingChange::What::LocalDns: {
        const auto pick = static_cast<RoutingSettings::LocalDns>(
          std::clamp(change.value, 0, static_cast<int>(RoutingSettings::LocalDns::Yandex)));
        if (pick == RoutingSettings::LocalDns::Custom) {
          if (!sovereign::tray::ParseCustomDns(change.text)) {
            break;
          }
          r.localDnsCustom = change.text.substr(0, 300);
        }
        r.localDns = pick;
        dnsFallback_.Reset();  // picked by hand: that one, from now
        break;
      }
      case RoutingChange::What::LetBack: {
        // The names out of the rules that let anything through; a rule left with nothing in it goes.
        if (!PassedLately()) {
          break;
        }
        for (RouteRule& rule : r.rules) {
          if (rule.pass) {  // not one of the user's own that has the name by now
            std::erase_if(rule.domains, [&](const std::string& d) {
              return std::find(passed_.begin(), passed_.end(), d) != passed_.end();
            });
          }
        }
        std::erase_if(r.rules, [](const RouteRule& rule) {
          return rule.domains.empty() && rule.keywords.empty() && rule.ips.empty() && rule.processes.empty();
        });
        passed_.clear();
        passedAt_.reset();
        break;
      }
      case RoutingChange::What::Unpass: {
        // Closed again for good: out of the rules that let them through, a rule left empty goes.
        std::vector<std::string> names;
        for (std::string_view rest = change.text; !rest.empty();) {
          const std::size_t found = rest.find(',');
          const std::size_t comma = found == std::string_view::npos ? rest.size() : found;
          if (comma > 0) {
            names.emplace_back(rest.substr(0, comma));
          }
          rest.remove_prefix(comma < rest.size() ? comma + 1 : comma);
        }
        for (RouteRule& rule : r.rules) {
          if (rule.pass) {
            std::erase_if(rule.domains, [&](const std::string& d) {
              return std::find(names.begin(), names.end(), d) != names.end();
            });
          }
        }
        std::erase_if(r.rules, [](const RouteRule& rule) {
          return rule.pass && rule.domains.empty() && rule.keywords.empty() && rule.ips.empty() && rule.processes.empty();
        });
        std::erase_if(passed_, [&](const std::string& d) { return std::find(names.begin(), names.end(), d) != names.end(); });
        break;
      }
      case RoutingChange::What::PassNames:
      case RoutingChange::What::AddRule: {
        const auto action = static_cast<RouteRule::Action>(std::clamp(change.value, 0, 3));
        // A program picked (its path known): its exe's name as it is, a space in it or not.
        auto rule = change.path.empty() ? sovereign::tray::ParseRule(change.text, action)
                                        : sovereign::tray::ProgramRule(change.text, action);
        if (!rule || (action == RouteRule::Action::Warp && !warpOn())) {
          break;
        }
        if (!change.path.empty() && rule->processes.size() == 1) {  // a program picked: its icon
          sovereign::tray::SetAppPath(settings_, rule->processes.front(), change.path);
        } else if (!rule->processes.empty()) {
          lastPathLookup_.reset();  // typed: its exe is looked for in this very round, for its spelling
        }
        rule->pass = change.what == RoutingChange::What::PassNames;  // shown under the block (routing.h)
        sovereign::tray::AddRule(r.rules, *rule);  // already elsewhere: moved here
        const auto letThrough = [&](const std::string& name) {
          return std::any_of(rule->domains.begin(), rule->domains.end(), [&](const std::string& d) {
            return name == d || name.ends_with("." + d);
          });
        };
        std::erase_if(blocked_, letThrough);
        std::erase_if(blockWho_.recent, letThrough);  // "Сломалось только что" without them (and LetThrough after)
        std::erase_if(blockWho_.recentRussia, letThrough);
        if (change.what == RoutingChange::What::PassNames) {
          // Passed again within the few minutes "Вернуть" stands: one undo takes back both.
          if (!PassedLately()) {
            passed_.clear();
          }
          for (const std::string& d : rule->domains) {
            if (std::find(passed_.begin(), passed_.end(), d) == passed_.end()) {
              passed_.push_back(d);
            }
          }
          passedAt_ = TrayModel::Clock::now();
          passedClock_ = ClockNow();
        }
        break;
      }
      case RoutingChange::What::SetRuleAction:
        if (const auto at = sovereign::tray::FindRule(r.rules, change.rule)) {
          const auto action = static_cast<RouteRule::Action>(std::clamp(change.value, 0, 3));
          if (action != RouteRule::Action::Warp || warpOn()) {
            r.rules[*at].action = action;
          }
        }
        break;
      case RoutingChange::What::RemoveRule:
        if (const auto at = sovereign::tray::FindRule(r.rules, change.rule)) {
          r.rules.erase(r.rules.begin() + static_cast<std::ptrdiff_t>(*at));
        }
        break;
      case RoutingChange::What::EditRule:
        if (const auto at = sovereign::tray::FindRule(r.rules, change.rule)) {
          // False: nothing understood - the rule stays as it was.
          static_cast<void>(sovereign::tray::EditRule(r.rules, *at, change.text));
          lastPathLookup_.reset();  // a program typed: AddRule
        }
        break;
      case RoutingChange::What::AddToRule:
        if (const auto at = sovereign::tray::FindRule(r.rules, change.rule);
            at && sovereign::tray::AddProgramToRule(r.rules, *at, change.text) && !change.path.empty()) {
          sovereign::tray::SetAppPath(settings_, change.text, change.path);  // its icon
        }
        break;
      case RoutingChange::What::NameRule:
        if (const auto at = sovereign::tray::FindRule(r.rules, change.rule)) {
          r.rules[*at].name = sovereign::tray::CleanRuleName(change.text);
        }
        break;
      case RoutingChange::What::ImportFrom:
        if (const auto dir = sovereign::tray::FindProfile(settings_.profiles, change.text) != nullptr
                                 ? DirOf(change.text)
                                 : std::nullopt) {
          std::optional<std::string> config;
          try {
            config = sovereign::tray::LoadConfig(*dir);
          } catch (const sovereign::tray::NotReadable& e) {
            Notify(L"Sovereign: правила не взяты", Widen(WaitWords(e)), true, sovereign::tray::kRoutesPlace);
          }
          if (config) {
            const std::size_t before = r.rules.size();
            sovereign::tray::MergeRules(r.rules, sovereign::tray::ImportRules(*config));
            Notify(L"Sovereign: правила взяты", std::format(L"новых правил: {}", r.rules.size() - before), false,
                   sovereign::tray::kRoutesPlace);
          }
        }
        break;
    }
    rulesDirty_ = true;  // a list may be wanted now
    TakeRuleFiles();     // the box gets it at once if it's here already
    Save();
  }

  // The combined config with the log level and the cache file applied - what
  // the box must run. The per-app rule is the routing's (Combined, routing.h).
  // Not the protocol pick: that goes to the running box (ApplySelection), a
  // new pick needs no restart.
  std::optional<std::string> EffectiveConfig() {
    const auto config = Combined();
    if (!config) {
      return std::nullopt;
    }
    if (!effective_ || effective_->logLevel != settings_.logLevel) {
      effective_ = Effective{
          .logLevel = settings_.logLevel,
          .config = sovereign::tray::EffectiveConfig(*config, {.logLevel = settings_.logLevel, .cacheFile = cacheFile_})};
    }
    return effective_->config;
  }

  // ExpectedConfigHash, worked out once for EffectiveConfig's.
  std::string ExpectedHash(const std::optional<std::string>& config) {
    if (!effective_ || config != effective_->config) {
      return ExpectedConfigHash(config);
    }
    if (effective_->hash.empty()) {
      effective_->hash = ExpectedConfigHash(config);
    }
    return effective_->hash;
  }

  // What the selector should be on: the pick; for an auto pick the server the
  // tray's measurements chose for it (auto itself - sing-box's own test,
  // one cold request a server - until there is one).
  std::string Wanted(const sovereign::tray::ProtocolChoices& choices, int current) const {
    if (current < 0) {
      return {};
    }
    const std::string& pick = choices.options[static_cast<std::size_t>(current)];
    const auto group = choices.groups.find(pick);
    if (group != choices.groups.end() &&
        std::find(group->second.begin(), group->second.end(), autoPick_.server) != group->second.end()) {
      return autoPick_.server;
    }
    return pick;
  }

  bool IsAuto(const sovereign::tray::ProtocolChoices& choices, int current) const {
    return current >= 0 && choices.groups.contains(choices.options[static_cast<std::size_t>(current)]);
  }

  // The selector's options in the combined config (none without one) and
  // which one the box uses: the user's pick if it's still there, else the
  // config's default. The options are choices_ themselves: good till the
  // next Combined().
  std::pair<const sovereign::tray::ProtocolChoices&, int> Choices() const {
    const auto find = [this](const std::string& tag) {
      const auto it = std::find(choices_.options.begin(), choices_.options.end(), tag);
      return it == choices_.options.end() ? -1 : static_cast<int>(it - choices_.options.begin());
    };
    int current = settings_.protocol.empty() ? -1 : find(settings_.protocol);
    if (current < 0) {
      current = find(choices_.configDefault);
    }
    return {choices_, current};
  }

  // The protection checked quietly while a connection is up (16.10.2026: the
  // checks run by themselves, the user hears of them only when one fails; no
  // page for them since 11.11.2026): a few seconds after the box starts
  // running, when the exit's address changes (another server, auto moved),
  // and every half hour - the window is asked to run them (the checks' thread
  // is the window's); a failure comes back as a balloon
  // (pendingProtectionAlert) and a banner on the overview.
  void ScheduleProtectionCheck(const std::optional<sovereign::tray::Stats>& stats) {
    const bool running = stats && stats->running;
    const auto now = TrayModel::Clock::now();
    if (running && !wasRunning_ && model_.WantOn()) {
      protectionCheckAt_ = now + std::chrono::seconds(8);
    }
    if (!running && wasRunning_) {
      checkedExitIp_.clear();
      protectionCheckedAt_.reset();
      exposureLanClosed_.reset();
      const std::scoped_lock lock(State().mutex);
      State().protectionTrouble.clear();  // a new connection says it again
    }
    wasRunning_ = running;
    if (running && !protectionCheckAt_ && !exit_.pending && !exit_.ip.empty()) {
      if (checkedExitIp_.empty()) {
        checkedExitIp_ = exit_.ip;  // the first known: what the check after the start looks at
      } else if (exit_.ip != checkedExitIp_) {
        protectionCheckAt_ = now + std::chrono::seconds(2);
      }
    }
    if (running && !protectionCheckAt_ && protectionCheckedAt_ && now - *protectionCheckedAt_ >= kProtectionRecheck) {
      protectionCheckAt_ = now;
    }
    const auto post = [](WPARAM which) {
      HWND window = nullptr;
      {
        const std::scoped_lock lock(State().mutex);
        window = State().window;
      }
      PostMessageW(window, kAutoCheckMessage, which, 0);
    };
    if (!running) {
      protectionCheckAt_.reset();
    } else if (protectionCheckAt_ && now >= *protectionCheckAt_) {
      protectionCheckAt_.reset();
      protectionCheckedAt_ = now;
      if (!exit_.pending && !exit_.ip.empty()) {
        checkedExitIp_ = exit_.ip;
      }
      exposureLanClosed_ = LanClosedNow();
      post(0);
    } else if (exposureLanClosed_ && *exposureLanClosed_ != LanClosedNow()) {
      // The local network closed or opened since: the exposure judged again (11.11.2026: "работает: общий
      // доступ к файлам" stayed yellow with it closed). The toggle came the loop before, its view is out.
      exposureLanClosed_ = LanClosedNow();
      post(kAutoCheckExposure);
    }
  }

  // Whether the service connects by itself at the next boot (boot_store.h),
  // before anyone signs in: "start and connect" picked, the autostart on.
  bool AtBoot() const { return settings_.connectAtStartup && sovereign::tray::AutostartEnabled(); }

  // The service told when that changes - the connection turned off, "connect
  // at startup" switched (a start says it itself, box_start's at_boot). Once
  // a change: a service from before 0.5.8 doesn't know box_boot, and asking
  // it every second would be noise.
  void SyncBoot() {
    const bool wanted = model_.WantOn() && AtBoot();
    if (bootTold_ == wanted) {
      return;
    }
    bootTold_ = wanted;
    const std::string error =
        ServiceCall(nlohmann::json{{"cmd", "box_boot"}, {"at_boot", wanted}}, "box_boot");
    if (!error.empty()) {
      LOG_HR_MSG(E_FAIL, "box_boot: %hs", error.c_str());
    }
  }

  void Save(sovereign::tray::Flush how = sovereign::tray::Flush::Now) {
    try {
      sovereign::tray::SaveSettings(settings_, how);
      saveOwed_.reset();
      saveTold_ = false;
    } catch (...) {
      // Still applies for this session; WIL has reported the cause.
      LOG_CAUGHT_EXCEPTION_MSG("saving tray.json failed");
      if (!saveOwed_) {
        saveOwed_ = TrayModel::Clock::now() + kSaveRetry;
      }
    }
  }

  // A save that failed, again (an antivirus holds the file for a moment); one
  // that fails again is told of, once: closed now, the tray forgets the change.
  void SaveOwed() {
    if (!saveOwed_ || TrayModel::Clock::now() < *saveOwed_) {
      return;
    }
    saveOwed_.reset();
    Save();
    if (saveOwed_ && !std::exchange(saveTold_, true)) {
      Notify(L"Sovereign: настройки не сохраняются",
             L"Windows не даёт записать их в %LOCALAPPDATA%\\Sovereign: проверь, есть ли место на диске. Пока Sovereign "
             L"запущен, они действуют, и он пробует дальше; закроешь — последние изменения пропадут.",
             true, UiPage::Settings);
    }
  }

  // Sealing (settings.h), every round: what was sealed while the service was
  // away opens once it answers; what's still in the clear - a tray from
  // before sealing, a write while the service was away - gets sealed; files
  // that won't open (another Windows' or damaged) are said, once.
  void KeepSealed() {
    const auto now = TrayModel::Clock::now();
    if (!settings_.locked.empty() && now >= nextUnlock_) {
      nextUnlock_ = now + std::chrono::seconds(5);
      if (sovereign::tray::UnlockSettings(settings_)) {
        Save();
      }
    }
    if (sovereign::tray::PlainLeft() && now >= nextSealTry_) {
      nextSealTry_ = now + std::chrono::seconds(30);
      if (sovereign::tray::SealLeftovers()) {
        Save();  // tray.json's own: the addresses, the relay key
      }
    }
    if (const int refused = sovereign::tray::TakeRefused(); refused > 0) {
      Notify(L"Sovereign: конфиги не открываются",
             std::format(L"Зашифрованных файлов, которые не открываются: {}. Они с другой установки Windows "
                         L"или повреждены — добавь эти подписки и конфиги заново.",
                         refused),
             true, UiPage::Subscription);
    }
  }

  // Every subscription with auto-update on whose interval has passed, each
  // on its own schedule.
  void RefreshDue() {
    for (const Profile& profile : settings_.profiles) {
      if (profile.url.empty() || !profile.autoUpdate || fetches_.contains(profile.id)) {
        continue;
      }
      const auto& failure = runtime_[profile.id].lastFailure;
      if (failure && TrayModel::Clock::now() - *failure < kRefreshRetry) {
        continue;
      }
      // Before the last one: that one was dated by a clock since set back, and "due" would wait for its day.
      const std::int64_t since = std::time(nullptr) - profile.lastRefresh;
      if (since < 0 || since >= std::int64_t{sovereign::tray::RefreshHours(profile)} * 3600) {
        AskRefresh(profile.id, RefreshReason::Due);
      }
    }
  }

  // Configuration `id`'s subscription to be fetched, by the first way there is
  // (StartFetches). One already on its way isn't started twice: what the user
  // asked for counts over the clock.
  void AskRefresh(const std::string& id, RefreshReason reason, bool direct = false) {
    const Profile* profile = sovereign::tray::FindProfile(settings_.profiles, id);
    if (profile == nullptr || profile->url.empty()) {
      return;
    }
    SubscriptionFetch& fetch = fetches_.try_emplace(id).first->second;
    if (fetch.reason == RefreshReason::Due) {
      fetch.reason = reason;
    }
    if (direct && !fetch.direct) {
      fetch.direct = true;
      if (!fetch.throughVpn) {
        BreakOff(fetch);  // the relay didn't get it, or is slow: the way just named instead
      }
    }
  }

  // One download broken off, at once. Its answer, if it was there by then, isn't thrown away.
  static void BreakOff(SubscriptionFetch& fetch) {
    if (auto came = fetch.errand.Cancel(); came && came->got) {
      fetch.came = std::move(came);
      fetch.cameAt = TrayModel::Clock::now();
    }
  }

  // Those on their way broken off, to set out again by the way there is then:
  // all of them, or what goes through a VPN that's gone. Not a failure of
  // theirs: nobody hears of it. Told first, then waited for: they end together.
  void StopFetches(bool all) {
    const auto cut = [all](const SubscriptionFetch& fetch) { return fetch.errand.Busy() && (all || fetch.throughVpn); };
    for (auto& [id, fetch] : fetches_) {
      if (cut(fetch)) {
        fetch.errand.TellToStop();
      }
    }
    if (warpRegister_.Busy()) {
      warpRegister_.TellToStop();
    }
    if (warpRenew_.Busy()) {
      warpRenew_.TellToStop();
    }
    for (auto& [id, fetch] : fetches_) {
      if (cut(fetch)) {
        BreakOff(fetch);
      }
    }
    StopWarpRegistration();
    StopWarpRenewal();
  }

  // The box runs a config that sends `host` through the VPN.
  bool BoxCovers(std::string_view host) const {
    return sovereign::tray::HostsCover(runningHosts_, host);
  }

  // `host` is being asked past the running box, by the relay or directly: its
  // rule waits for the answer. The rule alone would restart the box, cut the
  // download, and the answer would restart it once more.
  bool FetchedPastBox(const std::string& host) const {
    if (runningHosts_.empty() || BoxCovers(host)) {
      return false;
    }
    return std::any_of(settings_.profiles.begin(), settings_.profiles.end(), [&](const Profile& profile) {
      const auto it = fetches_.find(profile.id);
      if (it == fetches_.end() || it->second.throughVpn || (!it->second.came && !it->second.errand.Busy())) {
        return false;
      }
      const auto hosts = sovereign::tray::SubscriptionHosts({profile});
      return std::find(hosts.begin(), hosts.end(), host) != hosts.end();
    });
  }

  // On its way and worth a word in the window: not one that only waits for its turn by the clock.
  bool Refreshing(const std::string& id) const {
    const auto it = fetches_.find(id);
    return it != fetches_.end() &&
           (it->second.reason != RefreshReason::Due || it->second.came || it->second.errand.Busy());
  }

  // Nothing to run yet, but the first subscription is being downloaded: the
  // VPN, if it's wanted, waits for it.
  bool FirstOnItsWay() const {
    return !combined_ && !configsLocked_ &&
           std::any_of(settings_.profiles.begin(), settings_.profiles.end(), [&](const Profile& profile) {
             return profile.enabled && profile.lastRefresh == 0 && fetches_.contains(profile.id);
           });
  }

  // Who sees the user's address decides how a subscription is fetched:
  //  * the box runs a config whose rules send its host through the VPN, and
  //    those it's known to redirect to: straight from here - it goes through
  //    the VPN;
  //  * else directly, if the user said so for this one;
  //  * else through the relay, if there is one (the user's own, or Sovereign's
  //    when chosen): its server sees Cloudflare;
  //  * else not at all.
  // A VPN about to come up, or to restart with a host just added, is waited for.
  FetchWay WayOf(const Profile& profile, SubscriptionFetch& fetch, bool relay) {
    const Display display = model_.GetDisplay();
    const auto hosts = sovereign::tray::SubscriptionHosts({profile});
    if (display == Display::On && !hosts.empty() &&
        std::all_of(hosts.begin(), hosts.end(), [this](const std::string& host) { return BoxCovers(host); })) {
      return FetchWay::Vpn;
    }
    if (fetch.direct) {
      return FetchWay::Direct;
    }
    const bool settled = display == Display::On && !runningHosts_.empty();
    if (model_.WantOn() && combined_ && display != Display::Error && !(relay && settled)) {
      const auto now = TrayModel::Clock::now();
      if (!fetch.waitsSince) {
        fetch.waitsSince = now;
      }
      // (By the clock and held back already: it has waited, and sets out as soon as the VPN is there.)
      const bool again = fetch.reason == RefreshReason::Due && runtime_[profile.id].heldBack;
      if (!again && now - *fetch.waitsSince < kRefreshWaitsForVpn) {
        return FetchWay::Wait;
      }
    }
    return relay ? FetchWay::Relay : FetchWay::None;
  }

  // Those asked for set out, each on a thread of its own.
  void StartFetches() {
    const auto relay = sovereign::tray::ChooseRelay(settings_.relayUrl, settings_.relayKey, settings_.sharedRelay);
    std::vector<std::string> heldBack;
    for (auto& [id, fetch] : fetches_) {
      Profile* profile = sovereign::tray::FindProfile(settings_.profiles, id);
      if (profile == nullptr || fetch.came || fetch.errand.Busy()) {
        continue;
      }
      const FetchWay way = WayOf(*profile, fetch, relay.has_value());
      if (way == FetchWay::Wait) {
        continue;
      }
      if (way == FetchWay::None) {
        heldBack.push_back(id);
        continue;
      }
      if (!sovereign::tray::IsHwid(profile->hwid)) {
        profile->hwid = NewHwid();
        Save();  // the same device to the panel from now on, even if this fetch fails
      }
      ProfileRuntime& state = runtime_[id];
      if (std::exchange(state.heldBack, false)) {
        state.error.clear();
      }
      fetch.waitsSince.reset();
      fetch.throughVpn = way == FetchWay::Vpn;
      try {
        // Through the VPN: only to the hosts the running box sends there, wherever the panel redirects.
        fetch.errand.Start([url = Widen(profile->url), hwid = profile->hwid,
                            via = way == FetchWay::Relay ? relay : std::nullopt, throughVpn = fetch.throughVpn,
                            covered = runningHosts_](const std::stop_token& stop) {
          FetchedSubscription came{};
          if (via) {
            came.got = sovereign::tray::FetchSubscriptionViaRelay(via->url, via->key, url, kUserAgent, hwid, stop);
            return came;
          }
          const auto mayAsk = [&](const std::string& host) {
            if (!throughVpn || sovereign::tray::HostsCover(covered, host)) {
              return true;
            }
            came.needsHost = host;
            return false;
          };
          came.got = sovereign::tray::FetchSubscription(url, kUserAgent, hwid, mayAsk, stop);
          return came;
        });
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("a subscription's download didn't start");
        fetch.came = FetchedSubscription{};  // failed, as if its server hadn't answered
        fetch.cameAt = TrayModel::Clock::now();
      }
    }
    for (const std::string& id : heldBack) {
      const auto fetch = fetches_.extract(id);
      HoldBack(id, fetch.mapped().reason);
    }
  }

  // No way that hides the user's address: not fetched, tried again as soon as
  // there's one (no back-off). By the clock - quietly.
  void HoldBack(const std::string& id, RefreshReason reason) {
    const Profile* profile = sovereign::tray::FindProfile(settings_.profiles, id);
    if (profile == nullptr) {
      return;
    }
    ProfileRuntime& state = runtime_[id];
    state.heldBack = true;
    state.error = kHeldBack;
    if (reason == RefreshReason::Added) {
      // Kept: fetched once there's a way (or directly, if the user says so from its menu).
      Notify(L"Sovereign: подписка добавлена, но не скачана",
             L"Подключения нет, а напрямую её сервер увидел бы твой IP. Скачается, как только включишь VPN или "
             L"«Обновлять без VPN» в «Подписках»; или открой её: «Ещё» → «Скачать напрямую».",
             true, UiPage::Subscription);
    } else if (reason == RefreshReason::Asked) {
      Notify(L"Sovereign: «" + Widen(profile->name) + L"» не обновилась",
             Widen(state.error) + L" (работает прежний конфиг)", true, UiPage::Subscription);
    }
  }

  // `host`, where a subscription's panel redirected to, gets the rule its own
  // host has. False: it's known already, or there's no room (LearnRedirectHosts).
  bool LearnRedirect(const std::string& id, const std::string& host) {
    Profile* profile = sovereign::tray::FindProfile(settings_.profiles, id);
    if (profile == nullptr || host.empty()) {
      return false;
    }
    const std::size_t known = profile->redirectHosts.size();
    if (!sovereign::tray::LearnRedirectHosts(*profile, {host}) || profile->redirectHosts.size() == known) {
      return false;
    }
    Save();
    return true;
  }

  // What came is taken: what the user asked for at once, the rest together
  // (kRefreshesTogether).
  void TakeFetched() {
    const auto now = TrayModel::Clock::now();
    std::vector<std::string> ready;
    bool wait = false;
    bool noLonger = false;
    for (auto& [id, fetch] : fetches_) {
      if (!fetch.came) {
        fetch.came = fetch.errand.Take();
        fetch.cameAt = now;
      }
      if (fetch.came) {
        ready.push_back(id);
        noLonger = noLonger || fetch.reason != RefreshReason::Due || now - fetch.cameAt >= kRefreshesTogether;
      } else if (fetch.errand.Busy()) {
        wait = true;
      }
    }
    if (wait && !noLonger) {
      return;
    }
    for (const std::string& id : ready) {
      const auto it = fetches_.find(id);
      if (it == fetches_.end() || !it->second.came) {
        continue;
      }
      const RefreshReason reason = it->second.reason;
      const bool direct = it->second.direct;
      FetchedSubscription came = std::move(*it->second.came);
      fetches_.erase(it);
      if (LearnRedirect(id, came.needsHost)) {
        AskRefresh(id, reason, direct);  // once more, when the box has the rule for it
        continue;
      }
      FinishRefresh(id, reason, std::move(came.got));
    }
  }

  // Said at the round's end (HandOverNotices), each of them: the last alone was, and an error went
  // unseen behind what came after it.
  // `profile`: the configuration it's about - with the window open, its page opened instead of the balloon.
  void Notify(std::wstring title, std::wstring text, bool isError, std::optional<UiPlace> page = std::nullopt,
              std::string profile = {}) {
    notices_.push_back({.title = std::move(title),
                        .text = std::move(text),
                        .isError = isError,
                        .page = page,
                        .profile = std::move(profile)});
  }

  // After the view: it has the page a notice opens.
  void HandOverNotices() {
    if (notices_.empty()) {
      return;
    }
    auto& shared = State();
    HWND window = nullptr;
    {
      const std::scoped_lock lock(shared.mutex);
      shared.notices.insert(shared.notices.end(), std::make_move_iterator(notices_.begin()),
                            std::make_move_iterator(notices_.end()));
      window = shared.window;
    }
    notices_.clear();
    PostMessageW(window, kViewChangedMessage, 0, 0);
  }

  // A tray from before subscription.json: its config.json is the
  // subscription as it arrived (refreshes overwrote it), so that's the base.
  static void AdoptOriginal(const Profile& profile) {
    if (profile.url.empty()) {
      return;
    }
    const auto dir = DirOf(profile.id);
    if (!dir) {
      return;
    }
    try {
      if (!sovereign::tray::LoadOriginal(*dir)) {
        if (const auto config = sovereign::tray::LoadConfig(*dir)) {
          sovereign::tray::SaveOriginal(*dir, *config);
        }
      }
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("saving subscription.json failed");
    }
  }

  // config.json becomes `text`; the one it replaces goes to history.
  static void ReplaceConfig(const std::filesystem::path& dir, const std::optional<std::string>& old,
                            const std::string& text) {
    if (old && !sovereign::tray::SameConfig(*old, text)) {
      sovereign::tray::SaveHistory(dir, *old);
    }
    sovereign::tray::SaveConfig(dir, text);
  }

  // A configuration's x-hwid (profiles.h): 128 random bits, nothing of the
  // machine's. std::random_device is the system's CSPRNG with MSVC (rand_s).
  static std::string NewHwid() {
    std::random_device random;
    std::string hwid;
    for (int i = 0; i < 4; ++i) {
      hwid += std::format("{:08x}", random());
    }
    return hwid;
  }

  void ForgetWarpRefusal() {
    warpRefusal_.clear();
    warpRefusals_ = 0;
    warpRefusalTold_ = false;
    warpRegisterAt_.reset();
  }

  // WARP on without a device: one registered, and only through the VPN - the
  // box runs a config that sends Cloudflare's API there. Directly it's blocked
  // for many in Russia, and Cloudflare would see the user (24.12.2026; till
  // then it was asked at the press, whichever way was open, and with the VPN
  // off the press was for nothing). In vain - again after a while, rarer. On a
  // thread of its own, broken off when the VPN goes (26.12.2026: an API that
  // didn't answer held the clicks for half a minute).
  void RegisterWarpDue() {
    if (auto came = warpRegister_.Take()) {
      TakeWarpRegistration(std::move(came->got));
    }
    if (auto came = warpRenew_.Take()) {
      TakeWarpRenewal(std::move(*came));
    }
    const bool throughVpn = WarpApiThroughVpn();
    if (!throughVpn) {
      StopWarpRenewal();
    }
    if (!WarpDeviceWanted()) {
      StopWarpRegistration();
      return;
    }
    if (!throughVpn) {
      StopWarpRegistration();
      warpRegisterAt_.reset();  // once it's back, at once
      return;
    }
    if (warpRegister_.Busy() || (warpRegisterAt_ && TrayModel::Clock::now() < *warpRegisterAt_)) {
      return;
    }
    try {
      warpRegister_.Start([](const std::stop_token& stop) {
        return WarpRegistration{.got = sovereign::tray::RegisterWarpDevice(stop)};
      });
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("WARP's registration didn't start");
      TakeWarpRegistration(std::unexpected(0));
    }
  }

  // On, with something to go through it: switched on with nothing sent there,
  // it has no use for a device yet.
  bool WarpDeviceWanted() const {
    return sovereign::tray::WarpWanted(settings_.routing) && !settings_.routing.warpAccount &&
           !sovereign::tray::IsLocked(settings_, sovereign::tray::kLockedWarpAccount);
  }

  bool WarpApiThroughVpn() const {
    return model_.GetDisplay() == Display::On && BoxCovers(sovereign::tray::kWarpRegisterHost);
  }

  // WARP silent through every server and directly, the internet well (PollWarp).
  // It may be the device: Cloudflare may know it no more, and till 0.6.115
  // nobody asked, and only WARP's account thrown out of tray.json by hand
  // would have helped. (That such a device's tunnel is silent is a guess; the
  // API's 404 about it is not: warp_probe.) Cloudflare is asked, through the
  // VPN as everything of WARP's; only told that there's none, another one is
  // registered. Once: a new device silent as well is not the device's fault,
  // and another try waits till WARP has answered.
  void RenewWarp(TrayModel::Clock::time_point now) {
    const auto& account = settings_.routing.warpAccount;
    if (warpRenewed_ || warpRenew_.Busy() || (warpRenewAt_ && now < *warpRenewAt_) || !WarpApiThroughVpn() ||
        !account || account->id.empty() || account->token.empty() ||
        sovereign::tray::IsLocked(settings_, sovereign::tray::kLockedWarpAccount)) {
      return;
    }
    warpRenewAt_ = now + kWarpRenewGap;
    try {
      warpRenew_.Start([device = *account](const std::stop_token& stop) {
        WarpRenewal renewal{.asked = device.id, .fresh = std::nullopt};
        if (sovereign::tray::WarpDeviceGone(sovereign::tray::AskWarpDevice(device, stop))) {
          if (auto fresh = sovereign::tray::RegisterWarpDevice(stop)) {
            renewal.fresh = std::move(*fresh);
          }
        }
        return renewal;
      });
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("WARP's device isn't asked about");
    }
  }

  void TakeWarpRenewal(WarpRenewal renewal) {
    auto& account = settings_.routing.warpAccount;
    if (!renewal.fresh || !account || account->id != renewal.asked ||
        sovereign::tray::IsLocked(settings_, sovereign::tray::kLockedWarpAccount)) {
      return;  // it's there still, there's no word of it, or it isn't the one we have any more
    }
    account = std::move(*renewal.fresh);
    warpRenewed_ = true;
    Save();  // as with the first one: the model restarts the box
  }

  // As StopWarpRegistration.
  void StopWarpRenewal() {
    if (auto came = warpRenew_.Cancel()) {
      TakeWarpRenewal(std::move(*came));
    }
  }

  // Broken off, at once. A device it had registered by then is kept: Cloudflare has it on its books.
  void StopWarpRegistration() {
    if (auto came = warpRegister_.Cancel(); came && came->got) {
      TakeWarpRegistration(std::move(came->got));
    }
  }

  void TakeWarpRegistration(std::expected<sovereign::tray::WarpAccount, int> account) {
    if (settings_.routing.warpAccount || sovereign::tray::IsLocked(settings_, sovereign::tray::kLockedWarpAccount)) {
      return;  // there's one: restored from a file meanwhile
    }
    if (account) {
      settings_.routing.warpAccount = std::move(*account);
      ForgetWarpRefusal();
      Save();  // the effective config changes: the model restarts the box
      return;
    }
    if (!settings_.routing.warp) {
      return;  // switched off meanwhile: nobody waits for it
    }
    const int status = account.error();
    ++warpRefusals_;
    warpRefusal_ = sovereign::tray::WarpRefusal(status);
    warpRegisterAt_ = TrayModel::Clock::now() + std::chrono::minutes(sovereign::tray::WarpRetryMinutes(warpRefusals_));
    if (!warpRefusalTold_ && (status != 0 || warpRefusals_ > 1)) {  // (no answer once: the VPN has only just come up)
      warpRefusalTold_ = true;
      Notify(L"Sovereign: WARP не включился",
             Widen(warpRefusal_) + L". Sovereign попробует ещё сам, а пока всё, что ждёт WARP, идёт как остальное.", true,
             sovereign::tray::kRoutesPlace);
    }
  }

  // What came for configuration `id`, taken; one just added stays only if it's any good.
  void FinishRefresh(const std::string& id, RefreshReason reason,
                     std::expected<sovereign::tray::FetchResult, std::string> fetched) {
    if (sovereign::tray::FindProfile(settings_.profiles, id) == nullptr) {
      return;
    }
    const bool taken = TakeSubscription(id, reason, std::move(fetched));
    if (reason != RefreshReason::Added) {
      return;
    }
    if (!taken) {
      // Nothing came: no configuration to keep - the link was wrong, or the
      // server is down (then pasting it again later adds it).
      const std::string error = runtime_[id].error;
      const std::string name = sovereign::tray::FindProfile(settings_.profiles, id)->name;  // one of several, maybe
      ForgetProfile(id);
      Notify(L"Sovereign: подписка не добавлена", L"«" + Widen(name) + L"»: " + Widen(error), true,
             UiPage::Subscription);
      return;
    }
    const Profile* added = sovereign::tray::FindProfile(settings_.profiles, id);
    const ProfileRuntime& after = runtime_[id];
    std::wstring body = std::format(L"«{}» включена вместе с остальными.", Widen(added->name));
    if (!after.skipped.empty()) {
      body += std::format(L" Взято серверов: {} из {}. Не подошёл: {}", after.taken, after.skippedOf,
                          Widen(after.skipped));
    }
    Notify(L"Sovereign: подписка добавлена", body, !after.skipped.empty(), UiPage::Subscription);
  }

  // What came for configuration `id`, into its folder. False, with the reason
  // in its runtime error, if nothing usable came.
  bool TakeSubscription(const std::string& id, RefreshReason reason,
                        std::expected<sovereign::tray::FetchResult, std::string> fetched) {
    Profile* profile = sovereign::tray::FindProfile(settings_.profiles, id);
    if (profile == nullptr) {
      return false;
    }
    ProfileRuntime& state = runtime_[id];
    const auto dir = DirOf(id);
    if (!dir) {
      state.lastFailure = TrayModel::Clock::now();
      state.error = "не удалось сохранить конфиг в %LOCALAPPDATA%\\Sovereign";
      return false;
    }
    std::string error;
    sovereign::tray::ConfigCheck check;
    sovereign::tray::LinksConfig made;
    if (!fetched) {
      error = fetched.error();
    } else {
      // Whatever the server answers with - a sing-box config, keys (a base64
      // list, as for V2Ray clients), Clash YAML, Xray JSON: when it isn't a
      // sing-box config itself, the config is made from its servers.
      made = sovereign::tray::ConfigFromSubscription(fetched->body);
      if (made.config) {
        fetched->body = std::move(*made.config);
      }
      check = sovereign::tray::CheckSubscriptionConfig(fetched->body);
      if (!made.config && !made.errors.empty()) {
        error = (made.found > 0 ? "ни один сервер не подошёл: " : "") + made.errors.front();
      } else if (!check.ok) {
        error = check.error;
      } else if (const std::string notice = sovereign::tray::ProviderNotice(fetched->body); !notice.empty()) {
        error = "провайдер прислал вместо серверов сообщение: «" + notice + "»";
      } else if (sovereign::tray::ListServers(fetched->body).empty()) {
        error = "в подписке нет ни одного сервера";
      }
    }
    if (!error.empty()) {
      state.lastFailure = TrayModel::Clock::now();
      state.error = error;
      if (reason == RefreshReason::Asked || (reason == RefreshReason::Due && profile->enabled)) {
        Notify(L"Sovereign: «" + Widen(profile->name) + L"» не обновилась",
               Widen(error) + L" (работает прежний конфиг)", true, UiPage::Subscription);
      }
      return false;
    }
    state.lastFailure.reset();
    state.error.clear();
    state.skipped = made.errors.empty() ? std::string() : made.errors.front();
    state.skippedOf = made.found;
    state.taken = made.servers;

    // Taken whole if the config has no edits of its own; otherwise it waits
    // for the user (config_sync.h).
    using sovereign::tray::Arrival;
    Arrival arrival = Arrival::Unchanged;
    bool alreadyWaiting = false;
    try {
      const auto original = sovereign::tray::LoadOriginal(*dir);
      const auto config = sovereign::tray::LoadConfig(*dir);
      arrival = sovereign::tray::ClassifyArrival(original, config, fetched->body);
      switch (arrival) {
        case Arrival::Unchanged:
          if (!original) {
            sovereign::tray::SaveOriginal(*dir, fetched->body);
          }
          sovereign::tray::ClearPending(*dir);  // the subscription went back to what the config is based on
          break;
        case Arrival::Replace:
          ReplaceConfig(*dir, config, fetched->body);
          sovereign::tray::SaveOriginal(*dir, fetched->body);
          sovereign::tray::ClearPending(*dir);
          state.mergeNotes.clear();  // about a config that's gone
          break;
        case Arrival::Ask: {
          const auto waiting = sovereign::tray::LoadPending(*dir);
          alreadyWaiting = waiting && sovereign::tray::SameConfig(*waiting, fetched->body);
          if (!alreadyWaiting) {
            sovereign::tray::SavePending(*dir, fetched->body);
          }
          break;
        }
      }
    } catch (const sovereign::tray::NotReadable& e) {
      state.lastFailure = TrayModel::Clock::now();  // tried again once it opens
      state.error = WaitWords(e);
      return false;
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("saving the subscription failed");
      state.error = "не удалось сохранить конфиг в %LOCALAPPDATA%\\Sovereign";
      return false;
    }
    profile->lastRefresh = std::time(nullptr);
    profile->updateHours =
        static_cast<int>(fetched->updateInterval.value_or(sovereign::tray::kDefaultUpdateInterval).count());
    // Where its support is, the traffic and the paid period: as the panel says
    // now (a header it stopped sending is gone here too).
    profile->supportUrl = fetched->supportUrl.value_or(std::string());
    profile->webPageUrl = fetched->webPageUrl.value_or(std::string());
    const sovereign::tray::SubscriptionUsage usage = fetched->usage.value_or(sovereign::tray::SubscriptionUsage{});
    profile->trafficUsed = usage.upload + usage.download;
    profile->trafficTotal = usage.total;
    profile->expire = usage.expire;
    // (No room for all of them: the next fetch through the VPN says so.)
    (void)sovereign::tray::LearnRedirectHosts(*profile, fetched->redirectHosts);
    // The panel's own name for the subscription, when it sends one - until
    // the user names it themselves.
    if (fetched->title && !profile->userNamed && *fetched->title != profile->name) {
      std::vector<Profile> others;
      std::copy_if(settings_.profiles.begin(), settings_.profiles.end(), std::back_inserter(others),
                   [&](const Profile& p) { return p.id != id; });
      profile->name = sovereign::tray::UniqueProfileName(others, *fetched->title);
    }
    Save();
    if (reason == RefreshReason::Added) {
      return true;
    }
    if (arrival == Arrival::Ask) {
      if (!alreadyWaiting && (profile->enabled || reason == RefreshReason::Asked)) {
        Notify(L"Sovereign: новая версия «" + Widen(profile->name) + L"»",
               L"В конфиге есть твои правки, поэтому он не заменён. Нажми, чтобы выбрать, что оставить.", false,
               UiPage::Subscription);
      }
      return true;
    }
    if (reason == RefreshReason::Asked) {
      Notify(L"Sovereign: «" + Widen(profile->name) + L"» обновлена",
             std::format(L"выходов в конфиге: {}{}", check.outbounds,
                         arrival == Arrival::Replace ? L"" : L" (без изменений)"),
             false);
    }
    // A running box with the old config is restarted by the model: the hash
    // the service reports no longer matches (ExpectedConfigHash).
    return true;
  }

  // A subscription link: a new configuration next to the others, on - or,
  // when that link is already one, that one switched on and refreshed.
  // `direct`: fetched directly whatever the way (RequestSubscription asked).
  // In the list at once, downloading; FinishRefresh says what became of it.
  void AddSubscription(const std::string& url, bool direct) {
    if (!settings_.locked.empty()) {
      // The links are sealed and not open yet: this one may be one of them.
      Notify(L"Sovereign: подписка не добавлена", Widen(std::string(kSealedWait)), true, UiPage::Subscription);
      return;
    }
    if (Profile* known = sovereign::tray::FindProfile(settings_.profiles,
                                                     FindIdByUrl(url))) {
      known->enabled = true;
      const std::string id = known->id;
      Save();
      AskRefresh(id, RefreshReason::Asked, direct);
      return;
    }
    Profile profile;
    profile.id = sovereign::tray::NewProfileId(settings_.profiles, std::time(nullptr));
    profile.url = url;
    profile.name = sovereign::tray::UniqueProfileName(settings_.profiles, sovereign::tray::DefaultProfileName(url));
    settings_.profiles.push_back(profile);
    Save();
    AskRefresh(profile.id, RefreshReason::Added, direct);
  }

  std::string FindIdByUrl(const std::string& url) const {
    const Profile* known = sovereign::tray::FindProfileByUrl(settings_.profiles, url);
    return known != nullptr ? known->id : std::string();
  }

  // A config of the user's own (keys, a file, a QR code): a configuration of
  // its own, on. `name` says what it was made from.
  void AddLocal(const std::string& text, const std::string& name) {
    const auto check = sovereign::tray::CheckSubscriptionConfig(text);
    if (!check.ok) {
      Notify(L"Sovereign: конфиг не загружен", Widen(check.error), true, UiPage::Subscription);
      return;
    }
    // The same config pasted again: that one, not a copy of it.
    for (Profile& existing : settings_.profiles) {
      const auto dir = existing.url.empty() ? DirOf(existing.id) : std::nullopt;
      std::optional<std::string> config;
      try {
        config = dir ? sovereign::tray::LoadConfig(*dir) : std::nullopt;
      } catch (const sovereign::tray::NotReadable& e) {
        Notify(L"Sovereign: конфиг не загружен", Widen(WaitWords(e)), true, UiPage::Subscription);
        return;
      }
      if (config && sovereign::tray::SameConfig(*config, text)) {
        existing.enabled = true;
        Save();
        Notify(L"Sovereign: такая конфигурация уже есть", L"«" + Widen(existing.name) + L"» включена.", false,
               UiPage::Subscription);
        return;
      }
    }
    Profile profile;
    profile.id = sovereign::tray::NewProfileId(settings_.profiles, std::time(nullptr));
    std::string base = sovereign::tray::CleanProfileName(name);
    profile.name = sovereign::tray::UniqueProfileName(settings_.profiles, base.empty() ? "Мой конфиг" : base);
    const auto dir = DirOf(profile.id);
    bool saved = false;
    try {
      if (dir) {
        sovereign::tray::SaveConfig(*dir, text);
        saved = true;
      }
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("saving the local config failed");
    }
    if (!saved) {
      Notify(L"Sovereign: конфиг не загружен", L"не удалось записать config.json", true, UiPage::Subscription);
      return;
    }
    settings_.profiles.push_back(profile);
    Save();
    Notify(L"Sovereign: конфигурация добавлена",
           std::format(L"«{}», выходов: {} — включена вместе с остальными.", Widen(profile.name), check.outbounds),
           false, UiPage::Subscription);
  }

  // A server of the user's own, typed in: a configuration with no config yet
  // and off (it has no servers), its page opened - there «Войти» gets in, looks
  // and asks what goes on it (own_flow.h). The same address again: that one, opened.
  // Before 0.6.63 only a balloon said so, the window stayed on the main screen, where an own
  // server with nothing on it isn't listed (09.12.2026: "написало что добавился, а его нету").
  void AddOwn(const std::string& typed) {
    auto own = sovereign::tray::ParseOwnAddress(typed);
    if (!own) {
      return;
    }
    for (Profile& existing : settings_.profiles) {
      if (!existing.own || existing.own->host != own->host) {
        continue;
      }
      // Another port or user: the address put right - it's nowhere else to be done.
      if (const bool moved = existing.own->sshPort != own->sshPort || existing.own->sshUser != own->sshUser;
          moved && !InstallingOn(existing.id)) {
        existing.own->sshPort = own->sshPort;
        existing.own->sshUser = own->sshUser;
        DropFlow(existing.id);
        Save();
        Notify(L"Sovereign: адрес сервера изменён",
               L"«" + Widen(existing.name) + L"»: вход теперь " +
                   Widen(std::format("{}@{}, порт {}", own->sshUser, own->host, own->sshPort)) + L".",
               false, UiPage::Subscription, existing.id);
        return;
      }
      Notify(L"Sovereign: этот сервер уже есть",
             L"«" + Widen(existing.name) + L"» — в «Подписки и серверы» → «Мои серверы».", false,
             UiPage::Subscription, existing.id);
      return;
    }
    Profile profile;
    profile.id = sovereign::tray::NewProfileId(settings_.profiles, std::time(nullptr));
    profile.name = sovereign::tray::UniqueProfileName(settings_.profiles, "Свой сервер " + own->host);
    profile.enabled = false;
    profile.own = std::move(own);
    std::string id = profile.id;
    settings_.profiles.push_back(std::move(profile));
    Save();
    Notify(L"Sovereign: свой сервер добавлен",
           L"Он в «Подписки и серверы» → «Мои серверы». Нажми там «Войти»: клиент зайдёт по ssh, покажет, что на "
           L"сервере, и спросит, что ставить.",
           false, UiPage::Subscription, std::move(id));
  }

  // A change to one configuration from the window. A running box picks up
  // what changes the config (on/off, a server) through its hash.
  void Apply(const ProfileChange& change) {
    if (change.what == ProfileChange::What::OwnAdd) {
      AddOwn(change.text);
      return;
    }
    Profile* profile = sovereign::tray::FindProfile(settings_.profiles, change.id);
    if (profile == nullptr) {
      return;
    }
    switch (change.what) {
      case ProfileChange::What::Enabled:
        profile->enabled = change.on;
        lastDelays_.clear();
        delays_.clear();  // the server list changes
        break;
      case ProfileChange::What::Name: {
        const std::string clean = sovereign::tray::CleanProfileName(change.text);
        if (clean.empty()) {
          return;
        }
        std::vector<Profile> others;
        std::copy_if(settings_.profiles.begin(), settings_.profiles.end(), std::back_inserter(others),
                     [&](const Profile& p) { return p.id != change.id; });
        profile->name = sovereign::tray::UniqueProfileName(others, clean);
        profile->userNamed = true;
        break;
      }
      case ProfileChange::What::AutoUpdate:
        profile->autoUpdate = change.on;
        runtime_[change.id].lastFailure.reset();  // a due refresh goes now, not after the retry pause
        break;
      case ProfileChange::What::Hours:
        profile->userHours = std::clamp(change.hours, 0, sovereign::tray::kMaxRefreshHours);
        if (!profile->autoUpdate) {  // a period picked is refreshing by itself on: one menu has both
          profile->autoUpdate = true;
          runtime_[change.id].lastFailure.reset();
        }
        break;
      case ProfileChange::What::Server:
        sovereign::tray::SetServerEnabled(*profile, change.text, change.on);
        break;
      case ProfileChange::What::Via:
        if (change.text.empty() || (change.text != profile->id && sovereign::tray::IsProfileId(change.text))) {
          profile->via = change.text;
          lastDelays_.clear();
          delays_.clear();  // its servers measure through another path now
        }
        break;
      case ProfileChange::What::OwnInstallResult: {
        // The client's side of what went on the server: this configuration's config from now on.
        const auto run = static_cast<std::uint64_t>(change.hours);
        const auto fail = [&](std::string why) {
          if (!change.on) {
            return;  // tried on the way back to an install that goes on: that one's end is still to come
          }
          EditFlow(change.id, run, [&why](sovereign::tray::OwnFlow& flow) {
            flow.stage = sovereign::tray::OwnStage::Failed;
            flow.entering = false;
            flow.message = std::move(why);
          });
        };
        if (!profile->own || !profile->url.empty()) {
          fail("VPN на сервере встал, но эта конфигурация уже не «Свой сервер»: его конфиг некуда положить");
          return;
        }
        const auto made = sovereign::tray::ConfigFromSubscription(change.text);
        const auto dir = DirOf(change.id);
        if (!made.config || !dir) {
          fail("VPN на сервере встал, но его ответ не разобрать: " +
               (made.errors.empty() ? std::string("не конфиг sing-box") : made.errors.front()));
          return;
        }
        try {
          ReplaceConfig(*dir, sovereign::tray::LoadConfig(*dir), *made.config);
        } catch (const sovereign::tray::NotReadable& e) {
          fail("VPN на сервере встал, но " + WaitWords(e));
          return;
        } catch (...) {
          LOG_CAUGHT_EXCEPTION_MSG("saving the own server's config failed");
          fail("VPN на сервере встал, но config.json не записался в %LOCALAPPDATA%\\Sovereign");
          return;
        }
        profile->own->protocols = sovereign::tray::InstalledProtocols();
        profile->enabled = true;
        lastDelays_.clear();
        delays_.clear();  // new servers: measured afresh
        break;
      }
      case ProfileChange::What::OwnAdd:  // made in AddOwn, no profile of its own yet
        break;
      case ProfileChange::What::Config: {
        // The Config page's text: config.json from now on, the one before it in its history. A running
        // box picks it up through its hash; its servers are listed anew on the next poll.
        ProfileRuntime& state = runtime_[change.id];
        ++state.configSaves;  // the window's editor hears back either way
        const auto dir = DirOf(change.id);
        if (!dir) {
          state.configError = "не удалось записать конфиг в %LOCALAPPDATA%\\Sovereign";
          return;
        }
        try {
          ReplaceConfig(*dir, sovereign::tray::LoadConfig(*dir), change.text);
          state.configError.clear();
        } catch (const sovereign::tray::NotReadable& e) {
          state.configError = WaitWords(e);
          return;
        } catch (...) {
          LOG_CAUGHT_EXCEPTION_MSG("saving the typed config failed");
          state.configError = "не удалось записать конфиг в %LOCALAPPDATA%\\Sovereign";
          return;
        }
        lastDelays_.clear();
        delays_.clear();  // its servers may be others now: measured afresh
        break;
      }
      case ProfileChange::What::OwnServer:
        if (InstallingOn(change.id)) {
          return;  // its config has yet to come here
        }
        DropFlow(change.id);
        if (!change.on) {
          profile->own.reset();
        } else {
          // The host is the first of its servers' that a command line can hold; a subscription
          // from a server of one's own (12.11.2026, asked: "разделить свои впс с подписками") has
          // its link's host to fall back on; none: nothing to say.
          std::string host;
          for (const auto& server : runtime_[change.id].servers) {
            if (sovereign::tray::IsOwnHost(server.address)) {
              host = server.address;
              break;
            }
          }
          if (host.empty() && !profile->url.empty()) {
            host = Narrow(sovereign::tray::UrlHost(Widen(profile->url)));
          }
          if (!host.empty() && sovereign::tray::IsOwnHost(host)) {
            sovereign::tray::OwnServer own;
            own.host = std::move(host);
            profile->own = std::move(own);
          }
        }
        break;
      case ProfileChange::What::PaidTill: {
        std::int64_t till = 0;
        std::from_chars(change.text.data(), change.text.data() + change.text.size(), till);
        profile->paidTill = std::max<std::int64_t>(0, till);
        paidNoticed_.erase(change.id);  // a new date: its reminders anew
        break;
      }
    }
    Save();
  }

  // Every configuration's config.json and subscription.json, opened. Throws
  // NotReadable if one can't be read just now.
  std::vector<sovereign::tray::ProfileFiles> AllFiles() const {
    std::vector<sovereign::tray::ProfileFiles> files;
    files.reserve(settings_.profiles.size());
    for (const Profile& profile : settings_.profiles) {
      const std::filesystem::path dir = sovereign::tray::ProfileDir(profile.id);
      files.push_back({.id = profile.id,
                       .config = sovereign::tray::LoadConfig(dir),
                       .original = sovereign::tray::LoadOriginal(dir)});
    }
    return files;
  }

  // "Сохранить в файл": all there is, in one file under the user's password (settings_file.h).
  void ExportSettings(SettingsExport& to) {
    constexpr const wchar_t* kFailed = L"Sovereign: настройки не сохранены";
    const auto wipe = wil::scope_exit([&] { SecureZeroMemory(to.password.data(), to.password.size()); });
    if (!settings_.locked.empty()) {
      Notify(kFailed, Widen(std::string(kSealedWait)), true, UiPage::Settings);
      return;
    }
    std::wstring unopened;  // a config of the user's own that this Windows won't open: not in the file
    try {
      sovereign::tray::SettingsFile file{.version = Narrow(SOVEREIGN_VERSION_W),
                                         .saved = std::time(nullptr),
                                         .autostart = sovereign::tray::AutostartEnabled(),
                                         .settings = settings_,
                                         .configs = AllFiles()};
      for (std::size_t i = 0; i < file.configs.size(); ++i) {
        const Profile& profile = settings_.profiles[i];
        if (!file.configs[i].config && profile.url.empty()) {
          unopened += (unopened.empty() ? L"«" : L", «") + Widen(profile.name) + L"»";
        }
      }
      if (!WriteWhole(to.path, sovereign::tray::SealSettingsFile(file, to.password))) {
        Notify(kFailed, L"Не удалось записать " + to.path + L".", true, UiPage::Settings);
        return;
      }
    } catch (const sovereign::tray::NotReadable& e) {
      Notify(kFailed, Widen(WaitWords(e)), true, UiPage::Settings);
      return;
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("saving the settings to a file failed");
      Notify(kFailed, L"Windows не дала собрать файл. Подробности в журнале.", true, UiPage::Settings);
      return;
    }
    if (!unopened.empty()) {
      Notify(L"Sovereign: сохранено не всё", L"Настройки в файле, но без конфигов, которые здесь не открываются: " + unopened + L".",
             true, UiPage::Subscription);
      return;
    }
    Notify(L"Sovereign: настройки сохранены", L"Без пароля файл не открыть, а восстановить пароль нельзя.", false,
           UiPage::Settings);
  }

  // The file there whole or not at all: one from before stays if this one fails.
  static bool WriteWhole(const std::wstring& path, const std::string& bytes) {
    try {
      sovereign::tray::WriteWhole(path, bytes);
      return true;
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("the settings' file wasn't written");
      return false;
    }
  }

  // "Восстановить из файла", asked about by the window already. The new
  // configurations' folders are written first and tray.json over them, so a
  // failure on the way leaves all as it was; what's replaced goes last, each
  // config kept in history\ like any removed.
  void RestoreSettings(SettingsRestore asked) {
    constexpr const wchar_t* kFailed = L"Sovereign: настройки не восстановлены";
    if (!settings_.locked.empty()) {
      Notify(kFailed, Widen(std::string(kSealedWait)), true, UiPage::Settings);
      return;
    }
    if (AnyInstalling()) {
      Notify(kFailed, L"Идёт установка на сервер. Дождись её и повтори.", true, UiPage::Settings);
      return;
    }
    // For the settings that go. Before the plan is made of what's here: one that ends now has its say
    // in them. If nothing comes of the restore, they set out again.
    StopFetches(/*all=*/true);
    const bool replace = asked.mode == sovereign::tray::RestoreMode::Replace;
    const bool autostart = asked.file.autostart;
    sovereign::tray::RestorePlan plan;
    try {
      std::vector<sovereign::tray::ProfileFiles> here;
      if (!replace) {
        here = AllFiles();  // to know what's here already
      }
      plan = sovereign::tray::PlanRestore(settings_, here, std::move(asked.file), asked.mode, asked.secondPc,
                                          std::time(nullptr));
    } catch (const sovereign::tray::NotReadable& e) {
      Notify(kFailed, Widen(WaitWords(e)), true, UiPage::Settings);
      return;
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("reading what is here failed");
      Notify(kFailed, L"Не открывается папка %LOCALAPPDATA%\\Sovereign.", true, UiPage::Settings);
      return;
    }
    try {
      for (const sovereign::tray::ProfileFiles& files : plan.files) {
        const std::filesystem::path dir = sovereign::tray::ProfileDir(files.id);
        if (files.config) {
          sovereign::tray::SaveConfig(dir, *files.config);
        }
        if (files.original) {
          sovereign::tray::SaveOriginal(dir, *files.original);
        }
      }
      sovereign::tray::SaveSettings(plan.settings);
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("writing the settings from a file failed");
      for (const sovereign::tray::ProfileFiles& files : plan.files) {
        DropFolder(files.id);
      }
      Save();  // whatever got written, tray.json is what it was
      Notify(kFailed, L"Не удалось записать их в %LOCALAPPDATA%\\Sovereign. Всё осталось как было.", true,
             UiPage::Settings);
      return;
    }
    fetches_.clear();
    settings_ = std::move(plan.settings);
    for (const std::string& id : plan.removed) {
      runtime_.erase(id);
      try {
        sovereign::tray::ArchiveConfig(sovereign::tray::ProfileDir(id));
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("keeping the replaced configuration failed: its folder stays");
        continue;
      }
      DropFolder(id);
    }
    // As after a change of each of these by hand; the box itself follows its config's hash.
    rulesDirty_ = true;
    TakeRuleFiles();
    killSwitchError_.clear();
    lanGuardError_.clear();
    lastKillSwitchTry_.reset();
    ForgetWarpRefusal();
    delays_.clear();
    lastDelays_.clear();
    autoPick_ = {};
    if (replace && autostart != sovereign::tray::AutostartEnabled() && !sovereign::tray::SetAutostart(autostart)) {
      Notify(L"Sovereign: настройки восстановлены", L"Кроме автозапуска: реестр отказал. Его можно включить в настройках.",
             true, UiPage::Settings);
      return;
    }
    std::wstring said = L"Всё как в файле.";
    if (!replace) {
      said = plan.added == 0 ? std::wstring(L"Конфигурации из файла здесь уже были, остальное сведено.")
                             : std::format(L"Новых конфигураций: {}. Твоё осталось как было.", plan.added);
    }
    Notify(L"Sovereign: настройки восстановлены", std::move(said), false, UiPage::Subscription);
  }

  static void DropFolder(const std::string& id) {
    try {
      sovereign::tray::RemoveProfileDir(id);
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("removing the profile's folder failed");  // a leftover folder, nothing more
    }
  }

  // A configuration out of the list and its folder gone - its config.json
  // kept in the data folder's history\ first, in case it was a mistake. One
  // that can't be kept stays, and goes when it's asked for again.
  void RemoveProfile(const std::string& id) {
    const Profile* profile = sovereign::tray::FindProfile(settings_.profiles, id);
    if (profile == nullptr) {
      return;
    }
    if (InstallingOn(id)) {  // it would go on on the server, its stop and its config with no place here
      Notify(L"Sovereign: конфигурация не удалена",
             L"На сервер «" + Widen(profile->name) + L"» идёт установка. Останови её или дождись конца и удали ещё раз.",
             true, UiPage::Subscription, id);
      return;
    }
    try {
      if (const auto dir = DirOf(id)) {
        sovereign::tray::ArchiveConfig(*dir);  // as it is on disk: sealed or not, nothing to open
      }
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("keeping the removed configuration failed");
      if (unkeptRemoval_ != id) {
        unkeptRemoval_ = id;
        Notify(L"Sovereign: конфигурация не удалена",
               L"Не вышло сохранить копию «" + Widen(profile->name) +
                   L"» в истории: её файл занят или на диске нет места. Удали ещё раз — уйдёт без копии.",
               true, UiPage::Subscription);
        return;
      }
    }
    unkeptRemoval_.clear();
    sovereign::tray::DropLocked(settings_, sovereign::tray::LockedUrlKey(id));
    ForgetProfile(id);
    delays_.clear();
    lastDelays_.clear();
  }

  // Out of the list, its folder removed - after it: cut short between the
  // two, a folder is left over, not a configuration with nothing in it.
  void ForgetProfile(const std::string& id) {
    std::erase_if(settings_.profiles, [&](const Profile& p) { return p.id == id; });
    fetches_.erase(id);
    runtime_.erase(id);
    DropFlow(id);
    Save();
    DropFolder(id);
  }

  void Choose(const std::string& id, ConfigChoice choice) {
    const auto dir = sovereign::tray::FindProfile(settings_.profiles, id) != nullptr ? DirOf(id) : std::nullopt;
    if (!dir) {
      return;
    }
    ProfileRuntime& state = runtime_[id];
    state.choiceError.clear();
    try {
      const auto original = sovereign::tray::LoadOriginal(*dir);
      const auto config = sovereign::tray::LoadConfig(*dir);
      const auto waiting = sovereign::tray::LoadPending(*dir);
      switch (choice) {
        case ConfigChoice::TakeNew:
          if (waiting) {
            ReplaceConfig(*dir, config, *waiting);
            sovereign::tray::SaveOriginal(*dir, *waiting);
            sovereign::tray::ClearPending(*dir);
            state.mergeNotes.clear();
          }
          break;
        case ConfigChoice::KeepMine:
          if (waiting) {
            sovereign::tray::SaveOriginal(*dir, *waiting);
            sovereign::tray::ClearPending(*dir);
          }
          break;
        case ConfigChoice::CarryOver: {
          if (!waiting || !original || !config) {
            break;
          }
          const auto merged = sovereign::tray::MergeConfigs(*original, *config, *waiting);
          if (!merged) {
            state.choiceError = "не получилось: config.json или подписка — не JSON-объект";
            break;
          }
          const auto check = sovereign::tray::CheckSubscriptionConfig(merged->config);
          if (!check.ok) {
            state.choiceError = "после переноса правок конфиг не годится: " + check.error;
            break;
          }
          ReplaceConfig(*dir, config, merged->config);
          sovereign::tray::SaveOriginal(*dir, *waiting);
          sovereign::tray::ClearPending(*dir);
          state.mergeNotes = merged->conflicts;
          break;
        }
        case ConfigChoice::Revert: {
          const auto& to = waiting ? waiting : original;
          if (to) {
            ReplaceConfig(*dir, config, *to);
            sovereign::tray::SaveOriginal(*dir, *to);
            sovereign::tray::ClearPending(*dir);
            state.mergeNotes.clear();
          }
          break;
        }
      }
    } catch (const sovereign::tray::NotReadable& e) {
      state.choiceError = WaitWords(e);
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("applying the config choice failed");
      state.choiceError = "не удалось записать конфиг в %LOCALAPPDATA%\\Sovereign";
    }
    // As with a refresh: a changed config restarts the box through its hash.
  }

  // Each configuration's state on disk - edits of its own, a version
  // waiting, its servers - re-read every poll (config.json may be edited by
  // hand), worked out again only when a file changed.
  void UpdateConfigState() {
    for (const Profile& profile : settings_.profiles) {
      ProfileRuntime& state = runtime_[profile.id];
      const auto dir = DirOf(profile.id);
      std::optional<std::string> original;
      std::optional<std::string> config;
      try {
        if (dir) {
          original = sovereign::tray::LoadOriginal(*dir);
          config = sovereign::tray::LoadConfig(*dir);
        }
        state.waiting = dir && sovereign::tray::LoadPending(*dir).has_value();
      } catch (const sovereign::tray::NotReadable&) {
        continue;  // as it was until it opens - every poll, so not logged
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("reading the config failed");
        continue;
      }
      if (config != state.seenConfig) {
        state.servers = config ? sovereign::tray::ListServers(*config) : std::vector<sovereign::tray::ServerInfo>{};
        std::vector<sovereign::tray::NamedServer> named;
        named.reserve(state.servers.size());
        for (const auto& server : state.servers) {
          named.push_back({.tag = server.tag, .label = server.label});
        }
        state.serverLines = sovereign::tray::ServerLines(
            named, config ? sovereign::tray::ServerTitles(*config) : std::map<std::string, sovereign::tray::ServerTitle>{});
      }
      if (original != state.seenOriginal || config != state.seenConfig) {
        state.edited = !profile.url.empty() && original && config && !sovereign::tray::SameConfig(*original, *config);
        state.seenOriginal = std::move(original);
        state.seenConfig = std::move(config);
      }
    }
  }

  // The PC on another network: how fast its line usually is, who failed there and which DNS server answered
  // were the last one's, and are found out anew. (Until 0.6.111 the best of the home line stayed: a phone's
  // hotspot was called slow against it for as long as the tray ran.) So is the way WARP goes: a server that let
  // its UDP through there may not here, and sent directly there it stayed so for an hour at the least.
  void WatchNetwork(const std::optional<sovereign::tray::Stats>& stats) {
    const auto now = TrayModel::Clock::now();
    if (!stats || !stats->running || !networkWatch_.Seen(stats->network, now)) {
      return;
    }
    networkNew_ = true;  // UpdateDelays: a test at once
    exitAsked_.reset();
    protectionCheckAt_ = now + std::chrono::seconds(8);  // as after a start (ScheduleProtectionCheck)
    dnsFallback_.NetworkChanged();
    dnsKnown_ = {};
    dnsAskedAt_ = 0;
    if (warpTunnel_) {
      sovereign::tray::WarpNetworkChanged(warpWatch_, delays_);
      warpTestStarted_.reset();  // the check that runs began on the last one
      warpLastCheck_.reset();
      warpCheckAt_ = now + kWarpAfterSwitch;
    }
  }

  // The servers' latency: tested once every time a box starts, whenever the
  // user asks, with an auto pick every kAutoRetest, and for the week's comparison (way_history.h) where none ran for
  // kHistoryEvery; results polled while a test runs (the service only starts
  // one - it takes seconds, and the pipe answers one request at a time).
  void UpdateDelays(const std::optional<sovereign::tray::Stats>& stats, bool asked) {
    if (!stats) {
      generation_ = -1;  // the service is gone, and its results with it
    } else if (stats->generation != generation_) {
      generation_ = stats->generation;  // a new box: the old results are gone with the old one
      delays_.clear();
      lastDelays_.clear();
      failedInRow_.clear();
      badDirectInRow_ = 0;
      recheckAt_.reset();
      delaysRound_ += testing_ ? 1 : 0;  // the test that ran is over
      testing_ = false;
    }
    const bool on = model_.GetDisplay() == Display::On;
    const auto [choices, current] = Choices();
    const auto now = TrayModel::Clock::now();
    // A speed run the user started holds the background rounds off: their requests through the
    // same ways would take from its figure. The one the user asks for still goes.
    const bool speedRunning = std::ranges::any_of(serverSpeeds_, [](const auto& run) { return run.second.pending; });
    const bool retestDue = !testing_ && !speedRunning && now >= AutoRetestAt();
    const bool autoDue = IsAuto(choices, current) && retestDue;
    const bool recheckDue = recheckAt_ && !testing_ && !speedRunning && now >= *recheckAt_;
    // No sooner than kAutoRetest after the last: a round on a bad line isn't kept (KeepWays), and is still due.
    const bool historyDue = retestDue && choices.options.size() > choices.groups.size() + 1 &&
                            sovereign::tray::HistoryDue(wayHistory_, std::time(nullptr));
    // Asked while off (the VPN went off between the click and now - the page's key isn't pressable
    // then, and the page says so): the round is over at once, for a report waiting on it.
    // On a new network even while one runs: the core drops what the older one still brings.
    if (on && ((asked && !testing_) || autoDue || recheckDue || historyDue || networkNew_ ||
               testedGeneration_ != generation_)) {
      testedGeneration_ = generation_;
      recheckAt_.reset();
      if (std::exchange(networkNew_, false)) {
        directBest_.reset();
        badDirectInRow_ = 0;
        failedInRow_.clear();
        lastDelays_.clear();
        delays_.erase(directTag_);
      }
      StartUrlTest();
    } else if (asked && !on) {
      ++delaysRound_;
    }
    if (testing_) {
      PollDelays();
    } else if (on && (!autoStatePolled_ || now - *autoStatePolled_ >= kAutoStatePoll)) {
      autoStatePolled_ = now;
      PollAutoState();
    }
  }

  // The kill switch as it should be - on while the connection is meant to be
  // on - against what the service reports; told when they differ (a failure
  // is retried now and then, not every second).
  // The devices around on the local network (the PC's neighbour table): for
  // the window's list to let them in from. Cheap - a table the system keeps.
  // Paying for a configuration in use - what its panel said, else what the
  // user did (their own server): three days before it said once, on the day
  // or past once more. Once a launch: not kept in the settings.
  void RemindPaid() {
    const std::int64_t now = std::time(nullptr);
    for (const Profile& p : settings_.profiles) {
      const std::int64_t till = p.expire > 0 ? p.expire : p.paidTill;
      if (!p.enabled || till == 0) {
        continue;
      }
      const std::int64_t days = sovereign::tray::DaysLeft(till, now);
      const int stage = days <= 1 ? 2 : days <= 3 ? 1 : 0;
      int& noticed = paidNoticed_[p.id];
      if (stage <= noticed) {
        noticed = stage == 0 ? 0 : noticed;  // paid again: the next time is said anew
        continue;
      }
      noticed = stage;
      const std::wstring what = (p.expire > 0 ? L"подписку «" : L"сервер «") + Widen(p.name) + L"»";
      Notify(L"Sovereign: пора платить",
             days == 0   ? L"Оплата за " + what + L" закончилась."
             : days == 1 ? L"Оплата за " + what + L" заканчивается сегодня."
                         : std::format(L"За {} платить через {} {}.", what, days, sovereign::tray::DaysWord(days)),
             false, UiPage::Overview);
    }
  }

  void ScanLan() {
    const auto now = TrayModel::Clock::now();
    if (lastLanScan_ && now - *lastLanScan_ < kLanScan) {
      return;
    }
    lastLanScan_ = now;
    lanDevices_ = sovereign::tray::LanDevices();
  }

  // Turned on, the kill switch holding the internet shut, and nothing getting
  // through: the core failed to start or is still starting, or no server of
  // the pick answered two tests in a row (another VPN's filters, a Wi-Fi's
  // login page). The way out used to be guessing to turn it off; after
  // kLockout the window says why and offers it (off - the filters go with
  // it), a notice once a spell.
  void UpdateLockout() {
    std::string why;
    if (settings_.wantOn && killSwitchActive_) {
      const Display display = model_.GetDisplay();
      if (display == Display::Error) {
        why = model_.LastError().empty() ? std::string("ядро не запустилось") : model_.LastError();
      } else if (display == Display::Starting) {
        why = "ядро не запускается";
      } else if (display == Display::On && NoServerAnswers()) {
        why = localNetwork_.state == sovereign::tray::LocalNetwork::State::Down
                  ? "нет интернета даже без VPN — проверь Wi-Fi или провайдера"
                  : "ни один сервер не отвечает";
      }
    }
    if (why.empty()) {
      lockedSince_.reset();
      lockoutNoticed_ = false;
      lockoutReason_.clear();
      lastOtherVpnCheck_.reset();
      otherVpn_.reset();
      return;
    }
    const auto now = TrayModel::Clock::now();
    if (!lockedSince_) {
      lockedSince_ = now;
    }
    // Another VPN in the way (other_vpn.h): looked for only now, every
    // kOtherVpnCheck while it lasts - and named instead of the symptom.
    if (!lastOtherVpnCheck_ || now - *lastOtherVpnCheck_ >= kOtherVpnCheck) {
      lastOtherVpnCheck_ = now;
      otherVpn_ = sovereign::tray::OtherVpn(sovereign::tray::NetAdapters(), sovereign::tray::RunningProcesses());
    }
    if (otherVpn_ && otherVpn_->sure) {
      why = "мешает " + otherVpn_->name + " — выключи в нём Kill switch или выйди из него";
    } else if (otherVpn_) {
      why += "; возможно, мешает " + otherVpn_->name + " — если в нём включён Kill switch, выключи его";
    }
    lockoutReason_ = std::move(why);
    if (LockedOut() && !lockoutNoticed_) {
      lockoutNoticed_ = true;
      Notify(L"Sovereign: интернет закрыт Kill switch'ем",
             L"Подключиться не удаётся: " + Widen(lockoutReason_) + L". В окне — выход без VPN.", true,
             UiPage::Overview);
    }
  }

  bool LockedOut() const { return lockedSince_ && TrayModel::Clock::now() - *lockedSince_ >= kLockout; }

  // The user's own network, by the way around the proxy measured with the
  // servers (delays.h JudgeLocalNetwork). The best seen is taken only from
  // measurements that weren't bad - a bad spell doesn't become the usual.
  // Slow or lossy needs two tests in a row (badDirectInRow_); down says at once.
  void UpdateLocalNetwork() {
    localNetwork_ = {};
    if (directTag_.empty() || model_.GetDisplay() != Display::On) {
      badDirectInRow_ = 0;
      return;
    }
    const auto it = delays_.find(directTag_);
    if (it == delays_.end()) {
      return;
    }
    if (it->second.state == sovereign::tray::Delay::State::Pending) {
      return;  // a test is running: the verdict waits for it, and what it counted stays
    }
    const auto failed = failedInRow_.find(directTag_);
    localNetwork_ = sovereign::tray::JudgeLocalNetwork(it->second, failed == failedInRow_.end() ? 0 : failed->second,
                                                       directBest_, NoServerAnswers());
    // Slow or lossy is said only once two tests in a row found it: one spike
    // of the way around the proxy is not the user's network. The first bad
    // one plans the second soon (kFailRecheck).
    using State = sovereign::tray::LocalNetwork::State;
    if (localNetwork_.state == State::Slow || localNetwork_.state == State::Lossy) {
      if (badDirectRound_ != delaysRound_) {
        badDirectRound_ = delaysRound_;
        ++badDirectInRow_;
      }
      if (badDirectInRow_ < 2) {
        if (!recheckAt_ && !testing_) {
          recheckAt_ = TrayModel::Clock::now() + kFailRecheck;
        }
        localNetwork_ = {};
      }
    } else {
      badDirectInRow_ = 0;
    }
    const sovereign::tray::Delay& d = it->second;
    if (d.state == sovereign::tray::Delay::State::Ok && d.ms > 0 &&
        localNetwork_.state == sovereign::tray::LocalNetwork::State::Fine && (!directBest_ || d.ms < *directBest_)) {
      directBest_ = d.ms;
    }
  }

  // Every server of the pick's selector measured, and failed two tests or more in a row.
  bool NoServerAnswers() const {
    if (!combined_) {
      return false;
    }
    bool any = false;
    for (const std::string& tag : choices_.options) {
      if (choices_.groups.contains(tag)) {
        continue;  // "auto": its servers are options too
      }
      const auto it = delays_.find(tag);
      if (it == delays_.end() || it->second.state != sovereign::tray::Delay::State::Failed ||
          it->second.failedInRow < 2) {
        return false;
      }
      any = true;
    }
    return any;
  }

  void UpdateKillSwitch(const std::optional<sovereign::tray::Stats>& stats) {
    if (!stats) {
      killSwitchActive_ = false;
      lanGuardHeld_ = false;
      return;
    }
    killSwitchActive_ = stats->killSwitch;
    lanGuardHeld_ = stats->lanGuard;
    // Both while the connection is meant to be on. Open, the local network
    // stays reachable with the kill switch too; closed, only what's let in.
    // (Nothing to run yet: closed, the first subscription would never come.)
    const bool enabled = settings_.killSwitch && settings_.wantOn && !FirstOnItsWay();
    const bool lanClosed = LanClosedNow();
    // Off, and the network to stay shut all the same: filters that go with this process (the service's lan_guard).
    const bool guard = settings_.lanClosed && settings_.lanClosedAlways && !settings_.wantOn;
    std::vector<std::string> allowed;
    allowed.reserve(settings_.lanAllowed.size());
    for (const sovereign::tray::LanHost& host : settings_.lanAllowed) {
      allowed.push_back(host.address);
    }
    const bool differs = stats->killSwitch != enabled || stats->lanClosed != lanClosed || stats->lanGuard != guard ||
                         (enabled && !stats->killSwitchLan) || ((lanClosed || guard) && stats->lanAllowed != allowed);
    if (!differs) {
      killSwitchError_.clear();
      lanGuardError_.clear();
      return;
    }
    const nlohmann::json request{{"cmd", "kill_switch"},    {"enabled", enabled}, {"allow_lan", true},
                                 {"lan_closed", lanClosed}, {"lan_guard", guard}, {"lan_allowed", allowed}};
    // The same refused a moment ago waits; another - the VPN turned on right after the lock without it failed - doesn't.
    std::string asked = request.dump();
    const auto now = TrayModel::Clock::now();
    if (lastKillSwitchTry_ && asked == lastKillSwitchAsk_ && now - *lastKillSwitchTry_ < kKillSwitchRetry) {
      return;
    }
    lastKillSwitchTry_ = now;
    lastKillSwitchAsk_ = std::move(asked);
    std::string error = ServiceCall(request, "kill_switch");
    if (error.empty()) {
      killSwitchActive_ = enabled;
      lanGuardHeld_ = guard;
      lastKillSwitchTry_.reset();
    }
    killSwitchError_ = guard ? std::string() : error;
    lanGuardError_ = guard ? std::move(error) : std::string();
  }

  // The exit IP through the server in use: asked for when a box starts or
  // the server changes, polled while the lookup runs, and asked again now
  // and then (auto may have moved to another server).
  void UpdateExitIp(const std::optional<sovereign::tray::Stats>& stats) {
    const auto [choices, current] = Choices();
    const std::string tag = Wanted(choices, current);
    if (!stats || model_.GetDisplay() != Display::On || tag.empty()) {
      exit_ = {};
      exitTag_.clear();
      exitAsked_.reset();
      return;
    }
    const auto now = TrayModel::Clock::now();
    const bool fresh = tag != exitTag_ || stats->generation != exitGeneration_;
    const auto wait = exit_.pending ? kExitIpPoll : kExitIpRecheck;
    if (!fresh && exitAsked_ && now - *exitAsked_ < wait) {
      return;
    }
    const bool refresh = fresh || !exit_.pending;  // a poll of a running lookup doesn't restart it
    exitTag_ = tag;
    exitGeneration_ = stats->generation;
    exitAsked_ = now;
    const auto response = sovereign::tray::RequestService(
        nlohmann::json{{"cmd", "box_exitip"}, {"tag", tag}, {"refresh", refresh}}.dump());
    if (const auto parsed = response ? sovereign::tray::ParseExitIpResponse(*response) : std::nullopt) {
      // A failed recheck keeps the last known address: it's still the best guess.
      if (parsed->ip.empty() && !parsed->pending && !exit_.ip.empty() && !fresh) {
        return;
      }
      exit_ = *parsed;
    }
  }

  // Where each server is: its exit looked up through it once a box (the core
  // runs a few at a time), polled until known, and again now and then in a box
  // that stays up (LookupTries). What's known stays across boxes until a new
  // answer - a server rarely moves.
  void UpdateServerExits(const std::optional<sovereign::tray::Stats>& stats) {
    if (!stats || !stats->running || model_.GetDisplay() != Display::On) {
      return;
    }
    const auto now = TrayModel::Clock::now();
    if (stats->generation != serverExitsGeneration_) {
      serverExitsGeneration_ = stats->generation;
      serverExitsTries_.clear();
    } else if (serverExitsPolled_ && now - *serverExitsPolled_ < kExitIpPoll) {
      return;
    }
    serverExitsPolled_ = now;
    const auto [choices, current] = Choices();
    auto running = std::ranges::count_if(choices.options, [&](const std::string& tag) {
      return serverExitsTries_[tag].Any() && serverExits_[tag].pending;
    });
    for (const std::string& tag : choices.options) {
      if (choices.groups.contains(tag)) {
        continue;  // auto: it's wherever its server is
      }
      sovereign::tray::LookupTries& tries = serverExitsTries_[tag];
      sovereign::tray::ExitIp& known = serverExits_[tag];
      if (!known.pending && tries.Resting(kServerExitTries, Answers(tag), now)) {
        continue;
      }
      const bool refresh = !known.pending || !tries.Any();  // else: polling the lookup this box runs
      if (refresh && running >= kServerLookups) {
        continue;  // in its turn, once one of those is over
      }
      const auto response = sovereign::tray::RequestService(
          nlohmann::json{{"cmd", "box_exitip"}, {"tag", tag}, {"refresh", refresh}}.dump());
      const auto parsed = response ? sovereign::tray::ParseExitIpResponse(*response) : std::nullopt;
      if (!parsed) {
        continue;  // the service didn't answer: asked again at the next poll
      }
      if (refresh) {
        tries.Started(now);
      }
      running += (parsed->pending ? 1 : 0) - (refresh ? 0 : 1);
      if (parsed->pending || parsed->ip.empty()) {
        known.pending = parsed->pending;  // a failure keeps what was known, and is tried again
      } else {
        known = *parsed;
        tries.Answered();
      }
    }
  }

  // Whether the last latency test got through server `tag`.
  bool Answers(const std::string& tag) const {
    const auto delay = delays_.find(tag);
    return delay != delays_.end() && delay->second.state == sovereign::tray::Delay::State::Ok;
  }

  // Which sites open through each server that answered the latency test:
  // checked once a box (the core runs two servers at a time, the rest wait),
  // polled until done, and again a day later in the same box (LookupTries). A
  // core that can't tell (an older DLL) isn't asked again at once.
  void UpdateServerSites(const std::optional<sovereign::tray::Stats>& stats) {
    if (!stats || !stats->running || model_.GetDisplay() != Display::On) {
      return;
    }
    const auto now = TrayModel::Clock::now();
    if (stats->generation != serverSitesGeneration_) {
      serverSitesGeneration_ = stats->generation;
      serverSitesTries_.clear();
      serverSites_.clear();
    } else if (serverSitesPolled_ && now - *serverSitesPolled_ < kExitIpPoll) {
      return;
    }
    serverSitesPolled_ = now;
    const auto [choices, current] = Choices();
    auto running = std::ranges::count_if(serverSites_, [](const auto& checks) { return checks.second.pending; });
    for (const std::string& tag : choices.options) {
      if (choices.groups.contains(tag)) {
        continue;  // auto is wherever its server is
      }
      sovereign::tray::LookupTries& tries = serverSitesTries_[tag];
      sovereign::tray::SiteChecks& known = serverSites_[tag];
      if (!known.pending && !Answers(tag)) {
        continue;  // it opens nothing; a check under way is polled on, or it'd hold its place in the core for good
      }
      if (!known.pending && tries.Resting(kServerSitesTries, true, now)) {
        continue;
      }
      const bool refresh = !known.pending || !tries.Any();  // else: polling the check this box runs
      if (refresh && running >= kServerLookups) {
        continue;  // in its turn, once one of those is over
      }
      const auto response = sovereign::tray::RequestService(
          nlohmann::json{{"cmd", "box_sites"}, {"tag", tag}, {"refresh", refresh}}.dump());
      const auto parsed = response ? sovereign::tray::ParseSitesResponse(*response) : std::nullopt;
      if (!parsed) {
        continue;  // the service didn't answer: asked again at the next poll
      }
      if (refresh) {
        tries.Started(now);
      }
      running += (parsed->pending ? 1 : 0) - (refresh ? 0 : 1);
      const bool cantTell = !parsed->error.empty() && parsed->sites.empty();
      if (tries.Again() && (parsed->pending || cantTell)) {
        known.pending = parsed->pending && !cantTell;  // looked at again: the last answer till the new one is whole
      } else {
        known = cantTell ? sovereign::tray::SiteChecks{} : *parsed;
      }
      if (cantTell) {
        tries.GivenUp();  // an older core, a box going down
      } else if (!parsed->pending) {
        tries.Answered();
      }
    }
  }

  // The speed runs the user asked for ("замерить" on the servers page): `asked` starts one (the
  // core runs one at a time and says so when another goes), running ones are polled until done -
  // without "start", so the poll after the end reads the figure rather than starting another run
  // (it did: "меряю…" for good). A running one is polled each second: its figure grows on the
  // page as it goes (the core's last second). kDirectSpeedTag is the line without the VPN. A new
  // box forgets them; the VPN off keeps them (the page shows them dim, 04.12.2026) - a run going
  // when it went off is over without a figure.
  void UpdateServerSpeeds(const std::optional<sovereign::tray::Stats>& stats, const std::optional<std::string>& asked) {
    if (!stats || !stats->running) {
      for (auto& [tag, run] : serverSpeeds_) {
        if (run.pending) {  // its figure so far isn't one
          run = {.pending = false, .kbps = 0, .error = "box not running"};
        }
      }
      return;
    }
    if (stats->generation != serverSpeedsGeneration_) {
      serverSpeedsGeneration_ = stats->generation;
      serverSpeeds_.clear();
    }
    const auto now = TrayModel::Clock::now();
    const bool poll = !serverSpeedsPolled_ || now - *serverSpeedsPolled_ >= std::chrono::milliseconds(900);
    std::vector<std::string> tags;
    if (asked) {
      tags.push_back(*asked);
    }
    if (poll) {
      serverSpeedsPolled_ = now;
      for (const auto& [tag, run] : serverSpeeds_) {
        if (run.pending && (!asked || tag != *asked)) {
          tags.push_back(tag);
        }
      }
    }
    for (const std::string& tag : tags) {
      const bool start = asked && tag == *asked;
      const auto response = sovereign::tray::RequestService(
          nlohmann::json{{"cmd", "box_speed"}, {"tag", tag}, {"start", start}}.dump());
      const auto parsed = response ? sovereign::tray::ParseSpeedResponse(*response) : std::nullopt;
      if (parsed && parsed->error == "another run is going") {
        // Another way's run goes (the page holds its keys while one does): this one's figure stays -
        // stored, the error would wipe it and stay for good, as only pending runs are polled.
        continue;
      }
      if (parsed) {
        serverSpeeds_[tag] = *parsed;
      } else if (asked && tag == *asked) {
        serverSpeeds_[tag] = {.pending = false, .kbps = 0, .error = "the service did not answer"};
      }
    }
  }

  // The roads the user asked about ("где режут?"): the core walks one at a time, the rest wait in
  // `traceAsks_`, shown as going. A walk is asked for with "start" once and read without it after - its
  // steps as they come. A new box or the VPN off drops what waits; what was found stays till a new box.
  void UpdateTraces(const std::optional<sovereign::tray::Stats>& stats, const std::vector<TraceAsk>& asked) {
    const bool running = stats && stats->running;
    if (!running || stats->generation != tracesGeneration_) {
      traceAsks_.clear();
      if (running) {
        tracesGeneration_ = stats->generation;
        traces_.clear();
      } else {
        std::erase_if(traces_, [](const auto& entry) { return entry.second.pending; });
        return;
      }
    }
    for (const TraceAsk& ask : asked) {
      if (std::ranges::find(traceAsks_, ask.tag, &TraceAsk::tag) == traceAsks_.end()) {
        traceAsks_.push_back(ask);
        traces_[ask.tag] = {};
        traces_[ask.tag].pending = true;
      }
    }
    if (traceAsks_.empty()) {
      return;
    }
    TraceAsk& ask = traceAsks_.front();
    nlohmann::json request{{"cmd", "box_trace"}, {"tag", ask.tag}, {"start", !ask.started}};
    if (!ask.via.empty()) {
      request["via"] = ask.via;
    }
    const auto response = sovereign::tray::RequestService(request.dump());
    auto parsed = response ? sovereign::tray::ParseTraceResponse(*response) : std::nullopt;
    if (parsed && parsed->error == "another run is going") {
      return;  // an earlier one not over in the core yet: asked again at the next look
    }
    if (!parsed) {
      parsed.emplace();
      parsed->error = "the service did not answer";
    }
    ask.started = true;
    parsed->viaSameHost = ask.viaSameHost;
    const bool over = !parsed->pending;
    if (over) {
      parsed->at = std::time(nullptr);
    }
    traces_[ask.tag] = std::move(*parsed);
    if (over) {
      traceAsks_.pop_front();
    }
  }

  // How long the DNS servers take, each asked by the way its pick would take (routing.h DnsProbes): a run
  // when the window wants one, read at every look while it goes. A new box forgets them; another server of
  // the VPN's forgets those asked through it.
  void UpdateDnsTimes(const std::optional<sovereign::tray::Stats>& stats, bool asked) {
    const auto clock = TrayModel::Clock::now();
    const bool running = stats && stats->running;
    if (!running || stats->generation != dnsGeneration_) {
      dnsGeneration_ = running ? stats->generation : -1;
      dnsSince_ = clock;
      dnsKnown_ = {};
      dnsFresh_ = {};
      dnsAskedAt_ = 0;
      dnsWanted_ = false;
      if (!running) {
        return;
      }
    }
    if (!dnsFresh_.pending && dnsAskedAt_ != 0 && dnsServer_ != selected_) {
      std::erase_if(dnsKnown_.results, [](const sovereign::tray::DnsTime& t) { return t.id.starts_with("remote:"); });
      dnsAskedAt_ = 0;
    }
    dnsWanted_ = dnsWanted_ || asked || dnsFallback_.WantsRun(clock);
    const bool start = dnsWanted_ && !dnsFresh_.pending && clock - dnsSince_ >= kDnsTimesSettle;
    if (!start && !dnsFresh_.pending) {
      return;
    }
    nlohmann::json request{{"cmd", "box_dns"}, {"start", start}};
    if (start) {
      sovereign::tray::RoutingSettings routing = settings_.routing;  // as the box has them (Recombine)
      if (const auto instead = DnsInstead()) {
        routing.localDns = *instead;
      }
      routing.lanClosed = LanClosedNow();
      request["servers"] = nlohmann::json::parse(sovereign::tray::DnsProbes(routing, Choices().first.selector));
      dnsWanted_ = false;
      dnsServer_ = selected_;
      dnsAskedAt_ = std::time(nullptr);
      dnsFallback_.TimesAsked(clock);
    }
    const auto response = sovereign::tray::RequestService(request.dump());
    auto parsed = response ? sovereign::tray::ParseDnsResponse(*response) : std::nullopt;
    if (!parsed || !parsed->error.empty()) {
      dnsFresh_ = {};  // no answer, or a service older than this: what was known stays
      return;
    }
    dnsFresh_ = std::move(*parsed);
    if (!dnsFresh_.pending) {
      dnsKnown_ = std::exchange(dnsFresh_, {});
      JudgeLocalDns();
    }
  }

  // The DNS servers asked (UpdateDnsTimes): off the silent one, or back to the pick (dns_fallback.h). The
  // box's config is rebuilt with it and the box restarted (the model sees the new hash).
  void JudgeLocalDns() {
    using sovereign::tray::RoutingSettings;
    const auto order = sovereign::tray::LocalDnsOrder(settings_.routing.localDns, LanClosedNow());
    const auto move = dnsFallback_.Judge(order, dnsKnown_, TrayModel::Clock::now());
    if (!move || !move->silent) {
      return;  // the way back is quiet: the settings' row says what runs
    }
    const auto name = [&](RoutingSettings::LocalDns dns) {
      return dns == RoutingSettings::LocalDns::Custom ? Widen(settings_.routing.localDnsCustom)
                                                      : Widen(std::string(sovereign::tray::LocalDnsName(dns)));
    };
    Notify(std::format(L"Sovereign: DNS {} не отвечает", name(move->from)),
           move->to == order.front()
               ? std::format(L"Вернулся на {}.", name(move->to))
               : std::format(L"Переключился на {}. Когда {} снова ответит, Sovereign сам вернётся на него.",
                             name(move->to), name(order.front())),
           false, sovereign::tray::kRoutesPlace);
  }

  // The pick answers again and an encrypted one still runs instead: back to it when nobody would notice the
  // restart - no box runs, or the same quiet an unasked update waits for.
  void ReturnLocalDns(const std::optional<sovereign::tray::Stats>& stats) {
    const auto now = TrayModel::Clock::now();
    if (model_.DownRate() + model_.UpRate() > sovereign::tray::kBusyBytesPerSecond) {
      busyAt_ = now;
    }
    if (dnsFallback_.BackDue() &&
        ((stats && !stats->running) || ComputerQuiet(busyAt_, settings_.updateQuietMinutes))) {
      dnsFallback_.GoBack();
    }
  }

  // The running box's selector switched to what it should be on (Wanted) -
  // after every start of a box too: sing-box starts it on what its cache
  // file kept, not necessarily what is wanted now.
  void ApplySelection(const std::optional<sovereign::tray::Stats>& stats) {
    if (!stats || !stats->running) {
      selectError_.clear();
      return;
    }
    const auto [choices, current] = Choices();
    const std::string want = Wanted(choices, current);
    // An auto pick is the core's sov-auto (gocore/auto.go): the main selector
    // stays on it, and what the tray's measurements chose is only the way it
    // tries first - the next ones are its own, on a failure at once.
    const std::string pick = current >= 0 && static_cast<std::size_t>(current) < choices.options.size()
                                 ? choices.options[static_cast<std::size_t>(current)]
                                 : std::string();
    // Done by the pair: a server taken by hand keeps the way it ran on (stay), so
    // the way alone is the same while the main selector has to move - to the
    // server's own auto, or back from it (17.12.2026, review).
    if (choices.selector.empty() || want.empty() || pick.empty() ||
        (want == selected_ && pick == selectedPick_ && stats->generation == selectedGeneration_)) {
      return;
    }
    // The box on the config before, a restart for the new one due or just
    // made: a server only the new one has isn't in its selector yet - asked
    // after the restart, not now ("no such option in the selector", 04.11).
    if (model_.SelectionWaits()) {
      selectError_.clear();
      return;
    }
    const auto now = TrayModel::Clock::now();
    if (!selectError_.empty() && lastSelectTry_ && now - *lastSelectTry_ < kSelectRetry) {
      return;
    }
    lastSelectTry_ = now;
    selectError_ = ServiceCall(
        nlohmann::json{{"cmd", "box_select"}, {"selector", choices.selector}, {"outbound", pick}}, "box_selected");
    if (selectError_.empty() && want != pick) {
      selectError_ =
          ServiceCall(nlohmann::json{{"cmd", "box_select"}, {"selector", pick}, {"outbound", want}}, "box_selected");
    }
    if (selectError_.empty()) {
      selected_ = want;
      selectedPick_ = pick;
      selectedGeneration_ = stats->generation;
    }
  }

  // Services sent through a country (routing.h): each one's selector on the
  // fastest server measured in that country, on the main group while none is
  // - after every start of a box too, as ApplySelection. No restart: the
  // selectors are in the config from the start, only switched.
  void ApplyServiceSelections(const std::optional<sovereign::tray::Stats>& stats) {
    if (!stats || !stats->running) {
      serviceSelected_.clear();
      return;
    }
    const auto choices = Choices().first;
    std::vector<std::string> servers;
    std::copy_if(choices.options.begin(), choices.options.end(), std::back_inserter(servers),
                 [&](const std::string& tag) { return !choices.groups.contains(tag); });
    std::map<std::string, std::string> exits;
    for (const auto& [tag, exit] : serverExits_) {
      if (!exit.country.empty()) {
        exits[tag] = exit.country;
      }
    }
    std::map<std::string, int> delays;
    for (const auto& [tag, delay] : delays_) {
      if (delay.state == sovereign::tray::Delay::State::Ok) {
        delays[tag] = delay.ms;
      }
    }
    const auto now = TrayModel::Clock::now();
    for (const sovereign::tray::ServiceRoute& s : settings_.routing.services) {
      if (s.way != sovereign::tray::ServiceRoute::Way::Country || choices.selector.empty()) {
        continue;
      }
      const std::string server = sovereign::tray::PickCountryServer(s.country, servers, exits, delays);

      const std::string want = server.empty() ? choices.selector : server;  // none there: as usual
      const std::string selector = sovereign::tray::ServiceOutboundTag(s.id);
      const auto done = serviceSelected_.find(selector);
      if ((done != serviceSelected_.end() && done->second == std::pair{want, stats->generation}) ||
          model_.SelectionWaits()) {  // as ApplySelection: the box before the restart hasn't it
        continue;
      }
      auto& tried = serviceSelectTry_[selector];
      if (tried && now - *tried < kSelectRetry) {
        continue;
      }
      tried = now;
      if (ServiceCall(nlohmann::json{{"cmd", "box_select"}, {"selector", selector}, {"outbound", want}},
                      "box_selected")
              .empty()) {
        serviceSelected_[selector] = {want, stats->generation};
        tried.reset();
      }
    }
  }

  // Auto's server after a latency test (delays.h: JudgeAuto).
  void PickAutoServer() {
    const auto [choices, current] = Choices();
    if (IsAuto(choices, current)) {
      autoPick_ = sovereign::tray::JudgeAuto(std::move(autoPick_),
                                             choices.groups.at(choices.options[static_cast<std::size_t>(current)]),
                                             delays_, ServerHosts());
    }
  }

  // Where each server connects: the protocols of one machine share a host.
  std::map<std::string, std::string> ServerHosts() const {
    std::map<std::string, std::string> hosts;
    for (const auto& [tag, title] : serverTitles_) {
      hosts[tag] = title.host;
    }
    return hosts;
  }

  // When auto's servers are due to be measured again.
  TrayModel::Clock::time_point AutoRetestAt() const {
    return testStarted_ + sovereign::tray::TestPeriod(kAutoRetest, testTook_);
  }

  void StartUrlTest() {
    testStarted_ = testMoved_ = TrayModel::Clock::now();
    testTook_ = {};
    testPending_ = (std::numeric_limits<std::ptrdiff_t>::max)();
    // The servers, not the groups: auto's own result would only repeat one of theirs.
    const auto choices = Choices().first;
    std::vector<std::string> tags;
    std::copy_if(choices.options.begin(), choices.options.end(), std::back_inserter(tags),
                 [&](const std::string& tag) { return !choices.groups.contains(tag); });
    if (tags.empty()) {
      ++delaysRound_;  // nothing to test: over at once
      return;
    }
    // And the way around the proxy, to the same site: the user's own network
    // (UpdateLocalNetwork) - slow there, and the servers' numbers are its.
    directTag_ = combined_ ? sovereign::tray::DirectOutboundTag(*combined_) : std::string();
    if (!directTag_.empty() && std::find(tags.begin(), tags.end(), directTag_) == tags.end()) {
      tags.push_back(directTag_);
    }
    const std::string error = ServiceCall(nlohmann::json{{"cmd", "box_urltest"}, {"tags", tags}}, "box_urltest_started");
    delayError_ = error;
    if (!error.empty()) {
      ++delaysRound_;
      recheckAt_ = testStarted_ + kFailRecheck;  // not every round: what's refused once is refused again
      return;
    }
    testing_ = true;
    for (const std::string& tag : tags) {
      delays_[tag] = sovereign::tray::Delay{};  // pending until the service says
    }
    testedTags_ = std::move(tags);
  }

  // A test over: each server's failures in a row counted, the next test
  // planned while any fails (kFailRecheck).
  void CountFailures() {
    bool first = false;
    bool failing = false;
    for (const std::string& tag : testedTags_) {
      const auto it = delays_.find(tag);
      if (it == delays_.end() || it->second.state == sovereign::tray::Delay::State::Pending) {
        continue;  // given up on: no answer either way
      }
      int& count = failedInRow_[tag];
      count = it->second.state == sovereign::tray::Delay::State::Failed ? count + 1 : 0;
      // The way around the proxy failing (a whitelist network) is no reason to retest the servers.
      const bool server = tag != directTag_;
      first = first || (server && count == 1);
      failing = failing || (server && count > 0);
    }
    if (failing) {
      const auto wait = testTook_ + (first ? kFailRecheck : std::chrono::seconds(kFailRetest));
      recheckAt_ = testStarted_ + sovereign::tray::TestPeriod(wait, testTook_);
    }
    ++delaysRound_;
  }

  // Which configuration a tag among the combined came from, and the tag it had there (OriginOf is the
  // window's).
  sovereign::tray::WayHistory::Key WayKey(const std::string& tag) const {
    std::string plain;
    for (const Profile& profile : settings_.profiles) {
      const auto state = runtime_.find(profile.id);
      if (!profile.enabled || state == runtime_.end()) {
        continue;
      }
      for (const sovereign::tray::ServerInfo& server : state->second.servers) {
        if (server.tag == tag) {
          plain = plain.empty() ? profile.id : plain;
        } else if (sovereign::tray::IsRenamedTag(tag, server.tag, profile.name)) {
          return {profile.id, server.tag};
        }
      }
    }
    return {plain, tag};
  }

  // A round over: kept for the week's comparison (way_history.h) every kHistoryEvery - the rechecks of a way
  // that fails would count its bad minutes over and over. Not on a bad line of the user's own: that says
  // nothing of the ways.
  void KeepWays() {
    using sovereign::tray::Delay;
    const std::int64_t now = std::time(nullptr);
    if (!sovereign::tray::HistoryDue(wayHistory_, now)) {
      return;
    }
    const auto direct = delays_.find(directTag_);
    const bool directKnown = !directTag_.empty() && direct != delays_.end() && direct->second.state != Delay::State::Pending;
    const bool noneAnswers = NoServerAnswers();
    if (directKnown) {
      const auto failed = failedInRow_.find(directTag_);
      if (sovereign::tray::JudgeLocalNetwork(direct->second, failed == failedInRow_.end() ? 0 : failed->second, directBest_,
                                             noneAnswers)
              .state != sovereign::tray::LocalNetwork::State::Fine) {
        return;
      }
    }
    std::vector<sovereign::tray::WayRound> round;
    bool answered = directKnown && direct->second.state == Delay::State::Ok;
    for (const std::string& tag : testedTags_) {
      const auto it = delays_.find(tag);
      if (tag == directTag_ || it == delays_.end() || it->second.state == Delay::State::Pending) {
        continue;
      }
      const Delay& delay = it->second;
      const bool failed = delay.state == Delay::State::Failed;
      answered = answered || !failed;
      auto [profile, own] = WayKey(tag);
      round.push_back({.profile = std::move(profile), .tag = std::move(own), .failed = failed, .openMs = delay.connect,
                       .loss = delay.loss});
    }
    if (round.empty() || !answered) {
      return;  // nothing at all answers: the line's doing, for all that's known
    }
    std::vector<std::string> profiles;
    profiles.reserve(settings_.profiles.size());
    for (const Profile& profile : settings_.profiles) {
      profiles.push_back(profile.id);
    }
    sovereign::tray::KeepRound(wayHistory_, round, profiles, now);
    try {
      sovereign::tray::SaveWayHistory(sovereign::tray::WayHistoryText(wayHistory_));
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("saving way-history.json failed");  // kept for this session
    }
  }

  // The ways' weeks for the window, one per option: counted anew once a round is over or the options
  // change, not every second.
  void UpdateWeeks(const std::vector<std::string>& options, const std::map<std::string, std::vector<std::string>>& groups) {
    if (weeksRound_ == delaysRound_ && weeksOf_ == options) {
      return;
    }
    weeksRound_ = delaysRound_;
    weeksOf_ = options;
    weeks_.clear();
    const std::int64_t now = std::time(nullptr);
    for (const std::string& option : options) {
      weeks_.push_back(groups.contains(option) || option == directTag_
                           ? sovereign::tray::WayWeek{}
                           : sovereign::tray::WeekOf(wayHistory_, WayKey(option), now));
    }
  }

  void PollDelays() {
    const auto response = sovereign::tray::RequestService(R"({"cmd":"box_delays"})");
    if (auto results = response ? sovereign::tray::ParseDelaysResponse(*response) : std::nullopt) {
      const std::int64_t now = std::time(nullptr);
      for (auto& [tag, delay] : *results) {
        if (warpTunnel_ && tag == warpTunnel_->tag) {  // WARP's own check (WatchWarp), not a server
          continue;
        }
        sovereign::tray::Delay& kept = delays_[tag];
        if (delay.state != sovereign::tray::Delay::State::Pending) {
          // When it came, not when it was last read: every poll reads them all again.
          const bool known = kept.state != sovereign::tray::Delay::State::Pending && kept.measuredAt > 0;
          delay.measuredAt = known ? kept.measuredAt : now;
          // Failing on: since the first of the run (the last round's, or this one read before).
          if (delay.state == sovereign::tray::Delay::State::Failed) {
            const auto last = lastDelays_.find(tag);
            const bool before = last != lastDelays_.end() && last->second.state == sovereign::tray::Delay::State::Failed &&
                                last->second.failedSince > 0;
            delay.failedSince = before ? last->second.failedSince : delay.measuredAt;
          }
          lastDelays_[tag] = delay;  // what the page shows through the next round (View)
        }
        kept = delay;
      }
    }
    const auto pending = std::ranges::count_if(delays_, [](const auto& entry) {
      return entry.second.state == sovereign::tray::Delay::State::Pending;
    });
    const auto now = TrayModel::Clock::now();
    if (pending < testPending_) {
      testPending_ = pending;
      testMoved_ = now;
    }
    if (autoPick_.server.empty() && now - testStarted_ > kUrlTestGiveUp) {
      PickAutoServer();  // a round of hundreds of servers: the first pick doesn't wait for its end
    }
    if (pending == 0 || now - testMoved_ > kUrlTestGiveUp) {
      testing_ = false;
      testTook_ = now - testStarted_;
      CountFailures();
      KeepWays();
      PickAutoServer();
    }
  }

  // Between rounds, what the core's sov-auto learned since the last (a way that failed to open a
  // connection and gave it to another, the way UDP goes by, what each carried): read only - the
  // round's figures stay, and nothing is counted or picked again (CountFailures, PickAutoServer
  // are the round's). "не открыл соединение — взял другой" lasts 2 minutes; a round on Auto comes
  // every 10.
  void PollAutoState() {
    const auto response = sovereign::tray::RequestService(R"({"cmd":"box_delays"})");
    const auto results = response ? sovereign::tray::ParseDelaysResponse(*response) : std::nullopt;
    if (!results) {
      return;
    }
    for (const auto& [tag, fresh] : *results) {
      for (auto* kept : {&delays_, &lastDelays_}) {
        if (const auto it = kept->find(tag); it != kept->end()) {
          it->second.failedAt = fresh.failedAt;
          it->second.failedWhy = fresh.failedWhy;
          it->second.udpAutos = fresh.udpAutos;
          it->second.udpInTcp = fresh.udpInTcp;
          it->second.seenDownKbps = fresh.seenDownKbps;
          it->second.seenUpKbps = fresh.seenUpKbps;
        }
      }
    }
  }

  // What the core's smart outbound decided itself ("в обход блокировок"), asked of
  // the service every few seconds while the mode runs: the Routing page lists it.
  void WatchSmart(const std::optional<sovereign::tray::Stats>& stats) {
    constexpr auto kEvery = std::chrono::seconds(5);
    const auto now = TrayModel::Clock::now();
    if (!stats || !stats->running || !settings_.routing.finalDirect || !settings_.routing.smart) {
      smartLearned_.clear();
      smartAsked_.reset();
      return;
    }
    if (smartAsked_ && now - *smartAsked_ < kEvery) {
      return;
    }
    smartAsked_ = now;
    if (const auto response = sovereign::tray::RequestService(R"({"cmd":"box_smart"})")) {
      smartLearned_ = sovereign::tray::ParseSmartAnswer(*response);
    }
  }

  // What each block category has refused, asked of the service every few seconds while
  // any of them is on: the counts on the block's chips.
  void WatchBlockCounts(const std::optional<sovereign::tray::Stats>& stats) {
    constexpr auto kEvery = std::chrono::seconds(5);
    const auto now = TrayModel::Clock::now();
    const auto& r = settings_.routing;
    // The Russian sites' block counts too (gocore/blocked.go, "russia"): the sites a block of theirs cuts
    // off aren't in the lists, and nothing else said so (14.11.2026: funpay.com, "ERR_NAME_NOT_RESOLVED").
    const bool russiaBlocked = r.russia == sovereign::tray::RouteRule::Action::Block;
    if (!stats || !stats->running || !(r.blockAds || r.trackers || r.cookieWindows || r.malware || russiaBlocked)) {
      blockCounts_.clear();
      blockWho_ = {};
      blockCountsAsked_.reset();
      blockedBase_ = false;
      return;
    }
    if (blockCountsAsked_ && now - *blockCountsAsked_ < kEvery) {
      return;
    }
    blockCountsAsked_ = now;
    if (const auto response = sovereign::tray::RequestService(R"({"cmd":"box_blocked"})")) {
      blockCounts_ = sovereign::tray::ParseBlockedAnswer(*response);
      blockWho_ = sovereign::tray::ParseBlockedPrograms(*response);
      // The box remembers two minutes of refusals, the ones a rule lets through since too: they
      // aren't "just now" any more - a second "Пропустить" made a rule of them again (11.11.2026).
      std::erase_if(blockWho_.recent, [&](const std::string& name) { return LetThrough(name); });
      std::erase_if(blockWho_.recentRussia, [&](const std::string& name) { return LetThrough(name); });
      CountBlockedMinute(now);
    }
  }

  // A rule of the user's that lets the name go on (not a block): its domain or one above it.
  bool LetThrough(const std::string& name) const {
    using sovereign::tray::RouteRule;
    return std::any_of(settings_.routing.rules.begin(), settings_.routing.rules.end(), [&](const RouteRule& rule) {
      return rule.action != RouteRule::Action::Block &&
             std::any_of(rule.domains.begin(), rule.domains.end(), [&](const std::string& d) {
               return name == d ||
                      (name.size() > d.size() && name.ends_with(d) && name[name.size() - d.size() - 1] == '.');
             });
    });
  }

  // How long "Вернуть" stands after "Пропустить".
  static constexpr auto kLetBackFor = std::chrono::minutes(10);
  bool PassedLately() const {
    return passedAt_ && !passed_.empty() && TrayModel::Clock::now() - *passedAt_ < kLetBackFor;
  }

  // The local time as the window says it, "9:05".
  static std::wstring ClockNow() {
    SYSTEMTIME local{};
    GetLocalTime(&local);
    wchar_t clock[16] = {};
    swprintf_s(clock, L"%u:%02u", static_cast<unsigned>(local.wHour), static_cast<unsigned>(local.wMinute));
    return clock;
  }

  // The settings' trace of the last hour: the blocks' total split by minutes,
  // counted here - the box knows only the total since it started.
  void CountBlockedMinute(TrayModel::Clock::time_point now) {
    std::uint64_t total = 0;
    for (const auto& [category, count] : blockCounts_) {
      total += count;
    }
    const auto minute = std::chrono::duration_cast<std::chrono::minutes>(now.time_since_epoch()).count();
    if (!blockedBase_ || total < blockedLast_) {
      // The first answer, or the box started again: what it counted so far
      // isn't this hour's, so the trace starts empty from here.
      blockedBase_ = true;
      blockedPerMinute_.fill(0);
      blockedLastMinute_ = minute;
      blockedFromMinute_ = minute;
      blockedLast_ = total;
      blockedFrom_ = ClockNow();
      blockedSince_ = total == 0 ? blockedFrom_ : std::wstring();
      return;
    }
    for (auto m = blockedLastMinute_ + 1; m <= minute && m <= blockedLastMinute_ + 60; ++m) {
      blockedPerMinute_[static_cast<std::size_t>(m % 60)] = 0;
    }
    blockedLastMinute_ = std::max<long long>(blockedLastMinute_, minute);
    blockedPerMinute_[static_cast<std::size_t>(blockedLastMinute_ % 60)] +=
        static_cast<std::uint32_t>(std::min<std::uint64_t>(total - blockedLast_, 0xFFFFFFFFu));
    blockedLast_ = total;
  }

  // The last 60 minutes of it, the oldest first, as the window draws them.
  std::array<std::uint32_t, 60> BlockedMinutes() const {
    std::array<std::uint32_t, 60> out{};
    if (!blockedBase_) {
      return out;
    }
    const auto minute = std::chrono::duration_cast<std::chrono::minutes>(
                            TrayModel::Clock::now().time_since_epoch())
                            .count();
    for (std::size_t i = 0; i < 60; ++i) {
      const auto m = minute - 59 + static_cast<long long>(i);
      // Not before the count began: the clock starts with the computer, and in
      // its first hour the minutes before that are below zero, off the array
      // (26.12: an assert in the debug build).
      if (m >= blockedFromMinute_ && m <= blockedLastMinute_ && m > blockedLastMinute_ - 60) {
        out[i] = blockedPerMinute_[static_cast<std::size_t>(m % 60)];
      }
    }
    return out;
  }

  // Of that hour, how many minutes were counted: the last ones, since blockedFrom_.
  std::size_t BlockedKnown() const {
    if (!blockedBase_) {
      return 0;
    }
    const auto minute = std::chrono::duration_cast<std::chrono::minutes>(
                            TrayModel::Clock::now().time_since_epoch())
                            .count();
    return static_cast<std::size_t>(std::clamp<long long>(minute - blockedFromMinute_ + 1, 1, 60));
  }

  // WARP's tunnel checked through itself - a request through the endpoint,
  // not the speed of the server it goes over: a server can carry TCP well and
  // drop WireGuard's UDP to Cloudflare, and WARP's sites then hang for minutes
  // (07.10.2026). The way it goes through is checked alongside; WARP silent
  // moves it to the next one, a server or, all of them tried, directly - what
  // it's to be is warp_watch.h's to say, the box switched to it here.
  void WatchWarp(const std::optional<sovereign::tray::Stats>& stats) {
    const auto now = TrayModel::Clock::now();
    const sovereign::tray::RoutingSettings& r = settings_.routing;
    if (!stats || !stats->running || !combined_ || !r.warpAccount || !sovereign::tray::WarpReady(r)) {
      warpGeneration_ = -1;
      warpTestStarted_.reset();
      warpWatch_.answers.reset();
      return;
    }
    if (stats->generation != warpGeneration_) {
      warpGeneration_ = stats->generation;
      warpTunnel_ = sovereign::tray::FindWarp(*combined_, r.warpAccount->privateKey);
      warpWatch_ = warpTunnel_ ? sovereign::tray::StartWarpWatch(warpWatch_, warpTunnel_->servers, warpTunnel_->direct, delays_)
                               : sovereign::tray::WarpWatch{};
      warpSelected_.clear();  // the box remembers a pick of its own: ours is said anew
      warpSelectAt_.reset();
      warpTestStarted_.reset();
      warpCheckAt_ = now + kWarpFirstCheck;
    }
    if (!warpTunnel_) {
      return;
    }
    const sovereign::tray::WarpTunnel& tunnel = *warpTunnel_;
    if (warpTestStarted_) {
      PollWarp(now, *warpTestStarted_, tunnel.tag);
    }
    if (warpWatch_.way != warpSelected_) {
      if (warpSelectAt_ && now < *warpSelectAt_) {
        return;
      }
      if (!ServiceCall(nlohmann::json{{"cmd", "box_select"}, {"selector", tunnel.via}, {"outbound", warpWatch_.way}},
                       "box_selected")
               .empty()) {
        warpSelectAt_ = now + kWarpAfterSwitch;
        return;
      }
      warpSelectAt_.reset();
      warpSelected_ = warpWatch_.way;
      warpCheckAt_ = (std::max)(warpCheckAt_.value_or(now), now + kWarpAfterSwitch);
    }
    if (!warpTestStarted_ && warpCheckAt_ && now >= *warpCheckAt_) {
      warpCheckAt_.reset();
      auto tags = nlohmann::json::array({tunnel.tag});
      if (!warpWatch_.way.empty()) {
        tags.push_back(warpWatch_.way);
      }
      if (ServiceCall(nlohmann::json{{"cmd", "box_urltest"}, {"tags", tags}, {"timeout_ms", kWarpTimeoutMs}},
                      "box_urltest_started")
              .empty()) {
        warpTestStarted_ = now;
      } else {
        warpCheckAt_ = now + kWarpAfterSwitch;
      }
    }
  }

  void PollWarp(TrayModel::Clock::time_point now, TrayModel::Clock::time_point started, const std::string& tunnel) {
    using sovereign::tray::Delay;
    const auto response = sovereign::tray::RequestService(R"({"cmd":"box_delays"})");
    const auto results = response ? sovereign::tray::ParseDelaysResponse(*response) : std::nullopt;
    const auto state = [&](const std::string& tag) {
      if (results) {
        if (const auto it = results->find(tag); it != results->end()) {
          return it->second.state;
        }
      }
      return Delay::State::Pending;
    };
    const Delay::State warp = state(tunnel);
    const Delay::State way = warpWatch_.way.empty() ? Delay::State::Ok : state(warpWatch_.way);
    const bool over = warp != Delay::State::Pending && way != Delay::State::Pending;
    if (!over) {
      if (now - started >= kWarpGiveUp) {  // a test of the servers' may have taken its place: nothing said of WARP
        warpTestStarted_.reset();
        warpCheckAt_ = now + kWarpAfterSwitch;
      }
      return;
    }
    warpTestStarted_.reset();
    warpLastCheck_ = now;
    const auto step = sovereign::tray::JudgeWarp(warpWatch_, warp == Delay::State::Ok, way == Delay::State::Ok, delays_);
    warpCheckAt_ = now + (step.soon ? kWarpAfterSwitch : std::chrono::seconds(kWarpRecheck));
    if (warp == Delay::State::Ok) {
      warpRenewed_ = false;
    } else if (step.nowhere) {
      RenewWarp(now);
    }
    if (step.wentDirect && !warpToldDirect_) {
      warpToldDirect_ = true;
      Notify(L"Sovereign: WARP пока идёт напрямую",
             std::wstring(warpWatch_.noUdp ? L"Серверы VPN не пропускают UDP, а WARP без него не работает."
                                           : L"Через VPN он не отвечает ни на одном сервере.") +
                 L" Напрямую отвечает. Когда снова пройдёт через VPN, Sovereign вернёт его сам.",
             false, sovereign::tray::kRoutesPlace);
    }
  }

  // "ads: blocked ads.example.com" (gocore/blocked.go, a name once in ten
  // minutes): the newest first, each once, the last kBlockedKeep.
  // `times`: the line stands for that many (repeats the service folded).
  void WatchBlocked(std::string_view line, std::uint64_t times) {
    constexpr std::string_view kSaid = "ads: blocked ";
    const std::size_t at = line.find(kSaid);
    if (at == std::string_view::npos) {
      return;
    }
    std::string name(line.substr(at + kSaid.size()));
    while (!name.empty() && (name.back() == '\n' || name.back() == '\r' || name.back() == ' ')) {
      name.pop_back();
    }
    if (name.empty()) {
      return;
    }
    blockedCount_ += times;
    std::erase(blocked_, name);
    blocked_.push_front(std::move(name));
    if (blocked_.size() > kBlockedKeep) {
      blocked_.pop_back();
    }
  }

  // The core's log says WARP stalls: checked at once, unless just checked or
  // known to be silent (every connection to it says so: the next round is at
  // its time, not on each).
  void WatchWarpLog(std::string_view line) {
    if (warpGeneration_ < 0 || !warpTunnel_ || warpTestStarted_ || warpWatch_.answers == false ||
        !sovereign::tray::WarpStalled(line, warpTunnel_->tag)) {
      return;
    }
    const auto now = TrayModel::Clock::now();
    if (!warpLastCheck_ || now - *warpLastCheck_ >= kWarpStallGap) {
      warpCheckAt_ = now;
    }
  }

  // The local network shut by the service: closed, and the connection on
  // (UpdateKillSwitch).
  bool LanClosedNow() const { return settings_.lanClosed && settings_.wantOn; }

  // What runs instead of the local DNS picked; nullopt: the pick. The local
  // network closed, the system's resolver is out of the order (routing.h
  // lanClosed): one that took over before is passed over, and the system's
  // picked gives way to the first encrypted one.
  std::optional<sovereign::tray::RoutingSettings::LocalDns> DnsInstead() const {
    const bool closed = LanClosedNow();
    const auto order = sovereign::tray::LocalDnsOrder(settings_.routing.localDns, closed);
    if (const auto instead = dnsFallback_.Instead(order)) {
      return instead;
    }
    if (closed && settings_.routing.localDns == sovereign::tray::RoutingSettings::LocalDns::System) {
      return order.front();
    }
    return std::nullopt;
  }

  // The core's new log lines from the service, plus the tray's own errors
  // (a box that never started has no log of its own to explain why), into the
  // lines the main window's log shows.
  // The local DNS server (routing.h) not answering: the failed dials to it are
  // counted (dns_fallback.h), and enough of them ask who does (UpdateDnsTimes,
  // JudgeLocalDns). The user's pick stays; picking one by hand starts over.
  void WatchLocalDns(std::string_view line, std::uint64_t times) {
    using sovereign::tray::RoutingSettings;
    const auto order = sovereign::tray::LocalDnsOrder(settings_.routing.localDns, LanClosedNow());
    const RoutingSettings::LocalDns now = DnsInstead().value_or(order.front());
    // Where it's dialled: the encrypted ones at 443; the user's own at its
    // port - by its address only (one by name is dialled at what it resolved to).
    std::string address(sovereign::tray::LocalDnsAddress(now));
    int port = 443;
    if (now == RoutingSettings::LocalDns::Custom) {
      if (const auto own = sovereign::tray::ParseCustomDns(settings_.routing.localDnsCustom); own && !own->named) {
        address = own->host;
        port = own->port;
      }
    }
    if (!sovereign::tray::LocalDnsUnreachable(line, address, port)) {
      return;
    }
    dnsFallback_.Failed(times, TrayModel::Clock::now());
  }

  void CollectLogs() {
    std::vector<std::wstring> fresh;
    for (int page = 0; page < kLogPagesPerPoll; ++page) {
      const auto response =
          sovereign::tray::RequestService(nlohmann::json{{"cmd", "box_logs"}, {"since", logSince_}}.dump());
      const auto parsed = response ? sovereign::tray::ParseLogsResponse(*response) : std::nullopt;
      if (!parsed) {
        break;
      }
      for (const auto& line : parsed->lines) {
        const std::uint64_t times = line.repeats > 0 ? line.repeats : 1;
        WatchLocalDns(line.message, times);
        WatchWarpLog(line.message);
        WatchBlocked(line.message, times);
        fresh.push_back(FormatLogLine(line));
      }
      logSince_ = parsed->next;
      if (!parsed->more) {
        break;
      }
    }
    if (const std::string& error = model_.LastError(); error != loggedError_) {
      loggedError_ = error;
      if (!error.empty()) {
        const auto now = std::chrono::system_clock::now().time_since_epoch();
        fresh.push_back(FormatLogLine(
            {std::chrono::duration_cast<std::chrono::milliseconds>(now).count(), "error", "трей: " + error}));
      }
    }
    if (fresh.empty()) {
      return;
    }
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    for (auto& line : fresh) {
      shared.logs.push_back(std::move(line));
    }
    while (shared.logs.size() > kLogKeep) {
      shared.logs.pop_front();
    }
    shared.logsAdded += fresh.size();
  }

  // The programs the user named: the per-app list's, and the routing rules'.
  std::vector<std::string> Programs() const {
    std::vector<std::string> names = settings_.apps;
    for (const sovereign::tray::RouteRule& rule : settings_.routing.rules) {
      names.insert(names.end(), rule.processes.begin(), rule.processes.end());
    }
    return names;
  }

  // Listed apps whose exe hasn't been seen: looked for among the running
  // processes now and then, so their icons show once they've run - and their
  // names are the exe's own, letter by letter, as Windows shows them.
  void FindAppPaths() {
    const auto now = TrayModel::Clock::now();
    if (lastPathLookup_ && now - *lastPathLookup_ < kAppPathLookup) {
      return;
    }
    lastPathLookup_ = now;
    const bool found = SeeAppPaths();
    if (sovereign::tray::SpellPrograms(settings_) || found) {
      Save();
    }
  }

  // FindAppPaths' look among the processes. True: some were there.
  bool SeeAppPaths() {
    std::vector<std::wstring> missing;
    for (const std::string& app : Programs()) {
      if (sovereign::tray::AppPath(settings_, app) == nullptr) {
        missing.push_back(Widen(app));
      }
    }
    if (missing.empty()) {
      return false;
    }
    const wil::unique_handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot || snapshot.get() == INVALID_HANDLE_VALUE) {
      return false;
    }
    bool found = false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof entry;
    for (BOOL more = Process32FirstW(snapshot.get(), &entry); more; more = Process32NextW(snapshot.get(), &entry)) {
      const auto match = std::find_if(missing.begin(), missing.end(), [&](const std::wstring& name) {
        return CompareStringOrdinal(name.c_str(), -1, entry.szExeFile, -1, TRUE) == CSTR_EQUAL;
      });
      if (match == missing.end()) {
        continue;
      }
      if (const std::wstring path = ProcessExePath(entry.th32ProcessID); !path.empty()) {
        sovereign::tray::SetAppPath(settings_, Narrow(*match), Narrow(path));
        missing.erase(match);
        found = true;
      }
    }
    return found;
  }

  void Publish() {
    auto& shared = State();
    // The pick gone from the options - a refresh dropped the server, its
    // configuration was turned off: the config's default (auto) runs instead,
    // as before, but said now, once - the pick is forgotten with it.
    if (combined_ && !settings_.protocol.empty()) {
      const std::vector<std::string>& options = choices_.options;
      if (!options.empty() && std::find(options.begin(), options.end(), settings_.protocol) == options.end()) {
        const std::string gone = settings_.protocol;
        const bool host = sovereign::tray::IsHostAuto(gone);
        const std::string hostName = host ? gone.substr(sovereign::tray::kHostAutoPrefix.size()) : std::string();
        // A server's own auto goes with its ways but one, or with every other server (AddHostAuto):
        // the server itself is still there - kept, not given to Auto over all.
        const auto left = host ? sovereign::tray::HostWays(*combined_, hostName) : std::vector<std::string>();
        // More ways left: the only server left (the others' configuration off for a while) - Auto over
        // all is over its ways now, the same; the pick stays for when the others are back (review,
        // 17.12.2026), Choices() runs the config's default meanwhile.
        if (left.size() == 1) {
          Notify(L"Sovereign: у сервера остался один способ",
                 L"Сервер " + Widen(hostName) + L": остался один способ — он закреплён (Авто выключено).", false,
                 UiPage::Servers);
          settings_.protocol = left.front();
        } else if (left.empty()) {
          Notify(L"Sovereign: выбранного сервера больше нет",
                 (host ? L"Сервер " + Widen(hostName) : L"«" + Widen(gone) + L"»") +
                     L" пропал из списка — выбираю лучший сам (Авто).",
                 false, UiPage::Servers);
          settings_.protocol.clear();
        }
        if (left.size() <= 1) {
          Save();
        }
      }
    }
    const auto [choices, current] = Choices();
    std::string autoServer;  // "" until measured
    bool autoIsBest = true;
    if (IsAuto(choices, current)) {
      autoServer = Wanted(choices, current);
      if (autoServer == choices.options[static_cast<std::size_t>(current)]) {
        autoServer.clear();
      } else {
        const std::string best = sovereign::tray::BestServer(
            choices.groups.at(choices.options[static_cast<std::size_t>(current)]), delays_);
        const auto hosts = ServerHosts();
        const auto hostOf = [&](const std::string& tag) {
          const auto it = hosts.find(tag);
          return it != hosts.end() && !it->second.empty() ? it->second : tag;
        };
        autoIsBest = best.empty() || hostOf(best) == hostOf(autoServer);
      }
    }
    // Auto over every server: the config's own group, not one server's (AddHostAuto).
    const auto autoOption = std::find_if(choices.options.begin(), choices.options.end(), [&](const std::string& tag) {
      return choices.groups.contains(tag) && !sovereign::tray::IsHostAuto(tag);
    });
    // Per option, its server's own auto (AddHostAuto): for a way, the one it's in; for that auto, itself.
    std::vector<int> hostAuto(choices.options.size(), -1);
    std::map<std::string_view, std::size_t> optionAt;
    for (std::size_t i = 0; i < choices.options.size(); ++i) {
      optionAt.emplace(choices.options[i], i);
    }
    for (std::size_t i = 0; i < choices.options.size(); ++i) {
      const auto group = choices.groups.find(choices.options[i]);
      if (group == choices.groups.end() || !sovereign::tray::IsHostAuto(group->first)) {
        continue;
      }
      hostAuto[i] = static_cast<int>(i);
      for (const std::string& way : group->second) {
        if (const auto at = optionAt.find(way); at != optionAt.end()) {
          hostAuto[at->second] = static_cast<int>(i);
        }
      }
    }
    // Auto over one server's ways alone: no server of its to keep - the ⚡ key says so. Counted as
    // AddHostAuto counts (AutoHosts): one server there is no server's own auto here.
    const bool autoOneHost = autoOption != choices.options.end() &&
                             sovereign::tray::AutoHosts(choices, serverTitles_).size() < 2;
    // When the next round starts by itself (UpdateDelays): a failing server's recheck or auto's
    // (AutoRetestAt), the earlier (the week's, hours away, isn't said) - none while one runs, a speed run
    // holds them off, or the VPN is off.
    std::int64_t nextCheckAt = 0;
    {
      const auto clock = TrayModel::Clock::now();
      std::optional<TrayModel::Clock::time_point> next = recheckAt_;
      if (IsAuto(choices, current)) {
        next = next ? (std::min)(*next, AutoRetestAt()) : AutoRetestAt();
      }
      const bool held = testing_ || model_.GetDisplay() != Display::On ||
                        std::ranges::any_of(serverSpeeds_, [](const auto& run) { return run.second.pending; });
      if (next && !held) {
        nextCheckAt = std::time(nullptr) +
                      std::chrono::duration_cast<std::chrono::seconds>((std::max)(*next, clock) - clock).count();
      }
    }
    UpdateConfigState();  // reads the files: outside the lock
    UpdateWeeks(choices.options, choices.groups);
    HWND window = nullptr;
    {
      const std::scoped_lock lock(shared.mutex);
      View& v = shared.view;
      ShowState(v);
      v.down = model_.DownRate();
      v.up = model_.UpRate();
      v.flowVpn = model_.FlowRate(sovereign::tray::FlowWay::Vpn);
      v.flowDirect = model_.FlowRate(sovereign::tray::FlowWay::Direct);
      v.flowWarp = model_.FlowRate(sovereign::tray::FlowWay::Warp);
      v.blockedCount = blockedCount_;
      v.connections = model_.Connections();
      v.hasConfig = combined_.has_value();
      v.combineError = combineError_;
      v.combineNotes = combineNotes_;
      sovereign::tray::GiveRuleIds(settings_.routing.rules, lastRuleId_);
      ShowSettings(v, settings_);
      v.dnsInstead = DnsInstead();
      v.dnsKnown = dnsKnown_;
      v.dnsFresh = dnsFresh_;
      v.dnsAskedAt = dnsAskedAt_;
      v.dnsWanted = dnsWanted_;
      v.warpAnswers = warpWatch_.answers;
      v.warpDirect = warpWatch_.directWorks;
      v.warpNoUdp = warpWatch_.noUdp;
      v.warpRefusal = warpRefusal_;
      v.smartLearned = smartLearned_;
      v.recentSites = recentSites_;
      v.blockCounts = blockCounts_;
      v.blockWho = blockWho_;
      v.blockedMinutes = BlockedMinutes();
      v.blockedSince = blockedSince_;
      v.blockedKnown = BlockedKnown();
      v.blockedFrom = blockedFrom_;
      v.passed = PassedLately() ? passed_ : std::vector<std::string>();
      v.passedAt = passedClock_;
      v.quicBlocked = quicBlocked_;
      v.rulesFrom = rulesFrom_;
      v.blockedAds = {blocked_.begin(), blocked_.end()};
      const auto lists = sovereign::tray::NeededRuleSets(settings_.routing);
      // In a round, the ones fetched so far too: "0 из 17" stood till the last one came (11.11.2026, review).
      const auto fetched = [&](const sovereign::tray::RuleSetSource& s) {
        try {
          return rulesRound_ && sovereign::tray::RuleSetAge(s.tag, s.adguard ? ".json" : ".srs").has_value();
        } catch (...) {
          return false;
        }
      };
      std::vector<std::string> missing;
      for (const sovereign::tray::RuleSetSource& s : lists) {
        if (!ruleFiles_.contains(s.tag) && !fetched(s)) {
          missing.push_back(s.tag);
        }
      }
      v.listsReady = lists.size() - missing.size();
      v.listsMissing = sovereign::tray::ListUsers(settings_.routing, missing);
      v.listsNeeded = lists.size();
      v.listsUpdated = rulesUpdated_;
      v.listsError = rulesError_;
      v.listsRetry = rulesFailures_ > 0;
      v.profiles.clear();
      for (const Profile& profile : settings_.profiles) {
        const ProfileRuntime& state = runtime_[profile.id];
        View::ProfileView shown{.id = profile.id,
                                .name = profile.name,
                                .url = profile.url,
                                .enabled = profile.enabled,
                                .lastRefresh = profile.lastRefresh,
                                .serverHours = profile.updateHours,
                                .userHours = profile.userHours,
                                .autoUpdate = profile.autoUpdate,
                                .error = state.error,
                                .edited = state.edited,
                                .waiting = state.waiting,
                                .choiceError = state.choiceError,
                                .mergeNotes = state.mergeNotes,
                                .servers = {},
                                .heldBack = state.heldBack,
                                .refreshing = Refreshing(profile.id),
                                .via = profile.via,
                                .supportUrl = profile.supportUrl,
                                .trafficUsed = profile.trafficUsed,
                                .trafficTotal = profile.trafficTotal,
                                .expire = profile.expire,
                                .paidTill = profile.paidTill,
                                .hwid = profile.hwid,
                                .ownHost = profile.own ? profile.own->host : std::string(),
                                .own = profile.own,
                                .configError = state.configError,
                                .configSaves = state.configSaves};
        for (std::size_t i = 0; i < state.servers.size(); ++i) {
          const auto& server = state.servers[i];
          shown.servers.push_back({.tag = server.tag,
                                   .label = server.label,
                                   .enabled = sovereign::tray::IsServerEnabled(profile, server.tag),
                                   .line = state.serverLines[i]});
        }
        v.profiles.push_back(std::move(shown));
      }
      v.appsMode = settings_.appsMode;
      v.apps = settings_.apps;
      v.programPaths = settings_.appPaths;
      v.appPaths.clear();
      for (const std::string& app : settings_.apps) {
        const std::string* path = sovereign::tray::AppPath(settings_, app);
        v.appPaths.push_back(path != nullptr ? *path : std::string());
      }
      v.protocols = choices.options;
      v.serverTitles = serverTitles_;
      v.protocol = current;
      v.autoOption = autoOption == choices.options.end() ? -1 : static_cast<int>(autoOption - choices.options.begin());
      v.hostAuto = std::move(hostAuto);
      v.autoOneHost = autoOneHost;
      v.autoServer = autoServer;
      v.autoIsBest = autoIsBest;
      v.selectError = selectError_;

      v.delays.clear();
      for (const std::string& option : v.protocols) {
        // A group shows the latency of the server it runs on.
        const auto group = choices.groups.find(option);
        const bool runsOn = group != choices.groups.end() && !v.autoServer.empty() &&
                            std::find(group->second.begin(), group->second.end(), v.autoServer) != group->second.end();
        const std::string& tag = runsOn ? v.autoServer : option;
        const auto it = delays_.find(tag);
        if (it == delays_.end()) {
          v.delays.emplace_back();
          continue;
        }
        sovereign::tray::Delay delay = it->second;
        // A new round: the last one's figures, marked, rather than "…" across the page and back.
        if (const auto last = lastDelays_.find(tag);
            delay.state == sovereign::tray::Delay::State::Pending && last != lastDelays_.end()) {
          delay = last->second;
          delay.stale = true;
        }
        if (const auto failed = failedInRow_.find(tag); failed != failedInRow_.end()) {
          delay.failedInRow = failed->second;
        }
        v.delays.emplace_back(std::move(delay));
      }
      v.delaysTesting = testing_;
      v.delaysRound = delaysRound_;
      v.nextCheckAt = nextCheckAt;
      v.delayError = delayError_;
      v.exitIp = exit_;
      v.locations.clear();
      for (const std::string& option : v.protocols) {
        const auto it = serverExits_.find(option);
        v.locations.push_back(it == serverExits_.end() ? sovereign::tray::ExitIp{} : it->second);
      }
      v.sites.clear();
      for (const std::string& option : v.protocols) {
        const auto it = serverSites_.find(option);
        v.sites.push_back(it == serverSites_.end() ? sovereign::tray::SiteChecks{} : it->second);
      }
      v.speeds.clear();
      for (const std::string& option : v.protocols) {
        const auto it = serverSpeeds_.find(option);
        v.speeds.push_back(it == serverSpeeds_.end() ? sovereign::tray::SpeedRun{} : it->second);
      }
      v.traces.clear();
      for (const std::string& option : v.protocols) {
        const auto it = traces_.find(option);
        v.traces.push_back(it == traces_.end() ? sovereign::tray::WayTrace{} : it->second);
      }
      {
        const auto it = serverSpeeds_.find(kDirectSpeedTag);
        v.directSpeed = it == serverSpeeds_.end() ? sovereign::tray::SpeedRun{} : it->second;
      }
      v.weeks = weeks_;
      v.directDelay.reset();
      if (const auto it = delays_.find(directTag_); !directTag_.empty() && it != delays_.end()) {
        v.directDelay = it->second;
        if (const auto last = lastDelays_.find(directTag_);
            it->second.state == sovereign::tray::Delay::State::Pending && last != lastDelays_.end()) {
          v.directDelay = last->second;
          v.directDelay->stale = true;
        }
      }
      v.pageSizes = PageSizes(settings_);
      v.connectAtStartup = settings_.connectAtStartup;
      v.lockedOut = LockedOut();
      v.lockoutReason = lockoutReason_;
      v.localNetwork = localNetwork_.forUser;
      v.localNetworkSupport = localNetwork_.forSupport;
      v.logLevel = settings_.logLevel;
      v.lanGuard = lanGuardHeld_;
      v.lanGuardError = lanGuardError_;
      v.lanAllowed = settings_.lanAllowed;
      v.lanDevices = lanDevices_;
      v.relayUrl = settings_.relayUrl;
      v.relayKeySet = !settings_.relayKey.empty() || sovereign::tray::IsLocked(settings_, sovereign::tray::kLockedRelayKey);
      v.killSwitchActive = killSwitchActive_;
      v.killSwitchError = killSwitchError_;
      v.directTag = directTag_;
      ShowAsked(shared);
      window = shared.window;
    }
    PostMessageW(window, kViewChangedMessage, 0, 0);
  }

  // The toggle's state alone, before it's carried out: box_stop waits for the
  // core to close, and the window turned only after it and the rest of the
  // round - the vitrine stood a moment after the click (19.11.2026).
  void PublishToggle() {
    auto& shared = State();
    HWND window = nullptr;
    {
      const std::scoped_lock lock(shared.mutex);
      ShowState(shared.view);
      window = shared.window;
    }
    PostMessageW(window, kViewChangedMessage, 0, 0);
  }

  // Under the lock: what the model shows and since when.
  void ShowState(View& v) {
    v.display = model_.GetDisplay();
    // Connected since: from the first poll that saw it on.
    if (v.display != Display::On) {
      onSince_ = 0;
    } else if (onSince_ == 0) {
      onSince_ = static_cast<std::int64_t>(std::time(nullptr));
    }
    v.onSince = onSince_;
    v.wantOn = model_.WantOn();
    v.error = model_.LastError();
    v.pipeStranger = v.display == Display::ServiceDown ? sovereign::tray::PipeStranger() : std::nullopt;
    // A click made meanwhile stays shown: this round began before it.
    if (const auto& asked = State().pendingWant; asked && *asked != (*asked ? v.wantOn : ShownOn(v))) {
      ShowAsked(v, *asked);
    }
  }

  TraySettings settings_;
  TrayModel model_;
  std::optional<bool> bootTold_;  // what box_boot last said (SyncBoot); none yet this run
  bool wasRunning_ = false;       // the box ran at the last poll (ScheduleProtectionCheck)
  std::optional<TrayModel::Clock::time_point> protectionCheckAt_;  // the quiet check is due then
  std::optional<TrayModel::Clock::time_point> protectionCheckedAt_;  // it was last asked for then
  std::string checkedExitIp_;  // the exit's address it looked at (a new one: looked at again)
  std::optional<bool> exposureLanClosed_;  // the local network closed (LanClosedNow) when the exposure was looked at
  std::string cacheFile_;  // UTF-8; empty: no cache file
  std::map<std::string, ProfileRuntime> runtime_;  // by profile id
  std::vector<Notice> notices_;  // this round's so far
  bool failing_ = false;         // the last round broke off (Guarded)
  unsigned lastRuleId_ = 0;  // RouteRule::id given last (GiveRuleIds)
  std::optional<TrayModel::Clock::time_point> lastPathLookup_;
  std::optional<std::string> combined_;  // the configurations that are on, together, with the routing
  std::string plainCombined_;  // the same before the routing: the servers as CombineConfigs left them (ServerKey)
  sovereign::tray::RefusedServers refused_;  // the ones starts failed on (LeaveOutFailed), till the user turns it on again
  std::map<std::string, sovereign::tray::ServerTitle> serverTitles_;  // ServerTitles of combined_
  sovereign::tray::ProtocolChoices choices_;                          // FindProtocolChoices of combined_
  std::optional<CombineInputs> combinedFrom_;                         // what combined_ was made of
  std::string combinedError_;               // what CombineConfigs said then: combineError_ is this round's
  std::vector<std::string> combinedNotes_;  // likewise for combineNotes_
  // EffectiveConfig of combined_, and its hash once asked for (ExpectedHash).
  struct Effective {
    std::string logLevel;
    std::string config;
    std::string hash{};
  };
  std::optional<Effective> effective_;
  std::map<std::string, std::string> ruleFiles_;  // the routing's lists there are: tag -> path (UTF-8)
  std::optional<TrayModel::Clock::time_point> lastRuleCheck_;
  bool rulesDirty_ = true;      // check the lists at the next poll
  std::optional<sovereign::tray::RuleSetRound> rulesRound_;  // the check under way
  std::optional<TrayModel::Clock::time_point> unsettledSince_;  // it waits for the box's new config (Settled)
  std::string rulesRoundError_;  // a download in it failed with this
  bool rulesRoundFailed_ = false;  // a download in it failed
  int rulesFailures_ = 0;          // the checks in a row one failed in
  std::string rulesError_;      // the last check's download failed with this
  std::string brokenChecked_;   // the start error DropBrokenRuleSet looked at last
  sovereign::tray::BrokenLists brokenLists_;  // the ones a start failed on (DropBrokenRuleSet)
  std::int64_t rulesUpdated_ = 0;  // unix seconds of the last list downloaded
  // The list being downloaded (UpdateRuleSets); over, it wakes the worker.
  sovereign::tray::Errand<FetchedList> listFetch_{WakeForErrand};
  std::map<std::string, SubscriptionFetch> fetches_;  // by profile id: asked for or on their way (AskRefresh)
  sovereign::tray::Errand<WarpRegistration> warpRegister_{WakeForErrand};  // RegisterWarpDue
  sovereign::tray::Errand<WarpRenewal> warpRenew_{WakeForErrand};          // RenewWarp
  std::string combineError_;             // why there's none
  bool configsLocked_ = false;  // a config that can't be read just now is waited for (Combined): combineError_ says why
  bool configsHeld_ = false;    // ...and it's its file that is held, for less than kUnreadHold
  bool touched_ = false;      // the user changed what there is to run since it was last looked at (Round)
  bool nothingHeld_ = false;  // nothing to run, and not by the user: the VPN stays wanted (TurnsOffWithNothing)
  bool nothingTold_ = false;  // ...and the user knows
  bool reconnectTold_ = false;  // the user knows "Переподключить" failed (TrayModel::ReconnectError)
  TrayModel::Clock::time_point nextUnlock_{};   // KeepSealed asks for tray.json's sealed fields then
  TrayModel::Clock::time_point nextSealTry_{};  // and seals what's in the clear then
  static constexpr auto kSaveRetry = std::chrono::seconds(10);
  std::optional<TrayModel::Clock::time_point> saveOwed_;  // tray.json isn't what settings_ are: written again then
  bool saveTold_ = false;                                 // ...and the user knows
  std::string unkeptRemoval_;  // the configuration not removed for its config.json couldn't be kept: asked again, it goes
  std::vector<std::string> combineNotes_;
  std::string rejectedRouting_;
  std::string rejectedWhy_;
  // The subscription hosts the tray's rules send through the VPN: in the
  // config last combined, and in the one the box is confirmed to run (its
  // hash) - a subscription added since isn't covered by the running box yet.
  std::vector<std::string> combinedHosts_;
  std::vector<std::string> runningHosts_;
  std::uint64_t logSince_ = 0;  // box_logs cursor
  std::string loggedError_;     // the model's error last put into the log
  std::vector<sovereign::tray::LanDevice> lanDevices_;
  std::optional<TrayModel::Clock::time_point> lastLanScan_;
  // What runs instead of the local DNS picked, that one not answering; when
  // the box last carried much (ReturnLocalDns) - or this started: quiet is
  // what was watched.
  sovereign::tray::DnsFallback dnsFallback_;
  TrayModel::Clock::time_point busyAt_ = TrayModel::Clock::now();
  // The network the PC is on (WatchNetwork); a move to another not measured
  // there yet (UpdateDelays).
  sovereign::tray::NetworkWatch networkWatch_;
  bool networkNew_ = false;
  // WARP's tunnel (WatchWarp): the box it's watched in, its tags there, which
  // way it's to go and which the box has been told, and when it's told again
  // after refusing; the check that runs, the next one, the last one over;
  // whether the user was told it goes directly (once).
  std::int64_t warpGeneration_ = -1;
  std::optional<sovereign::tray::WarpTunnel> warpTunnel_;
  sovereign::tray::WarpWatch warpWatch_;
  std::string warpSelected_;
  std::optional<TrayModel::Clock::time_point> warpSelectAt_;
  std::optional<TrayModel::Clock::time_point> warpTestStarted_;
  std::optional<TrayModel::Clock::time_point> warpCheckAt_;
  std::optional<TrayModel::Clock::time_point> warpLastCheck_;
  bool warpToldDirect_ = false;
  // Its device not given (RegisterWarpDue): why, how many times in a row, whether the user was told, the next try.
  std::string warpRefusal_;
  int warpRefusals_ = 0;
  bool warpRefusalTold_ = false;
  std::optional<TrayModel::Clock::time_point> warpRegisterAt_;
  // The device replaced and WARP not heard since; when Cloudflare may be asked about it again (RenewWarp).
  bool warpRenewed_ = false;
  std::optional<TrayModel::Clock::time_point> warpRenewAt_;
  std::vector<sovereign::tray::SmartSeen> smartLearned_;  // View::smartLearned
  std::vector<sovereign::tray::RecentSite> recentSites_;  // View::recentSites
  std::optional<TrayModel::Clock::time_point> smartAsked_;
  std::map<std::string, std::uint64_t> blockCounts_;  // View::blockCounts
  sovereign::tray::BlockedPrograms blockWho_;         // View::blockWho
  std::optional<TrayModel::Clock::time_point> blockCountsAsked_;
  // CountBlockedMinute's: the total last seen, the minutes of the last hour.
  bool blockedBase_ = false;
  std::uint64_t blockedLast_ = 0;
  long long blockedLastMinute_ = 0;
  std::array<std::uint32_t, 60> blockedPerMinute_{};
  std::wstring blockedSince_;  // when the total started from 0, "9:12"; empty: before the tray
  long long blockedFromMinute_ = 0;  // the first minute counted
  std::wstring blockedFrom_;         // and its time, "9:12"
  std::vector<std::string> passed_;  // what "Пропустить" let through lately, for "Вернуть"
  std::optional<TrayModel::Clock::time_point> passedAt_;
  std::wstring passedClock_;  // when, "9:40"
  std::deque<std::string> blocked_;  // WatchBlocked's: what the ads lists blocked, newest first
  bool quicBlocked_ = true;  // View::quicBlocked
  std::vector<std::string> rulesFrom_;  // View::rulesFrom
  std::map<std::string, sovereign::tray::Delay> delays_;  // by outbound tag
  // Each one's last result (not Pending): what the page shows while a new round runs - delays_
  // goes back to Pending for it, which CountFailures and the auto pick rely on.
  std::map<std::string, sovereign::tray::Delay> lastDelays_;
  std::optional<TrayModel::Clock::time_point> autoStatePolled_;  // PollAutoState, every kAutoStatePoll
  std::map<std::string, int> failedInRow_;                // by outbound tag: tests in a row it failed
  std::vector<std::string> testedTags_;                   // in the test that runs or ran last
  sovereign::tray::WayHistory wayHistory_;                // way-history.json (KeepWays)
  std::vector<sovereign::tray::WayWeek> weeks_;           // View::weeks (UpdateWeeks)
  std::vector<std::string> weeksOf_;                      // the options they are of
  std::uint64_t weeksRound_ = 0;                          // and delaysRound_ then
  std::optional<TrayModel::Clock::time_point> recheckAt_;  // the next test while a server fails
  std::uint64_t delaysRound_ = 0;  // tests over (or that couldn't start), ever: what a report waits on
  bool testing_ = false;
  TrayModel::Clock::time_point testStarted_{};  // the last one, refused or not
  TrayModel::Clock::duration testTook_{};       // and how long it went on, once over
  TrayModel::Clock::time_point testMoved_{};    // when it last had a new result
  std::ptrdiff_t testPending_ = 0;              // the servers without one then
  std::int64_t generation_ = -1;        // the box the results belong to
  std::int64_t testedGeneration_ = -1;  // the box last tested automatically
  std::string delayError_;
  sovereign::tray::AutoPick autoPick_;  // the server auto runs on
  std::string selected_;                // what the running selector was last switched to
  std::string selectedPick_;            // and the main selector's option with it (a group: selected_ is in it)
  std::int64_t selectedGeneration_ = -1;  // in which box
  // The services' country selectors (ApplyServiceSelections): what each was
  // switched to in which box, and when a failed switch was last tried.
  std::map<std::string, std::pair<std::string, std::int64_t>> serviceSelected_;
  std::map<std::string, std::optional<TrayModel::Clock::time_point>> serviceSelectTry_;

  std::string selectError_;
  std::optional<TrayModel::Clock::time_point> lastSelectTry_;
  sovereign::tray::ExitIp exit_;
  std::string exitTag_;               // the server exit_ is about
  std::int64_t exitGeneration_ = -1;  // and the box
  std::optional<TrayModel::Clock::time_point> exitAsked_;
  std::map<std::string, sovereign::tray::ExitIp> serverExits_;  // where each server is, by tag
  std::map<std::string, sovereign::tray::LookupTries> serverExitsTries_;  // in this box, per tag
  std::int64_t serverExitsGeneration_ = -1;   // which box
  std::optional<TrayModel::Clock::time_point> serverExitsPolled_;
  std::map<std::string, sovereign::tray::SiteChecks> serverSites_;  // which sites open through each server, by tag
  std::map<std::string, sovereign::tray::LookupTries> serverSitesTries_;  // in this box, per tag
  std::int64_t serverSitesGeneration_ = -1;      // which box
  std::optional<TrayModel::Clock::time_point> serverSitesPolled_;
  std::map<std::string, sovereign::tray::SpeedRun> serverSpeeds_;  // the user's speed runs, by tag
  std::int64_t serverSpeedsGeneration_ = -1;                       // which box
  std::optional<TrayModel::Clock::time_point> serverSpeedsPolled_;
  std::deque<TraceAsk> traceAsks_;  // roads to walk, the first one going
  std::map<std::string, sovereign::tray::WayTrace> traces_;  // what the walks found, by tag
  std::int64_t tracesGeneration_ = -1;                       // which box
  sovereign::tray::DnsTimes dnsKnown_;  // the DNS servers' times (UpdateDnsTimes): the last run's
  sovereign::tray::DnsTimes dnsFresh_;  // and the one's that goes
  std::int64_t dnsAskedAt_ = 0;         // unix s
  bool dnsWanted_ = false;              // a run to start once the box is up for a while
  std::string dnsServer_;               // the VPN's server they were asked through
  std::int64_t dnsGeneration_ = -1;     // which box
  TrayModel::Clock::time_point dnsSince_;  // and since when
  bool killSwitchActive_ = false;
  std::string killSwitchError_;
  std::string lastKillSwitchAsk_;  // the request lastKillSwitchTry_ is of
  bool lanGuardHeld_ = false;      // the local network shut with the VPN off
  std::string lanGuardError_;
  std::optional<TrayModel::Clock::time_point> lockedSince_;  // UpdateLockout's
  bool lockoutNoticed_ = false;
  std::int64_t onSince_ = 0;  // unix seconds the box was first seen on, this time; 0: it isn't
  std::uint64_t blockedCount_ = 0;  // ads blocked (WatchBlocked) since the tray started
  std::map<std::string, int> paidNoticed_;  // per configuration: 1 - "in a few days" said, 2 - "today" said
  std::string lockoutReason_;
  std::string directTag_;               // the config's way around the proxy, measured with the servers
  std::optional<int> directBest_;       // its best seen in a good spell, ms
  sovereign::tray::LocalNetwork localNetwork_;  // UpdateLocalNetwork's
  int badDirectInRow_ = 0;                      // tests in a row the way around the proxy was slow or lossy
  std::uint64_t badDirectRound_ = ~0ULL;        // the delaysRound_ it was last counted in
  std::optional<TrayModel::Clock::time_point> lastOtherVpnCheck_;
  std::optional<sovereign::tray::OtherVpnFound> otherVpn_;  // OtherVpn's, while locked out
  std::optional<TrayModel::Clock::time_point> lastKillSwitchTry_;
};

// NOTIFYICONDATA as RAII: the icon leaves the notification area whatever
// happens to the window.
class TrayIcon {
 public:
  explicit TrayIcon(HWND window) {
    data_.cbSize = sizeof(NOTIFYICONDATAW);
    data_.hWnd = window;
    data_.uID = kTrayIconId;
    data_.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    data_.uCallbackMessage = kTrayCallbackMessage;
    Update(View{});
  }
  ~TrayIcon() { Shell_NotifyIconW(NIM_DELETE, &data_); }
  TrayIcon(const TrayIcon&) = delete;
  TrayIcon& operator=(const TrayIcon&) = delete;
  TrayIcon(TrayIcon&&) = delete;
  TrayIcon& operator=(TrayIcon&&) = delete;

  // Explorer restarted (or the DPI changed: it says the same): the notification area is new and
  // empty, and the icons are drawn anew - its size may be another.
  void Renew(const View& view) {
    for (auto& icon : icons_) {
      icon.reset();
    }
    shownAt_.reset();
    Update(view);
  }

  // Gone from the notification area now, not when the process ends.
  void Remove() {
    removed_ = true;
    Shell_NotifyIconW(NIM_DELETE, &data_);
  }

  void Update(const View& view) {
    auto& icon = icons_[static_cast<std::size_t>(view.display)];
    if (!icon) {
      icon = sovereign::tray::MakeStateIcon(view.display);
    }
    NOTIFYICONDATAW next = data_;
    next.hIcon = icon.get();
    wcsncpy_s(next.szTip, (L"Sovereign — " + StatusLine(view)).c_str(), _TRUNCATE);
    // The worker has a word every second, mostly the same one: Explorer isn't asked to draw it again.
    // But now and then it is, in case the icon went without a word from it.
    const auto now = std::chrono::steady_clock::now();
    if (removed_ || (shownAt_ && now - *shownAt_ < std::chrono::seconds(30) && next.hIcon == data_.hIcon &&
                     std::wcscmp(next.szTip, data_.szTip) == 0)) {
      return;
    }
    data_ = next;
    // Not there to change: at the logon the notification area may come up after this process, or be
    // too busy to answer - the icon is put there with the next word from the worker then.
    if (Shell_NotifyIconW(NIM_MODIFY, &data_) || Shell_NotifyIconW(NIM_ADD, &data_)) {
      shownAt_ = now;
    } else {
      shownAt_.reset();
    }
  }

  // `page`: what a click on it opens; without one, nothing - not the page of the balloon before it.
  void Balloon(const std::wstring& title, const std::wstring& text, DWORD flags = NIIF_WARNING,
               std::optional<UiPlace> page = std::nullopt) {
    NOTIFYICONDATAW said = data_;  // the icon's own stays as Add needs it
    said.uFlags = NIF_INFO;
    said.dwInfoFlags = flags;
    wcsncpy_s(said.szInfoTitle, title.c_str(), _TRUNCATE);
    wcsncpy_s(said.szInfo, text.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &said);
    balloonPage_ = page;
  }

  std::optional<UiPlace> BalloonPage() const { return balloonPage_; }

 private:
  NOTIFYICONDATAW data_{};
  std::array<wil::unique_hicon, 5> icons_;
  std::optional<UiPlace> balloonPage_;
  std::optional<std::chrono::steady_clock::time_point> shownAt_;  // the icon as data_ has it; none: it isn't there
  bool removed_ = false;
};

TrayIcon* g_trayIcon = nullptr;

void Wake() { State().wake.notify_all(); }

// The VPN on or off, as `on` says it from what's asked now. The window turns
// at once, whatever the worker is busy with: a click that shows nothing is
// made again (25.12.2026: "кнопки не работали").
void RequestWant(const std::function<bool(bool)>& on) {
  HWND window = nullptr;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    const bool now = shared.pendingWant ? *shared.pendingWant : ShownOn(shared.view);
    const bool want = on(now);
    shared.pendingWant = want;
    if (want != now) {
      ShowAsked(shared.view, want);
    }
    window = shared.window;
  }
  Wake();
  PostMessageW(window, kViewChangedMessage, 0, 0);
}

void RequestToggle() {
  RequestWant([](bool now) { return !now; });
}

// One of the settings' switches, by what the window shows it with: to `to`,
// or the other way from what's shown. The window has it at once.
void RequestSwitch(std::optional<bool> Shared::*asked, bool View::*shown, std::optional<bool> to = std::nullopt) {
  HWND window = nullptr;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    const bool on = to.value_or(!(shared.view.*shown));
    shared.view.*shown = on;
    shared.*asked = on;
    window = shared.window;
  }
  Wake();
  PostMessageW(window, kViewChangedMessage, 0, 0);
}

void RequestLocalConfig(std::string text, std::string name) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingLocals.push_back({.text = std::move(text), .name = std::move(name)});
  }
  Wake();
}

// A configuration to use, or to remove, by its id (profiles.h).
void RequestProfileChange(ProfileChange change) {
  HWND window = nullptr;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    ShowAsked(shared.view, change);
    shared.pendingChanges.push_back(std::move(change));
    window = shared.window;
  }
  Wake();
  PostMessageW(window, kViewChangedMessage, 0, 0);
}

void RequestRemoveProfile(std::string id) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingRemoves.push_back(std::move(id));
  }
  Wake();
}

// A configuration made of servers is named after them: the first one's
// name, and how many more.
std::string ServersName(const sovereign::tray::LinksConfig& built) {
  const std::string first = built.first.empty() ? std::string("Ключи") : built.first;
  return built.servers > 1 ? std::format("{} и ещё {}", first, built.servers - 1) : first;
}

void ImportBalloon(const std::wstring& message) {
  if (g_trayIcon != nullptr) {
    g_trayIcon->Balloon(L"Sovereign", message);
  }
}

void Ask(HWND owner, sovereign::tray::UiQuestion question, std::function<void()> onYes,
         std::function<void()> onOther = {});  // below
void RequestRelay(RelayChange change);       // below

// Subscription links to add (the worker's AddSubscription); `direct`: fetched
// directly whatever the way.
void QueueSubscriptions(const std::vector<std::string>& urls, bool direct) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    for (const std::string& url : urls) {
      shared.pendingImports.push_back({.what = url, .direct = direct});
    }
  }
  Wake();
}

// Subscription links to add. With no connection, none coming and no relay
// they would only be held back (Refresh) - on a clean client, the very first
// one (28.10.2026: "can't add a subscription on a clean client"): asked
// right away how to fetch them - through Sovereign's relay (remembered: the
// setting), directly (this once), or not at all.
void RequestSubscriptions(const std::vector<std::string>& urls) {
  bool ask = false;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    const View& v = shared.view;
    const bool own = !v.relayUrl.empty() && v.relayKeySet;
    ask = v.display != Display::On && !v.wantOn && !own && !v.sharedRelay;
  }
  if (!ask) {
    QueueSubscriptions(urls, /*direct=*/false);
    return;
  }
  Ask(nullptr,
      {.title = urls.size() > 1 ? std::format(L"Как скачать подписки ({})?", urls.size()) : L"Как скачать подписку?",
       .text = L"Подключения нет. Напрямую сервер подписки увидит твой настоящий IP-адрес. Через сервер Sovereign "
               L"(Cloudflare) он увидит адрес Cloudflare, но ссылку на подписку увидит тот, кто держит этот сервер, "
               L"— автор Sovereign. Выбор запомнится: Подписки → «Обновлять без VPN».",
       .yes = L"Через сервер Sovereign",
       .no = L"Не добавлять",
       .other = L"Напрямую",
       .tone = sovereign::tray::UiQuestion::Tone::Warning,
       .glyph = L"\xE896"},  // Download
      [urls = std::vector(urls)] {
        RequestRelay({.url = std::nullopt, .key = std::nullopt, .shared = true});
        QueueSubscriptions(urls, /*direct=*/false);
      },
      [urls = std::vector(urls)] { QueueSubscriptions(urls, /*direct=*/true); });
}

constexpr const wchar_t* kNothingToImport =
    L"Не нашёл ни ссылки на подписку, ни конфига, ни ключей (vless://, vmess://, trojan://, ss://, hy2://, tuic://, "
    L"anytls://, wireguard://...), ни конфига Clash, Xray или WireGuard.";

// Subscriptions taken from one text: more links than this is a page, not a list of one's own.
constexpr std::size_t kMaxSubscriptionsAtOnce = 10;

void TakeSubscriptions(std::vector<std::string> urls) {
  if (urls.size() > kMaxSubscriptionsAtOnce) {
    ImportBalloon(std::format(L"Ссылок {}: беру первые {}, остальные вставь отдельно.", urls.size(),
                              kMaxSubscriptionsAtOnce));
    urls.resize(kMaxSubscriptionsAtOnce);
  }
  RequestSubscriptions(urls);
}

// Links that came in one text with servers. They were dropped and nothing said so (02.01.2027). Asked about, not
// just taken: as likely the site the keys were copied from as a subscription, and its server sees who asks.
void AskLinksBeside(const std::vector<std::string>& urls) {
  std::vector<std::wstring> hosts;
  for (const std::string& url : urls) {
    if (std::wstring host = sovereign::tray::UrlHost(Widen(url)); std::ranges::find(hosts, host) == hosts.end()) {
      hosts.push_back(std::move(host));
    }
  }
  constexpr std::size_t kNamed = 3;
  std::wstring named;
  for (std::size_t i = 0; i < (std::min)(hosts.size(), kNamed); ++i) {  // in parentheses: windows.h's macro
    named += (i == 0 ? L"" : L", ") + hosts[i];
  }
  if (hosts.size() > kNamed) {
    named += std::format(L" и ещё {}", hosts.size() - kNamed);
  }
  const bool several = urls.size() > 1;
  Ask(nullptr,
      {.title = several ? std::format(L"Добавить и ссылки ({}) как подписки?", urls.size())
                        : std::wstring(L"Добавить и ссылку как подписку?"),
       .text = several ? L"Вместе с серверами там есть ссылки: " + named +
                             L". Если это подписки, добавь их. Если просто сайты, не нужно."
                       : L"Вместе с серверами там есть ссылка на " + named +
                             L". Если это подписка, добавь её. Если просто сайт, не нужно.",
       .yes = L"Добавить",
       .no = L"Не добавлять",
       .glyph = L"\xE896"},  // Download
      [urls = std::vector(urls)] { TakeSubscriptions(urls); });
}

// What was pasted, read from a file or from QR codes, whatever it is
// (share_links.h): a subscription link, a whole config, servers in any of
// the shapes and formats it knows - made into a config. False when nothing
// in it was recognized; `quiet` leaves saying so to the caller, who may
// look elsewhere (a picture next to the text on the clipboard).
// `source` names the configuration when one is made (a file's name); empty:
// it's named after what's in it.
bool ImportText(const std::string& text, bool quiet = false, const std::string& source = {}) {
  if (text.size() > sovereign::tray::kMaxSubscriptionBytes) {
    ImportBalloon(L"Слишком большой текст: больше 4 МБ.");
    return true;
  }
  // A relay of one's own, its relay.json (tools/relay): asked, never just taken - whoever holds it sees
  // the subscriptions' links, and a text to paste may come from anybody.
  if (const auto relay = sovereign::tray::ParseRelayFile(text)) {
    Ask(nullptr,
        {.title = L"Обновлять подписки через этот сервер?",
         .text = L"Когда VPN выключен, подписки будут скачиваться через " + sovereign::tray::UrlHost(Widen(relay->url)) +
                 L". Тот, кто его держит, увидит ссылки на них: соглашайся, только если сервер твой.",
         .yes = L"Сервер мой, обновлять",
         .tone = sovereign::tray::UiQuestion::Tone::Warning,
         .glyph = L"\xE896"},  // Download
        [relay = *relay] { RequestRelay({.url = relay.url, .key = relay.key, .shared = std::nullopt}); });
    return true;
  }
  const auto items = sovereign::tray::RecognizeImport(text);
  if (items.json) {
    // The worker checks it, and says why not.
    RequestLocalConfig(*items.json, source.empty() ? std::string("Конфиг sing-box") : source);
    return true;
  }
  std::vector<std::string> subscriptions = items.urls;
  std::erase_if(subscriptions, [](const std::string& url) { return !sovereign::tray::IsHttpsUrl(Widen(url)); });
  if (items.Servers() || !items.skipped.empty()) {
    const auto built = sovereign::tray::BuildConfig(items);
    const std::wstring why = Widen(built.errors.empty() ? std::string() : built.errors.front());
    if (!built.config) {
      ImportBalloon(L"Ни один сервер не подошёл: " + why);
    } else {
      if (!built.errors.empty()) {
        ImportBalloon(std::format(L"Взято серверов: {} из {}. {}", built.servers, built.found, why));
      }
      RequestLocalConfig(*built.config, source.empty() ? ServersName(built) : source);
    }
    if (!subscriptions.empty()) {
      AskLinksBeside(subscriptions);
    }
    return true;
  }
  if (!subscriptions.empty()) {
    TakeSubscriptions(std::move(subscriptions));
    return true;
  }
  if (!items.urls.empty()) {
    ImportBalloon(L"Подписка берётся только по https://, а тут " + Widen(items.urls.front()));
    return true;
  }
  if (!items.jsonError.empty()) {
    ImportBalloon(L"Конфиг с ошибкой: " + Widen(items.jsonError));
    return true;
  }
  if (!quiet) {
    ImportBalloon(kNothingToImport);
  }
  return false;
}

// What QR codes hold, together: several on one screen may be several keys.
bool ImportQrCodes(const std::vector<std::string>& codes, bool quiet) {
  std::string text;
  for (const std::string& code : codes) {
    text += (text.empty() ? "" : "\n") + code;
  }
  if (ImportText(text, /*quiet=*/true)) {
    return true;
  }
  if (!quiet) {
    std::wstring shown = Widen(codes.front());
    if (shown.size() > 60) {
      shown = shown.substr(0, 60) + L"...";
    }
    ImportBalloon(L"QR-код прочитан, но в нём не ключ и не ссылка: " + shown);
  }
  return false;
}

void AskFilePassword(const std::wstring& path, const std::wstring& error = {});  // below

// A file: a picture's QR codes, a text (a config, keys, YAML, a link), or all
// the settings from "Сохранить в файл".
bool ImportPath(const std::wstring& path, bool quiet) {
  if (sovereign::tray::IsImageFile(path)) {
    const auto codes = sovereign::tray::ImageFileQrCodes(path);
    if (codes.empty()) {
      if (!quiet) {
        ImportBalloon(L"В картинке не нашёл QR-кода.");
      }
      return false;
    }
    return ImportQrCodes(codes, quiet);
  }
  std::ifstream in(std::filesystem::path(path), std::ios::binary);
  std::string text;
  if (in) {
    text.resize(sovereign::tray::kMaxSubscriptionBytes + 1);
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    text.resize(static_cast<std::size_t>(in.gcount()));
  }
  if (!in.eof() && !in) {
    if (!quiet) {
      ImportBalloon(L"Не удалось прочитать файл.");
    }
    return false;
  }
  const auto trouble = sovereign::tray::LooksLikeSettingsFile(text);
  if (!trouble) {
    AskFilePassword(path);
    return true;
  }
  if (*trouble == sovereign::tray::SettingsFileTrouble::Newer) {
    ImportBalloon(L"Файл сохранён более новым Sovereign. Обнови этот и повтори.");
    return true;
  }
  return ImportText(text, quiet, Narrow(std::filesystem::path(path).stem().wstring()));
}

// "Paste": whatever the clipboard holds - text, a picture with QR codes
// (a screenshot, an image copied from a browser or a messenger), files
// copied in Explorer.
void RequestImport(HWND window) {
  const auto copied = sovereign::tray::ClipboardText(window, sovereign::tray::kMaxSubscriptionBytes + 1,
                                                     sovereign::tray::kClipboardTries);
  if (!copied) {
    ImportBalloon(L"Буфер обмена занят другой программой. Попробуй ещё раз.");
    return;
  }
  const auto first = copied->find_first_not_of(L" \t\r\n");
  const std::wstring text = first == std::wstring::npos
                                ? std::wstring()
                                : copied->substr(first, copied->find_last_not_of(L" \t\r\n") - first + 1);
  // A path copied as text (Explorer's "Copy as path"): the file it names - on
  // a disk: asking after \\host\share would log on to a host anybody could
  // have named.
  if (text.size() < 32768 && text.find_first_of(L"\r\n") == std::wstring::npos) {
    std::wstring path = text;
    if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"') {
      path = path.substr(1, path.size() - 2);
    }
    std::error_code error;
    if (path.size() > 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/') &&
        std::filesystem::is_regular_file(std::filesystem::path(path), error)) {
      ImportPath(path, /*quiet=*/false);
      return;
    }
  }
  if (!text.empty() && ImportText(Narrow(text), /*quiet=*/true)) {
    return;
  }
  const bool picture = IsClipboardFormatAvailable(CF_BITMAP) != FALSE;
  if (const auto codes = sovereign::tray::ClipboardQrCodes(window); !codes.empty()) {
    ImportQrCodes(codes, /*quiet=*/false);
    return;
  }
  for (const std::wstring& path : sovereign::tray::ClipboardFiles(window)) {
    if (ImportPath(path, /*quiet=*/true)) {
      return;
    }
  }
  ImportBalloon(picture && text.empty() ? L"В картинке из буфера не нашёл QR-кода."
                : text.empty() && !picture ? L"Буфер пуст: скопируй ссылку, ключи, конфиг или картинку с QR-кодом."
                                          : kNothingToImport);
}

// "QR from the screen": every monitor as it is now - a code in a browser, a
// messenger, a video.
void ScanScreen() {
  const HCURSOR before = SetCursor(LoadCursorW(nullptr, MAKEINTRESOURCEW(32514)));  // IDC_WAIT
  const auto codes = sovereign::tray::ScreenQrCodes();
  SetCursor(before);
  if (codes.empty()) {
    ImportBalloon(L"На экране не нашёл QR-кода: открой его так, чтобы он был виден целиком.");
    return;
  }
  ImportQrCodes(codes, /*quiet=*/false);
}

// "File...": a config, keys, a link, YAML, or a picture with a QR code, from disk.
void ImportFile(HWND window) {
  std::wstring path;
  try {
    const auto dialog = wil::CoCreateInstance<IFileOpenDialog>(CLSID_FileOpenDialog);
    const std::array<COMDLG_FILTERSPEC, 2> filters{
        {{L"Конфиг, ключи или QR-код",
          L"*.json;*.txt;*.conf;*.yaml;*.yml;*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.webp;*.tif;*.tiff;*.heic"},
         {L"Все файлы", L"*.*"}}};
    THROW_IF_FAILED(dialog->SetFileTypes(static_cast<UINT>(filters.size()), filters.data()));
    THROW_IF_FAILED(dialog->SetTitle(L"Конфиг, ключи, ссылка или картинка с QR-кодом для Sovereign"));
    const HRESULT shown = dialog->Show(window);
    if (shown == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
      return;
    }
    THROW_IF_FAILED(shown);
    wil::com_ptr<IShellItem> item;
    THROW_IF_FAILED(dialog->GetResult(&item));
    wil::unique_cotaskmem_string name;
    THROW_IF_FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &name));
    path = name.get();
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("the file dialog failed");
    return;
  }
  ImportPath(path, /*quiet=*/false);
}

// A link with a key in it onto the clipboard - not into its history - and what came of it, said by the icon:
// `title` and `text`, or that another program holds the clipboard.
void CopySecret(HWND owner, std::wstring link, const wchar_t* title, const wchar_t* text) {
  const bool copied = sovereign::tray::PutOnClipboard(owner, link, /*secret=*/true);
  SecureZeroMemory(link.data(), link.size() * sizeof(wchar_t));
  if (g_trayIcon == nullptr) {
    return;
  }
  if (copied) {
    g_trayIcon->Balloon(title, text, NIIF_INFO);
  } else {
    g_trayIcon->Balloon(L"Sovereign: не скопировалось",
                        L"Буфер обмена занят другой программой. Попробуй ещё раз.", NIIF_WARNING);
  }
}

// What the clipboard holds that could become a configuration, described
// (share_links.h DescribeImport) - read again only when the clipboard
// changes, and only asked for while there's no configuration at all.
std::wstring ClipboardOffer() {
  static DWORD seen = 0;
  static std::wstring offer;
  const DWORD now = GetClipboardSequenceNumber();
  if (now == seen) {
    return offer;
  }
  offer.clear();
  std::optional<std::wstring> text(std::in_place);
  if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
    text = sovereign::tray::ClipboardText(nullptr, std::size_t{1} << 20U, /*tries=*/1);  // a megabyte is enough to look at
  }
  if (!text) {
    return offer;  // held by another program: looked at again the next time
  }
  seen = now;
  offer = Widen(sovereign::tray::DescribeImport(sovereign::tray::RecognizeImport(Narrow(*text))));
  return offer;
}

// The countries the servers really come out in (their measured exits), each
// once, by name - what a service can be sent through.
std::vector<std::string> KnownExitCountries(const View& view) {
  std::vector<std::string> countries;
  for (const sovereign::tray::ExitIp& exit : view.locations) {
    if (sovereign::tray::IsCountryCode(exit.country) &&
        std::find(countries.begin(), countries.end(), exit.country) == countries.end()) {
      countries.push_back(exit.country);
    }
  }
  std::sort(countries.begin(), countries.end(), [](const std::string& a, const std::string& b) {
    return sovereign::tray::CountryName(a) < sovereign::tray::CountryName(b);
  });
  return countries;
}

// The user's time zone now, in minutes east of UTC (the report's dates).
int UtcOffsetMinutes() {
  TIME_ZONE_INFORMATION zone{};
  const DWORD kind = GetTimeZoneInformation(&zone);
  const LONG extra = kind == TIME_ZONE_ID_DAYLIGHT   ? zone.DaylightBias
                     : kind == TIME_ZONE_ID_STANDARD ? zone.StandardBias
                                                     : 0;
  return static_cast<int>(-(zone.Bias + extra));
}

// "Windows 11 24H2 (26100)" - from the registry: GetVersionEx lies to an
// unmanifested exe, and Windows 11 still calls itself 10 in ProductName.
std::string WindowsVersion() {
  const auto value = [](const wchar_t* name) {
    std::array<wchar_t, 64> text{};
    DWORD size = static_cast<DWORD>(text.size() * sizeof(wchar_t));
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", name, RRF_RT_REG_SZ,
                     nullptr, text.data(), &size) != ERROR_SUCCESS) {
      return std::wstring();
    }
    return std::wstring(text.data());
  };
  const std::wstring build = value(L"CurrentBuild");
  const std::wstring release = value(L"DisplayVersion");
  int number = 0;
  for (const wchar_t c : build) {
    if (c >= L'0' && c <= L'9') {
      number = number * 10 + (c - L'0');
    }
  }
  std::string windows = number >= 22000 ? "Windows 11" : "Windows 10";
  if (!release.empty()) {
    windows += " " + Narrow(release);
  }
  if (!build.empty()) {
    windows += " (" + Narrow(build) + ")";
  }
  return windows;
}

View CurrentView();  // below: the UI thread's copy of the worker's view

// The routing with the programs' list in it: the view keeps them apart.
sovereign::tray::RoutingSettings WithApps(const View& v) {
  sovereign::tray::RoutingSettings routing = v.routing;
  routing.appsMode = v.appsMode;
  routing.apps = v.apps;
  return routing;
}

// "Сообщить о проблеме" (the tools' menu): the client's report
// (problem_report.h - nothing of where the user goes or through what) put on
// the clipboard whole, and a new issue opened on GitHub with it filled in -
// as much of it as a link carries.
void ReportProblem(HWND owner) {
  const View v = CurrentView();
  sovereign::tray::ProblemInput input;
  input.version = Narrow(SOVEREIGN_VERSION_W);
  input.windows = WindowsVersion();
  input.state = Narrow(StatusLine(v));
  input.selective = sovereign::tray::OnlyChosenThroughVpn(WithApps(v));
  input.killSwitch = v.killSwitch;
  input.lanClosed = v.lanClosed;
  input.lanClosedAlways = v.lanClosedAlways;
  input.warp = v.routing.warp;
  for (const auto& profile : v.profiles) {
    if (!profile.enabled) {
      continue;
    }
    for (const auto& server : profile.servers) {
      if (server.enabled) {
        input.protocols.push_back(server.label);
      }
    }
  }
  // To be cut out, not written: every name a line may call a server by - as its configuration has it, as the
  // running one renamed it ("<tag> · <configuration>") - and the configurations' own.
  for (const auto& profile : v.profiles) {
    input.names.push_back(profile.name);
    for (const auto& server : profile.servers) {
      input.names.push_back(server.tag);
    }
  }
  input.names.insert(input.names.end(), v.protocols.begin(), v.protocols.end());
  {
    // The core's (and the tray's) warnings and errors, the last twenty: by
    // the level's column FormatLogLine writes ("13:42:02  ERROR  ...").
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    for (auto it = shared.logs.rbegin(); it != shared.logs.rend() && input.logLines.size() < 20; ++it) {
      const std::wstring_view level = it->size() > 15 ? std::wstring_view(*it).substr(10, 5) : std::wstring_view();
      if (level == L"ERROR" || level == L"WARN " || level == L"FATAL" || level == L"PANIC") {
        input.logLines.push_back(Narrow(*it));
      }
    }
  }
  std::reverse(input.logLines.begin(), input.logLines.end());
  const std::string report = sovereign::tray::BuildProblemReport(input);
  const bool copied = sovereign::tray::PutOnClipboard(owner, Widen(report));
  // GitHub answers a link of over 6500 bytes with an error of its own (29.12.2026), and who isn't signed in is sent
  // to the sign-in page by a link with this one in it, encoded once more: five bytes of every three.
  constexpr std::size_t kMostUrl = 3600;
  const std::string url = sovereign::tray::IssueUrl(input, kMostUrl);
  ShellExecuteW(nullptr, L"open", Widen(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
  if (g_trayIcon != nullptr) {
    g_trayIcon->Balloon(L"Sovereign: сообщить о проблеме",
                        std::wstring(L"Открыта форма на GitHub с отчётом клиента — в нём нет твоих адресов, ссылок и "
                                     L"ключей. Опиши, что случилось.") +
                            (copied ? L" Отчёт ещё и в буфере обмена." : L""),
                        NIIF_INFO);
  }
}

// The report for a configuration's support (support_report.h): built from
// what the window already shows - the servers' measurements and exits, what
// the panel said; nothing of the user's - saved where the user picks (the desktop
// first), a short version copied for a chat, and the panel's support link
// opened if it gave one.
void WriteSupportReport(HWND owner, const View::ProfileView& profile, const View& view) {
  using sovereign::tray::ReportServer;
  sovereign::tray::ReportInput in;
  in.now = std::time(nullptr);
  in.subscriptionName = profile.name;
  in.subscriptionHost = Narrow(sovereign::tray::UrlHost(Widen(profile.url)));
  in.lastRefresh = profile.lastRefresh;
  in.refreshError = profile.error;
  in.trafficUsed = profile.trafficUsed;
  in.trafficTotal = profile.trafficTotal;
  in.expire = profile.expire;
  try {
    if (const auto config = sovereign::tray::LoadConfig(sovereign::tray::ProfileDir(profile.id))) {
      in.servers = sovereign::tray::ReportServers(*config);
    }
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("reading the configuration for the report failed");
  }
  // The measurements are by the running config's tags: a server's own, or
  // "<tag> · <configuration>" where two configurations named servers alike.
  for (ReportServer& s : in.servers) {
    for (std::size_t i = 0; i < view.protocols.size(); ++i) {
      if (!sovereign::tray::IsRenamedTag(view.protocols[i], s.name, profile.name)) {
        continue;
      }
      if (i < view.delays.size() && view.delays[i]) {
        const sovereign::tray::Delay& d = *view.delays[i];
        if (d.state == sovereign::tray::Delay::State::Ok) {
          s.state = ReportServer::State::Ok;
          s.delay = d.ms;
          s.jitter = d.jitter;
          s.loss = d.loss;
        } else if (d.state == sovereign::tray::Delay::State::Failed) {
          s.state = ReportServer::State::Failed;
          s.error = d.error;
          s.failedInRow = d.failedInRow;
        }
        in.connected = true;
      }
      if (i < view.locations.size()) {
        s.exitIp = view.locations[i].ip;
        s.exitCountry = view.locations[i].country;
        s.exitIsp = view.locations[i].isp;
      }
      break;
    }
  }
  in.userNetwork = view.localNetworkSupport;
  // The user's own address, as the checks found it - only to cut it out.
  {
    static const std::regex kIp(R"(\d{1,3}(?:\.\d{1,3}){3})");
    std::smatch found;
    const std::string& seen = view.checks[static_cast<std::size_t>(sovereign::tray::CheckId::OwnAddress)].summary;
    if (std::regex_search(seen, found, kIp)) {
      in.userIp = found.str();
    }
  }
  const sovereign::tray::SupportReport report = sovereign::tray::BuildSupportReport(in);

  // Where: the desktop first, the user picks.
  std::wstring path;
  try {
    const auto dialog = wil::CoCreateInstance<IFileSaveDialog>(CLSID_FileSaveDialog);
    const std::array<COMDLG_FILTERSPEC, 1> filters{{{L"Текст", L"*.txt"}}};
    THROW_IF_FAILED(dialog->SetFileTypes(static_cast<UINT>(filters.size()), filters.data()));
    THROW_IF_FAILED(dialog->SetDefaultExtension(L"txt"));
    THROW_IF_FAILED(dialog->SetTitle(L"Отчёт для поддержки"));
    std::wstring name = L"Отчёт для поддержки — " + Widen(profile.name) + L".txt";
    std::replace_if(
        name.begin(), name.end(),
        [](wchar_t c) { return std::wstring_view(L"\\/:*?\"<>|").find(c) != std::wstring_view::npos; }, L'_');
    THROW_IF_FAILED(dialog->SetFileName(name.c_str()));
    wil::com_ptr<IShellItem> desktop;
    if (SUCCEEDED(SHGetKnownFolderItem(FOLDERID_Desktop, KF_FLAG_DEFAULT, nullptr, IID_PPV_ARGS(&desktop)))) {
      dialog->SetFolder(desktop.get());
    }
    const HRESULT shownDialog = dialog->Show(owner);
    if (shownDialog == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
      return;
    }
    THROW_IF_FAILED(shownDialog);
    wil::com_ptr<IShellItem> item;
    THROW_IF_FAILED(dialog->GetResult(&item));
    wil::unique_cotaskmem_string chosen;
    THROW_IF_FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &chosen));
    path = chosen.get();
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("the save dialog failed");
    return;
  }
  // UTF-8 with a BOM and CRLF: Notepad and any support desk read it as is.
  std::string text = "\xEF\xBB\xBF";
  for (const char c : report.full) {
    text += c == '\n' ? std::string("\r\n") : std::string(1, c);
  }
  std::ofstream file(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
  file << text;
  file.close();
  if (file.fail()) {  // a disk that is full says so at the close
    if (g_trayIcon != nullptr) {
      g_trayIcon->Balloon(L"Sovereign: отчёт не сохранён", L"Не удалось записать " + path + L".", NIIF_WARNING);
    }
    return;
  }
  const bool copied = sovereign::tray::PutOnClipboard(owner, Widen(report.brief));
  const bool chat = !profile.supportUrl.empty();
  if (chat) {
    ShellExecuteW(nullptr, L"open", Widen(profile.supportUrl).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
  }
  if (g_trayIcon != nullptr) {
    g_trayIcon->Balloon(L"Sovereign: отчёт сохранён",
                        !copied ? (chat ? L"Чат поддержки открыт — приложи файл. Краткая версия — в начале файла."
                                        : L"Приложи файл в чате поддержки. Краткая версия — в начале файла.")
                        : chat  ? L"Краткая версия скопирована, чат поддержки открыт — вставь её и приложи файл."
                                : L"Краткая версия скопирована — вставь её в чат поддержки и приложи файл.",
                        NIIF_INFO);
  }
}

// The Config page's "Сохранить копию…": the text in sight, saved or not, as a file where the user says - in
// the open, unlike config.json, which is sealed to this Windows account: a copy of the folder is no backup.
void SaveConfigCopy(HWND owner, const View::ProfileView& profile, const std::wstring& text) {
  std::wstring path;
  try {
    const auto dialog = wil::CoCreateInstance<IFileSaveDialog>(CLSID_FileSaveDialog);
    const std::array<COMDLG_FILTERSPEC, 1> filters{{{L"Конфиг sing-box", L"*.json"}}};
    THROW_IF_FAILED(dialog->SetFileTypes(static_cast<UINT>(filters.size()), filters.data()));
    THROW_IF_FAILED(dialog->SetDefaultExtension(L"json"));
    THROW_IF_FAILED(dialog->SetTitle(L"Копия конфига"));
    std::wstring name = Widen(profile.name) + L".json";
    std::replace_if(
        name.begin(), name.end(),
        [](wchar_t c) { return std::wstring_view(L"\\/:*?\"<>|").find(c) != std::wstring_view::npos; }, L'_');
    THROW_IF_FAILED(dialog->SetFileName(name.c_str()));
    const HRESULT shownDialog = dialog->Show(owner);
    if (shownDialog == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
      return;
    }
    THROW_IF_FAILED(shownDialog);
    wil::com_ptr<IShellItem> item;
    THROW_IF_FAILED(dialog->GetResult(&item));
    wil::unique_cotaskmem_string chosen;
    THROW_IF_FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &chosen));
    path = chosen.get();
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("the save dialog failed");
    return;
  }
  std::ofstream file(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
  file << Narrow(text);
  file.close();
  if (g_trayIcon == nullptr) {
    return;
  }
  if (file.fail()) {
    g_trayIcon->Balloon(L"Sovereign: копия не сохранена", L"Не удалось записать " + path + L".", NIIF_WARNING);
  } else {
    g_trayIcon->Balloon(L"Sovereign: копия конфига сохранена",
                        L"В ней ключи доступа к серверам открытым текстом — храни её как пароль.", NIIF_INFO);
  }
}

// The Config page's text as it was on disk when it opened, and the last handed over to be written - of the
// one configuration whose page is open: saving over a config that changed meanwhile (a refresh, "Вернуть",
// an edit by hand) asks. Strings alone: a global whose construction can't throw (a std::map's can, MSVC's).
struct ConfigBase {
  std::string id;
  std::string opened;
  std::string handed;
};
ConfigBase g_configBase;

// "Сегодня в 23:41" from FreshTime's "сегодня в 23:41": a menu's item starts with a capital.
std::wstring Capitalized(std::wstring text) {
  if (!text.empty()) {
    CharUpperBuffW(text.data(), 1);
  }
  return text;
}

// A run of the checks (diagnose.h), on a thread of its own: they take seconds. One at a time.
std::optional<std::jthread> g_checks;
// "Куда пойдёт сайт или программа?" runs, each beside all others: a new question never waits for the last one's.
struct RouteAsked {
  std::shared_ptr<std::atomic<bool>> done;
  std::jthread run;
};
std::vector<RouteAsked> g_routeAsked;

// Where the newest connection to one of `targets` went: the service asks the
// core's traffic manager (box_route) - whatever the log's level.
std::optional<sovereign::tray::RouteWay> RouteOf(const std::vector<std::string>& targets) {
  std::vector<std::string> list;
  for (const std::string& t : targets) {
    if (!t.empty() && t.size() <= 253 && list.size() < 32) {  // the service's limits (control.h)
      list.push_back(t);
    }
  }
  if (list.empty()) {
    return std::nullopt;
  }
  const auto response =
      sovereign::tray::RequestService(nlohmann::json{{"cmd", "box_route"}, {"targets", list}}.dump());
  return response ? sovereign::tray::ParseRouteAnswer(*response) : std::nullopt;
}

// What is asked of the VPN itself; the exposure is the computer's, with the VPN or without.
constexpr std::array kProtectionChecks = {sovereign::tray::CheckId::OwnAddress, sovereign::tray::CheckId::Exit,
                                          sovereign::tray::CheckId::DnsLeak, sovereign::tray::CheckId::WebRtc,
                                          sovereign::tray::CheckId::Ipv6};

// The way out a failed check offered was taken (reconnect, kill switch): its
// results are dropped at once - the banner goes, the click shows - and the
// checks that run by themselves after it (ScheduleProtectionCheck) fill them
// again. Not while a run is on: it's writing them. `shared.mutex` held.
void ForgetProtectionResults(Shared& shared) {
  using sovereign::tray::CheckId;
  if (shared.view.checksRunning) {
    return;
  }
  for (const CheckId id : kProtectionChecks) {
    shared.view.checks[static_cast<std::size_t>(id)] = {};
  }
}

bool SameName(const std::string& a, const std::string& b);

// Every process running: its exe's name and its id.
std::vector<std::pair<std::string, DWORD>> RunningProcesses() {
  std::vector<std::pair<std::string, DWORD>> running;
  const wil::unique_handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
  if (!snapshot || snapshot.get() == INVALID_HANDLE_VALUE) {
    return running;
  }
  PROCESSENTRY32W entry{};
  entry.dwSize = sizeof entry;
  for (BOOL more = Process32FirstW(snapshot.get(), &entry); more; more = Process32NextW(snapshot.get(), &entry)) {
    running.emplace_back(Narrow(entry.szExeFile), entry.th32ProcessID);
  }
  return running;
}

// "Куда пойдёт сайт или программа?" (23.12.2026: the dot on the settings' road goes with it): the last
// question's answer alone is kept, and it's asked whatever else is checked meanwhile.
void AskWhereSiteGoes(const std::string& typed) {
  using sovereign::tray::CheckId;
  const auto running = RunningProcesses();
  std::vector<std::string> names;
  names.reserve(running.size());
  for (const auto& [name, pid] : running) {
    names.push_back(name);
  }
  std::erase_if(g_routeAsked, [](const RouteAsked& r) { return r.done->load(); });
  auto& shared = State();
  sovereign::tray::DiagnoseInput input;
  std::uint64_t mine = 0;
  {
    const std::scoped_lock lock(shared.mutex);
    View& v = shared.view;
    input.routing = WithApps(v);
    sovereign::tray::CheckResult asked;
    if (std::string program = sovereign::tray::ProgramIn(typed, input.routing, names); !program.empty()) {
      const auto process = std::find_if(running.begin(), running.end(),
                                        [&](const auto& entry) { return SameName(entry.first, program); });
      std::string path = process != running.end() ? Narrow(ProcessExePath(process->second)) : std::string();
      for (const auto& [name, known] : v.programPaths) {
        if (path.empty() && SameName(name, program)) {
          path = known;
        }
      }
      asked.site = program;
      asked.program = true;
      asked.exe = path;
      input.program = sovereign::tray::ProgramWay{
          .name = std::move(program), .path = std::move(path), .running = process != running.end(), .open = {}};
    } else {
      asked.site = sovereign::tray::HostIn(typed);
      input.host = asked.site;
    }
    if (asked.site.empty()) {
      return;
    }
    mine = ++v.routeRun;
    v.routeOn = v.wantOn;
    asked.status = sovereign::tray::CheckResult::Status::Running;
    v.checks[static_cast<std::size_t>(CheckId::Route)] = std::move(asked);
    input.on = v.wantOn;
    input.up = v.display == Display::On;
    input.held = v.killSwitchActive;  // in place, not just asked for: what couldn't be put up holds nothing
  }
  input.userAgent = kUserAgent;
  input.routeOf = RouteOf;
  auto done = std::make_shared<std::atomic<bool>>(false);
  g_routeAsked.push_back(
      {.done = done, .run = std::jthread([input = std::move(input), mine, done](const std::stop_token& stop) {
         sovereign::tray::RunChecks(stop, {CheckId::Route}, input,
                                    [&](CheckId id, const sovereign::tray::CheckResult& result) {
                                      auto& s = State();
                                      HWND window = nullptr;
                                      {
                                        const std::scoped_lock lock(s.mutex);
                                        if (s.view.routeRun != mine) {
                                          return;
                                        }
                                        s.view.checks[static_cast<std::size_t>(id)] = result;
                                        window = s.window;
                                      }
                                      PostMessageW(window, kViewChangedMessage, 0, 0);
                                    });
         done->store(true);
       })});
}

// The answer about a site or a program put away: closed by the user, or no longer true. `shared.mutex` held.
void ForgetSite(Shared& shared) {
  ++shared.view.routeRun;
  shared.view.checks[static_cast<std::size_t>(sovereign::tray::CheckId::Route)] = {};
}

// The user's own address past all the rules: what the core's direct way out is seen as (box_exitip).
// Asked anew - it's another in another network - and waited for; empty: not known.
std::string OwnAddressNow(const std::stop_token& stop) {
  std::string tag;
  {
    auto& s = State();
    const std::scoped_lock lock(s.mutex);
    tag = s.view.directTag;
  }
  if (tag.empty()) {
    return {};
  }
  for (int waited = 0; waited < 16 && !stop.stop_requested(); ++waited) {
    const auto response = sovereign::tray::RequestService(
        nlohmann::json{{"cmd", "box_exitip"}, {"tag", tag}, {"refresh", waited == 0}}.dump());
    const auto seen = response ? sovereign::tray::ParseExitIpResponse(*response) : std::nullopt;
    if (!seen) {
      return {};
    }
    if (!seen->pending) {
      // An IPv4: what the checks compare is one (diagnostics.h).
      return seen->ip.find(':') == std::string::npos ? seen->ip : std::string();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  }
  return {};
}

// The VPN's exit as the core knows it now. Its lookup may still be running (a connect or a change of
// server a moment ago): waited for.
std::pair<std::string, std::string> VpnExitNow(const std::stop_token& stop) {
  for (int waited = 0;; ++waited) {
    sovereign::tray::ExitIp now;
    bool wanted = false;
    {
      auto& s = State();
      const std::scoped_lock lock(s.mutex);
      now = s.view.exitIp;
      wanted = s.view.wantOn;
    }
    if (!wanted) {
      return {};
    }
    if ((!now.pending && !now.ip.empty()) || waited >= 16 || stop.stop_requested()) {
      return {now.ip, now.country};
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  }
}

bool IsProtectionCheck(sovereign::tray::CheckId id) {
  return std::ranges::find(kProtectionChecks, id) != kProtectionChecks.end();
}

// `quiet`: the check after a connect - nobody asked, so a failure is said in
// a balloon (pendingProtectionAlert), nothing else.
void StartChecks(std::vector<sovereign::tray::CheckId> which, bool quiet = false) {
  auto& shared = State();
  sovereign::tray::DiagnoseInput input;
  input.userAgent = kUserAgent;
  input.routeOf = RouteOf;
  {
    const std::scoped_lock lock(shared.mutex);
    View& v = shared.view;
    if (v.checksRunning) {
      if (quiet) {
        const WPARAM due = std::ranges::any_of(which, IsProtectionCheck) ? 0 : kAutoCheckExposure;
        shared.checksAgain = (std::min)(shared.checksAgain.value_or(due), due);  // all of them, if either was all
      }
      return;
    }
    shared.checksAgain.reset();
    input.on = v.wantOn;
    if (!input.on) {  // there's no VPN to check: what is seen in the network is asked without it too
      std::erase_if(which, IsProtectionCheck);
    }
    if (which.empty()) {
      return;
    }
    if (input.on) {
      input.vpnIp = v.exitIp.ip;  // the core's, through the server in use (UpdateExitIp)
      input.vpnCountry = v.exitIp.country;
      for (const sovereign::tray::ExitIp& location : v.locations) {
        if (!location.ip.empty()) {
          input.serverExits.push_back(location.ip);
        }
      }
    }
    v.checksRunning = true;
    input.routing = WithApps(v);
    // The checks' own requests go directly then, as anything not chosen.
    input.selective = sovereign::tray::OnlyChosenThroughVpn(input.routing);
    // In force while on, and with the VPN off if it's held then too (UpdateKillSwitch).
    input.lanClosed = v.lanClosed && (v.wantOn || v.lanGuard);
    input.lanClosedAlways = v.lanClosedAlways;
    input.lanAllowed = v.lanAllowed.size();
  }
  g_checks.reset();  // the last run's thread, finished
  g_checks.emplace([which = std::move(which), quiet, input = std::move(input)](const std::stop_token& stop) mutable {
    const auto post = [](UINT message, WPARAM what) {
      auto& s = State();
      HWND window = nullptr;
      {
        const std::scoped_lock lock(s.mutex);
        window = s.window;
      }
      PostMessageW(window, message, what, 0);
    };
    input.vpnNow = [&stop] { return VpnExitNow(stop); };
    input.ownNow = [&stop] { return OwnAddressNow(stop); };
    sovereign::tray::RunChecks(stop, which, input,
                               [&](sovereign::tray::CheckId id, const sovereign::tray::CheckResult& result) {
                                 {
                                   auto& s = State();
                                   const std::scoped_lock lock(s.mutex);
                                   s.view.checks[static_cast<std::size_t>(id)] = result;
                                 }
                                 post(kViewChangedMessage, 0);
                               });
    bool alert = false;
    std::optional<WPARAM> again;
    {
      auto& s = State();
      const std::scoped_lock lock(s.mutex);
      s.view.checksRunning = false;
      again = std::exchange(s.checksAgain, std::nullopt);
      // Switched off while they ran: what they saw then is the direct connection, as was asked for, and
      // no leak. The next connection has a check of its own; one that came up meanwhile is asked now.
      const bool dropped = input.on && (!s.view.wantOn || again == WPARAM{0});
      if (dropped) {
        for (const sovereign::tray::CheckId id : which) {
          if (IsProtectionCheck(id)) {
            s.view.checks[static_cast<std::size_t>(id)] = {};
          }
        }
      } else if (std::ranges::find(which, sovereign::tray::CheckId::Exit) != which.end()) {
        s.view.protectionChecked = static_cast<std::int64_t>(std::time(nullptr));
      }
      if (quiet && !dropped) {
        using sovereign::tray::CheckId;
        static constexpr std::array<std::pair<CheckId, const wchar_t*>, 3> kGuarded = {
            {{CheckId::Exit, L"выход через VPN"}, {CheckId::WebRtc, L"WebRTC"}, {CheckId::Ipv6, L"IPv6"}}};
        std::wstring trouble;
        for (const auto& [id, name] : kGuarded) {
          if (s.view.checks[static_cast<std::size_t>(id)].status == sovereign::tray::CheckResult::Status::Fail) {
            trouble += (trouble.empty() ? L"" : L", ") + std::wstring(name);
          }
        }
        // Said when it changes: the round every half hour found the same and kept quiet.
        if (trouble != s.protectionTrouble) {
          s.protectionTrouble = trouble;
          if (!trouble.empty()) {
            s.pendingProtectionAlert = std::move(trouble);
            alert = true;
          }
        }
      }
    }
    if (alert) {
      Wake();
    }
    post(kViewChangedMessage, 0);
    if (again) {
      post(kAutoCheckMessage, *again);
    }
  });
}

void RequestRoutingChange(RoutingChange change) {
  HWND window = nullptr;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    // What was said of a site was by the rules before this one - unless this one sends it itself.
    const auto& asked = shared.view.checks[static_cast<std::size_t>(sovereign::tray::CheckId::Route)];
    if (!asked.site.empty() && !(change.what == RoutingChange::What::AddRule &&
                                 (change.text == asked.site || change.text == '"' + asked.site + '"'))) {
      ForgetSite(shared);
    }
    ShowAsked(shared.view.routing, change);
    shared.pendingRouting.push_back(std::move(change));
    window = shared.window;
  }
  Wake();
  PostMessageW(window, kViewChangedMessage, 0, 0);
}

// An icon as a menu's bitmap: 32-bit with alpha, `size` pixels.
wil::unique_hbitmap MenuBitmap(HICON icon, int size) {
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = size;
  info.bmiHeader.biHeight = -size;  // top-down
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;
  void* bits = nullptr;
  const wil::unique_hdc dc(CreateCompatibleDC(nullptr));
  wil::unique_hbitmap bitmap(CreateDIBSection(dc.get(), &info, DIB_RGB_COLORS, &bits, nullptr, 0));
  if (!dc || !bitmap) {
    return {};
  }
  const auto old = wil::SelectObject(dc.get(), bitmap.get());
  DrawIconEx(dc.get(), 0, 0, icon, size, size, 0, nullptr, DI_NORMAL);
  return bitmap;
}

// A glyph of the icon font the window draws with (Segoe Fluent Icons; MDL2
// on Windows 10 - the same codes) as a menu's bitmap, light: the menus are
// dark (ForceDark, below). Drawn white on black, its coverage made the alpha.
wil::unique_hbitmap GlyphMenuIcon(const wchar_t* glyph) {
  const int size = GetSystemMetrics(SM_CXSMICON);
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = size;
  info.bmiHeader.biHeight = -size;  // top-down
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;
  void* bits = nullptr;
  const wil::unique_hdc dc(CreateCompatibleDC(nullptr));
  wil::unique_hbitmap bitmap(CreateDIBSection(dc.get(), &info, DIB_RGB_COLORS, &bits, nullptr, 0));
  if (!dc || !bitmap || bits == nullptr) {
    return {};
  }
  const auto oldBitmap = wil::SelectObject(dc.get(), bitmap.get());
  const auto font = [&](const wchar_t* face) {
    return wil::unique_hfont(CreateFontW(-size, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH,
                                         face));
  };
  wil::unique_hfont glyphs = font(L"Segoe Fluent Icons");
  {
    const auto probe = wil::SelectObject(dc.get(), glyphs.get());
    std::array<wchar_t, LF_FACESIZE> face{};
    GetTextFaceW(dc.get(), static_cast<int>(face.size()), face.data());
    if (std::wstring_view(face.data()) != L"Segoe Fluent Icons") {
      glyphs = font(L"Segoe MDL2 Assets");
    }
  }
  const auto oldFont = wil::SelectObject(dc.get(), glyphs.get());
  SetTextColor(dc.get(), RGB(255, 255, 255));
  SetBkMode(dc.get(), TRANSPARENT);
  RECT rc{0, 0, size, size};
  DrawTextW(dc.get(), glyph, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
  GdiFlush();
  constexpr std::uint32_t kInk = 235;  // the dark menus' text: near white
  for (std::uint32_t& pixel : std::span(static_cast<std::uint32_t*>(bits), static_cast<std::size_t>(size) * size)) {
    // In parentheses: windows.h's max macro, where NOMINMAX isn't set (clang-tidy in CI).
    const std::uint32_t alpha = (std::max)({pixel & 0xFFU, (pixel >> 8) & 0xFFU, (pixel >> 16) & 0xFFU});
    const std::uint32_t ink = kInk * alpha / 255;  // premultiplied
    pixel = (alpha << 24) | (ink << 16) | (ink << 8) | ink;
  }
  return bitmap;
}

// One of Windows' own icons (a program, a folder) as a menu's bitmap.
wil::unique_hbitmap StockMenuIcon(SHSTOCKICONID id) {
  SHSTOCKICONINFO info{};
  info.cbSize = sizeof info;
  if (FAILED(SHGetStockIconInfo(id, SHGSI_ICON | SHGSI_SMALLICON, &info))) {
    return {};
  }
  const wil::unique_hicon icon(info.hIcon);
  return MenuBitmap(icon.get(), GetSystemMetrics(SM_CXSMICON));
}

// A program's icon from its exe as a menu's bitmap, the menu's small icon
// size; Windows' plain program icon if the exe has none of its own (the
// windows' hosts: ApplicationFrameHost, TextInputHost).
wil::unique_hbitmap MenuIcon(const std::wstring& exe) {
  const int size = GetSystemMetrics(SM_CXSMICON);
  HICON extracted = nullptr;
  if (!exe.empty() && SUCCEEDED(SHDefExtractIconW(exe.c_str(), 0, 0, &extracted, nullptr, static_cast<UINT>(size))) &&
      extracted != nullptr) {
    const wil::unique_hicon icon(extracted);
    return MenuBitmap(icon.get(), size);
  }
  return StockMenuIcon(SIID_APPLICATION);
}

// The services' logos for a menu of them (ServiceCatalog's ids).
std::vector<wil::unique_hbitmap> ServiceMenuIcons(const std::vector<std::string>& ids) {
  std::vector<wil::unique_hbitmap> icons;
  icons.reserve(ids.size());
  for (const std::string& id : ids) {
    icons.push_back(sovereign::tray::ServiceMenuIcon(id, GetSystemMetrics(SM_CXSMICON)));
  }
  return icons;
}

// The words of the menu that is open, brought up to date while it is: Windows widens it for them.
struct LiveMenu {
  HMENU menu = nullptr;
  std::vector<std::wstring> shown;
  std::function<std::vector<std::wstring>()> words;
};
LiveMenu g_liveMenu;

void CALLBACK RefreshLiveMenu(HWND /*window*/, UINT /*message*/, UINT_PTR /*timer*/, DWORD /*now*/) {
  if (g_liveMenu.menu == nullptr || !g_liveMenu.words) {
    return;
  }
  const std::vector<std::wstring> words = g_liveMenu.words();
  bool changed = false;
  for (std::size_t i = 0; i < words.size() && i < g_liveMenu.shown.size(); ++i) {
    if (words[i] == g_liveMenu.shown[i]) {
      continue;
    }
    std::wstring text = sovereign::tray::MenuText(words[i]);
    MENUITEMINFOW item{};
    item.cbSize = sizeof item;
    item.fMask = MIIM_STRING;
    item.dwTypeData = text.data();
    changed = SetMenuItemInfoW(g_liveMenu.menu, static_cast<UINT>(i + 1), FALSE, &item) != FALSE || changed;
    g_liveMenu.shown[i] = words[i];
  }
  if (changed) {
    EnumThreadWindows(
        GetCurrentThreadId(),
        [](HWND window, LPARAM) -> BOOL {
          if (GetClassLongPtrW(window, GCW_ATOM) == 32768) {  // a menu's window
            InvalidateRect(window, nullptr, TRUE);
          }
          return TRUE;
        },
        0);
  }
}

// A popup menu of `items` at `at`: the one picked (its index), or nullopt.
// `icons`: a picture per item (none: no picture), alive while the menu is.
// `labels`: the items that only say something (grey, not picked); an empty
// item is a line between the others. `words`: the items anew, asked for while
// the menu is open - what's still being measured comes into it.
std::optional<std::size_t> PickFromMenu(HWND window, POINT at, const std::vector<std::wstring>& items, int checked,
                                        const std::vector<wil::unique_hbitmap>& icons = {},
                                        const std::vector<std::size_t>& labels = {},
                                        const std::function<std::vector<std::wstring>()>& words = {}) {
  wil::unique_hmenu menu(CreatePopupMenu());
  if (!menu) {
    return std::nullopt;
  }
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (items[i].empty()) {
      AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
      continue;
    }
    const bool label = std::find(labels.begin(), labels.end(), i) != labels.end();
    AppendMenuW(menu.get(),
                MF_STRING | (static_cast<int>(i) == checked ? MF_CHECKED : MF_UNCHECKED) | (label ? MF_GRAYED : 0),
                static_cast<UINT>(i + 1), sovereign::tray::MenuText(items[i]).c_str());
    if (i < icons.size() && icons[i]) {
      MENUITEMINFOW item{};
      item.cbSize = sizeof item;
      item.fMask = MIIM_BITMAP;
      item.hbmpItem = icons[i].get();
      SetMenuItemInfoW(menu.get(), static_cast<UINT>(i + 1), FALSE, &item);
    }
  }
  if (checked < 0 && icons.empty()) {  // nothing to put in the gutter: the words come to the edge, not 24 px in
    MENUINFO style{};
    style.cbSize = sizeof style;
    style.fMask = MIM_STYLE;
    style.dwStyle = MNS_NOCHECK;
    SetMenuInfo(menu.get(), &style);
  }
  UINT_PTR timer = 0;
  if (words) {
    g_liveMenu = {.menu = menu.get(), .shown = items, .words = words};
    timer = SetTimer(nullptr, 0, 250, RefreshLiveMenu);
  }
  SetForegroundWindow(window);
  const auto command = static_cast<UINT>(
      TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN, at.x, at.y, 0, window,
                     nullptr));
  if (words) {
    if (timer != 0) {
      KillTimer(nullptr, timer);
    }
    g_liveMenu = {};
  }
  if (command == 0 || command > items.size()) {
    return std::nullopt;
  }
  return command - 1;
}

// A rule's action, as the menus and the page say it (RouteRule::Action's order).
const std::vector<std::wstring>& RuleActions() {
  static const std::vector<std::wstring> actions = {L"напрямую", L"через VPN", L"блокировать", L"через WARP"};
  return actions;
}

void RequestRefresh(std::string id, bool direct = false) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingRefreshes.push_back({.what = std::move(id), .direct = direct});
  }
  Wake();
}

void RequestRelay(RelayChange change) {
  HWND window = nullptr;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    ShowAsked(shared.view, change);
    shared.pendingRelay.push_back(std::move(change));
    window = shared.window;
  }
  Wake();
  PostMessageW(window, kViewChangedMessage, 0, 0);
}

void RequestApps(sovereign::tray::AppsChange change) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingApps.push_back(std::move(change));
  }
  Wake();
}

bool SameName(const std::string& a, const std::string& b) {
  return CompareStringOrdinal(Widen(a).c_str(), -1, Widen(b).c_str(), -1, TRUE) == CSTR_EQUAL;
}

// The routing board's things (ui_content.h UiChip): the Russian sites, the
// services, then the sites and programs, last everything else - each in the
// bucket it goes to.
std::vector<sovereign::tray::UiChip> BoardOf(const View& v) {
  using sovereign::tray::ServiceRoute;
  using sovereign::tray::UiChip;
  const auto& r = v.routing;
  std::vector<UiChip> board;
  // What a block category has refused (the core counts it): "1 204", none while zero.
  const auto counted = [&v](const char* category) -> std::wstring {
    const auto it = v.blockCounts.find(category);
    if (it == v.blockCounts.end() || it->second == 0) {
      return {};
    }
    std::wstring digits = std::to_wstring(it->second);
    for (std::size_t at = digits.size(); at > 3; at -= 3) {
      digits.insert(at - 3, 1, L'\u00A0');
    }
    return digits;
  };
  if (r.russia) {
    // Counted only while it blocks: the core counts what the block's rules refused (a Direct way refuses nothing).
    board.push_back({.kind = UiChip::Kind::Russia, .index = 0, .bucket = static_cast<int>(*r.russia),
                     .text = L"Российские сайты",
                     .detail = *r.russia == sovereign::tray::RouteRule::Action::Block ? counted("russia") : std::wstring(),
                     .icon = {}, .logo = "russia"});
  }
  // (The filters - ads, trackers, cookie windows, malware - are the settings' "Фильтры" card's
  // since 05.12.2026, not chips here: the block's line points there.)
  for (std::size_t n = 0; n < r.services.size(); ++n) {
    const ServiceRoute& s = r.services[n];
    const auto* info = sovereign::tray::FindService(s.id);
    UiChip chip{.kind = UiChip::Kind::Service, .index = static_cast<int>(n), .bucket = sovereign::tray::kBucketWarp,
                .text = info != nullptr ? Widen(std::string(info->name)) : Widen(s.id), .detail = {}, .icon = {}, .logo = {}};
    if (info != nullptr) {
      chip.logo = info->id;
      if (s.way != ServiceRoute::Way::Country) {
        for (const std::string& app : sovereign::tray::ServiceApps(*info)) {
          chip.programs.push_back(Widen(app));
        }
      }
    }
    switch (s.way) {
      case ServiceRoute::Way::Warp: chip.vpnMeanwhile = sovereign::tray::WaitsViaVpn(r, s); break;
      case ServiceRoute::Way::Country:
        chip.bucket = sovereign::tray::kBucketProxy;
        chip.detail = Widen(sovereign::tray::CountryName(s.country));
        break;
      case ServiceRoute::Way::Direct: chip.bucket = sovereign::tray::kBucketDirect; break;
      case ServiceRoute::Way::Proxy: chip.bucket = sovereign::tray::kBucketProxy; break;
      case ServiceRoute::Way::Block: chip.bucket = sovereign::tray::kBucketBlock; break;
    }
    board.push_back(std::move(chip));
  }
  for (std::size_t n = 0; n < r.rules.size(); ++n) {
    const sovereign::tray::RouteRule& rule = r.rules[n];
    if (rule.pass) {  // under the block, by service (below)
      continue;
    }
    UiChip chip{.kind = UiChip::Kind::Rule, .index = static_cast<int>(n), .bucket = static_cast<int>(rule.action),
                .text = rule.name.empty() ? ShownHosts(sovereign::tray::RuleLabel(rule)) : Widen(rule.name), .detail = {},
                .icon = {}, .logo = {}};
    if (rule.processes.size() == 1 && rule.domains.empty() && rule.keywords.empty() && rule.ips.empty()) {
      for (const auto& [name, path] : v.programPaths) {
        if (SameName(name, rule.processes.front())) {
          chip.icon = Widen(path);
        }
      }
    }
    for (const std::string& program : rule.processes) {
      chip.programs.push_back(Widen(program));
    }
    board.push_back(std::move(chip));
  }
  // What's let through the block lists: a chip a service (or a site's own name), whichever rule
  // and however many times each came in (they piled up, 12.11.2026), its service's logo.
  for (const sovereign::tray::RouteRule& rule : r.rules) {
    if (!rule.pass) {
      continue;
    }
    for (const std::string& domain : rule.domains) {
      const std::wstring name = Widen(sovereign::tray::PassName(domain));
      auto chip = std::find_if(board.begin(), board.end(),
                               [&](const UiChip& c) { return c.kind == UiChip::Kind::Pass && c.text == name; });
      if (chip == board.end()) {
        const auto* service = sovereign::tray::ServiceOfSite(domain);
        board.push_back({.kind = UiChip::Kind::Pass, .index = 0, .bucket = sovereign::tray::kBucketBlock, .text = name,
                         .detail = {}, .icon = {}, .logo = service != nullptr ? std::string(service->id) : std::string()});
        chip = board.end() - 1;
      }
      const std::wstring site = Widen(domain);
      if ((L", " + chip->sites + L", ").find(L", " + site + L", ") == std::wstring::npos) {
        chip->sites += (chip->sites.empty() ? L"" : L", ") + site;
      }
    }
  }
  // A service's own app with a rule of its own in the same bucket (Telegram.exe
  // by Telegram, from before a service took its app in): nothing apart -
  // folded into the service's chip (UiChip::program), moved and removed with
  // it. In another bucket it's the app sent apart: shown.
  for (const UiChip& program : board) {
    if (program.kind != UiChip::Kind::Rule) {
      continue;
    }
    const sovereign::tray::RouteRule& rule = r.rules[static_cast<std::size_t>(program.index)];
    const auto* service = rule.processes.size() == 1 && rule.domains.empty() && rule.keywords.empty() && rule.ips.empty()
                              ? sovereign::tray::ServiceOfProgram(rule.processes.front())
                              : nullptr;
    const auto own = std::find_if(board.begin(), board.end(), [&](const UiChip& chip) {
      return service != nullptr && chip.kind == UiChip::Kind::Service && chip.bucket == program.bucket &&
             chip.program < 0 && r.services[static_cast<std::size_t>(chip.index)].id == service->id &&
             r.services[static_cast<std::size_t>(chip.index)].way != ServiceRoute::Way::Country;
    });
    if (own != board.end()) {
      own->program = program.index;
    }
  }
  std::vector<int> folded;
  for (const UiChip& chip : board) {
    if (chip.program >= 0) {
      folded.push_back(chip.program);
    }
  }
  std::erase_if(board, [&](const UiChip& chip) {
    return chip.kind == UiChip::Kind::Rule && std::find(folded.begin(), folded.end(), chip.index) != folded.end();
  });
  // In the bucket everything else goes to (ui_content.h UiChip::idle). In «в обход
  // блокировок» none: what's named «Напрямую» goes there without the race, a service
  // named there isn't sent through the VPN by itself (routing.cpp Effective). Before
  // 0.6.19 they were hidden as if they changed nothing: YouTube moved there was not seen.
  const int rest = r.finalDirect ? sovereign::tray::kBucketDirect : sovereign::tray::kBucketProxy;
  for (UiChip& chip : board) {
    if (chip.bucket != rest || (r.finalDirect && r.smart)) {
      continue;
    }
    if (chip.kind == UiChip::Kind::Russia) {
      // Where everything else goes: so do these, nothing to say - but for a
      // program sent another way (a browser through VPN while the rest is
      // direct): its Russian sites still go theirs (routing.cpp: Russia before
      // the programs, after the blocked ones), so it's shown.
      chip.idle = std::none_of(r.rules.begin(), r.rules.end(), [&](const sovereign::tray::RouteRule& rule) {
        const int way = static_cast<int>(rule.action);
        return !rule.processes.empty() && way != rest && way != sovereign::tray::kBucketBlock;
      });
    } else if (chip.kind == UiChip::Kind::Service) {
      // Through a country is an exception still; otherwise it goes where it would anyway.
      chip.idle = r.services[static_cast<std::size_t>(chip.index)].way != ServiceRoute::Way::Country;
    } else if (chip.kind == UiChip::Kind::Rule) {
      const sovereign::tray::RouteRule& rule = r.rules[static_cast<std::size_t>(chip.index)];
      chip.idle = !rule.processes.empty() && rule.domains.empty() && rule.keywords.empty() && rule.ips.empty();
    }
  }
  return board;
}

// A program for a bucket of the board: one with a window now, or an exe
// picked from a file - its rule added, its exe kept for the icon. `note`: a
// grey line said first (empty: none).
void AddProgram(HWND window, POINT at, int bucket, const std::wstring& note = {});

struct RunningApp {
  std::string name;  // the exe's, what the rule matches
  std::string path;  // the exe's full path, for its icon
};

// A Microsoft Store (UWP) app has no top-level window of its own: the one on
// the screen belongs to ApplicationFrameHost, and the app - the process whose
// name a rule has to match - is behind it, in a child window. Its pid, or 0
// if there is none (the app is suspended: its frame is a ghost).
DWORD ProcessBehindFrame(HWND frame, DWORD frameProcess) {
  struct Search {
    DWORD frameProcess;
    DWORD found;
  } search{frameProcess, 0};
  EnumChildWindows(
      frame,
      [](HWND child, LPARAM context) -> BOOL {
        // EnumChildWindows hands its context back as an LPARAM - the cast is the API's shape.
        auto* const found = reinterpret_cast<Search*>(context);  // NOLINT(performance-no-int-to-ptr)
        DWORD pid = 0;
        GetWindowThreadProcessId(child, &pid);
        if (pid != 0 && pid != found->frameProcess) {
          found->found = pid;
          return FALSE;
        }
        return TRUE;
      },
      reinterpret_cast<LPARAM>(&search));
  return search.found;
}

// The programs with a visible window - what "add from running" offers -
// sorted by name, without duplicates and without the ones already listed. A
// Store app is listed under its own exe, not under its frame host's.
std::vector<RunningApp> RunningApps(const std::vector<std::string>& listed) {
  std::vector<RunningApp> names;
  EnumWindows(
      [](HWND w, LPARAM out) -> BOOL {
        if (!IsWindowVisible(w) || GetWindowTextLengthW(w) == 0 || GetWindow(w, GW_OWNER) != nullptr) {
          return TRUE;
        }
        DWORD pid = 0;
        GetWindowThreadProcessId(w, &pid);
        if (pid == GetCurrentProcessId()) {
          return TRUE;
        }
        std::wstring full = ProcessExePath(pid);
        if (full.empty()) {
          return TRUE;
        }
        std::string name = Narrow(full.substr(full.find_last_of(L'\\') + 1));
        if (SameName(name, "ApplicationFrameHost.exe")) {
          const DWORD app = ProcessBehindFrame(w, pid);
          full = app != 0 ? ProcessExePath(app) : std::wstring();
          if (full.empty()) {
            return TRUE;  // a ghost frame, or an app that can't be read: the host's name would match nothing
          }
          name = Narrow(full.substr(full.find_last_of(L'\\') + 1));
        }
        // EnumWindows hands its context back as an LPARAM - the cast is the API's shape.
        reinterpret_cast<std::vector<RunningApp>*>(out)->push_back(  // NOLINT(performance-no-int-to-ptr)
            {std::move(name), Narrow(full)});
        return TRUE;
      },
      reinterpret_cast<LPARAM>(&names));
  std::sort(names.begin(), names.end(), [](const RunningApp& a, const RunningApp& b) {
    return CompareStringOrdinal(Widen(a.name).c_str(), -1, Widen(b.name).c_str(), -1, TRUE) == CSTR_LESS_THAN;
  });
  names.erase(std::unique(names.begin(), names.end(),
                          [](const RunningApp& a, const RunningApp& b) { return SameName(a.name, b.name); }),
              names.end());
  std::erase_if(names, [&](const RunningApp& n) {
    return std::any_of(listed.begin(), listed.end(), [&](const std::string& l) { return SameName(n.name, l); });
  });
  if (names.size() > kMenuMaxItems) {
    names.resize(kMenuMaxItems);
  }
  return names;
}

// "Add exe...": the full path of an exe the user picks (the rule keeps only
// its name; the path is for the icon).
std::optional<std::wstring> PickExe(HWND window) {
  try {
    const auto dialog = wil::CoCreateInstance<IFileOpenDialog>(CLSID_FileOpenDialog);
    const COMDLG_FILTERSPEC filter{L"Программы", L"*.exe"};
    THROW_IF_FAILED(dialog->SetFileTypes(1, &filter));
    THROW_IF_FAILED(dialog->SetTitle(L"Приложение для правила Sovereign"));
    const HRESULT shown = dialog->Show(window);
    if (shown == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
      return std::nullopt;
    }
    THROW_IF_FAILED(shown);
    wil::com_ptr<IShellItem> item;
    THROW_IF_FAILED(dialog->GetResult(&item));
    wil::unique_cotaskmem_string name;
    THROW_IF_FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &name));
    return std::wstring(name.get());
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("the file dialog failed");
    return std::nullopt;
  }
}

View CurrentView() {
  const std::scoped_lock lock(State().mutex);
  return State().view;
}

// "Из запущенных": a menu of the programs with a window, opened under the
// window's button; the pick is added to the list.
void AddFromRunning(HWND window, POINT at) {
  const View view = CurrentView();
  const std::vector<RunningApp> running = RunningApps(view.apps);
  wil::unique_hmenu menu(CreatePopupMenu());
  if (!menu) {
    return;
  }
  for (std::size_t i = 0; i < running.size(); ++i) {
    AppendMenuW(menu.get(), MF_STRING, kMenuAddRunning + static_cast<UINT>(i),
                sovereign::tray::MenuText(Widen(running[i].name)).c_str());
  }
  if (running.empty()) {
    AppendMenuW(menu.get(), MF_STRING | MF_GRAYED, 0, L"нет подходящих окон");
  }
  // Without the foreground switch the menu doesn't close on an outside click
  // (documented TrackPopupMenu behavior for notification-area UI).
  SetForegroundWindow(window);
  const auto command = static_cast<UINT>(
      TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN, at.x, at.y, 0, window,
                     nullptr));
  PostMessageW(window, WM_NULL, 0, 0);
  if (command >= kMenuAddRunning && command < kMenuAddRunning + running.size()) {
    const RunningApp& pick = running[command - kMenuAddRunning];
    RequestApps({.mode = {}, .add = {{pick.name, pick.path}}, .remove = {}});
  }
}

void AddExe(HWND window) {
  if (const auto path = PickExe(window)) {
    RequestApps({.mode = {}, .add = {{Narrow(path->substr(path->find_last_of(L'\\') + 1)), Narrow(*path)}}, .remove = {}});
  }
}

// A program picked: one with a window now (not of `listed`), or an exe from
// a file; `note`: a grey line said first (empty: none). Nullopt: none picked.
std::optional<RunningApp> PickProgram(HWND window, POINT at, const std::vector<std::string>& listed,
                                      const std::wstring& note) {
  const std::vector<RunningApp> running = RunningApps(listed);
  std::vector<std::wstring> items;
  std::vector<wil::unique_hbitmap> icons;
  items.reserve(running.size() + 3);
  icons.reserve(running.size() + 3);
  const std::size_t skip = note.empty() ? 0 : 2;  // the note and a line under it
  if (skip > 0) {
    items.push_back(note);
    items.emplace_back();
    icons.emplace_back();
    icons.emplace_back();
  }
  for (const RunningApp& app : running) {
    items.push_back(Widen(app.name));
    icons.push_back(MenuIcon(Widen(app.path)));
  }
  icons.push_back(StockMenuIcon(SIID_FOLDER));
  items.emplace_back(L"Файл .exe…");
  const auto picked =
      PickFromMenu(window, at, items, -1, icons, skip > 0 ? std::vector<std::size_t>{0} : std::vector<std::size_t>{});
  if (!picked || *picked < skip) {
    return std::nullopt;
  }
  if (const std::size_t app = *picked - skip; app < running.size()) {
    return running[app];
  }
  if (const auto exe = PickExe(window)) {
    return RunningApp{.name = Narrow(exe->substr(exe->find_last_of(L'\\') + 1)), .path = Narrow(*exe)};
  }
  return std::nullopt;
}

void AddProgram(HWND window, POINT at, int bucket, const std::wstring& note) {
  const View view = CurrentView();
  std::vector<std::string> named;  // on the board already, as programs or as services' apps
  for (const auto& rule : view.routing.rules) {
    named.insert(named.end(), rule.processes.begin(), rule.processes.end());
  }
  for (const auto& service : view.routing.services) {
    if (const auto* info = sovereign::tray::FindService(service.id)) {
      const std::vector<std::string> apps = sovereign::tray::ServiceApps(*info);
      named.insert(named.end(), apps.begin(), apps.end());
    }
  }
  if (const auto app = PickProgram(window, at, named, note)) {
    RequestRoutingChange({.what = RoutingChange::What::AddRule, .on = false, .value = bucket, .rule = 0, .service = {},
                          .text = app->name, .path = app->path});
  }
}

void RequestUrlTest() {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingUrlTest = true;
  }
  Wake();
}

void RequestSpeed(std::string tag) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingSpeed = std::move(tag);
  }
  Wake();
}

void RequestTraces(std::vector<TraceAsk> asks) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    std::ranges::move(asks, std::back_inserter(shared.pendingTraces));
  }
  Wake();
}

// The DNS servers timed again, if their times are older than `seconds` and the VPN is on.
void WantDnsTimes(const View& view, std::int64_t seconds) {
  if (view.display != Display::On || view.dnsWanted || view.dnsFresh.pending ||
      std::time(nullptr) - view.dnsAskedAt < seconds) {
    return;
  }
  // The worker's answer to a wake brings the window here again: not at once, whatever the answer was.
  static std::uint64_t last = 0;  // the window's thread only
  const std::uint64_t tick = GetTickCount64();
  if (last != 0 && tick - last < 1000) {
    return;
  }
  last = tick;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingDns = true;
  }
  Wake();
}

void RequestProtocol(std::string tag) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingProtocol = std::move(tag);
  }
  Wake();
}

void RequestChoice(std::string id, ConfigChoice choice) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingChoices.emplace_back(std::move(id), choice);
  }
  Wake();
}

// The refresh interval of a configuration from a menu: the server's, a few
// usual ones - the hours picked (0 = the server's) - or kCustomPeriod, for a
// number typed in place; nullopt when the menu was dismissed.
constexpr int kCustomPeriod = -1;
constexpr int kNoPeriod = -2;  // "only by the button": refreshing by itself off
std::optional<int> ChooseRefreshPeriod(HWND window, POINT at, const View::ProfileView& profile) {
  wil::unique_hmenu menu(CreatePopupMenu());
  if (!menu) {
    return std::nullopt;
  }
  static constexpr std::array<int, 8> kHours = {0, 1, 3, 6, 12, 24, 48, 168};
  const auto name = [](int hours) {
    return hours % 24 == 0 && hours >= 24 ? std::format(L"{} сут", hours / 24) : std::format(L"{} ч", hours);
  };
  for (std::size_t i = 0; i < kHours.size(); ++i) {
    const int hours = kHours[i];
    const std::wstring label = hours == 0 ? L"Как советует сервер (" + name(profile.serverHours) + L")"
                                          : L"Каждые " + name(hours);
    AppendMenuW(menu.get(), MF_STRING | (profile.autoUpdate && profile.userHours == hours ? MF_CHECKED : MF_UNCHECKED),
                static_cast<UINT>(i + 1), label.c_str());
  }
  const bool custom = std::find(kHours.begin(), kHours.end(), profile.userHours) == kHours.end();
  constexpr UINT kOther = 100;
  const std::wstring other = custom ? L"Свой: каждые " + name(profile.userHours) + L"…" : std::wstring(L"Свой период…");
  AppendMenuW(menu.get(), MF_STRING | (profile.autoUpdate && custom ? MF_CHECKED : MF_UNCHECKED), kOther, other.c_str());
  constexpr UINT kOff = 101;
  AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu.get(), MF_STRING | (profile.autoUpdate ? MF_UNCHECKED : MF_CHECKED), kOff,
              L"Выключено: только кнопкой «Обновить»");
  SetForegroundWindow(window);
  const auto command = static_cast<UINT>(
      TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN, at.x, at.y, 0, window,
                     nullptr));
  if (command >= 1 && command <= kHours.size()) {
    return kHours[command - 1];
  }
  if (command == kOther) {
    return kCustomPeriod;
  }
  if (command == kOff) {
    return kNoPeriod;
  }
  return std::nullopt;
}

// A country's name in Russian, as everything else on the window: from the
// client's own table first ("Германия" even on an English Windows, beside a
// Russian city), else as the system says it; the code itself if neither knows it.
std::wstring CountryName(const std::wstring& code) {
  if (code.size() != 2) {
    return code;
  }
  if (std::wstring own = Widen(sovereign::tray::CountryName(Narrow(code))); own != code) {
    return own;
  }
  // Windows 10 1709+, and the SDK declares it only when built for that:
  // looked up at run time instead.
  using GetGeoInfoExFn = int(WINAPI*)(PWSTR, GEOTYPE, PWSTR, int);
  // Through an integer, as go_core.cpp's ResolveExport: clang rejects a
  // direct FARPROC-to-function cast.
  static const auto getGeoInfoEx = reinterpret_cast<GetGeoInfoExFn>(  // NOLINT(performance-no-int-to-ptr)
      reinterpret_cast<std::uintptr_t>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetGeoInfoEx")));
  if (getGeoInfoEx == nullptr) {
    return code;
  }
  std::wstring location = code;
  wchar_t name[128]{};
  const int n = getGeoInfoEx(location.data(), GEO_FRIENDLYNAME, name, static_cast<int>(std::size(name)));
  return n > 1 ? std::wstring(name) : code;
}

// "запись: …": a menu of what the core may write to the log; a pick restarts
// the box (the effective config changes).
void ChooseLogLevel(HWND window, POINT at) {
  const View view = CurrentView();
  wil::unique_hmenu menu(CreatePopupMenu());
  if (!menu) {
    return;
  }
  constexpr UINT kFirst = 1;
  static constexpr std::array<std::pair<std::string_view, const wchar_t*>, 5> kItems = {{
      {"", L"Как в конфиге"},
      {"debug", L"Всё, с отладкой (debug)"},
      {"info", L"Обычное (info)"},
      {"warn", L"Предупреждения и ошибки (warn)"},
      {"error", L"Только ошибки (error)"},
  }};
  for (std::size_t i = 0; i < kItems.size(); ++i) {
    const UINT checked = kItems[i].first == view.logLevel ? MF_CHECKED : MF_UNCHECKED;
    AppendMenuW(menu.get(), MF_STRING | checked, kFirst + static_cast<UINT>(i), kItems[i].second);
  }
  AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu.get(), MF_STRING | MF_GRAYED, 0, L"Смена перезапускает подключение");
  SetForegroundWindow(window);
  const auto command = static_cast<UINT>(
      TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN, at.x, at.y, 0, window,
                     nullptr));
  PostMessageW(window, WM_NULL, 0, 0);
  if (command >= kFirst && command < kFirst + kItems.size()) {
    {
      auto& shared = State();
      const std::scoped_lock lock(shared.mutex);
      shared.pendingLogLevel = std::string(kItems[command - kFirst].first);
    }
    Wake();
  }
}

// The window's size the user gave a page (the window's drag, its double click's reset: 0s).
void RequestPageSize(UiPage page, sovereign::tray::UiPageSize size) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingPageSizes.emplace_back(page, size);
  }
  Wake();
}

sovereign::tray::Updater* g_updater = nullptr;  // the UI thread's; the updater has its own
// What the updater does unasked: the UI thread's copy of tray.json's, which
// the worker keeps (pendingUpdates) - a pick acts at once, before it's saved.
sovereign::tray::UpdateMode g_updateMode = sovereign::tray::UpdateMode::Check;
int g_updateQuietMinutes = static_cast<int>(sovereign::tray::kQuietInput.count());  // likewise (pendingUpdateQuiet)
bool g_installerLaunched = false;  // the installer is on its way: from the ask till it closes this tray
std::string g_autoInstalled;       // the version whose installer ran already, this tray's or the one before's
// The last time the box carried more than kBusyBytesPerSecond, as the UI
// thread saw it; from the tray's start, so quiet needs that long watched.
auto g_lastTraffic = std::chrono::steady_clock::now();

// What there is to do about the update (NextUpdateStep). `quiet`: nobody would notice now; the
// window says false - what it shows is the wait.
sovereign::tray::UpdateStep UpdateStepOf(const sovereign::tray::Updater::State& update, bool quiet) {
  using Status = sovereign::tray::Updater::Status;
  sovereign::tray::UpdateScene scene{};
  scene.mode = g_updateMode;
  scene.available = update.status == Status::Available;
  scene.ready = update.status == Status::Ready;
  scene.failed = !update.error.empty();
  scene.asked = update.asked;
  scene.tried = update.latest == g_autoInstalled;
  scene.launched = g_installerLaunched;
  scene.installing = AnyInstalling();
  scene.quiet = quiet;
  return sovereign::tray::NextUpdateStep(scene);
}

// Where the version an installer is launched for is kept, for the tray after it (RememberTried).
std::wstring TriedUpdatePath() { return (sovereign::tray::DataDir() / L"update.tried").wstring(); }

// The local network's list as the settings show it - the index a click on
// it carries is into this.
std::vector<sovereign::tray::LanEntry> LanEntriesOf(const View& v) {
  return sovereign::tray::LanEntries(v.lanDevices, v.lanAllowed);
}

// A support report asked for while the box runs: written once a fresh test
// of the servers is over (View::delaysRound moves past `round`) - not from
// whatever the last test said, hours ago.
struct PendingReport {
  std::string profileId;
  HWND owner = nullptr;
  std::uint64_t round = 0;
};
std::optional<PendingReport> g_pendingReport;

// The leaks as one line - DNS, WebRTC, IPv6: the worst of the three, what
// each said in the detail, the way out of the first that failed. "Нет" is
// all a user needs to read; the names come only with something wrong.
sovereign::tray::UiCheck LeaksLine(const View& v) {
  using sovereign::tray::CheckId;
  using sovereign::tray::CheckResult;
  using sovereign::tray::UiCheck;
  using Status = CheckResult::Status;
  static constexpr std::array<std::pair<CheckId, const char*>, 3> kParts = {
      {{CheckId::DnsLeak, "DNS"}, {CheckId::WebRtc, "WebRTC"}, {CheckId::Ipv6, "IPv6"}}};
  UiCheck line{.title = L"Утечки",
               .summary = {},
               .detail = {},
               .status = UiCheck::Status::NotRun,
               .hint = L"Не уходит ли что-то мимо VPN: DNS-запросы (кто узнаёт адреса сайтов), WebRTC (адрес, "
                       L"который браузер может выдать сайту) и IPv6. «Нет» — всё идёт как надо.",
               .fix = UiCheck::Fix::None,
               .site = {},
               .siteWay = -1};
  bool any = false;
  bool running = false;
  std::string failed;
  std::string warned;
  std::string detail;
  for (const auto& [id, name] : kParts) {
    const CheckResult& r = v.checks[static_cast<std::size_t>(id)];
    if (r.status == Status::NotRun) {
      continue;
    }
    any = true;
    if (r.status == Status::Running) {
      running = true;
      continue;
    }
    detail += std::format("{}{}: {} — {}", detail.empty() ? "" : "\n", name, r.summary, r.detail);
    if (r.status == Status::Fail) {
      failed += std::format("{}{}", failed.empty() ? "" : ", ", name);
      if (line.fix == UiCheck::Fix::None) {
        line.fix = static_cast<UiCheck::Fix>(r.fix);
      }
    } else if (r.status == Status::Warn) {
      warned += std::format("{}{}", warned.empty() ? "" : ", ", name);
    }
  }
  line.detail = Widen(detail);
  if (running) {
    line.status = UiCheck::Status::Running;
    line.summary = L"проверяю…";
  } else if (!any) {
    line.status = UiCheck::Status::NotRun;
  } else if (!failed.empty()) {
    line.status = UiCheck::Status::Fail;
    line.summary = L"есть: " + Widen(failed);
  } else if (!warned.empty()) {
    line.status = UiCheck::Status::Warn;
    line.summary = L"неясно: " + Widen(warned);
  } else {
    line.status = UiCheck::Status::Ok;
    line.summary = L"нет";
  }
  return line;
}

// Which configuration a tag came from (its id; empty: not told), and the tag it had there.
std::pair<std::string, std::string> OriginOf(const View& v, const std::string& tag) {
  const View::ProfileView* plain = nullptr;
  for (const View::ProfileView& profile : v.profiles) {
    if (!profile.enabled) {
      continue;
    }
    for (const View::ServerView& server : profile.servers) {
      if (server.tag == tag) {
        plain = plain != nullptr ? plain : &profile;
      } else if (sovereign::tray::IsRenamedTag(tag, server.tag, profile.name)) {
        return {profile.id, server.tag};
      }
    }
  }
  return {plain != nullptr ? plain->id : std::string(), tag};
}

// How to ask where the road to a way is cut: by way of one that works, to tell a cut on the road from a
// server that is down - one of the same server first (it answers there), then of the same configuration;
// another provider's is never asked to connect to this one's.
TraceAsk TraceAskOf(const View& v, std::size_t way) {
  TraceAsk ask{.tag = v.protocols[way]};
  const auto hostOf = [&v](const std::string& tag) {
    const auto it = v.serverTitles.find(tag);
    return it == v.serverTitles.end() ? std::string() : it->second.host;
  };
  const std::string host = hostOf(ask.tag);
  const std::string origin = OriginOf(v, ask.tag).first;
  for (std::size_t i = 0; i < v.protocols.size() && i < v.delays.size(); ++i) {
    const std::string& tag = v.protocols[i];
    const std::optional<sovereign::tray::Delay>& delay = v.delays[i];
    if (i == way || !delay || delay->state != sovereign::tray::Delay::State::Ok || hostOf(tag).empty()) {
      continue;  // a group has no host of its own
    }
    if (hostOf(tag) == host) {
      ask.via = tag;
      ask.viaSameHost = true;
      break;
    }
    if (ask.via.empty() && !origin.empty() && OriginOf(v, tag).first == origin) {
      ask.via = tag;
    }
  }
  return ask;
}

// What the window shows, from the worker's view.
UiContent ContentFrom(const View& v) {
  UiContent c;
  if (v.profiles.empty()) {
    c.clipboardOffer = ClipboardOffer();
  }
  c.display = v.display;
  c.on = v.wantOn;
  c.onSince = v.onSince;
  c.down = v.down;
  c.up = v.up;
  c.flowVpn = v.flowVpn;
  c.flowDirect = v.flowDirect;
  c.flowWarp = v.flowWarp;
  c.blockedCount = v.blockedCount;
  for (const auto& [category, count] : v.blockCounts) {
    c.blockedTotal += count;
    if (category != "russia") {
      c.blockedByFilters += count;
    }
  }
  c.blockedSince = v.blockedSince;
  c.blockedMinutes = v.blockedMinutes;
  c.blockedJustNow = v.blockWho.recent.size();
  if (v.routing.russia == sovereign::tray::RouteRule::Action::Block) {  // the Russian sites' block's, as long as it is one
    c.blockedJustNow += v.blockWho.recentRussia.size();
  }
  c.blockedKnown = v.blockedKnown;
  c.blockedFrom = v.blockedFrom;
  for (const std::string& name : v.passed) {
    c.passedNames.push_back(ShownHosts(name));
  }
  c.passedAt = v.passedAt;
  for (const std::string& name : v.blockedAds) {
    if (c.blockedLately.size() == 3) {
      break;
    }
    c.blockedLately.push_back(ShownHosts(name));
  }
  c.error = v.display == Display::Error ? Widen(v.error) : std::wstring();
  c.pipeStranger = v.pipeStranger;
  c.hasConfig = v.hasConfig;
  c.combineError = Widen(v.combineError);
  for (const std::string& note : v.combineNotes) {
    c.combineNotes.push_back(Widen(note));
  }
  const auto hours = [](int h) {
    return h % 24 == 0 && h >= 24 ? std::format(L"{} сут", h / 24) : std::format(L"{} ч", h);
  };
  for (const View::ProfileView& profile : v.profiles) {
    sovereign::tray::UiProfile shown;
    shown.id = profile.id;
    shown.name = Widen(profile.name);
    shown.enabled = profile.enabled;
    shown.subscription = !profile.url.empty();
    shown.ownHost = Widen(profile.ownHost);
    if (profile.own) {
      shown.own = sovereign::tray::ScreenOf(FlowOf(profile.id), *profile.own, !profile.url.empty(),
                                            !profile.own->protocols.empty(), v.display == Display::On,
                                            static_cast<std::int64_t>(std::time(nullptr)));
      const OwnShare share = ShareOf(profile.id);
      shown.share.busy = share.busy;
      shown.share.read = share.read;
      shown.share.error = Widen(share.error);
      for (const sovereign::tray::ServerLink& link : share.links) {
        shown.share.links.push_back({.label = Widen(link.label),
                                     .name = Widen(link.name),
                                     .where = Widen(link.where),
                                     .link = link.link,
                                     .kind = static_cast<int>(link.kind)});
      }
    }
    shown.failed = !profile.error.empty();
    shown.host = sovereign::tray::UrlHost(Widen(profile.url));
    shown.updated = profile.lastRefresh ? FreshTime(profile.lastRefresh) : L"ещё не загружена";
    shown.autoUpdate = profile.autoUpdate;
    shown.period = profile.userHours > 0
                       ? L"каждые " + hours(profile.userHours)
                       : L"каждые " + hours(profile.serverHours);
    shown.error = Widen(profile.error);
    shown.edited = profile.edited;
    shown.waiting = profile.waiting;
    shown.choiceError = Widen(profile.choiceError);
    shown.configError = Widen(profile.configError);
    shown.configSaves = profile.configSaves;
    shown.heldBack = profile.heldBack;
    shown.refreshing = profile.refreshing;
    shown.usage = Widen(sovereign::tray::UsageLine(profile.trafficUsed, profile.trafficTotal, profile.expire,
                                                   std::time(nullptr), UtcOffsetMinutes()));
    if (profile.trafficUsed > 0 || profile.trafficTotal > 0) {
      shown.trafficUsed = Widen(sovereign::tray::BytesText(profile.trafficUsed));
    }
    if (profile.trafficTotal > 0) {
      shown.trafficTotal = Widen(sovereign::tray::BytesText(profile.trafficTotal));
      // clamp, not min: windows.h's min macro breaks std::min here (CI's clang-tidy).
      shown.trafficShare = std::clamp(static_cast<float>(static_cast<double>(profile.trafficUsed) /
                                                         static_cast<double>(profile.trafficTotal)),
                                      0.0f, 1.0f);
    }
    // Paid till: what the panel said, else what the user did (their own server).
    if (const std::int64_t till = profile.expire > 0 ? profile.expire : profile.paidTill; till > 0) {
      shown.paidTill = Widen(sovereign::tray::DateText(till, UtcOffsetMinutes()));
      shown.daysLeft = static_cast<int>(sovereign::tray::DaysLeft(till, std::time(nullptr)));
      shown.paidByHand = profile.expire == 0;
    }
    shown.serverCount = profile.servers.size();
    shown.support = !profile.supportUrl.empty();
    if (!profile.via.empty()) {
      const auto through = std::find_if(v.profiles.begin(), v.profiles.end(),
                                        [&](const View::ProfileView& p) { return p.id == profile.via; });
      shown.via = through != v.profiles.end() ? Widen(through->name) : std::wstring(L"удалённая конфигурация");
      shown.viaBroken = through == v.profiles.end() || !through->enabled || !through->via.empty();
    }
    for (const std::string& note : profile.mergeNotes) {
      shown.mergeNotes.push_back(Widen(note));
    }
    std::size_t off = 0;
    for (const View::ServerView& server : profile.servers) {
      shown.servers.push_back({.name = Widen(server.line.name),
                               .label = Widen(server.line.detail),
                               .enabled = server.enabled,
                               .tag = Widen(server.tag)});
      off += server.enabled ? 0 : 1;
    }
    // The list's line in plain words: the tab already says what it is (12.11.2026: "нихуя не
    // понимаю"), so where it comes from, how many servers, how fresh.
    const std::size_t on = profile.servers.size() - off;
    std::wstring detail = std::format(L"{} {}", on, sovereign::tray::ServersWord(static_cast<std::int64_t>(on)));
    if (off > 0) {
      detail += std::format(L", {} выкл.", off);
    }
    if (!shown.ownHost.empty()) {
      detail.insert(0, shown.ownHost + L" · ");
    } else if (!shown.subscription) {
      detail.insert(0, L"свой конфиг · ");
    }
    if (!shown.ownHost.empty() && profile.servers.empty()) {
      // Its own server, not set up: "выключена · 0 серверов" read as broken; it's a step not taken yet.
      detail = shown.ownHost + L" · VPN ещё не поставлен";
    } else if (!profile.enabled) {
      detail.insert(0, L"выключена · ");
    } else if (shown.refreshing) {
      if (profile.servers.empty()) {
        detail = L"скачивается…";
      } else {
        detail += L" · скачивается…";
      }
    } else if (shown.waiting) {
      detail += L" · новая версия ждёт";
    } else if (shown.failed) {
      detail += L" · не обновилась";
    } else if (shown.subscription) {
      detail += profile.lastRefresh ? L" · обновлена " + shown.updated : L" · ещё не загружена";
    }
    shown.detail = std::move(detail);
    // In trouble: said on the main screen, the first subscription that is.
    // Its servers' measurements by the running config's tags (its own, or
    // "<tag> · <configuration>" where combine renamed a clash).
    // The user's own network bad: its servers' numbers are that, not theirs - no blame on them.
    if (!profile.url.empty() && profile.enabled && c.trouble.empty() && v.localNetwork.empty()) {
      std::size_t measured = 0;
      std::size_t failed = 0;
      for (const View::ServerView& server : profile.servers) {
        for (std::size_t i = 0; server.enabled && i < v.protocols.size() && i < v.delays.size(); ++i) {
          if (sovereign::tray::IsRenamedTag(v.protocols[i], server.tag, profile.name) && v.delays[i]) {
            // A first failure isn't counted either way until the recheck says.
            const sovereign::tray::Delay& d = *v.delays[i];
            const bool down = d.state == sovereign::tray::Delay::State::Failed && d.failedInRow >= 2;
            measured += d.state == sovereign::tray::Delay::State::Ok || down ? 1 : 0;
            failed += down ? 1 : 0;
            break;
          }
        }
      }
      const std::string trouble = sovereign::tray::SubscriptionTrouble(
          profile.servers.size(), measured, failed, !profile.error.empty(), profile.trafficUsed, profile.trafficTotal,
          profile.expire, std::time(nullptr));
      if (!trouble.empty()) {
        c.trouble = L"«" + Widen(profile.name) + L"»: " + Widen(trouble);
        if (!profile.error.empty() && trouble == "подписка не обновляется") {
          c.trouble += L" — " + Widen(profile.error);  // why, said where it's looked at
        }
        c.troubleProfile = static_cast<int>(c.profiles.size());  // this one's index, before it's added
        c.troubleSupport = !profile.supportUrl.empty();
      }
    }
    c.profiles.push_back(std::move(shown));
  }
  // The checks' four lines (ui_content.h kCheck*): what the internet sees of the VPN and the leaks as one -
  // the overview's, where an address goes - the routing page's, seen in the network - the settings'. The
  // user's own address is found unseen: the others are judged against it.
  using sovereign::tray::CheckId;
  using sovereign::tray::UiCheck;
  const auto line = [&](CheckId id, const wchar_t* title, const wchar_t* hint) {
    const auto& result = v.checks[static_cast<std::size_t>(id)];
    return UiCheck{.title = title,
                   .summary = ShownHosts(result.summary),
                   .detail = ShownHosts(result.detail),
                   .status = static_cast<UiCheck::Status>(result.status),
                   .hint = hint,
                   .fix = result.status == sovereign::tray::CheckResult::Status::Fail
                              ? static_cast<UiCheck::Fix>(result.fix)
                              : UiCheck::Fix::None,
                   .site = ShownHosts(result.site),
                   .siteWay = result.siteWay,
                   .end = static_cast<UiCheck::End>(result.siteEnd),
                   .canPass = result.siteFilter != "malware",
                   .program = result.program,
                   .icon = Widen(result.exe)};
  };
  c.checks.push_back(line(CheckId::Exit, L"Выход через VPN",
                          L"Какой адрес и страну видят сайты, которые идут через VPN. Должен быть адрес сервера, а "
                          L"не твой."));
  c.checks.push_back(LeaksLine(v));
  c.checks.push_back(line(CheckId::Route, L"Куда пойдёт сайт или программа?",
                          L"Введи адрес — клиент откроет его и спросит ядро, как он пошёл: напрямую, через VPN, через "
                          L"WARP или заблокирован, и по какому правилу. Программу — скажет по правилам и по тому, что у "
                          L"неё открыто сейчас."));
  if (v.routeOn != v.wantOn) {  // asked with the VPN the other way: no answer to what is now
    UiCheck& route = c.checks.back();
    route.status = UiCheck::Status::NotRun;
    route.summary.clear();
    route.detail.clear();
    route.site.clear();
    route.siteWay = -1;
    route.end = UiCheck::End::None;
    route.program = false;
    route.icon.clear();
  }
  c.checks.push_back(line(CheckId::Exposure, L"Виден ли компьютер в сети",
                          L"Включён ли брандмауэр, блокирует ли он входящие, работают ли службы общего доступа. "
                          L"Показывает, что видно другим устройствам в Wi-Fi. Проверяется сам после подключения."));
  c.checksRunning = v.checksRunning;
  if (v.wantOn && v.protectionChecked > 0) {
    c.protectionMinutes = static_cast<int>(std::max<std::int64_t>(0, (std::time(nullptr) - v.protectionChecked) / 60));
  }
  using sovereign::tray::RoutingSettings;
  const RoutingSettings& r = v.routing;
  c.routing.russia = r.russia ? static_cast<int>(*r.russia) : -1;
  c.routing.blockAds = r.blockAds;
  c.routing.cookieWindows = r.cookieWindows;
  c.routing.trackers = r.trackers;
  c.routing.malware = r.malware;
  c.routing.closeDoh = r.closeDoh;
  c.routing.quic = static_cast<int>(r.quic);
  c.routing.quicBlocked = v.quicBlocked;
  c.routing.hysteriaMbps = r.hysteriaMbps;
  c.routing.finalDirect = r.finalDirect;
  c.routing.smart = r.finalDirect && r.smart;
  for (const std::string_view id : sovereign::tray::SmartViaVpnServices(r)) {
    if (const auto* info = sovereign::tray::FindService(id); info != nullptr) {
      c.routing.smartVpn.emplace_back(std::string(info->id), Widen(std::string(info->name)));
    }
  }
  // What went directly, through the VPN and through WARP lately, off the box's own tracker (the
  // board's "сейчас:"): the client's probes and a smart race's losing way are not in it, as they
  // were in the log's lines (15.11.2026: "Через VPN" named sites that went directly).
  for (const auto& [host, tag, program] : v.recentSites) {
    using sovereign::tray::FlowWay;
    const FlowWay way = sovereign::tray::FlowWayOf(tag);
    const int bucket = way == FlowWay::Direct ? sovereign::tray::kBucketDirect
                       : way == FlowWay::Vpn  ? sovereign::tray::kBucketProxy
                       : way == FlowWay::Warp ? sovereign::tray::kBucketWarp
                                              : -1;
    if (bucket >= 0) {
      c.routeSeen.push_back({.host = ShownHosts(host), .bucket = bucket, .program = Widen(program)});
    }
  }
  // What the client decided itself: the site, the way, and what its first way did - up to
  // kLearnedShown lines. A whole address (a cut hosting) reads "адрес 1.2.3.4", a whole hoster
  // "все сайты Cloudflare".
  if (c.routing.smart) {
    constexpr std::size_t kLearnedShown = 8;
    for (const auto& seen : v.smartLearned) {
      if (c.routing.learned.size() == kLearnedShown) {
        c.routing.learnedMore = v.smartLearned.size() - kLearnedShown;
        break;
      }
      // A hoster the country cuts whole (gocore/smart_hosters.go): "все сайты Cloudflare".
      const auto hoster = [](std::string_view id) -> std::wstring {
        return id == "cloudflare" ? L"Cloudflare" : Widen(std::string(id));
      };
      const std::wstring name = seen.name.starts_with("ip:")       ? L"адрес " + Widen(seen.name.substr(3))
                                : seen.name.starts_with("hoster:") ? L"все сайты " + hoster(std::string_view(seen.name).substr(7))
                                                                   : ShownHosts(seen.name);
      const std::wstring way = seen.way == "direct" ? L"напрямую" : L"через VPN";
      const std::wstring why = seen.why == "reset"    ? L"сброс соединения"
                               : seen.why == "silent" ? L"молчание"
                               : seen.why == "cut"    ? L"обрыв после рукопожатия"
                               : seen.why == "slow"   ? L"замедление"
                               : seen.why == "dial"   ? L"не соединилось"
                                                      : L"не открылся";
      c.routing.learned.push_back(std::format(L"{} — {} ({})", name, way, why));
    }
  }
  c.routing.ipv4Only = r.ipv4Only;
  c.routing.warp = r.warp;
  c.routing.warpRegistered = r.warpAccount.has_value();
  // The WARP bucket's note: how it goes. Over the VPN, and where that gets
  // nothing through - directly, by itself (WatchWarp); there's no pick of the
  // way (30.10.2026, his: "хз у кого прямо он работать будет").
  if (r.warp && !r.warpAccount) {  // on, its device not there yet (RegisterWarpDue)
    if (sovereign::tray::WarpWanted(r)) {  // (with nothing sent to it none is asked for: nothing to say)
      const bool refused = v.display == Display::On && !v.warpRefusal.empty();
      c.routing.warpState = refused                    ? L"не включился: " + Widen(v.warpRefusal)
                            : v.display == Display::On ? std::wstring(L"включается")
                                                       : std::wstring(L"включится, когда подключишься");
      c.routing.warpTone = refused ? -1 : 0;
    }
  } else if (r.warp) {
    // Not the server's name (12.11.2026: "поверх «VLESS + Vision + REALITY»" said nothing): whether it works.
    const bool answers = v.warpAnswers && *v.warpAnswers;
    const bool silent = v.warpAnswers && !*v.warpAnswers;
    c.routing.warpState = silent && v.warpNoUdp         ? L"не отвечает: серверы не пропускают UDP"
                          : silent                      ? L"не отвечает"
                          : v.warpDirect && v.warpNoUdp ? L"напрямую: серверы не пропускают UDP"
                          : v.warpDirect                ? L"напрямую: через VPN не прошёл"
                          : answers                     ? L"поверх VPN, работает"
                                                        : L"поверх VPN";
    c.routing.warpTone = (silent || v.warpDirect) ? -1 : (answers ? 1 : 0);
  }
  // The DNS rows: auto says what it is on now; a typed one its server's name
  // (the rest - scheme, port, path - is seen when it's edited; the row is narrow).
  const auto own = [](const std::string& typed) {
    const auto dns = sovereign::tray::ParseCustomDns(typed);
    return Widen(dns ? dns->host : typed);
  };
  using RemoteDnsPick = RoutingSettings::RemoteDns;
  using LocalDnsPick = RoutingSettings::LocalDns;
  const auto encrypted = [](LocalDnsPick dns) {
    return dns == LocalDnsPick::System ? std::wstring(L"системный")
                                       : Widen(std::string(sovereign::tray::LocalDnsName(dns))) + L" (DoH)";
  };
  switch (r.remoteDns) {
    case RemoteDnsPick::Auto: c.routing.remoteDns = L"авто · Cloudflare"; break;
    case RemoteDnsPick::Custom: c.routing.remoteDns = L"свой · " + own(r.remoteDnsCustom); break;
    case RemoteDnsPick::Google: c.routing.remoteDns = L"Google (DoH)"; break;
    case RemoteDnsPick::Quad9: c.routing.remoteDns = L"Quad9 (DoH)"; break;
    case RemoteDnsPick::Cloudflare: c.routing.remoteDns = L"Cloudflare (DoH)"; break;
  }
  // What runs now: the pick, or what took over when it stopped answering.
  const LocalDnsPick now = v.dnsInstead ? *v.dnsInstead : sovereign::tray::LocalDnsOrder(r.localDns).front();
  if (r.localDns == LocalDnsPick::Auto) {
    // Auto moving on is auto at work: what it's on, no "instead".
    c.routing.localDns = L"авто · " + (now == LocalDnsPick::System ? std::wstring(L"системный")
                                                                    : Widen(std::string(sovereign::tray::LocalDnsName(now))));
  } else if (v.dnsInstead) {  // the pick not answering: what runs instead first, the row is narrow
    c.routing.localDns = Widen(std::string(sovereign::tray::LocalDnsName(*v.dnsInstead))) + L" · вместо " +
                         (r.localDns == LocalDnsPick::Custom ? own(r.localDnsCustom)
                                                             : Widen(std::string(sovereign::tray::LocalDnsName(r.localDns))));
  } else if (r.localDns == LocalDnsPick::Custom) {
    c.routing.localDns = L"свой · " + own(r.localDnsCustom);
  } else {
    c.routing.localDns = encrypted(r.localDns);
  }
  // One of the two in use silent or slow while another isn't: the way through the VPN first, most names go it.
  if (const auto advice = sovereign::tray::AdviseDns(v.dnsKnown, sovereign::tray::RemoteDnsId(r.remoteDns))) {
    for (const auto& [pick, name] : {std::pair(RemoteDnsPick::Cloudflare, L"Cloudflare"), std::pair(RemoteDnsPick::Google, L"Google"),
                                     std::pair(RemoteDnsPick::Quad9, L"Quad9")}) {
      if (sovereign::tray::RemoteDnsId(pick) == advice->take) {
        c.routing.dnsAdvice = {.direct = false,
                               .now = r.remoteDns == RemoteDnsPick::Custom   ? own(r.remoteDnsCustom)
                                      : r.remoteDns == RemoteDnsPick::Google ? L"Google"
                                      : r.remoteDns == RemoteDnsPick::Quad9  ? L"Quad9"
                                                                             : L"Cloudflare",
                               .take = name,
                               .nowMs = advice->nowMs,
                               .takeMs = advice->takeMs,
                               .pick = static_cast<int>(pick)};
      }
    }
  } else if (const auto local = sovereign::tray::AdviseDns(v.dnsKnown, sovereign::tray::LocalDnsId(now))) {
    for (const LocalDnsPick pick : {LocalDnsPick::Cloudflare, LocalDnsPick::Google, LocalDnsPick::Quad9, LocalDnsPick::Yandex}) {
      if (sovereign::tray::LocalDnsId(pick) == local->take) {
        c.routing.dnsAdvice = {.direct = true,
                               .now = now == LocalDnsPick::Custom   ? own(r.localDnsCustom)
                                      : now == LocalDnsPick::System ? std::wstring(L"DNS Windows")
                                                                    : Widen(std::string(sovereign::tray::LocalDnsName(now))),
                               .take = Widen(std::string(sovereign::tray::LocalDnsName(pick))),
                               .nowMs = local->nowMs,
                               .takeMs = local->takeMs,
                               .pick = static_cast<int>(pick)};
      }
    }
  }
  for (const auto& rule : r.rules) {
    c.routing.rules.push_back(
        {.text = ShownHosts(sovereign::tray::RuleText(rule)),
         .action = RuleActions()[static_cast<std::size_t>(rule.action)],
         .warp = rule.action == sovereign::tray::RouteRule::Action::Warp});
  }
  c.routing.board = BoardOf(v);
  // WARP turned off in the settings with things still sent there: their rules wait (routing.cpp
  // ApplyRouting) and they go where everything else goes - said by its name, not shown as if
  // they went through it (20.11.2026, the routing page's audit).
  if (!r.warp && std::any_of(c.routing.board.begin(), c.routing.board.end(), [](const sovereign::tray::UiChip& chip) {
        return chip.bucket == sovereign::tray::kBucketWarp;
      })) {
    c.routing.warpState = L"выключен";  // its things quiet, their tips say they go as the rest does
    c.routing.warpTone = -1;
  }
  if (!v.listsError.empty() && v.listsReady < v.listsNeeded) {
    // All of them missing (a first start with no network): the first few by name.
    const std::size_t named = v.listsMissing.size() > 4 ? 3 : v.listsMissing.size();
    std::string users;
    for (std::size_t i = 0; i < named; ++i) {
      users += (i == 0 ? "" : ", ") + v.listsMissing[i];
    }
    if (named < v.listsMissing.size()) {
      users += " и ещё " + std::to_string(v.listsMissing.size() - named);
    }
    c.routing.lists = L"Без списков сайтов пока работают не полностью: " + Widen(users) + L". Причина: " +
                      Widen(v.listsError) + (v.listsRetry ? L". Sovereign скачает их сам." : L".");
    c.routing.listsFailed = true;
  } else if (v.listsReady < v.listsNeeded) {
    c.routing.lists = std::format(L"Списки правил скачиваются: {} из {}.", v.listsReady, v.listsNeeded);
  }
  c.appsInclude = v.appsMode == AppsMode::Include;
  for (const std::string& app : v.apps) {
    c.apps.push_back(Widen(app));
  }
  for (const std::string& path : v.appPaths) {
    c.appPaths.push_back(Widen(path));
  }
  for (const std::string& p : v.protocols) {
    c.protocols.push_back(Widen(p));
  }
  // What each is, and its note: its name when that says more than the title
  // (the provider's "4G | Whitelist №2"), and the host - the port too - for
  // one still not told from another.
  const auto titleOf = [&](const std::string& tag) -> const sovereign::tray::ServerTitle* {
    const auto it = v.serverTitles.find(tag);
    return it == v.serverTitles.end() ? nullptr : &it->second;
  };
  // Where each came from: "<tag> · <name>" is the configuration combine renamed it for; a tag as it
  // is, the first one on that has it (a later one's clash was renamed). And its tag there.
  const auto originOf = [&](const std::string& tag) { return OriginOf(v, tag); };
  // The note goes by the tag its configuration gave it: "REALITY · example.net" is only
  // combine's rename, and the server's card already says which server (12.11.2026, his screenshot:
  // "REALI…", "AnyTLS-REALITY · ewkerebos…" under one card, nothing under the other).
  // Nor the protocol twice: "Hysteria 2  Hysteria2 · порты 20000-2…" (20.11.2026) - NoteWithoutTitle.
  const auto noteOf = [&](const std::string& tag) {
    const sovereign::tray::ServerTitle* title = titleOf(tag);
    const std::string given = originOf(tag).second;
    return title == nullptr || sovereign::tray::NameIsTitle(given, title->title)
               ? std::string()
               : sovereign::tray::NoteWithoutTitle(given, title->title);
  };
  for (const std::string& p : v.protocols) {
    const sovereign::tray::ServerTitle* title = titleOf(p);
    c.protocolTitles.push_back(title != nullptr ? Widen(title->title) : std::wstring());
    c.protocolOwnNotes.push_back(Widen(noteOf(p)));
    sovereign::tray::UiWayAddress address;
    if (title != nullptr) {
      address.host = Widen(title->host);
      address.port = !title->ports.empty() ? Widen(title->ports)
                     : title->port > 0     ? std::to_wstring(title->port)
                                           : std::wstring();
      address.udp = title->udp;
    }
    c.protocolAddresses.push_back(std::move(address));
  }
  for (const std::string& p : v.protocols) {
    c.protocolSources.push_back(Widen(originOf(p).first));
  }
  c.protocol = v.protocol;
  const std::string inUse = v.protocol >= 0 && static_cast<std::size_t>(v.protocol) < v.protocols.size()
                                ? v.protocols[static_cast<std::size_t>(v.protocol)]
                                : std::string();
  for (const auto& delay : v.delays) {
    sovereign::tray::UiDelay d;
    if (delay) {
      using State = sovereign::tray::Delay::State;
      d.state = delay->state == State::Ok        ? sovereign::tray::UiDelay::State::Ok
                : delay->state == State::Failed ? sovereign::tray::UiDelay::State::Failed
                                                 : sovereign::tray::UiDelay::State::Pending;
      d.ms = delay->ms;
      d.jitter = delay->jitter;
      d.loss = delay->loss;
      d.samples = delay->samples;
      d.connect = delay->connect;
      d.error = Widen(delay->error);
      d.udpMs = delay->udpMs;
      d.udpJitter = delay->udpJitter;
      d.udpLoss = delay->udpLoss;
      d.udpError = Widen(delay->udpError);
      d.seenDownKbps = delay->seenDownKbps;
      d.failedRecently = delay->failedAt > 0 && std::time(nullptr) - delay->failedAt < 120;
      d.udpWay = sovereign::tray::UdpGoesBy(*delay, inUse);
      d.udpInTcp = delay->udpInTcp;
      d.stale = delay->stale;
      d.measuredAt = delay->measuredAt;
      d.failedSince = delay->failedSince;
    }
    c.delays.push_back(d);
  }
  const auto speedOf = [](const sovereign::tray::SpeedRun& run, sovereign::tray::UiDelay& d) {
    d.measuring = run.pending;
    d.measuredKbps = run.kbps;
    // The core's words, said plainly where they are known; the rest as the latency's (ShortDelayError).
    const std::string& e = run.error;
    d.speedError = e.empty()                                     ? std::wstring()
                   : e == "another run is going"                 ? std::wstring(L"идёт другой замер, подожди")
                   : e == "box not running"                      ? std::wstring(L"VPN выключен")
                   : e == "the service did not answer"           ? std::wstring(L"служба не ответила")
                   : e.find("too little came through") != std::string::npos ? std::wstring(L"слишком мало данных")
                   : e.starts_with("HTTP ")                      ? L"сайт замера ответил " + Widen(e.substr(5))
                                                                 : sovereign::tray::ShortDelayError(Widen(e));
  };
  for (std::size_t i = 0; i < c.delays.size() && i < v.speeds.size(); ++i) {
    speedOf(v.speeds[i], c.delays[i]);
  }
  // The line without the VPN: its opening and UDP from the round that tests the servers (the config's
  // direct outbound is in it), the speed run its own.
  if (v.directDelay) {
    using State = sovereign::tray::Delay::State;
    const sovereign::tray::Delay& direct = *v.directDelay;
    if (direct.state == State::Ok) {
      c.directSpeed.state = sovereign::tray::UiDelay::State::Ok;
      c.directSpeed.ms = direct.ms;
      c.directSpeed.connect = direct.connect;
      c.directSpeed.udpMs = direct.udpMs;
      c.directSpeed.udpJitter = direct.udpJitter;
      c.directSpeed.udpLoss = direct.udpLoss;
      c.directSpeed.udpError = Widen(direct.udpError);
    } else if (direct.state == State::Failed) {
      c.directSpeed.state = sovereign::tray::UiDelay::State::Failed;
      c.directSpeed.error = Widen(direct.error);
    }
    c.directSpeed.stale = direct.stale;
  }
  speedOf(v.directSpeed, c.directSpeed);
  c.traces = v.traces;
  c.weeks = v.weeks;
  c.delaysTesting = v.delaysTesting;
  c.nextCheckAt = v.nextCheckAt;
  c.canTestDelays = v.display == Display::On && !v.protocols.empty();
  c.reportPending = g_pendingReport.has_value();
  c.delayError = Widen(v.delayError);
  c.autoOption = v.autoOption;
  c.hostAuto = v.hostAuto;
  c.autoOneHost = v.autoOneHost;
  c.autoServer = Widen(v.autoServer);
  c.autoIsBest = v.autoIsBest;
  // The core's words for a failed switch, said plainly; it's retried every kSelectRetry.
  if (!v.selectError.empty()) {
    const auto has = [&](std::string_view part) { return v.selectError.find(part) != std::string::npos; };
    c.selectError = has("no such option")   ? L"Этого сервера уже нет в конфигурации — выбери другой"
                    : has("box not running") ? L"VPN выключен — сервер выберется при включении"
                    : has("not a selector")  ? L"В этой конфигурации сервер не выбирается"
                                             : L"Не удалось переключить сервер — повторю сам";
    c.selectErrorDetail = Widen(v.selectError);
  }
  for (const auto& location : v.locations) {
    const std::wstring country = Widen(location.country);
    c.locations.push_back({.country = country,
                           .isp = Widen(sovereign::tray::ShortIsp(location.isp)),
                           .ip = Widen(location.ip),
                           .countryName = country.empty() ? std::wstring() : CountryName(country),
                           .city = Widen(location.city),
                           .cityName = Widen(sovereign::tray::CityNameRu(location.city)),
                           .hoster = Widen(sovereign::tray::HosterOf(location.host, location.ip))});
  }
  for (const auto& checks : v.sites) {
    std::vector<sovereign::tray::UiSite>& row = c.sites.emplace_back();
    for (const auto& site : checks.sites) {
      if (std::wstring label = sovereign::tray::SiteLabel(site.site); !label.empty()) {
        row.push_back({.label = std::move(label),
                       .state = site.state,
                       .name = sovereign::tray::SiteName(site.site),
                       .logo = site.site});
      }
    }
  }
  c.exitIp = Widen(v.exitIp.ip);
  c.exitCountry = Widen(v.exitIp.country);
  c.exitCountryName = CountryName(c.exitCountry);
  c.exitPending = v.exitIp.pending;
  c.hideExitIp = v.hideExitIp;
  c.delaysDetailed = v.delaysDetailed;
  c.routeDetailed = v.routeDetailed;
  c.pageSizes = v.pageSizes;
  c.connectAtStartup = v.connectAtStartup;
  c.lockedOut = v.lockedOut;
  c.lockoutReason = Widen(v.lockoutReason);
  c.localNetwork = Widen(v.localNetwork);
  c.logLevel = Widen(v.logLevel);
  c.killSwitch = v.killSwitch;
  c.lanClosed = v.lanClosed;
  c.lanClosedAlways = v.lanClosedAlways;
  c.lanGuard = v.lanGuard;
  c.lanGuardError = Widen(v.lanGuardError);
  for (const sovereign::tray::LanEntry& e : LanEntriesOf(v)) {
    c.lanHosts.push_back({.address = Widen(e.address),
                          .name = Widen(e.name),
                          .mac = Widen(e.mac),
                          .router = e.router,
                          .allowed = e.allowed,
                          .covered = e.covered,
                          .seen = e.seen});
  }
  c.relayHost = v.relayUrl.empty() ? std::wstring() : sovereign::tray::UrlHost(Widen(v.relayUrl));
  c.relaySet = !v.relayUrl.empty() && v.relayKeySet;
  c.sharedRelay = v.sharedRelay;
  c.killSwitchActive = v.killSwitchActive;
  c.killSwitchError = Widen(v.killSwitchError);
  c.autostart = sovereign::tray::AutostartEnabled();
  c.location = sovereign::tray::ReadLocationAccess();
  c.version = SOVEREIGN_VERSION_W;
  c.boxVersion = SOVEREIGN_SINGBOX_VERSION_W;
  if (g_updater != nullptr) {
    using Status = sovereign::tray::Updater::Status;
    const auto update = g_updater->Get();
    switch (update.status) {
      case Status::Idle: c.update = sovereign::tray::UiUpdate::Idle; break;
      case Status::Checking: c.update = sovereign::tray::UiUpdate::Checking; break;
      case Status::UpToDate: c.update = sovereign::tray::UiUpdate::UpToDate; break;
      case Status::Available: c.update = sovereign::tray::UiUpdate::Available; break;
      case Status::Downloading: c.update = sovereign::tray::UiUpdate::Downloading; break;
      case Status::Ready: {
        using sovereign::tray::UpdateStep;
        const auto step = UpdateStepOf(update, false);
        c.updateInstalling = g_installerLaunched || step == UpdateStep::Launch;
        c.update = c.updateInstalling         ? sovereign::tray::UiUpdate::Downloading
                   : step == UpdateStep::Wait ? sovereign::tray::UiUpdate::Waiting
                                              : sovereign::tray::UiUpdate::Available;
        break;
      }
      case Status::Failed: c.update = sovereign::tray::UiUpdate::Failed; break;
      case Status::Off: c.update = sovereign::tray::UiUpdate::Off; break;
    }
    c.updateVersion = Widen(update.latest);
    c.updateError = Widen(update.error);
    c.updateCheckedAt = update.checkedAt;
    if (update.status == Status::Downloading) {
      c.updateProgress = sovereign::tray::DownloadPercent(update.downloaded, update.total);
      c.updateSecondsLeft =
          sovereign::tray::DownloadSecondsLeft(update.downloaded, update.total, update.bytesPerSecond);
    }
    const auto inside = sovereign::ParseVersion(Narrow(c.boxVersion));
    if (const auto newest = sovereign::ParseVersion(update.boxLatest); inside && newest) {
      c.boxIsLatest = *inside >= *newest;
      c.boxLatest = Widen(update.boxLatest);
    }
  }
  c.updateMode = g_updateMode;
  c.updateQuietMinutes = g_updateQuietMinutes;
  return c;
}

sovereign::tray::MainWindow* g_mainWindow = nullptr;
std::string g_announcedUpdate;       // the version the balloon already told about
std::vector<Notice> g_notices;  // the worker's still to be shown: one balloon at a time
bool g_noticeUp = false;        // kNoticeTimer runs
std::uint64_t g_logsShown = 0;  // Shared::logsAdded as of the main window's last log update

// A yes-or-no on the window's own dark card (MainWindow::Ask), not the
// system's light MessageBox (22.10.2026: "make it look dearer, and dark");
// onYes runs on its yes. Without the window, the box after all.
void Ask(HWND owner, sovereign::tray::UiQuestion question, std::function<void()> onYes,
         std::function<void()> onOther) {
  if (g_mainWindow != nullptr) {
    g_mainWindow->Ask(std::move(question), std::move(onYes), std::move(onOther));
    return;
  }
  const std::wstring text = question.title + L"\n\n" + question.text;
  if (MessageBoxW(owner, text.c_str(), L"Sovereign", MB_OKCANCEL | MB_ICONQUESTION) == IDOK && onYes) {
    onYes();
  }
}

// "Сохранить в файл": where to, then the password it's to open with; the
// worker writes it (ExportSettings).
void SaveAllSettings(HWND owner) {
  std::wstring path;
  try {
    const auto dialog = wil::CoCreateInstance<IFileSaveDialog>(CLSID_FileSaveDialog);
    const std::array<COMDLG_FILTERSPEC, 1> filters{{{L"Настройки Sovereign", L"*.sovereign"}}};
    THROW_IF_FAILED(dialog->SetFileTypes(static_cast<UINT>(filters.size()), filters.data()));
    THROW_IF_FAILED(dialog->SetDefaultExtension(L"sovereign"));
    THROW_IF_FAILED(dialog->SetTitle(L"Сохранить все настройки Sovereign"));
    const std::wstring name = L"Sovereign " + Widen(sovereign::tray::DateText(std::time(nullptr), UtcOffsetMinutes()));
    THROW_IF_FAILED(dialog->SetFileName((name + L".sovereign").c_str()));
    wil::com_ptr<IShellItem> desktop;
    if (SUCCEEDED(SHGetKnownFolderItem(FOLDERID_Desktop, KF_FLAG_DEFAULT, nullptr, IID_PPV_ARGS(&desktop)))) {
      dialog->SetDefaultFolder(desktop.get());
    }
    const HRESULT shown = dialog->Show(owner);
    if (shown == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
      return;
    }
    THROW_IF_FAILED(shown);
    wil::com_ptr<IShellItem> item;
    THROW_IF_FAILED(dialog->GetResult(&item));
    wil::unique_cotaskmem_string chosen;
    THROW_IF_FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &chosen));
    path = chosen.get();
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("the save dialog failed");
    return;
  }
  if (g_mainWindow == nullptr) {
    return;
  }
  g_mainWindow->AskPassword(
      {.title = L"Придумай пароль для файла",
       .text = L"В нём ключи ко всем серверам, поэтому он зашифрован. Забудешь пароль — файл не открыть, "
               L"восстановить его нельзя.",
       .yes = L"Сохранить",
       .secret = sovereign::tray::UiSecret{.repeat = true, .least = sovereign::tray::kMinFilePassword},
       .glyph = L"\xE72E"},  // Lock
      [path](const std::wstring& password) {
        {
          const std::scoped_lock lock(State().mutex);
          State().pendingExport = SettingsExport{.path = path, .password = Narrow(password)};
        }
        Wake();
      });
}

// The file read and opened off the window's thread; the answer in OpenedFile.
void OpenSettingsFileBehind(const std::wstring& path, std::string password) {
  std::thread([path = path, password = std::move(password)]() mutable {
    SettingsFileAnswer answer;
    try {
      answer.path = path;
      std::error_code error;
      const auto size = std::filesystem::file_size(std::filesystem::path(path), error);
      std::ifstream in(std::filesystem::path(path), std::ios::binary);
      if (!error && in && size <= sovereign::tray::kMaxSettingsFile) {
        std::string bytes(static_cast<std::size_t>(size), '\0');
        in.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        bytes.resize(static_cast<std::size_t>(in.gcount()));
        answer.file = sovereign::tray::OpenSettingsFile(bytes, password);
      }
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("opening the settings' file failed");
      answer.file.reset();
    }
    SecureZeroMemory(password.data(), password.size());
    {
      const std::scoped_lock lock(OpenedFile().mutex);
      OpenedFile().answer = std::move(answer);
    }
    HWND window = nullptr;
    {
      const std::scoped_lock lock(State().mutex);
      window = State().window;
    }
    if (window != nullptr) {
      PostMessageW(window, kSettingsFileMessage, 0, 0);
    }
  }).detach();
}

// The password of a file from "Сохранить в файл"; `error`: what was wrong with the last one.
void AskFilePassword(const std::wstring& path, const std::wstring& error) {
  if (g_mainWindow == nullptr) {
    return;
  }
  g_mainWindow->AskPassword(
      {.title = L"Пароль от файла",
       .text = L"Тот, что придуман при сохранении. Сначала покажу, что внутри, — пока ничего не изменится.",
       .yes = L"Открыть",
       .secret = sovereign::tray::UiSecret{.error = error},
       .glyph = L"\xE72E"},  // Lock
      [path = path](const std::wstring& password) { OpenSettingsFileBehind(path, Narrow(password)); });
}

// "Восстановить из файла": which one.
void RestoreAllSettings(HWND owner) {
  std::wstring path;
  try {
    const auto dialog = wil::CoCreateInstance<IFileOpenDialog>(CLSID_FileOpenDialog);
    const std::array<COMDLG_FILTERSPEC, 2> filters{
        {{L"Настройки Sovereign", L"*.sovereign"}, {L"Все файлы", L"*.*"}}};
    THROW_IF_FAILED(dialog->SetFileTypes(static_cast<UINT>(filters.size()), filters.data()));
    THROW_IF_FAILED(dialog->SetTitle(L"Файл с настройками Sovereign"));
    const HRESULT shown = dialog->Show(owner);
    if (shown == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
      return;
    }
    THROW_IF_FAILED(shown);
    wil::com_ptr<IShellItem> item;
    THROW_IF_FAILED(dialog->GetResult(&item));
    wil::unique_cotaskmem_string name;
    THROW_IF_FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &name));
    path = name.get();
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("the file dialog failed");
    return;
  }
  std::ifstream in(std::filesystem::path(path), std::ios::binary);
  std::string first(64, '\0');
  in.read(first.data(), static_cast<std::streamsize>(first.size()));
  first.resize(static_cast<std::size_t>(std::max<std::streamsize>(in.gcount(), 0)));
  if (first.empty()) {
    ImportBalloon(L"Не удалось прочитать файл.");
    return;
  }
  const auto trouble = sovereign::tray::LooksLikeSettingsFile(first);
  if (!trouble) {
    AskFilePassword(path);
  } else if (*trouble == sovereign::tray::SettingsFileTrouble::Newer) {
    ImportBalloon(L"Файл сохранён более новым Sovereign. Обнови этот и повтори.");
  } else {
    ImportBalloon(L"Это не файл настроек Sovereign. Конфиг или ключи добавляются на странице «Подписки».");
  }
}

// How it's to be restored is settled but for whose device it is: asked only
// when that says something (TellsDevice).
void AskWhichPc(HWND owner, sovereign::tray::SettingsFile file, sovereign::tray::RestoreMode mode) {
  using sovereign::tray::RestoreMode;
  TraySettings here;
  {
    const View view = CurrentView();
    here.routing = view.routing;
    for (const View::ProfileView& profile : view.profiles) {
      Profile& p = here.profiles.emplace_back();
      p.id = profile.id;
      p.hwid = profile.hwid;
    }
  }
  if (mode == RestoreMode::Add && here.routing.warpAccount) {
    file.settings.routing.warpAccount.reset();  // the one here stays whatever the answer
  }
  const bool ask = sovereign::tray::TellsDevice(file, here);
  // Shared: std::function copies what it holds, and both answers have it.
  const auto held = std::make_shared<sovereign::tray::SettingsFile>(std::move(file));
  const auto go = [held, mode](bool secondPc) {
    {
      const std::scoped_lock lock(State().mutex);
      State().pendingRestore = SettingsRestore{.file = std::move(*held), .mode = mode, .secondPc = secondPc};
    }
    Wake();
  };
  if (!ask) {
    go(false);
    return;
  }
  Ask(owner,
      {.title = L"Переезд или второй ПК?",
       .text = L"По номеру устройства подписки считают лимит, а WARP узнаёт свой аккаунт. При переезде они остаются "
               L"прежними, и лишнее место в лимите не займётся. Если тот ПК продолжит работать, этому нужны новые: "
               L"с одинаковыми они мешали бы друг другу.",
       .yes = L"Переезд",
       .other = L"Второй ПК",
       .glyph = L"\xE977"},  // PC1
      [go] { go(false); }, [go] { go(true); });
}

// The file is open, or isn't: what's in it, and what to do with it.
void OnSettingsFile(HWND owner) {
  using sovereign::tray::RestoreMode;
  using sovereign::tray::SettingsFileTrouble;
  std::optional<SettingsFileAnswer> answer;
  {
    const std::scoped_lock lock(OpenedFile().mutex);
    answer = std::exchange(OpenedFile().answer, std::nullopt);
  }
  if (!answer) {
    return;
  }
  if (!answer->file) {
    ImportBalloon(L"Не удалось прочитать файл.");
    return;
  }
  auto& opened = *answer->file;
  if (!opened) {
    switch (opened.error()) {
      case SettingsFileTrouble::Password:
        AskFilePassword(answer->path, L"Не подошёл. Или файл повреждён");
        break;
      case SettingsFileTrouble::Newer:
        ImportBalloon(L"Файл сохранён более новым Sovereign. Обнови этот и повтори.");
        break;
      default:
        ImportBalloon(L"Пароль подошёл, но внутри не настройки: файл повреждён.");
        break;
    }
    return;
  }
  const std::string inside = sovereign::tray::WhatsInside(*opened);
  std::wstring text = L"Файл от " + Widen(sovereign::tray::DateText(opened->saved, UtcOffsetMinutes())) + L". Внутри: " +
                      (inside.empty() ? std::wstring(L"настройки, без конфигураций и правил") : Widen(inside)) + L".";
  const auto held = std::make_shared<sovereign::tray::SettingsFile>(std::move(*opened));
  const auto take = [owner, held](RestoreMode mode) { AskWhichPc(owner, std::move(*held), mode); };
  if (CurrentView().profiles.empty()) {  // nothing here to keep
    Ask(owner, {.title = L"Восстановить настройки?", .text = std::move(text), .yes = L"Восстановить", .glyph = L"\xE777"},
        [take] { take(RestoreMode::Replace); });
    return;
  }
  text += L" Замена сделает всё как в файле, а твои нынешние конфиги уйдут в папку history. Добавление ничего твоего не "
          L"тронет, только принесёт чего нет.";
  Ask(owner,
      {.title = L"Восстановить настройки?",
       .text = std::move(text),
       .yes = L"Заменить всё",
       .other = L"Добавить к моим",
       .glyph = L"\xE777"},  // UpdateRestore
      [take] { take(RestoreMode::Replace); }, [take] { take(RestoreMode::Add); });
}

// The log lines added since the main window's log was last updated. The
// window keeps them whether it's shown or not, so opening it is instant.
void UpdateLogs() {
  if (g_mainWindow == nullptr) {
    return;
  }
  std::vector<std::wstring> lines;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    const auto fresh = static_cast<std::size_t>(std::min<std::uint64_t>(shared.logsAdded - g_logsShown, shared.logs.size()));
    lines.assign(shared.logs.end() - static_cast<std::ptrdiff_t>(fresh), shared.logs.end());
    g_logsShown = shared.logsAdded;
  }
  g_mainWindow->AppendLogs(lines);
}

void UpdateWindows() {
  const View view = CurrentView();
  const UiContent content = ContentFrom(view);
  if (g_mainWindow != nullptr) {
    g_mainWindow->Update(content);
    if (g_mainWindow->ShowsSettings()) {  // their DNS stop says when the server in use fails
      WantDnsTimes(view, kDnsTimesOldSeconds);
    }
  }
}

void ShowMainWindow(UiPlace place) {
  if (g_mainWindow != nullptr) {
    g_mainWindow->Update(ContentFrom(CurrentView()));
    g_mainWindow->Show(place);
  }
}

// An address let into the closed local network, shut out again, or named.
void RequestLan(sovereign::tray::LanChange::What what, sovereign::tray::LanHost host) {
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    shared.pendingLan.push_back({.what = what, .host = std::move(host)});
  }
  Wake();
}

// The device being named: by its address - while the name is typed the list may change its order.
std::string g_lanNamed;

// Why an address can't be let in: a balloon, like the routing's typed rules.
void TellLan(const std::wstring& text) {
  if (g_trayIcon != nullptr) {
    g_trayIcon->Balloon(L"Sovereign", text);
  }
}

// The report asked for, once its test is over (PendingReport).
void FinishPendingReport(const View& view) {
  if (!g_pendingReport || view.delaysRound == g_pendingReport->round || view.delaysTesting) {
    return;
  }
  const PendingReport pending = *std::exchange(g_pendingReport, std::nullopt);
  UpdateWindows();  // the button is back
  const auto profile = std::find_if(view.profiles.begin(), view.profiles.end(),
                                    [&](const View::ProfileView& p) { return p.id == pending.profileId; });
  if (profile != view.profiles.end()) {
    WriteSupportReport(IsWindow(pending.owner) ? pending.owner : nullptr, *profile, view);
  }
}

// ---- "Свой сервер" step by step (own_flow.h): the threads that get in, look, install ----

std::int64_t UnixNow() { return static_cast<std::int64_t>(std::time(nullptr)); }

// A key ssh offered, as the page names it: the client's own is "Sovereign" - the agent's key (its
// comment) or the old file's.
std::string KeyName(std::string_view path, bool list) {
  const std::size_t slash = path.find_last_of("/\\");
  std::string name(slash == std::string_view::npos ? path : path.substr(slash + 1));
  if (name == "sovereign_ed25519" || name == sovereign::tray::kOwnKeyComment) {
    return list ? "ключ Sovereign" : "Sovereign";
  }
  return name;
}

std::filesystem::path OwnLogPath(const std::string& id) { return sovereign::tray::ProfileDir(id) / "install.log"; }

// install.log in the configuration's folder: what the client and the server said - the client's keys,
// the tg link and the password never in it (ReadInstallLine; ssh's -v doesn't say a password).
// `fresh`: begun anew (getting in), else added to (the install after the look).
std::ofstream OpenOwnLog(const std::string& id, const sovereign::tray::OwnServer& server, std::string_view what,
                         bool fresh) {
  std::ofstream log;
  try {
    const std::filesystem::path path = OwnLogPath(id);
    std::filesystem::create_directories(path.parent_path());
    log.open(path, std::ios::binary | (fresh ? std::ios::trunc : std::ios::app));
    const std::time_t now = std::time(nullptr);
    std::tm local{};
    localtime_s(&local, &now);
    char when[32]{};
    std::strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &local);
    log << (fresh ? "" : "\n") << "=== Sovereign " << Narrow(SOVEREIGN_VERSION_W) << ", " << when << ": " << what << ", "
        << server.sshUser << "@" << server.host << ":" << server.sshPort << "\n";
    log.flush();
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("opening install.log failed");
  }
  return log;
}

// How ssh gets in once the server's key is known: strictly that key, the user's keys and the client's.
sovereign::tray::SshAuth OwnAuth(std::string_view hostLine, bool verbose) {
  return {.identities = sovereign::tray::SshIdentities(),
          .knownHosts = sovereign::tray::KnownHostsPath(),
          .hostKeyAlgorithms = sovereign::tray::HostKeyAlgorithms(hostLine),
          .password = false,
          .verbose = verbose};
}

// The old key file (up to 0.6.61, unencrypted) is what got in.
bool OldKeyGotIn(std::string_view accepted) {
  const std::size_t slash = accepted.find_last_of("/\\");
  return (slash == std::string_view::npos ? accepted : accepted.substr(slash + 1)) == "sovereign_ed25519";
}

// The key in the key storage put on the server the old file got into, and the file deleted once it's
// there. Another server the old file got into asks for the password once, the next time.
void ReplaceOldKey(const sovereign::tray::OwnServer& server, std::string_view hostLine, std::ofstream& log) {
  namespace st = sovereign::tray;
  const std::string script = st::AddKeyScript(st::OwnPublicKey());
  if (script.empty()) {
    log << "old key: the new one couldn't be made\n";
    return;
  }
  const st::SshResult result = st::RunSsh(server, OwnAuth(hostLine, false), "sh -s", 60, script);
  const std::string put = st::ParseLook(result.output).authorizedKey;
  log << "old key: the new one " << (put.empty() ? std::string("not put") : put) << "\n";
  log.flush();
  if (put == "added" || put == "had") {
    st::DropOldKey();
  }
}

enum class OwnEnter : std::uint8_t {
  Fresh,     // the server's key looked at first
  Trusted,   // the user trusted the key the flow holds: into known_hosts, then in
  Password,  // the one time, with a password
};

// Getting in and the look, on a thread of its own. `password` is zeroed when done with.
void OwnEnterThread(const std::string& id, std::uint64_t run, const sovereign::tray::OwnServer& server, OwnEnter how,
                    std::string& password) {
  namespace st = sovereign::tray;
  const auto forget = wil::scope_exit([&password] { SecureZeroMemory(password.data(), password.size()); });
  const auto say = [&](std::string text) {
    return EditFlow(id, run, [&text](st::OwnFlow& flow) { flow.message = std::move(text); });
  };
  const auto fail = [&](std::string text) {
    EditFlow(id, run, [&text](st::OwnFlow& flow) {
      flow.stage = st::OwnStage::Failed;
      flow.entering = true;
      flow.busy = false;
      flow.message = std::move(text);
    });
  };
  std::ofstream log = OpenOwnLog(id, server, how == OwnEnter::Password ? "вход по паролю" : "вход", how == OwnEnter::Fresh);

  // The server's key: the first time asked about, then held to.
  std::string hostLine = FlowOf(id).hostLine;
  if (how == OwnEnter::Fresh) {
    const std::string scan = st::HostKeyScan(server, 10);
    hostLine = st::PickHostKey(scan);
    log << "host key: " << (hostLine.empty() ? std::string("no key") : hostLine) << "\n";
    if (hostLine.empty()) {
      fail(std::format("Сервер не ответил по ssh на порту {}: выключен, порт другой или его закрывает firewall",
                       server.sshPort));
      return;
    }
    const int known = st::KnownHostState(st::ReadKnownHosts(), hostLine);
    if (known != 1) {
      const std::string fingerprint = st::HostFingerprint(hostLine);
      EditFlow(id, run, [&](st::OwnFlow& flow) {
        flow.stage = st::OwnStage::Trust;
        flow.busy = false;
        flow.hostLine = hostLine;
        flow.hostAlgorithms = st::HostKeyAlgorithms(hostLine);
        flow.fingerprint = fingerprint.empty() ? hostLine.substr(0, 80) : fingerprint;
        flow.hostChanged = known == 2;
        flow.message.clear();
      });
      return;
    }
    EditFlow(id, run, [&hostLine](st::OwnFlow& flow) {
      flow.hostLine = hostLine;
      flow.hostAlgorithms = st::HostKeyAlgorithms(hostLine);
    });
  } else if (how == OwnEnter::Trusted) {
    if (hostLine.empty() || !st::TrustHostKey(hostLine)) {
      fail("Ключ сервера не записался в known_hosts клиента (%LOCALAPPDATA%\\Sovereign\\ssh)");
      return;
    }
  }

  st::SshAuth auth = OwnAuth(hostLine, true);
  std::string script(st::LookScript());
  if (how == OwnEnter::Password) {
    const std::string publicKey = st::OwnPublicKey();
    script = st::KeyThenLookScript(publicKey);
    if (script.empty()) {
      fail("Не вышло сделать ключ Sovereign в хранилище ключей Windows: повтори, а если снова — напиши через «Сообщить»");
      return;
    }
    auth.identities.clear();
    auth.password = true;
    say("Вхожу с паролем и смотрю сервер…");
  } else {
    say("Вхожу по ключу и смотрю сервер…");
  }
  const st::SshResult result = st::RunSsh(server, auth, "sh -s", st::kLookTimeoutSeconds, script, {}, password);
  SecureZeroMemory(password.data(), password.size());
  const st::AuthLog said = st::ParseAuthLog(result.error);
  log << "ssh: started " << result.started << ", exit " << result.exitCode << (result.timedOut ? ", timed out" : "")
      << "\n--- ssh stderr ---\n"
      << result.error.substr(0, std::size_t{64} * 1024) << "\n--- look ---\n"
      << result.output.substr(0, std::size_t{64} * 1024) << "\n";
  log.flush();

  std::vector<std::string> tried;
  tried.reserve(said.offered.size());
  for (const std::string& key : said.offered) {
    tried.push_back(KeyName(key, true));
  }
  st::ServerLook look = st::ParseLook(result.output);
  if (how == OwnEnter::Password && said.authenticated && look.read &&
      (look.authorizedKey == "added" || look.authorizedKey == "had")) {
    // The install goes by the key, without a password: does it get in? (AuthorizedKeysFile elsewhere,
    // PubkeyAuthentication off, a home others can write to: sshd says no and the page said "дальше вход им".)
    say("Проверяю вход по ключу…");
    const st::SshResult keyed = st::RunSsh(server, OwnAuth(hostLine, false), "true", 30);
    log << "by the key: exit " << keyed.exitCode << "\n"
        << st::WithoutDebug(keyed.error).substr(0, std::size_t{4} * 1024) << "\n";
    log.flush();
    if (st::ParseAuthLog(keyed.error).denied) {
      look.authorizedKey = "refused";
    }
  }
  if (said.authenticated && look.read) {
    if (how != OwnEnter::Password && OldKeyGotIn(said.accepted)) {
      say("Меняю старый ключ Sovereign на новый…");
      ReplaceOldKey(server, hostLine, log);
    }
    EditFlow(id, run, [&](st::OwnFlow& flow) {
      flow.keysTried = tried;
      flow.byPassword = how == OwnEnter::Password || said.byPassword;
      flow.keyUsed = flow.byPassword ? std::string() : KeyName(said.accepted, false);
      flow.keyFromAgent = !flow.byPassword && said.acceptedAgent;
      flow.passwordAllowed = said.passwordAllowed || flow.passwordAllowed;
      flow.look = look;
      flow.facts = st::LookFacts(look, flow, flow.blocked);
      flow.choices = st::PlanChoices(look);
      flow.stage = st::OwnStage::Look;
      flow.entering = false;
      flow.busy = false;
      flow.message.clear();
    });
    return;
  }
  if (said.authenticated) {
    const std::string problem = st::SshProblem(result);
    fail("Вошёл, но осмотр не дошёл до конца" + (problem.empty() ? std::string(": повтори") : ": " + problem));
    return;
  }
  if (said.denied) {
    if (how == OwnEnter::Password) {
      EditFlow(id, run, [](st::OwnFlow& flow) {
        flow.stage = st::OwnStage::Password;
        flow.busy = false;
        flow.message = "Пароль не подошёл";
      });
      return;
    }
    if (!said.passwordAllowed) {
      EditFlow(id, run, [&tried](st::OwnFlow& flow) { flow.keysTried = tried; });
      fail("Ключи не подошли, а вход по паролю сервер не принимает: положи свой открытый ключ в "
           "/root/.ssh/authorized_keys через панель хостера");
      return;
    }
    EditFlow(id, run, [&tried](st::OwnFlow& flow) {
      flow.stage = st::OwnStage::Password;
      flow.busy = false;
      flow.keysTried = tried;
      flow.passwordAllowed = true;
      flow.message.clear();
    });
    return;
  }
  const std::string problem = st::SshProblem(result);
  fail(problem.empty() ? std::string("ssh не вошёл, а почему — не сказал: смотри журнал") : problem);
}

// The step "sni" of the flow, the client's own (null: the plan has none).
sovereign::tray::OwnStep* SniStep(sovereign::tray::OwnFlow& flow) {
  const auto it = std::find_if(flow.steps.begin(), flow.steps.end(),
                               [](const sovereign::tray::OwnStep& step) { return step.key == "sni"; });
  return it == flow.steps.end() ? nullptr : &*it;
}

// REALITY's sites next to the server (sni_scan.h), before the script: the step says how it goes,
// the stop button stops it. False: stopped - the install doesn't begin.
bool OwnSniScan(const std::string& id, std::uint64_t run, const sovereign::tray::OwnServer& server, std::size_t want,
                std::ofstream& log, std::string& line) {
  namespace st = sovereign::tray;
  EditFlow(id, run, [](st::OwnFlow& flow) {
    if (st::OwnStep* step = SniStep(flow)) {
      step->mark = st::OwnMark::Running;
      step->started = UnixNow();
    }
  });
  const st::SniScan scan = st::ScanNeighbours(server.host, want, [&](const st::SniProgress& progress) {
    bool go = true;
    const bool ours = EditFlow(id, run, [&](st::OwnFlow& flow) {
      go = !flow.stopAsked;
      if (st::OwnStep* step = SniStep(flow)) {
        step->detail = st::ProgressText(progress);
      }
    });
    return ours && go;
  });
  for (const std::string& said : scan.log) {
    log << said << "\n";
  }
  const std::int64_t now = UnixNow();
  bool stopped = scan.stopped;
  const bool ours = EditFlow(id, run, [&](st::OwnFlow& flow) {
    stopped = stopped || flow.stopAsked;  // asked after its last word: no stop file for the script then
    st::OwnStep* step = SniStep(flow);
    if (step != nullptr) {
      step->mark = stopped ? st::OwnMark::Info : scan.domains.empty() ? st::OwnMark::Warn : st::OwnMark::Ok;
      step->detail = stopped ? std::string("остановлено") : st::ScanSummary(scan);
      step->ended = now;
    }
    if (stopped) {
      st::InstallReader reader;
      reader.stopped = true;
      st::FailInstall(flow, reader, {}, now);
    }
  });
  log << (stopped ? "  остановлено\n" : "");
  log.flush();
  if (!ours || stopped) {
    return false;
  }
  line = st::WithSni(line, scan.domains, scan.net);
  return true;
}

// The install on a thread of its own: the sites for REALITY found first (`sniWant` of them), then the
// script over ssh, its lines into the flow as they come, install.log; the client's config through the
// worker's queue (it writes config.json).
void OwnInstallThread(const std::string& id, std::uint64_t run, const sovereign::tray::OwnServer& server,
                      std::string line, const std::string& hostLine, std::size_t sniWant,
                      const std::string& serverRun) {
  namespace st = sovereign::tray;
  std::ofstream log = OpenOwnLog(id, server, "установка", false);
  if (sniWant > 0 && !OwnSniScan(id, run, server, sniWant, log, line)) {
    return;
  }
  // The run on the server by itself (own_flow.h InstallInput), found again by this name.
  st::InstallFollow follow;
  follow.run = serverRun;
  log << line << "\n" << "--- the run on the server: " << follow.run << " ---\n";
  st::InstallReader reader;
  const auto onLine = [&](std::string_view text) {
    if (!st::ReadFollowLine(follow, text)) {
      if (follow.reached && follow.cuts > 0) {
        EditFlow(id, run, [](st::OwnFlow& flow) { st::NoteBack(flow, UnixNow()); });
      }
      if (log) {
        log << text << "\n";
        log.flush();
      }
      return;
    }
    std::string said;
    const bool ours =
        EditFlow(id, run, [&](st::OwnFlow& flow) { said = st::ReadInstallLine(reader, flow, text, UnixNow()); });
    if (!ours) {  // started over: the lines still go through a reader, for the config's sake
      st::OwnFlow away;
      said = st::ReadInstallLine(reader, away, text, UnixNow());
    }
    if (!said.empty() && log) {
      log << said << "\n";
      log.flush();
    }
  };
  // Cut off from a run that goes on on the server - the VPN through this very server dropped as its
  // sing-box restarted (the core, a protocol put), or the network did: back to it, on from the lines
  // read. 12 tries in a row that don't get there (10 s to connect, 5 s apart): about 3 minutes.
  constexpr int kTries = 12;
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(st::kInstallTimeoutSeconds);
  std::string remote = st::RunLine(line, follow.run);
  std::string_view input = st::InstallInput();
  st::SshResult result;
  int misses = 0;
  std::optional<std::string> former;  // the config from before the new one was tried on the way back
  for (;;) {
    const auto left = std::chrono::duration_cast<std::chrono::seconds>(until - std::chrono::steady_clock::now()).count();
    follow.reached = false;
    result = st::RunSsh(server, OwnAuth(hostLine, false), remote, static_cast<int>(std::max<long long>(left, 1)), input,
                        onLine);
    log << "--- ssh: started " << result.started << ", exit " << result.exitCode
        << (result.timedOut ? ", timed out" : "") << ", lines of the run " << follow.had << " ---\n"
        << st::WithoutDebug(result.error).substr(0, std::size_t{64} * 1024) << "\n";
    log.flush();
    misses = follow.reached ? 0 : misses + 1;
    const bool cut = follow.ever && !follow.lost && !reader.done && !reader.failed && !reader.stopped &&
                     result.started && !result.timedOut && result.exitCode != 0;
    if (!cut || misses > kTries || left < 20) {
      break;
    }
    const st::WayBack way = st::NextWay(reader, misses);
    if (!EditFlow(id, run, [misses, way](st::OwnFlow& flow) { st::NoteCut(flow, misses, UnixNow(), way); })) {
      break;  // started over meanwhile
    }
    ++follow.cuts;
    log << "--- cut off: back to the run from its line " << follow.had + 1
        << (way == st::WayBack::New   ? ", with the new config"
            : way == st::WayBack::Old ? ", with the config from before"
                                      : "")
        << " ---\n";
    log.flush();
    if (way == st::WayBack::New) {
      if (!former) {
        try {
          former = st::LoadConfig(st::ProfileDir(id));
        } catch (...) {
          LOG_CAUGHT_EXCEPTION_MSG("own server: the config from before couldn't be read");
        }
      }
      RequestProfileChange({.id = id,
                            .what = ProfileChange::What::OwnInstallResult,
                            .on = false,
                            .text = reader.config,
                            .hours = static_cast<int>(run)});
    } else if (way == st::WayBack::Old && former) {
      RequestProfileChange({.id = id, .what = ProfileChange::What::Config, .text = *former});
    }
    std::this_thread::sleep_for(misses == 0 ? std::chrono::seconds(2) : std::chrono::seconds(5));
    remote = st::FollowLine(follow.run, follow.had);
    input = st::FollowInput();
  }
  const std::int64_t now = UnixNow();
  if (reader.done && reader.configEnded && !reader.config.empty()) {
    if (EditFlow(id, run, [now](st::OwnFlow& flow) { st::FinishInstall(flow, now); })) {
      RequestProfileChange({.id = id,
                            .what = ProfileChange::What::OwnInstallResult,
                            .on = true,
                            .text = std::move(reader.config),
                            .hours = static_cast<int>(run)});
    }
  } else {
    const std::string problem = follow.lost ? std::string("на сервере этой установки больше нет (он перезагрузился?)")
                                            : st::SshProblem(result);
    EditFlow(id, run, [&](st::OwnFlow& flow) { st::FailInstall(flow, reader, problem, now); });
  }
  SecureZeroMemory(reader.config.data(), reader.config.size());
  if (former) {
    SecureZeroMemory(former->data(), former->size());
  }
}

// The stop didn't get there: said while that install goes on, its button back.
void StopFailed(const std::string& id, std::uint64_t run, const std::string& serverRun, std::string_view problem) {
  EditFlow(id, run, [&](sovereign::tray::OwnFlow& flow) {
    if (flow.stage == sovereign::tray::OwnStage::Installing && flow.serverRun == serverRun) {
      flow.stopAsked = false;
      flow.message = std::format("Остановить не вышло: {}. Установка идёт дальше", problem);
    }
  });
}

// The install's stop: the run's name in a file the script looks at between two steps.
void OwnStopThread(const std::string& id, std::uint64_t run, const sovereign::tray::OwnServer& server,
                   const std::string& hostLine, const std::string& serverRun) {
  namespace st = sovereign::tray;
  const st::SshResult result =
      st::RunSsh(server, OwnAuth(hostLine, false), st::StopLine(serverRun), 30);
  if (const std::string problem = st::SshProblem(result); !problem.empty()) {
    StopFailed(id, run, serverRun, problem);
  }
}

// The Share page's links on a thread of their own: `packetlab sub` (the subscription - with a
// domain only) and `packetlab link uri` (a line a protocol). Its answer only into the page: keys.
void OwnShareThread(const std::string& id, std::uint64_t run, const sovereign::tray::OwnServer& server,
                    const std::string& hostLine) {
  namespace st = sovereign::tray;
  constexpr std::string_view kRemote =
      "export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH\"; "
      "command -v packetlab >/dev/null 2>&1 || exit 3; "
      "packetlab sub </dev/null 2>/dev/null; packetlab link uri </dev/null 2>/dev/null; exit 0";
  st::SshResult result = st::RunSsh(server, OwnAuth(hostLine, false), kRemote, 60);
  std::vector<st::ServerLink> links = st::ServerLinks(result.output);
  SecureZeroMemory(result.output.data(), result.output.size());
  std::string error;
  if (links.empty()) {
    if (result.started && !result.timedOut && result.exitCode == 3) {
      error = "На сервере нет packetlab: поставь VPN на странице сервера";
    } else if (const std::string problem = st::SshProblem(result); !problem.empty()) {
      error = problem;
      if (result.error.find("Host key verification failed") != std::string::npos ||
          result.error.find("Permission denied") != std::string::npos) {
        error += ". На странице сервера нажми «VPN на сервере», войди и открой «Поделиться» снова";
      }
    } else {
      error = "packetlab не дал ни одной ссылки: на сервере не стоит ни один протокол";
    }
  }
  {
    const std::scoped_lock lock(Shares().mutex);
    OwnShare& share = Shares().shares[id];
    if (share.run != run) {
      return;  // asked again meanwhile: that one's answer counts
    }
    share.busy = false;
    share.read = true;
    share.error = std::move(error);
    share.links = std::move(links);
  }
  PostOwnChanged();
}

// The links read again, unless they're being read.
void StartOwnShare(const View::ProfileView& profile) {
  if (!profile.own) {
    return;
  }
  std::uint64_t run = 0;
  {
    const std::scoped_lock lock(Shares().mutex);
    OwnShare& share = Shares().shares[profile.id];
    if (share.busy) {
      return;
    }
    share.busy = true;
    share.error.clear();
    run = share.run = ++Shares().runs;
  }
  PostOwnChanged();
  std::thread([id = profile.id, run, own = *profile.own, hostLine = FlowOf(profile.id).hostLine] {
    try {
      OwnShareThread(id, run, own, hostLine);
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("own server: share thread failed");
      {
        const std::scoped_lock lock(Shares().mutex);
        if (OwnShare& share = Shares().shares[id]; share.run == run) {
          share.busy = false;
          share.error = "Ссылки не прочитались: повтори";
        }
      }
      PostOwnChanged();
    }
  }).detach();
}

// The client's own failure on the flow's thread: the flow failed, not left as if still at it - an
// "installing" one can't be entered, stopped or removed, and holds the client's update.
void BreakFlow(const std::string& id, std::uint64_t run) noexcept {
  namespace st = sovereign::tray;
  try {
    EditFlow(id, run, [](st::OwnFlow& flow) {
      if (flow.stage == st::OwnStage::Installing) {
        st::FailInstall(flow, {}, {}, UnixNow());
        flow.message =
            "Клиент сбился, а на сервере установка могла пойти дальше сама. «Повторить» дождётся её и продолжит";
      } else if (flow.busy) {
        flow.stage = st::OwnStage::Failed;
        flow.entering = true;
        flow.busy = false;
        flow.message = "Клиент сбился на входе: повтори";
      }
    });
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("own server: the flow couldn't be ended");
  }
}

// The install, from the choice (or again, after it failed): the steps planned, the thread off.
// `without`: a protocol to leave out this time (the "Без …" of a failed one).
void StartOwnInstall(const View::ProfileView& profile, std::string_view without) {
  namespace st = sovereign::tray;
  if (!profile.own || !profile.url.empty()) {
    return;
  }
  const st::OwnServer server = *profile.own;
  std::string line;
  std::string hostLine;
  std::size_t sniWant = 0;
  std::uint64_t run = 0;
  std::random_device random;
  const std::string serverRun = std::format("{:08x}{:08x}", random(), random());
  EditFlow(profile.id, 0, [&](st::OwnFlow& flow) {
    const bool again = flow.stage == st::OwnStage::Failed && !flow.entering;
    if (flow.busy || (flow.stage != st::OwnStage::Choose && !again)) {
      return;
    }
    for (st::OwnChoice& choice : flow.choices) {
      if (!without.empty() && choice.key == without) {
        choice.on = false;
      }
    }
    line = st::InstallLine(server, flow.choices);
    if (line.empty()) {
      flow.stage = st::OwnStage::Choose;
      flow.message = "Выбери хотя бы один протокол";
      return;
    }
    const std::int64_t now = UnixNow();
    flow.stage = st::OwnStage::Installing;
    flow.busy = true;
    flow.entering = false;
    flow.steps = st::PlanSteps(flow.choices, flow.look);
    flow.serverRun = serverRun;
    flow.tail.clear();
    flow.lines = 0;
    flow.lastLineAt = now;
    flow.startedAt = now;
    flow.endedAt = 0;
    flow.stopAsked = false;
    flow.changes.clear();
    flow.why.clear();
    flow.failedKey.clear();
    flow.message.clear();
    hostLine = flow.hostLine;
    sniWant = st::NeedsSni(flow.choices, flow.look);
    run = flow.run;
  });
  if (run != 0 && !line.empty()) {
    // Init-captures: a const copy would be a const member, copied (not moved) into the thread.
    try {
      std::thread([id = profile.id, run, own = server, line, hostLine, sniWant, name = serverRun] {
        try {
          OwnInstallThread(id, run, own, line, hostLine, sniWant, name);
        } catch (...) {
          LOG_CAUGHT_EXCEPTION_MSG("own server: install thread failed");
          BreakFlow(id, run);
        }
      }).detach();
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("own server: no install thread");
      BreakFlow(profile.id, run);
    }
  }
}

// A command of the "Свой сервер" flow on the configuration's page.
void OnOwnCommand(HWND owner, UiCommand command, const sovereign::tray::UiArgs& args, const View::ProfileView& profile) {
  namespace st = sovereign::tray;
  if (!profile.own) {
    return;
  }
  const st::OwnServer server = *profile.own;
  const std::string& id = profile.id;
  const auto enter = [&](std::uint64_t run, OwnEnter how, std::string password) {
    if (run == 0) {
      SecureZeroMemory(password.data(), password.size());
      return;
    }
    try {
      std::thread([id = std::string(id), run, own = server, how, typed = std::move(password)]() mutable {
        try {
          OwnEnterThread(id, run, own, how, typed);
        } catch (...) {
          LOG_CAUGHT_EXCEPTION_MSG("own server: enter thread failed");
          BreakFlow(id, run);
        }
      }).detach();
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("own server: no enter thread");
      BreakFlow(id, run);
    }
  };
  switch (command) {
    case UiCommand::OwnLogin:
      enter(StartFlow(id,
                      [](st::OwnFlow& flow) {
                        flow.stage = st::OwnStage::Entering;
                        flow.busy = true;
                        flow.message = "Смотрю ключ сервера…";
                      }),
            OwnEnter::Fresh, {});
      break;
    case UiCommand::OwnRetry: {
      const st::OwnFlow now = FlowOf(id);
      if (now.stage == st::OwnStage::Failed && !now.entering) {
        StartOwnInstall(profile, {});
      } else {
        OnOwnCommand(owner, UiCommand::OwnLogin, args, profile);
      }
      break;
    }
    case UiCommand::OwnTrust: {
      std::uint64_t run = 0;
      EditFlow(id, 0, [&run](st::OwnFlow& flow) {
        if (flow.stage == st::OwnStage::Trust && !flow.busy) {
          flow.stage = st::OwnStage::Entering;
          flow.busy = true;
          flow.message = "Запоминаю ключ сервера…";
          run = flow.run;
        }
      });
      enter(run, OwnEnter::Trusted, {});
      break;
    }
    case UiCommand::OwnPassword:  // typed over its button, hidden; Enter sends OwnPasswordText
      if (g_mainWindow != nullptr && FlowOf(id).stage == st::OwnStage::Password) {
        g_mainWindow->EditInPlace(UiCommand::OwnPassword, args.index, UiCommand::OwnPasswordText, L"", false);
      }
      break;
    case UiCommand::OwnPasswordText: {
      if (args.text.empty()) {
        break;
      }
      std::uint64_t run = 0;
      EditFlow(id, 0, [&run](st::OwnFlow& flow) {
        if (flow.stage == st::OwnStage::Password && !flow.busy) {
          flow.stage = st::OwnStage::Entering;
          flow.busy = true;
          flow.message = "Вхожу с паролем…";
          run = flow.run;
        }
      });
      enter(run, OwnEnter::Password, Narrow(args.text));
      break;
    }
    case UiCommand::OwnNext:
      EditFlow(id, 0, [](st::OwnFlow& flow) {
        if (flow.stage == st::OwnStage::Look && !flow.blocked && !flow.busy) {
          flow.stage = st::OwnStage::Choose;
          flow.message.clear();
        }
      });
      break;
    case UiCommand::OwnBack:
      EditFlow(id, 0, [](st::OwnFlow& flow) {
        if (flow.stage == st::OwnStage::Choose && !flow.busy) {
          flow.stage = st::OwnStage::Look;
        }
      });
      break;
    case UiCommand::OwnPlanToggle:
      EditFlow(id, 0, [&args](st::OwnFlow& flow) {
        if (flow.stage != st::OwnStage::Choose || flow.busy || args.sub < 0 ||
            static_cast<std::size_t>(args.sub) >= flow.choices.size()) {
          return;
        }
        st::OwnChoice& choice = flow.choices[static_cast<std::size_t>(args.sub)];
        if (choice.can) {
          choice.on = !choice.on;
          flow.message.clear();
        }
      });
      break;
    case UiCommand::OwnInstall:
      StartOwnInstall(profile, {});
      break;
    case UiCommand::OwnWithout:
      StartOwnInstall(profile, FlowOf(id).failedKey);
      break;
    case UiCommand::OwnStop: {
      std::uint64_t run = 0;
      std::string hostLine;
      std::string serverRun;
      EditFlow(id, 0, [&](st::OwnFlow& flow) {
        if (flow.stage == st::OwnStage::Installing && !flow.stopAsked) {
          flow.stopAsked = true;
          flow.message.clear();
          // While the sites for REALITY are looked for the script hasn't begun: the scan stops itself.
          if (const st::OwnStep* sni = SniStep(flow); sni == nullptr || sni->mark != st::OwnMark::Running) {
            run = flow.run;
            hostLine = flow.hostLine;
            serverRun = flow.serverRun;
          }
        }
      });
      if (run != 0) {
        std::thread([id = std::string(id), run, own = server, hostLine, serverRun] {
          try {
            OwnStopThread(id, run, own, hostLine, serverRun);
          } catch (...) {
            LOG_CAUGHT_EXCEPTION_MSG("own server: stop thread failed");
            StopFailed(id, run, serverRun, "повтори");
          }
        }).detach();
      }
      break;
    }
    case UiCommand::OwnLog:
      try {
        const std::filesystem::path path = OwnLogPath(id);
        if (std::error_code error; std::filesystem::is_regular_file(path, error)) {
          ShellExecuteW(nullptr, L"open", L"notepad.exe", (L"\"" + path.wstring() + L"\"").c_str(), nullptr,
                        SW_SHOWNORMAL);
        }
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("opening install.log failed");
      }
      break;
    case UiCommand::OwnDone:
    case UiCommand::OwnCancel:
      StartFlow(id, [](st::OwnFlow&) {});
      break;
    case UiCommand::OwnShare:
      StartOwnShare(profile);
      break;
    case UiCommand::OwnShareCopy: {
      // One link, or (sub -1) every VPN one a line each - what an app's "из буфера" takes in one go.
      const OwnShare share = ShareOf(id);
      std::string text;
      bool telegram = false;
      if (args.sub >= 0 && static_cast<std::size_t>(args.sub) < share.links.size()) {
        const st::ServerLink& link = share.links[static_cast<std::size_t>(args.sub)];
        text = link.link;
        telegram = link.kind == st::ServerLink::Kind::Telegram;
      } else if (args.sub == -1) {
        for (const st::ServerLink& link : share.links) {
          if (link.kind == st::ServerLink::Kind::Vpn) {
            text += link.link + "\n";
          }
        }
      }
      if (!text.empty()) {
        CopySecret(owner, Widen(text), args.sub == -1 ? L"Sovereign: ссылки скопированы" : L"Sovereign: ссылка скопирована",
                   telegram         ? L"В ней секрет прокси — отдавай только своим."
                   : args.sub == -1 ? L"В них ключи от твоего сервера — отдавай только своим."
                                    : L"В ней ключ от твоего сервера — отдавай только своим.");
      }
      SecureZeroMemory(text.data(), text.size());
      break;
    }
    default:
      break;
  }
}

// Where the configuration a command was about stands in the list now: while a menu or a dialog is up the
// worker goes on, and the list may change under it - the page would be told another's index.
std::optional<int> ProfileIndexNow(const std::string& id) {
  const View now = CurrentView();
  const auto it = std::ranges::find(now.profiles, id, &View::ProfileView::id);
  return it == now.profiles.end() ? std::nullopt : std::optional(static_cast<int>(it - now.profiles.begin()));
}

// A command about one configuration, from its row or its page.
void OnProfileCommand(HWND owner, UiCommand command, const sovereign::tray::UiArgs& args,
                      const View::ProfileView& profile, const View& view) {
  const auto change = [&](ProfileChange::What what, bool on, std::string text = {}) {
    RequestProfileChange({.id = profile.id, .what = what, .on = on, .text = std::move(text), .hours = 0});
  };
  switch (command) {
    case UiCommand::ToggleProfile:
      change(ProfileChange::What::Enabled, !profile.enabled);
      break;
    case UiCommand::RenameProfile:  // typed over the page's title
      if (!args.text.empty()) {
        change(ProfileChange::What::Name, false, Narrow(args.text));
      }
      break;
    case UiCommand::RefreshProfile:
      RequestRefresh(profile.id);
      break;
    case UiCommand::PaidMenu: {
      // What the user paid their server till, on a calendar: it opens on a
      // month past the date said before (paid again), or past today, and
      // takes the day in a click; "don't follow" clears it.
      if (g_mainWindow == nullptr) {
        break;
      }
      const int offset = UtcOffsetMinutes();
      const std::int64_t now = std::time(nullptr);
      const auto civil = [&](std::int64_t unix) {
        sovereign::tray::UiCalendar day;
        int d = 0;
        int m = 0;
        int y = 0;
        if (sscanf_s(sovereign::tray::DateText(unix, offset).c_str(), "%d.%d.%d", &d, &m, &y) == 3) {
          day.day = d;
          day.month = std::clamp(m, 1, 12);
          day.year = y;
        }
        return day;
      };
      sovereign::tray::UiCalendar calendar = civil(sovereign::tray::NextMonth(profile.paidTill != 0 ? profile.paidTill : now, offset));
      const sovereign::tray::UiCalendar today = civil(now);
      calendar.todayYear = today.year;
      calendar.todayMonth = today.month;
      calendar.todayDay = today.day;
      if (calendar.year < 2000 || calendar.year > 2099) {
        calendar = today;
      }
      sovereign::tray::UiQuestion ask;
      ask.title = L"Оплачено до";
      ask.text = {};
      ask.yes = L"Готово";
      ask.other = profile.paidTill != 0 ? L"Не следить" : std::wstring();
      ask.glyph = L"\xE787";
      ask.calendar = calendar;
      g_mainWindow->AskDate(
          std::move(ask),
          [id = profile.id, offset](const sovereign::tray::UiCalendar& picked) {
            const std::string text = std::format("{}.{}.{}", picked.day, picked.month, picked.year);
            if (const auto till = sovereign::tray::PaidDate(text, std::time(nullptr), offset)) {
              RequestProfileChange({.id = id, .what = ProfileChange::What::PaidTill, .on = false,
                                    .text = std::to_string(*till), .hours = 0});
            }
          },
          [id = profile.id] {
            RequestProfileChange({.id = id, .what = ProfileChange::What::PaidTill, .on = false, .text = {}, .hours = 0});
          });
      break;
    }
    case UiCommand::PaidDateText: {
      if (args.text.empty()) {
        break;
      }
      const auto till = sovereign::tray::PaidDate(Narrow(args.text), std::time(nullptr), UtcOffsetMinutes());
      if (!till) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign", L"«" + args.text + L"» — не дата. Нужна вида 15.11 или 15.11.2026.");
        }
        break;
      }
      change(ProfileChange::What::PaidTill, false, std::to_string(*till));
      break;
    }
    case UiCommand::SupportReport:
      if (g_pendingReport) {
        break;  // one is on its way
      }
      if (view.display == Display::On && !view.protocols.empty()) {
        g_pendingReport = PendingReport{.profileId = profile.id, .owner = owner, .round = view.delaysRound};
        RequestUrlTest();
        UpdateWindows();  // the button says it's testing
      } else {
        WriteSupportReport(owner, profile, view);
      }
      break;
    case UiCommand::ChooseVia: {  // directly, or through another configuration that isn't a chain itself
      std::vector<std::wstring> names = {L"Напрямую"};
      std::vector<std::string> ids = {std::string()};
      int current = profile.via.empty() ? 0 : -1;
      for (const auto& other : view.profiles) {
        if (other.id == profile.id || !other.via.empty()) {
          continue;
        }
        current = other.id == profile.via ? static_cast<int>(ids.size()) : current;
        names.push_back(Widen(other.name) + (other.enabled ? L"" : L" (выключена)"));
        ids.push_back(other.id);
      }
      if (const auto picked = PickFromMenu(owner, args.anchor, names, current)) {
        change(ProfileChange::What::Via, false, ids[*picked]);
      }
      break;
    }
    case UiCommand::RefreshDirect:  // from its menu, offered only when it was held back
      Ask(owner,
          {.title = L"Скачать подписку напрямую?",
           .text = L"Сервер этой подписки увидит твой настоящий IP-адрес. Без этого она скачается сама, как только "
                   L"включишь VPN или «Обновлять без VPN» в «Подписках».",
           .yes = L"Скачать напрямую",
           .tone = sovereign::tray::UiQuestion::Tone::Warning,
           .glyph = L"\xE896"},  // Download
          [id = profile.id] { RequestRefresh(id, /*direct=*/true); });
      break;
    case UiCommand::ChooseRefreshPeriod:
      if (const auto hours = ChooseRefreshPeriod(owner, args.anchor, profile); hours == kCustomPeriod) {
        // Any number of hours, typed over the row.
        if (const auto index = ProfileIndexNow(profile.id); index && g_mainWindow != nullptr) {
          const int shown = profile.userHours > 0 ? profile.userHours : profile.serverHours;
          g_mainWindow->EditInPlace(UiCommand::ChooseRefreshPeriod, *index, UiCommand::SetRefreshHours,
                                    std::to_wstring(shown), /*digitsOnly=*/true);
        }
      } else if (hours == kNoPeriod) {
        change(ProfileChange::What::AutoUpdate, false);
      } else if (hours) {
        RequestProfileChange({.id = profile.id, .what = ProfileChange::What::Hours, .on = false, .text = {},
                              .hours = *hours});
      }
      break;
    case UiCommand::SetRefreshHours: {
      int hours = 0;
      const std::string text = Narrow(args.text);
      const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), hours);
      if (error != std::errc{} || end != text.data() + text.size() || hours < 1 ||
          hours > sovereign::tray::kMaxRefreshHours) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign", L"Период — число часов от 1 до 720.");
        }
        break;
      }
      RequestProfileChange({.id = profile.id, .what = ProfileChange::What::Hours, .on = false, .text = {},
                            .hours = hours});
      break;
    }
    case UiCommand::OwnLogin:
    case UiCommand::OwnTrust:
    case UiCommand::OwnPassword:
    case UiCommand::OwnPasswordText:
    case UiCommand::OwnNext:
    case UiCommand::OwnBack:
    case UiCommand::OwnPlanToggle:
    case UiCommand::OwnInstall:
    case UiCommand::OwnStop:
    case UiCommand::OwnLog:
    case UiCommand::OwnWithout:
    case UiCommand::OwnRetry:
    case UiCommand::OwnDone:
    case UiCommand::OwnCancel:
    case UiCommand::OwnShare:
    case UiCommand::OwnShareCopy:
      OnOwnCommand(owner, command, args, profile);
      break;
    case UiCommand::ToggleOwnServer:
      if (profile.own && FlowOf(profile.id).busy) {
        break;  // not while a thread is on it
      }
      RequestProfileChange({.id = profile.id, .what = ProfileChange::What::OwnServer, .on = !profile.own,
                            .text = {}, .hours = 0});
      break;
    case UiCommand::CopyProfileLink:
      if (!profile.url.empty()) {
        CopySecret(owner, Widen(profile.url), L"Sovereign: ссылка скопирована",
                   L"В ней твой ключ доступа — отдавай только своим устройствам.");
      }
      break;
    case UiCommand::RemoveProfile: {
      Ask(owner,
          {.title = L"Удалить «" + Widen(profile.name) + L"»?",
           .text = std::wstring(profile.url.empty() ? L"" : L"Подписка больше не будет обновляться. ") +
                   L"Её конфиг останется в истории на всякий случай.",
           .yes = L"Удалить",
           .tone = sovereign::tray::UiQuestion::Tone::Danger,
           .glyph = L"\xE74D"},  // Delete
          [id = profile.id] { RequestRemoveProfile(id); });
      break;
    }
    case UiCommand::ToggleServer:
      if (args.sub >= 0 && static_cast<std::size_t>(args.sub) < profile.servers.size()) {
        const View::ServerView& server = profile.servers[static_cast<std::size_t>(args.sub)];
        change(ProfileChange::What::Server, !server.enabled, server.tag);
      }
      break;
    case UiCommand::TakeSubscription:
      RequestChoice(profile.id, ConfigChoice::TakeNew);
      break;
    case UiCommand::KeepConfig:
      RequestChoice(profile.id, ConfigChoice::KeepMine);
      break;
    case UiCommand::CarryOverEdits:
      RequestChoice(profile.id, ConfigChoice::CarryOver);
      break;
    case UiCommand::OpenConfig: {  // its config.json on the Config page, laid out to be read
      if (g_mainWindow == nullptr) {
        break;
      }
      std::optional<std::string> config;
      try {
        config = sovereign::tray::LoadConfig(sovereign::tray::ProfileDir(profile.id));
      } catch (const sovereign::tray::NotReadable& e) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign: конфиг не открыт", Widen(WaitWords(e)));
        }
        break;
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("reading the config for the editor failed");
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign: конфиг не открыт", L"Не удалось прочитать его в %LOCALAPPDATA%\\Sovereign.");
        }
        break;
      }
      const std::string text = config.value_or(std::string());
      g_configBase = {.id = profile.id, .opened = text, .handed = text};
      g_mainWindow->EditConfig(args.index, Widen(sovereign::tray::ReadableConfig(text)), {}, /*asChange=*/false);
      break;
    }
    case UiCommand::SaveConfigText: {  // checked by the page; written by the worker, the one before kept
      std::string text = Narrow(args.text);
      if (!sovereign::tray::CheckConfigText(text).ok) {
        break;  // the page says why
      }
      const auto write = [id = profile.id, text] {
        if (g_configBase.id == id) {
          g_configBase.handed = text;
        }
        RequestProfileChange({.id = id, .what = ProfileChange::What::Config, .on = false, .text = text, .hours = 0});
      };
      // Changed on disk since the page opened, not by it: a refresh came, or "Вернуть", or a hand in the file.
      bool changed = false;
      try {
        const auto now = sovereign::tray::LoadConfig(sovereign::tray::ProfileDir(profile.id)).value_or(std::string());
        const ConfigBase& base = g_configBase;
        const auto same = [&](const std::string& was) {
          return was == now || (!was.empty() && !now.empty() && sovereign::tray::SameConfig(was, now));
        };
        changed = base.id != profile.id || (!same(base.opened) && !same(base.handed));
      } catch (...) {
        changed = false;  // can't tell (sealed and the service away): the worker says if it can't write either
      }
      if (changed) {
        Ask(owner,
            {.title = L"Конфиг поменялся, пока шли правки",
             .text = L"Его обновила подписка или изменили не здесь. Записать твой текст поверх? Тот, что сейчас, "
                     L"останется в «Прошлых версиях».",
             .yes = L"Записать мой",
             .tone = sovereign::tray::UiQuestion::Tone::Warning,
             .glyph = L"\xE7BA"},  // Warning
            write);
      } else {
        write();
      }
      break;
    }
    case UiCommand::PastConfigs: {  // what it was before the last writes: one, picked, put on the page
      if (g_mainWindow == nullptr) {
        break;
      }
      std::vector<std::filesystem::path> files;
      try {
        files = sovereign::tray::ListHistory(sovereign::tray::ProfileDir(profile.id));
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("listing the config's history failed");
      }
      std::vector<std::wstring> names;
      std::vector<std::filesystem::path> paths;
      for (const auto& file : files) {
        if (const auto when = sovereign::tray::HistoryTime(file.filename().wstring())) {
          names.push_back(Capitalized(FreshTime(*when)));
          paths.push_back(file);
        }
      }
      std::vector<std::size_t> labels;
      if (names.empty()) {
        names.emplace_back(L"Прошлых версий пока нет — они появятся после сохранений и обновлений");
        labels.push_back(0);
      }
      const auto picked = PickFromMenu(owner, args.anchor, names, -1, {}, labels);
      if (!picked || *picked >= paths.size()) {
        break;
      }
      std::optional<std::string> past;
      try {
        past = sovereign::tray::LoadPast(paths[*picked]);
      } catch (const sovereign::tray::NotReadable& e) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign: версия не открыта", Widen(WaitWords(e)));
        }
        break;
      } catch (...) {
        LOG_CAUGHT_EXCEPTION_MSG("reading a past config failed");
      }
      if (!past) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign: версия не открыта", L"Её файла больше нет или он не читается.");
        }
        break;
      }
      if (const auto index = ProfileIndexNow(profile.id)) {
        g_mainWindow->EditConfig(
            *index, Widen(sovereign::tray::ReadableConfig(*past)),
            L"Открыта версия: " + FreshTime(*sovereign::tray::HistoryTime(paths[*picked].filename().wstring())),
            /*asChange=*/true);
      }
      break;
    }
    case UiCommand::ExportConfig:
      SaveConfigCopy(owner, profile, args.text);
      break;
    case UiCommand::RevertConfig:
      Ask(owner,
          {.title = L"Вернуть конфиг к подписке?",
           .text = L"Он станет таким, каким пришёл. Твои правки не пропадут: нынешний останется в «Прошлых версиях» "
                   L"конфига.",
           .yes = L"Вернуть",
           .glyph = L"\xE7A7"},  // Undo
          [id = profile.id] { RequestChoice(id, ConfigChoice::Revert); });
      break;
    default:
      break;
  }
}

// The DNS menus' names, each with how long it takes to answer at the right; `ids` are dns_times.h's, an
// empty one has none. Without the VPN nothing is timed: the names alone.
std::vector<std::wstring> WithDnsTimes(const std::vector<std::wstring>& names, const std::vector<std::string>& ids) {
  const View view = CurrentView();
  std::vector<std::wstring> items = names;
  for (std::size_t i = 0; i < items.size() && i < ids.size() && view.display == Display::On; ++i) {
    const std::wstring time =
        ids[i].empty() ? std::wstring() : sovereign::tray::DnsTimeText(view.dnsKnown, view.dnsFresh, ids[i]);
    if (!time.empty()) {
      items[i] += L"\t" + time;
    }
  }
  return items;
}

// A command from the routing's page.
void OnRoutingCommand(HWND owner, UiCommand command, const sovereign::tray::UiArgs& args, const View& view) {
  using What = RoutingChange::What;
  const auto& r = view.routing;
  // `index`: a rule's or a service's place in `view`, sent on as which one it is.
  const auto send = [&r](What what, bool on = false, int value = 0, int index = 0, std::string text = {}) {
    RoutingChange change{.what = what, .on = on, .value = value, .rule = 0, .service = {}, .text = std::move(text),
                         .path = {}};
    const auto at = static_cast<std::size_t>((std::max)(index, 0));  // in parentheses: windows.h's max macro
    switch (what) {
      case What::SetRuleAction:
      case What::RemoveRule:
      case What::EditRule:
      case What::NameRule:
        if (index < 0 || at >= r.rules.size()) {
          return;
        }
        change.rule = r.rules[at].id;
        break;
      case What::RemoveService:
      case What::SetServiceWay:
        if (index < 0 || at >= r.services.size()) {
          return;
        }
        change.service = r.services[at].id;
        break;
      default: break;
    }
    RequestRoutingChange(std::move(change));
  };
  // A chip of the board sent another way: by its menu, or dragged there.
  using sovereign::tray::UiChip;
  const auto chipTo = [&](const UiChip& chip, int bucket) {
    static constexpr std::array<const char*, 4> kWays = {"direct", "proxy", "block", "warp"};  // by bucket
    switch (chip.kind) {
      case UiChip::Kind::Russia: send(What::Russia, false, bucket); break;
      case UiChip::Kind::Rule: send(What::SetRuleAction, false, bucket, chip.index); break;
      case UiChip::Kind::Service:
        send(What::SetServiceWay, true, 0, chip.index, kWays.at(static_cast<std::size_t>(bucket)));
        if (chip.program >= 0) {
          send(What::SetRuleAction, false, bucket, chip.program);
        }
        break;
      case UiChip::Kind::Pass: break;
    }
  };
  static constexpr std::array<const wchar_t*, 4> kWayNames = {L"Напрямую", L"Через VPN", L"Блок",
                                                              L"Через WARP"};  // by bucket
  POINT cursor{};
  GetCursorPos(&cursor);
  switch (command) {
    case UiCommand::ChooseQuic:
      if (const auto picked = PickFromMenu(owner, args.anchor, {L"Авто — по серверам", L"Блокировать", L"Пропускать"},
                                           static_cast<int>(r.quic))) {
        send(What::Quic, false, static_cast<int>(*picked));
      }
      break;
    case UiCommand::RouteSite: {  // the site or program just checked, sent another way from the check's own row
      using sovereign::tray::CheckId;
      const auto& checked = view.checks[static_cast<std::size_t>(CheckId::Route)];
      if (checked.site.empty() || args.index < 0 || args.index > 3 ||
          (args.index == static_cast<int>(sovereign::tray::RouteRule::Action::Warp) && !r.warp)) {
        break;
      }
      if (checked.program) {
        // The list "only these through the VPN" is asked before the rules: out of it, or the rule is for nothing.
        if (args.index != static_cast<int>(sovereign::tray::RouteRule::Action::Proxy)) {
          if (std::any_of(view.apps.begin(), view.apps.end(),
                          [&](const std::string& app) { return SameName(app, checked.site); })) {
            RequestApps({.mode = {}, .add = {}, .remove = {checked.site}});
          }
        }
        // Where it lies, for its icon; not known - its name quoted: it may have a space in it.
        RequestRoutingChange({.what = What::AddRule,
                              .on = false,
                              .value = args.index,
                              .rule = 0,
                              .service = {},
                              .text = checked.exe.empty() ? '"' + checked.site + '"' : checked.site,
                              .path = checked.exe});
      } else {
        send(What::AddRule, false, args.index, 0, checked.site);
      }
      // What was seen is no more: the answer says where it goes now, and the dot goes there. Order as
      // RouteRule::Action.
      const std::array<const wchar_t*, 4> kWay = {
          L" теперь пойдёт напрямую", L" теперь пойдёт через VPN",
          checked.program ? L" закрыта «Блоком»" : L" закрыт «Блоком»", L" теперь пойдёт через WARP"};
      using sovereign::tray::SiteEnd;
      sovereign::tray::CheckResult now;
      now.status = sovereign::tray::CheckResult::Status::Ok;
      now.summary = checked.site + Narrow(kWay.at(static_cast<std::size_t>(args.index)));
      now.detail = view.wantOn ? "Правило добавлено, оно ниже, в «Маршрутах»."
                               : "Правило добавлено и сработает, когда включишь VPN.";
      now.site = checked.site;
      now.program = checked.program;
      now.exe = checked.exe;
      now.siteWay = args.index;
      now.siteEnd = args.index == static_cast<int>(sovereign::tray::RouteRule::Action::Block) ? SiteEnd::Blocked
                                                                                              : SiteEnd::Went;
      auto& s = State();
      const std::scoped_lock lock(s.mutex);
      s.view.checks[static_cast<std::size_t>(CheckId::Route)] = std::move(now);
      break;
    }
    case UiCommand::ForgetSite: {
      auto& s = State();
      const std::scoped_lock lock(s.mutex);
      ForgetSite(s);
      PostMessageW(s.window, kViewChangedMessage, 0, 0);
      break;
    }
    // Two modes (0.6.19): «через VPN» and «в обход блокировок»; "only the list through the VPN" is gone.
    case UiCommand::SetRouteMode: send(What::FinalDirect, args.index != 0, args.index != 0 ? 1 : 0); break;
    case UiCommand::SetHysteriaMbps: send(What::HysteriaMbps, false, args.index); break;
    case UiCommand::ToggleIpv4Only: send(What::Ipv4Only, !r.ipv4Only); break;
    case UiCommand::ToggleWarp: send(What::Warp, !r.warp); break;
    case UiCommand::ToggleBlockAds: send(What::BlockAds, !r.blockAds); break;
    case UiCommand::ToggleCookieWindows: send(What::CookieWindows, !r.cookieWindows); break;
    case UiCommand::ToggleTrackers: send(What::Trackers, !r.trackers); break;
    case UiCommand::ToggleMalware: send(What::Malware, !r.malware); break;
    case UiCommand::ToggleCloseDoh: send(What::CloseDoh, !r.closeDoh); break;
    case UiCommand::BlockedMenu: {
      // What the lists blocked lately (the ads' and the cookie windows'
      // alike): a click lets one through - a rule of its own where
      // everything else goes (the user's sites come first). What broke just
      // now is the settings' own button (PassJustNow).
      std::vector<std::wstring> items;
      items.reserve(view.blockedAds.size() + 2);
      std::vector<std::size_t> captions;
      const std::size_t first = view.blockedAds.empty() ? 0 : 2;  // after the caption and its line
      if (view.blockedAds.empty()) {
        captions.push_back(items.size());
        items.emplace_back(L"Пока ничего не заблокировано");
      } else {
        captions.push_back(items.size());
        items.insert(items.end(), {L"Заблокировано недавно — нажми, чтобы пропускать:", L""});
      }
      for (const std::string& name : view.blockedAds) {
        items.push_back(ShownHosts(name));
      }
      const auto picked = PickFromMenu(owner, args.anchor, items, -1, {}, captions);
      const int way = r.finalDirect ? sovereign::tray::kBucketDirect : sovereign::tray::kBucketProxy;
      if (picked && *picked >= first && *picked - first < view.blockedAds.size()) {
        send(What::PassNames, false, way, 0, view.blockedAds[*picked - first]);
      }
      break;
    }
    case UiCommand::PassJustNow: {
      // A page just broke and which name it was is anyone's guess: what the
      // ads, trackers and cookie lists cut in the last two minutes, in a menu -
      // one name picked, or all of them at once: one rule where everything
      // else goes (the malware lists' names aren't in it: gocore/blocked.go).
      // A click passed them all straight away, by chance too (11.11.2026).
      // The Russian sites' block's names are in it too, under a line of their own: it cut them off
      // by their zone and lists, not by the ads', and the way out of it is straight to the site (14.11.2026).
      static const std::vector<std::string> kNone;
      const std::vector<std::string>& recent = view.blockWho.recent;
      const std::vector<std::string>& russian =
          r.russia == sovereign::tray::RouteRule::Action::Block ? view.blockWho.recentRussia : kNone;
      if (recent.empty() && russian.empty()) {
        break;
      }
      struct Entry {
        std::size_t at;  // its place in the menu
        const std::string* name;
        bool russian;
      };
      std::vector<Entry> entries;
      std::vector<std::wstring> items = {L"Закрыто за последние 2 минуты — нажми, чтобы пропускать:", L""};
      std::vector<std::size_t> captions = {0};
      const auto add = [&](const std::string& name, bool fromRussia) {
        entries.push_back({.at = items.size(), .name = &name, .russian = fromRussia});
        items.push_back(ShownHosts(name));
      };
      for (const std::string& name : recent) {
        add(name, false);
      }
      if (!russian.empty()) {
        if (!recent.empty()) {
          items.emplace_back(L"");
        }
        captions.push_back(items.size());
        items.emplace_back(L"Российские сайты (блок) — пойдут напрямую:");
        for (const std::string& name : russian) {
          add(name, true);
        }
      }
      std::size_t all = 0;
      if (entries.size() > 1) {
        items.emplace_back(L"");
        all = items.size();
        items.push_back(std::format(L"Пропустить все {}", entries.size()));
      }
      const auto picked = PickFromMenu(owner, args.anchor, items, -1, {}, captions);
      if (!picked) {
        break;
      }
      // The ads' names go the way everything else goes, the Russian sites' straight: one rule each.
      std::string adsNames;
      std::string russiaNames;
      const auto take = [&](const Entry& entry) {
        std::string& to = entry.russian ? russiaNames : adsNames;
        if (!to.empty()) {
          to += ", ";
        }
        to += *entry.name;
      };
      if (all != 0 && *picked == all) {
        for (const Entry& entry : entries) {
          take(entry);
        }
      } else if (const auto hit = std::find_if(entries.begin(), entries.end(),
                                               [&](const Entry& entry) { return entry.at == *picked; });
                 hit != entries.end()) {
        take(*hit);
      }
      if (!adsNames.empty()) {
        send(What::PassNames, false, r.finalDirect ? sovereign::tray::kBucketDirect : sovereign::tray::kBucketProxy,
             0, std::move(adsNames));
      }
      if (!russiaNames.empty()) {
        send(What::PassNames, false, sovereign::tray::kBucketDirect, 0, std::move(russiaNames));
      }
      break;
    }
    case UiCommand::PassedMenu: {
      // What's let through the filters, the settings' "Не закрывать" (05.12.2026 - it was chips
      // under the routing's block): the newest first, each with its sites; a click closes one
      // again. What "Пропустить" let through in the last minutes goes back in one go, as the
      // "Вернуть" beside it did.
      using sovereign::tray::UiChip;
      std::vector<UiChip> passes;
      for (UiChip& chip : BoardOf(view)) {
        if (chip.kind == UiChip::Kind::Pass) {
          passes.push_back(std::move(chip));
        }
      }
      std::ranges::reverse(passes);  // the rules in the order they came in
      std::vector<std::wstring> items;
      std::vector<std::size_t> captions;
      std::vector<std::string> ids;  // the services' logos, one per item
      const auto add = [&](std::wstring item, std::string id = {}) {
        items.push_back(std::move(item));
        ids.push_back(std::move(id));
      };
      captions.push_back(items.size());
      add(passes.empty() ? L"Фильтры закрывают всё, что в их списках"
                         : L"Не закрывается — нажми, чтобы снова закрывать:");
      const std::size_t first = items.size() + 1;  // after the caption's line
      if (!passes.empty()) {
        add(L"");
      }
      for (const UiChip& pass : passes) {
        // Its sites when they say more than its name; a long list cut, the menu as wide as it needs.
        std::wstring sites = ShownHosts(Narrow(pass.sites));
        if (sites == pass.text) {
          sites.clear();
        }
        if (sites.size() > 48) {
          sites = sites.substr(0, 47) + L"…";
        }
        add(sites.empty() ? pass.text : pass.text + L" — " + sites, pass.logo);
      }
      std::size_t letBack = 0;
      if (!view.passed.empty()) {
        add(L"");
        letBack = items.size();
        add(L"Вернуть пропущенное в " + view.passedAt);
      }
      const auto picked = PickFromMenu(owner, args.anchor, items, -1, ServiceMenuIcons(ids), captions);
      if (!picked) {
        break;
      }
      if (letBack != 0 && *picked == letBack) {
        send(What::LetBack);
      } else if (*picked >= first && *picked - first < passes.size()) {
        std::string names = Narrow(passes[*picked - first].sites);
        std::erase(names, ' ');
        send(What::Unpass, false, 0, 0, std::move(names));
      }
      break;
    }
    case UiCommand::BlockedApps: {
      // Who the refusals were for: the programs that asked most, and the names that hid
      // behind a CNAME. A program picked opens what it asked (the engine keeps its last
      // names): a name picked is let through as in "Недавно заблокировано", and its file
      // can be shown in Explorer - "what is this program". svchost.exe is Windows' own DNS
      // client, asking for every program at once: said so, or it reads as a culprit.
      const auto& apps = view.blockWho.apps;
      const auto title = [](const sovereign::tray::BlockedProgram& program) {
        std::wstring name = Widen(program.app);
        if (_wcsicmp(name.c_str(), L"svchost.exe") == 0) {
          name += L" (DNS Windows — за все программы)";
        }
        return name;
      };
      std::vector<std::wstring> items;
      std::vector<std::size_t> labels;
      items.reserve(apps.size() + 4);
      labels.push_back(items.size());
      items.emplace_back(apps.empty() ? L"Пока никто не спрашивал заблокированное"
                                      : L"Сколько раз отказано — нажми, чтобы увидеть что:");
      const std::size_t first = items.size();
      for (const auto& program : apps) {
        if (program.names.empty() &&
            (program.path.empty() || _wcsicmp(Widen(program.app).c_str(), L"svchost.exe") == 0)) {
          labels.push_back(items.size());
        }
        items.push_back(title(program) + L" — " + std::to_wstring(program.count));
      }
      if (view.blockWho.cloaked > 0) {
        items.emplace_back(L"");
        labels.push_back(items.size());
        items.push_back(L"За CNAME спрятано: " + std::to_wstring(view.blockWho.cloaked));
      }
      const auto picked = PickFromMenu(owner, args.anchor, items, -1, {}, labels);
      if (!picked || *picked < first || *picked - first >= apps.size()) {
        break;
      }
      const sovereign::tray::BlockedProgram program = apps[*picked - first];
      std::vector<std::wstring> asked;
      std::vector<std::size_t> captions;
      asked.reserve(program.names.size() + 4);
      if (!program.names.empty()) {
        captions.push_back(asked.size());
        asked.push_back(L"Что спрашивал " + Widen(program.app) + L" — нажми, чтобы пропускать:");
        asked.emplace_back(L"");
        for (const std::string& name : program.names) {
          asked.push_back(ShownHosts(name));
        }
      }
      const std::size_t names = captions.empty() ? 0 : 2;
      std::size_t show = asked.size();  // "Показать файл", when there is one
      // Not Windows' DNS client's: System32 tells nothing - what it asked is the point.
      const bool windowsDns = _wcsicmp(Widen(program.app).c_str(), L"svchost.exe") == 0;
      if (!program.path.empty() && !windowsDns) {
        if (!asked.empty()) {
          asked.emplace_back(L"");
        }
        show = asked.size();
        asked.emplace_back(L"Показать файл в Проводнике");
      }
      if (asked.empty()) {
        break;  // svchost with nothing remembered yet
      }
      const auto choice = PickFromMenu(owner, args.anchor, asked, -1, {}, captions);
      if (choice && *choice == show && !program.path.empty() && !windowsDns) {
        const std::wstring select = L"/select,\"" + Widen(program.path) + L"\"";
        ShellExecuteW(nullptr, L"open", L"explorer.exe", select.c_str(), nullptr, SW_SHOWNORMAL);
      } else if (choice && names > 0 && *choice >= names && *choice - names < program.names.size()) {
        const int way = r.finalDirect ? sovereign::tray::kBucketDirect : sovereign::tray::kBucketProxy;
        send(What::PassNames, false, way, 0, program.names[*choice - names]);
      }
      break;
    }
    case UiCommand::ChooseRemoteDns: {
      using RemoteDns = sovereign::tray::RoutingSettings::RemoteDns;
      static constexpr std::array kChoices = {RemoteDns::Auto, RemoteDns::Cloudflare, RemoteDns::Google, RemoteDns::Quad9,
                                              RemoteDns::Custom};
      const auto current = std::find(kChoices.begin(), kChoices.end(), r.remoteDns) - kChoices.begin();
      WantDnsTimes(view, kDnsTimesMenuSeconds);
      std::vector<std::string> ids;
      ids.reserve(std::size(kChoices));
      for (const RemoteDns dns : kChoices) {
        ids.push_back(dns == RemoteDns::Custom && !sovereign::tray::ParseCustomDns(r.remoteDnsCustom)
                          ? std::string()
                          : sovereign::tray::RemoteDnsId(dns));
      }
      const auto words = [&ids] {
        return WithDnsTimes(
            {L"Авто (Cloudflare)", L"Cloudflare (DoH)", L"Google (DoH)", L"Quad9 (DoH)", L"Свой адрес…"}, ids);
      };
      if (const auto picked = PickFromMenu(owner, args.anchor, words(), static_cast<int>(current),
                                           ServiceMenuIcons({"", "cloudflare", "google", "quad9", ""}), {}, words)) {
        if (kChoices.at(*picked) == RemoteDns::Custom) {
          if (g_mainWindow != nullptr) {
            g_mainWindow->EditInPlace(UiCommand::ChooseRemoteDns, 0, UiCommand::RemoteDnsText,
                                      Widen(r.remoteDnsCustom), false);
          }
        } else {
          send(What::RemoteDns, false, static_cast<int>(kChoices.at(*picked)));
        }
      }
      break;
    }
    case UiCommand::ChooseLocalDns: {
      // In the menu's order; the one that stops answering gives way to the next (routing.h LocalDnsOrder).
      using LocalDns = sovereign::tray::RoutingSettings::LocalDns;
      static constexpr std::array kChoices = {LocalDns::Auto,   LocalDns::Cloudflare, LocalDns::Google, LocalDns::Quad9,
                                              LocalDns::Yandex, LocalDns::System,     LocalDns::Custom};
      const auto current = std::find(kChoices.begin(), kChoices.end(), r.localDns) - kChoices.begin();
      WantDnsTimes(view, kDnsTimesMenuSeconds);
      // Auto is what it is on now: the one that took over, if the first stopped answering.
      const LocalDns autoNow = r.localDns == LocalDns::Auto && view.dnsInstead ? *view.dnsInstead : LocalDns::Cloudflare;
      std::vector<std::string> ids;
      ids.reserve(std::size(kChoices));
      for (const LocalDns dns : kChoices) {
        const bool none = (dns == LocalDns::Custom && !sovereign::tray::ParseCustomDns(r.localDnsCustom)) ||
                          (dns == LocalDns::System && view.lanClosed);
        ids.push_back(none ? std::string() : sovereign::tray::LocalDnsId(dns == LocalDns::Auto ? autoNow : dns));
      }
      const std::wstring automatic =
          L"Авто (" + Widen(std::string(sovereign::tray::LocalDnsName(autoNow))) + L")";
      const auto words = [&ids, &automatic] {
        return WithDnsTimes({automatic, L"Cloudflare (DoH)", L"Google (DoH)", L"Quad9 (DoH)", L"Яндекс (DoH)",
                             L"Системный (провайдера)", L"Свой адрес…"},
                            ids);
      };
      if (const auto picked = PickFromMenu(owner, args.anchor, words(), static_cast<int>(current),
                                           ServiceMenuIcons({"", "cloudflare", "google", "quad9", "yandex", "", ""}), {},
                                           words)) {
        if (kChoices.at(*picked) == LocalDns::Custom) {
          if (g_mainWindow != nullptr) {
            g_mainWindow->EditInPlace(UiCommand::ChooseLocalDns, 0, UiCommand::LocalDnsText, Widen(r.localDnsCustom),
                                      false);
          }
        } else {
          send(What::LocalDns, false, static_cast<int>(kChoices.at(*picked)));
        }
      }
      break;
    }
    case UiCommand::TakeRemoteDns:
      send(What::RemoteDns, false, args.index);
      break;
    case UiCommand::TakeLocalDns:
      send(What::LocalDns, false, args.index);
      break;
    case UiCommand::RemoteDnsText:
    case UiCommand::LocalDnsText: {  // a server of the user's own, typed over its row
      if (args.text.empty()) {
        break;
      }
      if (!sovereign::tray::ParseCustomDns(Narrow(args.text))) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign", L"Не понял адрес DNS. Так понимаю: 77.88.8.8, tls://dns.example, "
                                            L"https://dns.example/dns-query, quic://dns.example");
        }
        break;
      }
      const bool remote = command == UiCommand::RemoteDnsText;
      send(remote ? What::RemoteDns : What::LocalDns, false,
           remote ? static_cast<int>(sovereign::tray::RoutingSettings::RemoteDns::Custom)
                  : static_cast<int>(sovereign::tray::RoutingSettings::LocalDns::Custom),
           0, Narrow(args.text));
      break;
    }
    case UiCommand::BoardAdd: {
      // What can go to this bucket: the Russian sites, a service, a program, a site.
      enum class Add : std::uint8_t { Russia, Service, Program, Site, Import };
      const int bucket = args.index;
      std::vector<std::wstring> items;
      std::vector<Add> adds;
      // The Russian sites: any bucket while they have no way of their own, or
      // another while their chip isn't shown (UiChip::idle).
      const std::vector<sovereign::tray::UiChip> board = BoardOf(view);
      const auto russia = std::find_if(board.begin(), board.end(), [](const sovereign::tray::UiChip& chip) {
        return chip.kind == sovereign::tray::UiChip::Kind::Russia;
      });
      if (russia == board.end() || (russia->idle && russia->bucket != bucket)) {
        items.emplace_back(L"Российские сайты");
        adds.push_back(Add::Russia);
      }
      // No catalog of the streamers in the block (31.10.2026, his: "кто на серьёзном будет блочить
      // Netflix?"); nor the filters since 05.12.2026 - the settings' "Фильтры" turns them.
      if (bucket != sovereign::tray::kBucketBlock) {
        items.emplace_back(L"Сервис…");
        adds.push_back(Add::Service);
      }
      items.emplace_back(L"Программа…");
      adds.push_back(Add::Program);
      // Where everything else goes anyway, a service or a program changes
      // nothing and isn't shown (UiChip::idle): their menus say so first.
      // In «в обход блокировок» nothing named «Напрямую» is idle: it goes there without a race.
      std::wstring idleNote;
      if (!r.finalDirect && bucket == sovereign::tray::kBucketProxy) {
        idleNote = L"Идёт через VPN и так: пригодится в режиме «в обход блокировок»";
      }
      items.emplace_back(L"Сайт или адрес…");
      adds.push_back(Add::Site);
      // A subscription's own rules, while there are ones not taken yet (View::rulesFrom).
      if (!view.rulesFrom.empty()) {
        items.emplace_back(L"Правила из подписки…");
        adds.push_back(Add::Import);
      }
      const auto picked = PickFromMenu(owner, args.anchor, items, -1);
      if (!picked) {
        break;
      }
      switch (adds[*picked]) {
        case Add::Russia: send(What::Russia, false, bucket); break;
        case Add::Service: {
          std::vector<std::wstring> names;
          std::vector<std::string> ids;
          for (const auto& s : sovereign::tray::ServiceCatalog()) {
            if (std::none_of(r.services.begin(), r.services.end(),
                             [&](const sovereign::tray::ServiceRoute& x) { return x.id == s.id; })) {
              names.push_back(Widen(std::string(s.name)));
              ids.emplace_back(s.id);
            }
          }
          if (names.empty()) {
            break;
          }
          std::vector<wil::unique_hbitmap> icons = ServiceMenuIcons(ids);
          const std::size_t skip = idleNote.empty() ? 0 : 2;  // the note and a line under it
          if (skip > 0) {
            names.insert(names.begin(), {idleNote, L""});
            icons.emplace(icons.begin());
            icons.emplace(icons.begin());
          }
          if (const auto service =
                  PickFromMenu(owner, args.anchor, names, -1, icons, skip > 0 ? std::vector<std::size_t>{0} : std::vector<std::size_t>{});
              service && *service >= skip) {
            send(What::AddService, true, bucket, 0, ids[*service - skip]);
          }
          break;
        }
        case Add::Program: AddProgram(owner, args.anchor, bucket, idleNote); break;
        case Add::Import: {
          // Its rules go where the subscription sent them, whatever bucket this is.
          std::vector<std::wstring> names;
          std::vector<std::string> ids;
          for (const auto& p : view.profiles) {
            if (std::find(view.rulesFrom.begin(), view.rulesFrom.end(), p.id) != view.rulesFrom.end()) {
              names.push_back(Widen(p.name));
              ids.push_back(p.id);
            }
          }
          if (const auto from = names.empty() ? std::nullopt : PickFromMenu(owner, args.anchor, names, -1)) {
            send(What::ImportFrom, false, 0, 0, ids[*from]);
          }
          break;
        }
        case Add::Site:
          if (g_mainWindow != nullptr) {
            g_mainWindow->EditInPlace(UiCommand::BoardAdd, bucket, UiCommand::BoardSiteText, L"", false);
          }
          break;
      }
      break;
    }
    case UiCommand::BoardSiteText:
      if (Narrow(args.text).empty()) {
        break;
      }
      if (!sovereign::tray::ParseRule(Narrow(args.text), sovereign::tray::RouteRule::Action::Direct)) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign", L"Не понял: нужны сайты (example.com), IP-подсети или программы (.exe).");
        }
      } else {
        send(What::AddRule, false, args.index, 0, Narrow(args.text));
      }
      break;
    case UiCommand::ChipRuleText:
    case UiCommand::ChipRuleName: {  // typed over a rule's chip
      const std::vector<sovereign::tray::UiChip> board = BoardOf(view);
      if (args.index < 0 || static_cast<std::size_t>(args.index) >= board.size() ||
          board[static_cast<std::size_t>(args.index)].kind != sovereign::tray::UiChip::Kind::Rule) {
        break;
      }
      const int rule = board[static_cast<std::size_t>(args.index)].index;
      if (command == UiCommand::ChipRuleName) {
        send(What::NameRule, false, 0, rule, Narrow(args.text));  // empty: the name gone
      } else if (!sovereign::tray::ParseRule(Narrow(args.text), sovereign::tray::RouteRule::Action::Direct)) {
        if (g_trayIcon != nullptr && !args.text.empty()) {
          g_trayIcon->Balloon(L"Sovereign", L"Не понял: нужны сайты (example.com), IP-подсети или программы (.exe).");
        }
      } else {
        send(What::EditRule, false, 0, rule, Narrow(args.text));
      }
      break;
    }
    case UiCommand::ChipTo: {
      const std::vector<UiChip> board = BoardOf(view);
      if (args.index < 0 || static_cast<std::size_t>(args.index) >= board.size() || args.sub < 0 || args.sub > 3) {
        break;
      }
      // By its name too: the board may have changed since the page was drawn.
      if (const UiChip& chip = board[static_cast<std::size_t>(args.index)]; chip.text == args.text && chip.bucket != args.sub) {
        chipTo(chip, args.sub);
      }
      break;
    }
    case UiCommand::SmartTo: {
      // What the client sends itself, dragged to a way of the user's own. By its name too: the list may have changed.
      const std::vector<std::string_view> own = sovereign::tray::SmartViaVpnServices(r);
      if (args.index < 0 || static_cast<std::size_t>(args.index) >= own.size() || args.sub < 0 || args.sub > 3) {
        break;
      }
      const auto* info = sovereign::tray::FindService(own[static_cast<std::size_t>(args.index)]);
      if (info != nullptr && Widen(std::string(info->name)) == args.text) {
        send(What::AddService, false, args.sub, 0, std::string(info->id));
      }
      break;
    }
    case UiCommand::SmartMenu: {
      // ...or pressed: what it takes in, the ways in the scheme's order, the countries. It goes through the VPN as
      // it is: that picked again changes nothing, and there's nothing of the user's to take away.
      using sovereign::tray::kBucketBlock, sovereign::tray::kBucketDirect, sovereign::tray::kBucketProxy,
          sovereign::tray::kBucketWarp;
      const std::vector<std::string_view> own = sovereign::tray::SmartViaVpnServices(r);
      if (args.index < 0 || static_cast<std::size_t>(args.index) >= own.size()) {
        break;
      }
      const auto* info = sovereign::tray::FindService(own[static_cast<std::size_t>(args.index)]);
      if (info == nullptr) {
        break;
      }
      const std::string id(info->id);
      std::vector<std::wstring> items;
      std::vector<std::size_t> labels;
      std::wstring appNames;
      for (const std::string& app : sovereign::tray::ServiceApps(*info)) {
        appNames += (appNames.empty() ? L"" : L", ") + Widen(app);
      }
      if (!appNames.empty()) {
        labels.push_back(0);
        items.push_back(L"Сайт и приложение (" + appNames + L")");
        items.emplace_back();
      }
      const std::size_t first = items.size();
      static constexpr std::array<int, 4> kOrder = {kBucketProxy, kBucketWarp, kBucketBlock, kBucketDirect};
      for (const int way : kOrder) {
        items.emplace_back(kWayNames.at(static_cast<std::size_t>(way)));
      }
      const std::vector<std::string> countries = KnownExitCountries(view);
      for (const std::string& country : countries) {
        items.push_back(L"Через " + Widen(sovereign::tray::CountryNameVia(country)));
      }
      const auto picked = PickFromMenu(owner, cursor, items, static_cast<int>(first), {}, labels);
      if (!picked || *picked <= first) {
        break;
      }
      if (const std::size_t at = *picked - first; at < kOrder.size()) {
        send(What::AddService, false, kOrder.at(at), 0, id);
      } else {
        RequestRoutingChange({.what = What::AddService, .on = false, .value = kBucketProxy, .rule = 0, .service = {},
                              .text = id, .path = countries.at(at - kOrder.size())});
      }
      break;
    }
    case UiCommand::DropProgram:
      RequestRoutingChange({.what = What::AddRule, .on = false, .value = args.index, .rule = 0, .service = {},
                            .text = Narrow(args.text.substr(args.text.find_last_of(L"\\/") + 1)),
                            .path = Narrow(args.text)});
      break;
    case UiCommand::ChipMenu: {
      const std::vector<UiChip> board = BoardOf(view);
      if (args.index < 0 || static_cast<std::size_t>(args.index) >= board.size()) {
        break;
      }
      const UiChip& chip = board[static_cast<std::size_t>(args.index)];
      // The buckets in the scheme's order (main_window.cpp Board): the exceptions
      // first, the mode's own way - where everything else goes - last.
      using sovereign::tray::kBucketBlock, sovereign::tray::kBucketDirect, sovereign::tray::kBucketProxy,
          sovereign::tray::kBucketWarp;
      const std::array<int, 4> wayOrder =
          r.finalDirect ? std::array<int, 4>{kBucketProxy, kBucketWarp, kBucketBlock, kBucketDirect}
                        : std::array<int, 4>{kBucketDirect, kBucketWarp, kBucketBlock, kBucketProxy};
      std::array<const wchar_t*, 4> wayNames{};
      for (std::size_t i = 0; i < wayOrder.size(); ++i) {
        wayNames.at(i) = kWayNames.at(static_cast<std::size_t>(wayOrder.at(i)));
      }

      if (chip.kind == UiChip::Kind::Russia) {
        // Its way, as a rule's (WARP: turned on); or none of their own.
        std::vector<std::wstring> items(wayNames.begin(), wayNames.end());
        items.emplace_back();
        items.emplace_back(L"Убрать: пусть идут как всё остальное");
        const auto current = std::find(wayOrder.begin(), wayOrder.end(), chip.bucket);
        const auto picked = PickFromMenu(owner, cursor, items, static_cast<int>(current - wayOrder.begin()));
        if (picked && *picked < wayOrder.size()) {
          chipTo(chip, wayOrder.at(*picked));
        } else if (picked && *picked == items.size() - 1) {
          send(What::Russia, false, -1);
        }
        break;
      }
      if (chip.kind == UiChip::Kind::Rule) {
        // Its way; then what's in it typed anew, a program added - its sites
        // and its app, a service of the user's own - a name; or away. Named,
        // what the name stands for is said first.
        const sovereign::tray::RouteRule& rule = r.rules[static_cast<std::size_t>(chip.index)];
        enum class Do : std::uint8_t { Nothing, Way, Edit, AddApp, Name, Away };
        std::vector<std::wstring> items;
        std::vector<std::pair<Do, int>> does;  // per item: what, and for a way its bucket
        std::vector<std::size_t> labels;
        int current = -1;
        if (!rule.name.empty()) {
          std::wstring inside = ShownHosts(sovereign::tray::RuleLabel(rule));
          if (inside.size() > 60) {
            inside = inside.substr(0, 59) + L"…";
          }
          labels.push_back(items.size());
          items.push_back(std::move(inside));
          items.emplace_back();
          does.insert(does.end(), 2, {Do::Nothing, 0});
        }
        for (std::size_t i = 0; i < wayOrder.size(); ++i) {
          current = wayOrder.at(i) == chip.bucket ? static_cast<int>(items.size()) : current;
          items.emplace_back(wayNames.at(i));
          does.emplace_back(Do::Way, wayOrder.at(i));
        }
        items.emplace_back();
        does.emplace_back(Do::Nothing, 0);
        for (const auto& [text, what] : std::initializer_list<std::pair<const wchar_t*, Do>>{
                 {L"Изменить…", Do::Edit},
                 {L"Добавить программу…", Do::AddApp},
                 {rule.name.empty() ? L"Назвать…" : L"Переименовать…", Do::Name},
                 {L"Убрать", Do::Away}}) {
          items.emplace_back(text);
          does.emplace_back(what, 0);
        }
        const auto picked = PickFromMenu(owner, cursor, items, current, {}, labels);
        if (!picked) {
          break;
        }
        switch (does.at(*picked).first) {
          case Do::Nothing: break;
          case Do::Way: chipTo(chip, does.at(*picked).second); break;
          case Do::Edit:
            if (g_mainWindow != nullptr) {
              g_mainWindow->EditInPlace(UiCommand::ChipMenu, args.index, UiCommand::ChipRuleText,
                                        ShownHosts(sovereign::tray::RuleInput(rule)), false);
            }
            break;
          case Do::AddApp:
            if (const auto app = PickProgram(owner, cursor, rule.processes, {})) {
              RequestRoutingChange({.what = What::AddToRule, .on = false, .value = 0, .rule = rule.id, .service = {},
                                    .text = app->name, .path = app->path});
            }
            break;
          case Do::Name:
            if (g_mainWindow != nullptr) {
              g_mainWindow->EditInPlace(UiCommand::ChipMenu, args.index, UiCommand::ChipRuleName, Widen(rule.name),
                                        false);
            }
            break;
          case Do::Away: send(What::RemoveRule, false, 0, chip.index); break;
        }
        break;
      }

      // A service: what it takes in (its site and its app) said first; the
      // buckets, the countries, its app sent apart, away.
      if (chip.kind != UiChip::Kind::Service) {
        break;
      }
      const sovereign::tray::ServiceRoute& s = r.services[static_cast<std::size_t>(chip.index)];
      const auto* info = sovereign::tray::FindService(s.id);
      const std::vector<std::string> apps =
          info != nullptr ? sovereign::tray::ServiceApps(*info) : std::vector<std::string>{};
      std::wstring appNames;
      for (const std::string& app : apps) {
        appNames += (appNames.empty() ? L"" : L", ") + Widen(app);
      }
      enum class Do : std::uint8_t { Nothing, Way, Country, Apart, Away };
      std::vector<std::wstring> items;
      std::vector<std::pair<Do, std::size_t>> does;  // per item: what, and which way or country
      std::vector<std::size_t> labels;
      if (!apps.empty()) {
        labels.push_back(items.size());
        items.push_back(L"Сайт и приложение (" + appNames + L")");
        items.emplace_back();
        does.insert(does.end(), 2, {Do::Nothing, 0});
      }
      int current = -1;
      for (std::size_t i = 0; i < wayOrder.size(); ++i) {
        const bool here = wayOrder.at(i) == chip.bucket && s.way != sovereign::tray::ServiceRoute::Way::Country;
        current = here ? static_cast<int>(items.size()) : current;
        items.emplace_back(wayNames.at(i));
        does.emplace_back(Do::Way, i);
      }
      const std::vector<std::string> countries = KnownExitCountries(view);
      for (std::size_t i = 0; i < countries.size(); ++i) {
        const bool here = s.way == sovereign::tray::ServiceRoute::Way::Country && s.country == countries[i];
        current = here ? static_cast<int>(items.size()) : current;
        items.push_back(L"Через " + Widen(sovereign::tray::CountryNameVia(countries[i])));
        does.emplace_back(Do::Country, i);
      }
      items.emplace_back();
      does.emplace_back(Do::Nothing, 0);
      if (!apps.empty()) {
        items.emplace_back(L"Приложение — отдельно…");
        does.emplace_back(Do::Apart, 0);
      }
      items.emplace_back(L"Убрать");
      does.emplace_back(Do::Away, 0);
      const auto picked = PickFromMenu(owner, cursor, items, current, {}, labels);
      if (!picked) {
        break;
      }
      const auto [what, which] = does.at(*picked);
      switch (what) {
        case Do::Nothing: break;
        case Do::Way: chipTo(chip, wayOrder.at(which)); break;
        case Do::Country: send(What::SetServiceWay, true, 0, chip.index, countries.at(which)); break;
        case Do::Apart: {
          // Its app a rule of its own, in a bucket of its own: before the
          // service (routing.cpp), so it goes there whatever its names say.
          std::vector<std::wstring> ways = {L"Куда приложение " + appNames + L":", L""};
          ways.insert(ways.end(), wayNames.begin(), wayNames.end());
          if (const auto to = PickFromMenu(owner, cursor, ways, -1, {}, {0}); to && *to >= 2) {
            std::string typed;
            for (const std::string& app : apps) {
              typed += app + " ";
            }
            send(What::AddRule, false, wayOrder.at(*to - 2), 0, typed);
          }
          break;
        }
        case Do::Away:
          send(What::RemoveService, false, 0, chip.index);
          if (chip.program >= 0) {
            send(What::RemoveRule, false, 0, chip.program);  // its app's rule with it: they were one thing
          }
          break;
      }
      break;
    }
    default:
      break;
  }
}

// Closing the client: what stays and what goes with it.
void AskExit(HWND trayWindow, HWND owner, const View& view) {
  const bool installing = AnyInstalling();
  // What matters more goes first and leaves no room for the rest in the least window (ui_snapshot's question-exit).
  std::wstring text = installing
                          ? L"Идёт установка на твой сервер, а следит за ней этот клиент. Закроешь сейчас — VPN на сервере "
                            L"может остаться недоделанным, и сюда его настройки не придут.\n\nПодключение останется: им "
                            L"управляет служба."
                          : L"Подключение останется: им управляет служба. Значок в трее исчезнет, окно вернётся, когда "
                            L"запустишь клиент снова. Спрятать окно в трей можно чёрточкой рядом с крестиком.";
  if (view.lanGuard) {
    text += L"\n\nЛокальная сеть снова откроется: без VPN её держит закрытой сам Sovereign.";
  }
  Ask(owner,
      {.title = installing ? L"Закрыть посреди установки?" : L"Закрыть Sovereign?",
       .text = std::move(text),
       .yes = L"Закрыть",
       .tone = sovereign::tray::UiQuestion::Tone::Danger,
       .glyph = L"\xE7E8"},  // Power
      [trayWindow] { DestroyWindow(trayWindow); });
}

void OnUpdateChanged(HWND trayWindow);

// A command from the window. `trayWindow` is the hidden
// window that owns the icon; menus and dialogs belong to args.owner if set.
void OnUiCommand(HWND trayWindow, UiCommand command, const sovereign::tray::UiArgs& args) {
  const View view = CurrentView();
  HWND owner = args.owner != nullptr ? args.owner : trayWindow;
  switch (command) {
    case UiCommand::Toggle:
      RequestToggle();
      break;
    case UiCommand::PasteSubscription:
      RequestImport(owner);
      break;
    case UiCommand::ImportFile:
      ImportFile(owner);
      break;
    case UiCommand::SaveAllSettings:
      SaveAllSettings(owner);
      break;
    case UiCommand::RestoreAllSettings:
      RestoreAllSettings(owner);
      break;
    case UiCommand::ScanScreen:
      ScanScreen();
      break;
    case UiCommand::AddOwnServer:  // the address typed over its key; the profile made, the install a press away
      if (g_mainWindow != nullptr) {
        g_mainWindow->EditInPlace(UiCommand::AddOwnServer, 0, UiCommand::AddOwnServerText, L"root@", false);
      }
      break;
    case UiCommand::AddOwnServerText: {
      std::string typed = Narrow(args.text);
      // The offered "root@" with a whole address pasted after it ("root@admin@1.2.3.4"): the pasted one.
      if (typed.starts_with("root@") && typed.find('@', 5) != std::string::npos) {
        typed.erase(0, 5);
      }
      if (!sovereign::tray::ParseOwnAddress(typed)) {
        // Left as it was offered, or emptied: changed their mind, nothing to say.
        const bool untouched = typed.find_first_not_of(" \t") == std::string::npos || typed == "root@";
        if (g_trayIcon != nullptr && !untouched) {
          g_trayIcon->Balloon(L"Sovereign", L"Не понял адрес: нужно root@1.2.3.4 или user@vpn.example.com:2222.");
        }
      } else {
        RequestProfileChange({.id = {}, .what = ProfileChange::What::OwnAdd, .on = false, .text = typed, .hours = 0});
      }
      break;
    }
    case UiCommand::RunChecks: {  // a line's "again": the settings' exposure, or the protection (the server card's menu)
      using sovereign::tray::CheckId;
      if (std::cmp_equal(args.index, sovereign::tray::kCheckExposure)) {
        StartChecks({CheckId::Exposure});
      } else {
        StartChecks({kProtectionChecks.begin(), kProtectionChecks.end()});
      }
      break;
    }
    case UiCommand::CheckRoute:  // the address, typed in its well: the last one there, to type over
      if (g_mainWindow != nullptr) {
        std::wstring last;
        {
          auto& shared = State();
          const std::scoped_lock lock(shared.mutex);
          last = ShownHosts(shared.view.checks[static_cast<std::size_t>(sovereign::tray::CheckId::Route)].site);
        }
        g_mainWindow->EditInPlace(UiCommand::CheckRoute, 0, UiCommand::CheckRouteText, last, false);
      }
      break;
    case UiCommand::CheckRouteText:
      AskWhereSiteGoes(Narrow(args.text));
      break;
    case UiCommand::ChooseQuic:
    case UiCommand::SetHysteriaMbps:
    case UiCommand::SetRouteMode:
    case UiCommand::RouteSite:
    case UiCommand::ForgetSite:
    case UiCommand::ToggleIpv4Only:
    case UiCommand::ToggleWarp:
    case UiCommand::ToggleBlockAds:
    case UiCommand::ToggleCookieWindows:
    case UiCommand::ToggleTrackers:
    case UiCommand::ToggleMalware:
    case UiCommand::ToggleCloseDoh:
    case UiCommand::BlockedMenu:
    case UiCommand::BlockedApps:
    case UiCommand::PassJustNow:
    case UiCommand::PassedMenu:
    case UiCommand::ChooseRemoteDns:
    case UiCommand::ChooseLocalDns:
    case UiCommand::RemoteDnsText:
    case UiCommand::LocalDnsText:
    case UiCommand::TakeRemoteDns:
    case UiCommand::TakeLocalDns:
    case UiCommand::BoardAdd:
    case UiCommand::BoardSiteText:
    case UiCommand::ChipMenu:
    case UiCommand::ChipTo:
    case UiCommand::DropProgram:
    case UiCommand::SmartMenu:
    case UiCommand::SmartTo:
    case UiCommand::ChipRuleText:
    case UiCommand::ChipRuleName:
      OnRoutingCommand(owner, command, args, view);
      break;
    case UiCommand::ToggleProfile:
    case UiCommand::RenameProfile:
    case UiCommand::RefreshProfile:
    case UiCommand::RefreshDirect:
    case UiCommand::SupportReport:
    case UiCommand::ChooseVia:
    case UiCommand::ChooseRefreshPeriod:
    case UiCommand::SetRefreshHours:
    case UiCommand::PaidMenu:
    case UiCommand::PaidDateText:
    case UiCommand::ToggleOwnServer:
    case UiCommand::OwnLogin:
    case UiCommand::OwnTrust:
    case UiCommand::OwnPassword:
    case UiCommand::OwnPasswordText:
    case UiCommand::OwnNext:
    case UiCommand::OwnBack:
    case UiCommand::OwnPlanToggle:
    case UiCommand::OwnInstall:
    case UiCommand::OwnStop:
    case UiCommand::OwnLog:
    case UiCommand::OwnWithout:
    case UiCommand::OwnRetry:
    case UiCommand::OwnDone:
    case UiCommand::OwnCancel:
    case UiCommand::OwnShare:
    case UiCommand::OwnShareCopy:
    case UiCommand::CopyProfileLink:
    case UiCommand::RemoveProfile:
    case UiCommand::ToggleServer:
    case UiCommand::TakeSubscription:
    case UiCommand::KeepConfig:
    case UiCommand::CarryOverEdits:
    case UiCommand::RevertConfig:
    case UiCommand::OpenConfig:
    case UiCommand::SaveConfigText:
    case UiCommand::PastConfigs:
    case UiCommand::ExportConfig:
      if (args.index >= 0 && static_cast<std::size_t>(args.index) < view.profiles.size()) {
        OnProfileCommand(owner, command, args, view.profiles[static_cast<std::size_t>(args.index)], view);
      }
      break;
    case UiCommand::SetAppsMode:
      RequestApps({.mode = args.index == 1 ? AppsMode::Include : AppsMode::Exclude, .add = {}, .remove = {}});
      break;
    case UiCommand::RemoveApp:
      if (args.index >= 0 && static_cast<std::size_t>(args.index) < view.apps.size()) {
        RequestApps({.mode = {}, .add = {}, .remove = {view.apps[static_cast<std::size_t>(args.index)]}});
      }
      break;
    case UiCommand::AddRunning:
      AddFromRunning(owner, args.anchor);
      break;
    case UiCommand::AddExe:
      AddExe(owner);
      break;
    case UiCommand::SetProtocol:
      if (args.index >= 0 && static_cast<std::size_t>(args.index) < view.protocols.size()) {
        RequestProtocol(view.protocols[static_cast<std::size_t>(args.index)]);
      }
      break;
    case UiCommand::ChooseStartup: {
      // Off / started, not connected / started and connected (if it was on).
      const int current = !sovereign::tray::AutostartEnabled() ? 0 : (CurrentView().connectAtStartup ? 2 : 1);
      const auto picked =
          PickFromMenu(owner, args.anchor, {L"Не запускать", L"Запускать без подключения", L"Запускать и подключаться"},
                       current);
      if (!picked) {
        break;
      }
      if (!sovereign::tray::SetAutostart(*picked != 0) && g_trayIcon != nullptr) {
        g_trayIcon->Balloon(L"Sovereign", L"Не удалось изменить автозапуск (реестр отказал).");
      }
      if (*picked != 0) {
        {
          const std::scoped_lock lock(State().mutex);
          State().pendingConnectAtStartup = *picked == 2;
        }
        Wake();
      }
      UpdateWindows();
      break;
    }
    case UiCommand::OpenWithoutVpn:
      RequestWant([](bool) { return false; });
      break;
    case UiCommand::EditRelayUrl:  // typed over its row; the key over its own
    case UiCommand::EditRelayKey:
      if (g_mainWindow != nullptr) {
        const bool url = command == UiCommand::EditRelayUrl;
        g_mainWindow->EditInPlace(command, 0, url ? UiCommand::EditRelayUrlText : UiCommand::EditRelayKeyText,
                                  url ? Widen(view.relayUrl) : std::wstring(), false);
      }
      break;
    case UiCommand::EditRelayUrlText:
    case UiCommand::EditRelayKeyText: {
      const std::string text = Narrow(args.text);
      const bool url = command == UiCommand::EditRelayUrlText;
      if (url && text.empty()) {
        RequestRelay({.url = std::string(), .key = std::nullopt, .shared = std::nullopt});  // cleared: no relay
      } else if (url ? !sovereign::tray::IsRelayUrl(text) : !sovereign::tray::IsRelayKey(text)) {
        if (g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign", url ? L"Адрес пересыльщика — https://…, без ? и пробелов."
                                                : L"Ключ — от 16 до 256 знаков, без пробелов.");
        }
      } else if (url) {
        RequestRelay({.url = sovereign::tray::RelayBase(text), .key = std::nullopt, .shared = std::nullopt});
      } else {
        RequestRelay({.url = std::nullopt, .key = text, .shared = std::nullopt});
      }
      break;
    }
    case UiCommand::ToggleSharedRelay:
      RequestRelay({.url = std::nullopt, .key = std::nullopt, .shared = !view.sharedRelay});
      break;
    case UiCommand::Reconnect: {
      {
        auto& shared = State();
        const std::scoped_lock lock(shared.mutex);
        shared.pendingReconnect = true;
        ForgetProtectionResults(shared);
      }
      UpdateWindows();
      Wake();
      break;
    }
    case UiCommand::ToggleKillSwitch:
      RequestSwitch(&Shared::pendingKillSwitch, &View::killSwitch);
      if (args.index == sovereign::tray::kFromChecks) {
        auto& shared = State();
        const std::scoped_lock lock(shared.mutex);
        shared.pendingRecheck = true;  // the checks' banner: its result is looked at again
        ForgetProtectionResults(shared);
      }
      Wake();
      UpdateWindows();
      break;
    case UiCommand::ToggleLanClosed: RequestSwitch(&Shared::pendingLanClosed, &View::lanClosed); break;
    case UiCommand::ToggleLanClosedAlways: RequestSwitch(&Shared::pendingLanAlways, &View::lanClosedAlways); break;
    case UiCommand::OpenLan: RequestSwitch(&Shared::pendingLanAlways, &View::lanClosedAlways, false); break;
    case UiCommand::LanChipMenu: {  // a device let in: named, or closed again
      const auto entries = LanEntriesOf(view);
      if (args.index < 0 || static_cast<std::size_t>(args.index) >= entries.size()) {
        break;
      }
      const sovereign::tray::LanEntry& e = entries[static_cast<std::size_t>(args.index)];
      // Its address (and hardware address) said first: a name may hide which one it is.
      std::wstring said = Widen(e.address);
      if (!e.mac.empty()) {
        said += L" · " + Widen(e.mac);
      }
      if (!e.seen) {
        said += L" · не в сети";
      }
      std::vector<std::wstring> items = {said, L""};
      if (!e.router) {  // the router is called so by itself
        items.emplace_back(e.name.empty() ? L"Назвать…" : L"Переименовать…");
      }
      items.emplace_back(L"Больше не разрешать");
      const auto picked = PickFromMenu(owner, args.anchor, items, -1, {}, {0});
      if (!picked || *picked < 2) {
        break;
      }
      if (*picked + 1 == items.size()) {
        RequestLan(sovereign::tray::LanChange::What::Shut, {.address = e.address, .name = {}});
      } else if (g_mainWindow != nullptr) {
        g_lanNamed = e.address;
        g_mainWindow->EditInPlace(UiCommand::LanChipMenu, args.index, UiCommand::LanHostName, Widen(e.name), false);
      }
      break;
    }
    case UiCommand::LanHostName:
      RequestLan(sovereign::tray::LanChange::What::Name,
                 {.address = g_lanNamed, .name = sovereign::tray::CleanRuleName(Narrow(args.text))});
      break;
    case UiCommand::LanAdd: {
      if (!view.lanClosed) {  // its row is the closed network's: open, everyone's in already
        break;
      }
      // The devices around not let in yet (the router first), then one by its address.
      const auto entries = LanEntriesOf(view);
      std::vector<std::wstring> items;
      std::vector<int> which;  // per item: into entries; -1: by address; -2: only says
      std::vector<std::size_t> labels;
      for (std::size_t i = 0; i < entries.size(); ++i) {
        const sovereign::tray::LanEntry& e = entries[i];
        if (e.allowed || e.covered || !e.seen) {
          continue;
        }
        std::wstring item = e.router ? L"Роутер · " + Widen(e.address) : Widen(e.address);
        if (!e.mac.empty()) {
          item += L" · " + Widen(e.mac);
        }
        items.push_back(std::move(item));
        which.push_back(static_cast<int>(i));
      }
      if (items.empty()) {
        labels.push_back(items.size());
        items.emplace_back(L"Других устройств в сети пока не видно");
        which.push_back(-2);
      }
      items.emplace_back();
      which.push_back(-2);
      items.emplace_back(L"По адресу…");
      which.push_back(-1);
      const auto picked = PickFromMenu(owner, args.anchor, items, -1, {}, labels);
      if (!picked || which[*picked] == -2) {
        break;
      }
      if (view.lanAllowed.size() >= sovereign::tray::kMaxLanAllowed) {
        TellLan(std::format(L"Открыть можно не больше {} адресов.", sovereign::tray::kMaxLanAllowed));
        break;
      }
      if (which[*picked] == -1) {
        if (g_mainWindow != nullptr) {  // typed across the bucket, up to the "+"
          g_mainWindow->EditInPlace(UiCommand::LanAdd, 0, UiCommand::AddLanHostText, L"", false);
        }
        break;
      }
      const sovereign::tray::LanEntry& e = entries[static_cast<std::size_t>(which[*picked])];
      RequestLan(sovereign::tray::LanChange::What::LetIn,
                 {.address = e.address, .name = e.router ? "Роутер" : e.name});
      break;
    }
    case UiCommand::AddLanHostText: {
      const std::string text = Narrow(args.text);
      if (text.empty()) {
        break;
      }
      const auto address = sovereign::tray::LanAddress(text);
      if (!address) {
        TellLan(L"«" + args.text +
                L"» — не адрес локальной сети. Нужен вида 192.168.1.20 или подсеть 192.168.1.0/24 "
                L"(10.x, 172.16–31.x, 192.168.x, 100.64–127.x, 169.254.x).");
        break;
      }
      if (view.lanAllowed.size() >= sovereign::tray::kMaxLanAllowed) {
        TellLan(std::format(L"Открыть можно не больше {} адресов.", sovereign::tray::kMaxLanAllowed));
        break;
      }
      RequestLan(sovereign::tray::LanChange::What::LetIn, {.address = *address, .name = {}});
      break;
    }
    case UiCommand::ChooseLogLevel:
      ChooseLogLevel(owner, args.anchor);
      break;
    case UiCommand::ToggleExitIp:
      RequestSwitch(&Shared::pendingHideExitIp, &View::hideExitIp);
      break;
    case UiCommand::ToggleDelayDetails:
      RequestSwitch(&Shared::pendingDelaysDetailed, &View::delaysDetailed);
      break;
    case UiCommand::ToggleRouteDetails:
      RequestSwitch(&Shared::pendingRouteDetailed, &View::routeDetailed);
      break;
    case UiCommand::SetPageSize:
      if (args.index >= 0 && std::cmp_less(args.index, sovereign::tray::kUiPages)) {
        RequestPageSize(static_cast<UiPage>(args.index), args.size);
      }
      break;
    case UiCommand::TestDelays:
      RequestUrlTest();
      break;
    case UiCommand::MeasureSpeed:
      if (args.index == sovereign::tray::kDirectWay) {
        RequestSpeed(kDirectSpeedTag);
      } else if (args.index >= 0 && static_cast<std::size_t>(args.index) < view.protocols.size()) {
        RequestSpeed(view.protocols[static_cast<std::size_t>(args.index)]);
      }
      break;
    case UiCommand::TraceWay: {
      std::vector<TraceAsk> asks;
      for (const int way : {args.index, args.sub > 0 ? args.sub : -1}) {
        if (way >= 0 && static_cast<std::size_t>(way) < view.protocols.size()) {
          asks.push_back(TraceAskOf(view, static_cast<std::size_t>(way)));
        }
      }
      RequestTraces(std::move(asks));
      break;
    }
    case UiCommand::CheckUpdate:
      if (g_updater != nullptr) {
        g_updater->Check();
      }
      break;
    case UiCommand::InstallUpdate:
      if (g_updater != nullptr) {
        if (AnyInstalling() && g_trayIcon != nullptr) {
          g_trayIcon->Balloon(L"Sovereign: обновление подождёт",
                              L"Идёт установка на сервер: обновлюсь через минуту после её конца.", NIIF_INFO);
        }
        g_updater->Install(true);  // downloaded and waiting for quiet: it goes now
      }
      break;
    case UiCommand::ChooseUpdateQuiet: {
      const auto& choices = sovereign::tray::kQuietChoices;
      std::vector<std::wstring> labels;
      labels.reserve(choices.size());
      for (const int minutes : choices) {
        labels.push_back(minutes == 1 ? L"1 минуту" : minutes < 5 ? std::to_wstring(minutes) + L" минуты"
                                                                  : std::to_wstring(minutes) + L" минут");
      }
      const auto current = std::ranges::find(choices, g_updateQuietMinutes);
      const auto picked = PickFromMenu(owner, args.anchor, labels, static_cast<int>(current - choices.begin()));
      if (!picked || *picked < 0 || static_cast<std::size_t>(*picked) >= choices.size()) {
        break;
      }
      g_updateQuietMinutes = choices[static_cast<std::size_t>(*picked)];
      {
        const std::scoped_lock lock(State().mutex);
        State().pendingUpdateQuiet = g_updateQuietMinutes;
      }
      Wake();
      OnUpdateChanged(trayWindow);  // an installer already waiting: the new wait counts at once
      UpdateWindows();
      break;
    }
    case UiCommand::ChooseUpdates: {
      using sovereign::tray::UpdateMode;
      const auto picked =
          PickFromMenu(owner, args.anchor, {L"Не проверять", L"Только проверять", L"Ставить сами"},
                       static_cast<int>(g_updateMode));
      if (!picked || *picked < 0 || *picked > static_cast<int>(UpdateMode::Install)) {
        break;
      }
      g_updateMode = static_cast<UpdateMode>(*picked);
      {
        const std::scoped_lock lock(State().mutex);
        State().pendingUpdates = g_updateMode;
      }
      Wake();
      if (g_updater != nullptr) {
        g_updater->SetAutomatic(g_updateMode != UpdateMode::Off);
        OnUpdateChanged(trayWindow);  // a version already found: installing unasked goes for it now
      }
      UpdateWindows();
      break;
    }
    case UiCommand::ReportProblem:
      ReportProblem(owner);
      break;
    case UiCommand::OpenFolder:
      try {
        ShellExecuteW(nullptr, L"open", sovereign::tray::DataDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
      } catch (...) {
        LOG_CAUGHT_EXCEPTION();
      }
      break;
    case UiCommand::OpenFirewall:  // the settings' exposure line failed: Windows' own firewall, where it's switched back on
      ShellExecuteW(nullptr, L"open", L"control.exe", L"firewall.cpl", nullptr, SW_SHOWNORMAL);
      break;
    case UiCommand::OpenLocationSettings:
      ShellExecuteW(nullptr, L"open", L"ms-settings:privacy-location", nullptr, nullptr, SW_SHOWNORMAL);
      break;
    case UiCommand::Exit:  // the window's cross; the tray menu's «Выход» doesn't come this way
      AskExit(trayWindow, owner, view);
      break;
  }
}

// The tray icon's right-click menu: what can't wait for the window.
void ShowTrayMenu(HWND window) {
  const View view = CurrentView();
  wil::unique_hmenu menu(CreatePopupMenu());
  if (!menu) {
    return;
  }
  const bool on = ShownOn(view);
  AppendMenuW(menu.get(), MF_STRING, kMenuToggle, on ? L"Выключить" : L"Включить");
  AppendMenuW(menu.get(), MF_STRING, kMenuOpen, L"Открыть");
  AppendMenuW(menu.get(), MF_STRING, kMenuLogs, L"Журнал");
  if (view.lanGuard) {  // the VPN off, the local network shut all the same: the way out without the window
    AppendMenuW(menu.get(), MF_STRING, kMenuOpenLan, L"Открыть доступ к локальной сети");
  }
  AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu.get(), MF_STRING, kMenuExit, L"Выход");
  // A glyph before each, the window's: on/off, a window, the log, a lock undone, out. Alive while the menu is.
  // (An item that isn't in the menu: SetMenuItemInfoW finds nothing to put it on.)
  const std::array<std::pair<UINT, const wchar_t*>, 5> glyphs = {{{kMenuToggle, L"\xE7E8"},
                                                                  {kMenuOpen, L"\xE8A7"},
                                                                  {kMenuLogs, L"\xE8A5"},
                                                                  {kMenuOpenLan, L"\xE785"},
                                                                  {kMenuExit, L"\xE8BB"}}};
  std::vector<wil::unique_hbitmap> icons;
  for (const auto& [id, glyph] : glyphs) {
    icons.push_back(GlyphMenuIcon(glyph));
    MENUITEMINFOW item{};
    item.cbSize = sizeof item;
    item.fMask = MIIM_BITMAP;
    item.hbmpItem = icons.back().get();
    SetMenuItemInfoW(menu.get(), id, FALSE, &item);
  }
  SetMenuDefaultItem(menu.get(), kMenuOpen, FALSE);
  POINT at{};
  GetCursorPos(&at);
  // Without the foreground switch the menu doesn't close on an outside click.
  SetForegroundWindow(window);
  const auto command = static_cast<UINT>(TrackPopupMenu(
      menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_RIGHTALIGN | TPM_BOTTOMALIGN, at.x, at.y, 0,
      window, nullptr));
  PostMessageW(window, WM_NULL, 0, 0);
  switch (command) {
    // What the item said, whatever has changed while the menu was up.
    case kMenuToggle: RequestWant([on](bool) { return !on; }); break;
    case kMenuOpen: ShowMainWindow(UiPage::Overview); break;
    case kMenuLogs: ShowMainWindow(UiPage::Logs); break;
    case kMenuOpenLan: RequestSwitch(&Shared::pendingLanAlways, &View::lanClosedAlways, false); break;
    case kMenuExit:
      if (AnyInstalling()) {  // the one time it asks: the install on the user's server is this process'
        ShowMainWindow(UiPage::Overview);
        AskExit(window, window, CurrentView());
      } else {
        DestroyWindow(window);
      }
      break;
    default: break;
  }
}

std::jthread g_updateLaunch;  // asks the service to install (it checks the signature again)
sovereign::tray::Updater::State g_launchedUpdate;  // what it asks about: the updater may have moved on by the answer
std::optional<std::string> g_launchError;  // its answer: "" - the installer runs; nullopt - no service

// Hands the verified installer to the service (update_install), off the UI
// thread; kUpdateLaunchedMessage brings the answer back.
void LaunchUpdate(HWND trayWindow, const sovereign::tray::Updater::State& update) {
  DWORD session = 0;
  ProcessIdToSessionId(GetCurrentProcessId(), &session);
  nlohmann::json request;
  request["cmd"] = "update_install";
  request["version"] = update.latest;
  request["installer"] = Narrow(update.installer);
  request["session"] = session;
  request["release"] = update.signedRelease;
  g_launchedUpdate = update;
  sovereign::tray::RememberTried(TriedUpdatePath(), update.latest);  // the answer may come too late to write it
  g_updateLaunch = std::jthread([trayWindow, request = request.dump()] {
    std::optional<std::string> error;
    if (const auto response = sovereign::tray::RequestService(request, sovereign::tray::kLongAnswerLimit)) {
      const auto json = nlohmann::json::parse(*response, nullptr, false);
      const auto cmd = sovereign::tray::Field<std::string>(json, "cmd", {});
      if (cmd == "update_install") {
        error = std::string();
      } else if (cmd != "pong") {  // pong: an older service echoes what it doesn't know - as good as none
        error = sovereign::tray::Field<std::string>(json, "message", "служба не ответила");
      }
    }
    {
      const std::scoped_lock lock(State().mutex);
      g_launchError = error;
    }
    PostMessageW(trayWindow, kUpdateLaunchedMessage, 0, 0);
  });
}

// The installer didn't start, or never finished, and this tray is still here: said by the key.
void UpdateNotInstalled(const std::string& why) {
  sovereign::tray::RememberTried(TriedUpdatePath(), {});
  g_installerLaunched = false;
  g_updater->LaunchFailed(why);
  UpdateWindows();
}

// The service answered update_install. It runs: the tray makes way (the
// installer stops it next and the service brings the new one back). No
// service to ask (it's stopped, or older than update_install): UAC, if the
// user asked; unasked, never - it waits for a click.
void OnUpdateLaunched(HWND trayWindow) {
  std::optional<std::string> error;
  {
    const std::scoped_lock lock(State().mutex);
    error = g_launchError;
  }
  if (g_updater == nullptr) {
    return;
  }
  const auto launched = [trayWindow] {
    // The window stays with 'ставлю X': the installer closes it itself, and starts the new tray.
    SetTimer(trayWindow, kUpdateStuckTimer, kUpdateStuckMs, nullptr);
    UpdateWindows();
  };
  if (error && error->empty()) {
    launched();
    return;
  }
  std::string why = error.value_or("служба Sovereign не отвечает");
  // Asked for at the launch, or since: the click on 'поставлю сам' while the service was silent.
  if (!error && (g_launchedUpdate.asked || g_updater->Get().asked)) {
    HWND owner = g_mainWindow != nullptr && g_mainWindow->IsVisible() ? GetForegroundWindow() : trayWindow;
    why = sovereign::tray::LaunchInstaller(owner, g_launchedUpdate.installer, g_launchedUpdate.installerSha256);
    if (why.empty()) {
      launched();
      return;
    }
  }
  UpdateNotInstalled(why);
}

// The updater moved on, or a minute of waiting did: tell about a new version once, and do what is to
// be done about it (NextUpdateStep) - download it, wait for a quiet moment (a look a minute,
// kUpdateTimer), have the installer run. It replaces this tray, so the tray makes way.
void OnUpdateChanged(HWND trayWindow) {
  if (g_updater == nullptr) {
    return;
  }
  using sovereign::tray::UpdateStep;
  const auto update = g_updater->Get();
  using Status = sovereign::tray::Updater::Status;
  const auto step =
      UpdateStepOf(update, update.status == Status::Ready && ComputerQuiet(g_lastTraffic, g_updateQuietMinutes));
  const bool install = step == UpdateStep::Download;
  if (install) {
    g_updater->Install(false);
  }
  if (update.status == Status::Available && !update.asked && update.latest != g_announcedUpdate && g_trayIcon != nullptr) {
    g_announcedUpdate = update.latest;
    if (install) {
      g_trayIcon->Balloon(L"Sovereign: доступна версия " + Widen(update.latest),
                          L"Поставлю сам, когда компьютер будет свободен: ты отошёл, нет игры на весь экран и "
                          L"загрузок. VPN пропадёт на полминуты.",
                          NIIF_INFO, UiPage::Settings);
    } else {
      g_trayIcon->Balloon(L"Sovereign: доступна версия " + Widen(update.latest),
                          L"Нажми, чтобы обновить — установщик скачается и проверится.", NIIF_INFO, UiPage::Settings);
    }
  }
  // An own server's install (AnyInstalling) is waited for too, asked or not: it is followed by this
  // process, and its config comes to it - the installer closing the tray in the middle would leave
  // the VPN on the server and nothing of it here.
  if (step == UpdateStep::Wait) {
    SetTimer(trayWindow, kUpdateTimer, 60 * 1000, nullptr);
  } else {
    KillTimer(trayWindow, kUpdateTimer);
  }
  if (step == UpdateStep::Launch) {
    g_installerLaunched = true;
    g_autoInstalled = update.latest;
    LaunchUpdate(trayWindow, update);
  }
  UpdateWindows();
}

// The oldest of g_notices as a balloon, and a while for it: the next one put up at once takes its place.
void ShowNextNotice(HWND trayWindow) {
  if (g_notices.empty() || g_trayIcon == nullptr) {
    KillTimer(trayWindow, kNoticeTimer);
    g_noticeUp = false;
    return;
  }
  const Notice notice = std::move(g_notices.front());
  g_notices.erase(g_notices.begin());
  g_trayIcon->Balloon(notice.title, notice.text, notice.isError ? NIIF_ERROR : NIIF_INFO, notice.page);
  g_noticeUp = SetTimer(trayWindow, kNoticeTimer, kNoticeMs, nullptr) != 0;
}

// What the worker has said since the last look: balloons, one after another. One about a configuration
// (an own server just added) with the window up has its page instead: that configuration's id returned.
std::string TakeNotices(HWND trayWindow) {
  std::vector<Notice> said;
  {
    auto& shared = State();
    const std::scoped_lock lock(shared.mutex);
    said = std::exchange(shared.notices, {});
  }
  const bool windowUp = g_mainWindow != nullptr && g_mainWindow->IsVisible();
  std::string open;
  for (Notice& notice : said) {
    if (windowUp && !notice.profile.empty()) {
      open = std::move(notice.profile);
    } else {
      g_notices.push_back(std::move(notice));
    }
  }
  if (!g_noticeUp && !g_notices.empty()) {
    ShowNextNotice(trayWindow);
  }
  return open;
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
  static const UINT taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

  if (message == taskbarCreated && g_trayIcon != nullptr) {
    g_trayIcon->Renew(CurrentView());
    return 0;
  }
  if (message == ShowWindowMessage() && message != 0) {
    ShowMainWindow(UiPage::Overview);
    return 0;
  }
  switch (message) {
    case WM_CREATE: {
      static TrayIcon icon(window);
      g_trayIcon = &icon;
      return 0;
    }
    case kAutoCheckMessage: {  // the worker: a connection came up - the protection, quietly
      using sovereign::tray::CheckId;
      if (wParam == kAutoCheckExposure) {  // the local network closed or opened: only what it changes
        StartChecks({CheckId::Exposure}, true);
      } else {
        std::vector<CheckId> all(kProtectionChecks.begin(), kProtectionChecks.end());
        all.push_back(CheckId::Exposure);
        StartChecks(std::move(all), true);
      }
      return 0;
    }
    case kViewChangedMessage: {
      const std::string open = TakeNotices(window);  // before the view: it has what they're about
      const View view = CurrentView();
      if (g_trayIcon != nullptr) {
        g_trayIcon->Update(view);
      }
      if (view.down + view.up > sovereign::tray::kBusyBytesPerSecond) {
        g_lastTraffic = std::chrono::steady_clock::now();  // a download: no update unasked for now
      }
      UpdateWindows();
      if (!open.empty() && g_mainWindow != nullptr) {
        g_mainWindow->ShowProfile(open);  // after Update: the window has it now
      }
      UpdateLogs();
      FinishPendingReport(view);
      return 0;
    }
    case kUpdateChangedMessage:
      OnUpdateChanged(window);
      return 0;
    case kOwnChangedMessage:
      Flows().posted = false;  // what moves on from here posts again
      UpdateWindows();
      if (AnyInstalling()) {
        SetTimer(window, kOwnTimer, 1000, nullptr);
      } else {
        KillTimer(window, kOwnTimer);
      }
      return 0;
    case kSettingsFileMessage:
      OnSettingsFile(window);
      return 0;
    case WM_TIMER:
      if (wParam == kUpdateTimer) {
        OnUpdateChanged(window);  // a downloaded update waits for a quiet moment: a look a minute
      } else if (wParam == kOwnTimer) {
        if (AnyInstalling()) {
          UpdateWindows();  // the install's clocks
        } else {
          KillTimer(window, kOwnTimer);
        }
      } else if (wParam == kNoticeTimer) {
        ShowNextNotice(window);
      } else if (wParam == kUpdateStuckTimer) {
        KillTimer(window, kUpdateStuckTimer);
        if (g_updater != nullptr && g_installerLaunched) {
          UpdateNotInstalled("установщик не закончил, его журнал — Update\\setup.log в папке программы");
        }
      }
      return 0;
    case kUpdateLaunchedMessage:
      OnUpdateLaunched(window);
      return 0;
    case kTrayCallbackMessage:
      // A click shows the window or hides it; a right click is the menu.
      if (lParam == NIN_BALLOONUSERCLICK) {
        if (const auto page = g_trayIcon != nullptr ? g_trayIcon->BalloonPage() : std::nullopt) {
          ShowMainWindow(*page);
        }
      } else if (lParam == WM_LBUTTONUP && g_mainWindow != nullptr) {
        g_mainWindow->Update(ContentFrom(CurrentView()));
        g_mainWindow->Toggle();
      } else if (lParam == WM_RBUTTONUP || lParam == WM_CONTEXTMENU) {
        ShowTrayMenu(window);
      }
      return 0;
    case WM_DESTROY:
      // Everything visible goes first: after the message loop the worker is
      // joined, and it may be inside a pipe call that takes a while (a
      // box_start waiting for the network: 10 s) - with the icon and windows
      // still up, Windows reported the tray as hung for that long.
      if (g_trayIcon != nullptr) {
        g_trayIcon->Remove();
      }
      if (g_mainWindow != nullptr) {
        g_mainWindow->Hide();
      }
      PostQuitMessage(0);
      return 0;
    default:
      return DefWindowProcW(window, message, wParam, lParam);
  }
}

// Whether the command line holds `arg` as a whole argument.
bool HasArg(const wchar_t* commandLine, std::wstring_view arg) {
  int count = 0;
  const wil::unique_hlocal_ptr<wchar_t*> args(CommandLineToArgvW(commandLine, &count));
  if (!args) {
    return false;
  }
  for (int i = 0; i < count; ++i) {
    if (arg == args.get()[i]) {
      return true;
    }
  }
  return false;
}

}  // namespace

// The menus (TrackPopupMenu: the window's, the tray icon's) dark like the
// window: uxtheme's SetPreferredAppMode(ForceDark) and FlushMenuThemes,
// ordinals 135 and 136 since Windows 10 1903 - not in the SDK, what
// Explorer, Terminal and Notepad++ use. Not there: the menus stay light.
static void DarkMenus() {
  HMODULE uxtheme = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (uxtheme == nullptr) {
    return;  // kept loaded when it is: the setting lives in it
  }
  using SetPreferredAppModeFn = int(WINAPI*)(int);
  using FlushMenuThemesFn = void(WINAPI*)();
  constexpr int kForceDark = 2;
  // Through an integer, as GetGeoInfoEx above: clang rejects a direct FARPROC-to-function cast.
  const auto setMode = reinterpret_cast<SetPreferredAppModeFn>(  // NOLINT(performance-no-int-to-ptr)
      reinterpret_cast<std::uintptr_t>(GetProcAddress(uxtheme, MAKEINTRESOURCEA(135))));
  const auto flush = reinterpret_cast<FlushMenuThemesFn>(  // NOLINT(performance-no-int-to-ptr)
      reinterpret_cast<std::uintptr_t>(GetProcAddress(uxtheme, MAKEINTRESOURCEA(136))));
  if (setMode != nullptr) {
    setMode(kForceDark);
  }
  if (flush != nullptr) {
    flush();
  }
}

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE, _In_ LPWSTR, _In_ int) {
  // Started by ssh.exe as its SSH_ASKPASS (ssh_run.h): the password said and out, before anything else.
  if (const int code = sovereign::tray::AnswerAskpass(); code >= 0) {
    return code;
  }
  // Run by the installer (autostart.h kCheckArg): that it starts is all that's asked.
  if (HasArg(GetCommandLineW(), sovereign::tray::kCheckArg)) {
    return 0;
  }
  // Run by the uninstaller (ssh_agent.h kForgetKeyArg): the key out of the storage, and out - a tray
  // running or not, the mutex isn't this one's business.
  if (HasArg(GetCommandLineW(), sovereign::tray::kForgetKeyArg)) {
    return sovereign::tray::DeleteOwnKey({}) ? 0 : 1;
  }
  // Sharp at any scaling: the window sizes itself for its monitor's DPI.
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  DarkMenus();
  // The file dialog ("add exe") is COM, on this thread.
  const auto com = wil::CoInitializeEx(COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
  // Programs brought from Explorer to the window (program_drop.h) are OLE's; without it the rest works.
  const HRESULT ole = OleInitialize(nullptr);
  LOG_IF_FAILED(ole);
  const auto oleDone = wil::scope_exit([ole] {
    if (SUCCEEDED(ole)) {
      OleUninitialize();
    }
  });
  // The whole command line: CommandLineToArgvW expects argv[0] first.
  const bool updated = HasArg(GetCommandLineW(), sovereign::tray::kUpdatedArg);
  const bool background = updated || HasArg(GetCommandLineW(), sovereign::tray::kBackgroundArg);

  // One tray per computer, not per session: the box, the kill switch and the
  // boot config are the computer's, and a second user's tray (fast user
  // switching, RDP) took them over - its kill switch off turned the first
  // one's off, its box_boot dropped the first one's boot config, its config
  // restarted the box (11.11.2026, review). The first tray keeps them; another
  // user's - the mutex is the first one's then, so access denied - stays out.
  // Started by hand while one runs, it brings that one's window up instead,
  // or tells it runs in another session.
  const wil::unique_mutex_nothrow single(CreateMutexW(nullptr, FALSE, L"Global\\SovereignTray"));
  if (!single || GetLastError() == ERROR_ALREADY_EXISTS) {
    if (background) {
      return 0;
    }
    // The first one may still be creating its window: a moment for it.
    HWND running = nullptr;
    for (int i = 0; i < 20 && running == nullptr; ++i) {
      running = FindWindowW(kTrayClassName, nullptr);
      if (running == nullptr) {
        Sleep(100);
      }
    }
    if (running != nullptr) {
      DWORD pid = 0;
      GetWindowThreadProcessId(running, &pid);
      AllowSetForegroundWindow(pid);  // this process has the foreground right now; the window needs it
      PostMessageW(running, ShowWindowMessage(), 0, 0);
    } else {
      MessageBoxW(nullptr,
                  L"Sovereign уже запущен в другом сеансе Windows (другой пользователь на этом компьютере). "
                  L"VPN управляется оттуда: на компьютере одно подключение на всех.",
                  L"Sovereign", MB_OK | MB_ICONINFORMATION);
    }
    return 0;
  }
  sovereign::tray::RefreshAutostart();

  // The configurations' files and secret fields go through the service
  // (settings.h): before anything reads them.
  sovereign::tray::SetSealer(ServiceSealer());
  TraySettings settings;
  for (bool read = false; !read;) {
    try {
      settings = sovereign::tray::LoadSettings();
      read = true;
    } catch (...) {
      // Not on the defaults, whatever it was: they'd take the kill switch and
      // the service's box down, and the first save would write over what the
      // user has.
      LOG_CAUGHT_EXCEPTION_MSG("reading tray.json failed");
      if (MessageBoxW(nullptr,
                      L"Настройки не читаются: файл занят другой программой или повреждён.\n"
                      L"%LOCALAPPDATA%\\Sovereign\\tray.json\n\n"
                      L"Чтобы их не потерять, Sovereign не запустится, пока файл не откроется. "
                      L"Если он повреждён, переименуй его — Sovereign возьмёт настройки из копии рядом, tray.bak.json.",
                      L"Sovereign", MB_RETRYCANCEL | MB_ICONWARNING | MB_SETFOREGROUND) != IDRETRY) {
        return 1;
      }
    }
  }
  if (background && !updated && !settings.connectAtStartup) {
    settings.wantOn = false;  // signed in: started, not connected - the user's pick
  }

  WNDCLASSW windowClass{};
  windowClass.lpfnWndProc = WindowProc;
  windowClass.hInstance = instance;
  windowClass.lpszClassName = kTrayClassName;
  if (!RegisterClassW(&windowClass)) {
    return 1;
  }
  // A message-only window can't receive broadcasts like TaskbarCreated, so
  // this one is a normal (never shown) top-level window.
  HWND window = CreateWindowExW(0, kTrayClassName, L"sovereign tray", 0, 0, 0, 0, 0, nullptr, nullptr, instance, nullptr);
  if (!window) {
    return 1;
  }
  // The second start's message comes from another process of the same user
  // at the same integrity: let it through UIPI anyway, in case one runs elevated.
  ChangeWindowMessageFilterEx(window, ShowWindowMessage(), MSGFLT_ALLOW, nullptr);
  {
    const std::scoped_lock lock(State().mutex);
    State().window = window;
    State().view.wantOn = settings.wantOn;
    ShowSettings(State().view, settings);  // a switch turned before the worker's first round goes by these
  }

  const auto onCommand = [window](UiCommand command, const sovereign::tray::UiArgs& args) {
    OnUiCommand(window, command, args);
  };
  sovereign::tray::MainWindow mainWindow(instance, onCommand);
  g_updateMode = settings.updates;
  g_updateQuietMinutes = sovereign::tray::ClampQuietMinutes(settings.updateQuietMinutes);
  sovereign::tray::Updater updater(
      sovereign::ParseVersion(Narrow(SOVEREIGN_VERSION_W)).value_or(sovereign::Version{}), kUserAgent,
      g_updateMode != sovereign::tray::UpdateMode::Off, (sovereign::tray::DataDir() / L"update.json").wstring(),
      [window] { PostMessageW(window, kUpdateChangedMessage, 0, 0); });
  g_updater = &updater;
  // An installer ran for a version newer than this one, and this one is here: it failed, or Windows
  // was restarted under it. Not again on its own till the next start, and said.
  const auto tried = sovereign::tray::TakeTried(TriedUpdatePath());
  const bool notUpdated = tried && *tried > sovereign::ParseVersion(Narrow(SOVEREIGN_VERSION_W)).value_or(*tried);
  if (notUpdated) {
    g_autoInstalled = sovereign::ToString(*tried);
  }
  g_mainWindow = &mainWindow;
  if (!background) {
    ShowMainWindow(UiPage::Overview);
  }
  if (notUpdated && g_trayIcon != nullptr) {
    g_trayIcon->Balloon(L"Sovereign: обновление не установилось",
                        L"Осталась версия " + std::wstring(SOVEREIGN_VERSION_W) + L", хотел поставить " +
                            Widen(g_autoInstalled) + L". Попробовать ещё раз можно в настройках.",
                        NIIF_WARNING, UiPage::Settings);
  } else if (updated && g_trayIcon != nullptr) {
    g_trayIcon->Balloon(L"Sovereign обновлён до " + std::wstring(SOVEREIGN_VERSION_W),
                        settings.wantOn ? L"Настройки на месте, VPN подключается снова." : L"Настройки на месте.",
                        NIIF_INFO);
  }

  int exitCode = 0;
  {
    Worker worker(std::move(settings));
    std::jthread thread([&worker](const std::stop_token& stop) { worker.Run(stop); });
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
      TranslateMessage(&msg);
      DispatchMessageW(&msg);
    }
    exitCode = static_cast<int>(msg.wParam);
    thread.request_stop();
    g_checks.reset();  // stops and joins a check run, while its state is still here
    g_routeAsked.clear();
    g_updateLaunch = {};  // and an update_install call
  }  // joins the worker before its state goes away
  g_updater = nullptr;
  g_mainWindow = nullptr;
  return exitCode;
}
