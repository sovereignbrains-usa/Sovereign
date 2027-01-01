#pragma once

// windows.h's min/max macros break std::min/max.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "delays.h"
#include "location.h"
#include "tray_model.h"
#include "update.h"
#include "way_history.h"
#include "way_trace.h"

namespace sovereign::tray {

// A server's latency as the windows show it.
struct UiDelay {
  enum class State : std::uint8_t { None, Pending, Ok, Failed };
  State state = State::None;  // None: not tested since the box started
  int ms = 0;            // Ok: the median round trip
  int jitter = 0;        // Ok: half the spread of the round trips
  int loss = 0;          // Ok: percent of the requests lost
  int samples = 0;       // Ok: round trips measured
  int connect = 0;       // a connection with TLS and a first request; 0 if unknown
  std::wstring error{};  // Failed
  // Ok: UDP through it (delays.h Delay): the median, the step between round trips, percent lost;
  // or why not ("no udp": the protocol carries none). 0/empty: not measured.
  int udpMs = 0;
  int udpJitter = 0;
  int udpLoss = 0;
  std::wstring udpError{};
  int seenDownKbps = 0;  // what it carried for real, the peak of the last hour; 0: too little to say
  // Auto (the core's sov-auto): it failed to open a connection in the last 2 minutes and another
  // server took them; UDP goes through it rather than through the TCP pick.
  bool failedRecently = false;
  bool udpWay = false;
  // Its UDP goes inside a stream (VLESS, Trojan, AnyTLS, naive...): one lost segment holds every
  // packet behind it - the games' figure is a calm line's, a lossy one stutters (the core's udp_in_tcp).
  bool udpInTcp = false;
  // The user's speed run through it ("замерить", the core's box_speed): its figure, running, or why not.
  int measuredKbps = 0;
  bool measuring = false;
  std::wstring speedError{};
  // The figures are the last round's while a new one runs (the page doesn't blank to "…" and back).
  bool stale = false;
  std::int64_t measuredAt = 0;  // when the figures were taken, unix seconds; 0: not known
  std::int64_t failedSince = 0;  // Failed: since when, the first test of the run of failures (unix s); 0: not known
};

// Where a way goes in (protocol_choice.h ServerTitle): its server, its port - "443", a hop range
// "20000–20100" - and what carries it. Empty: not told (a way the client can't read).
struct UiWayAddress {
  std::wstring host;
  std::wstring port;
  bool udp = false;
};

// Where the updater is (updater.h), as the windows show it.
// Off: a development build, which never checks (update.h IsDevelopmentBuild).
// Waiting: downloaded unasked, it waits for the computer to be quiet
// (update.h QuietForUpdate) - or for a click.
enum class UiUpdate : std::uint8_t { Idle, Checking, UpToDate, Available, Downloading, Waiting, Failed, Off };

// Where a server is: its exit's country and the network it's in, as looked
// up through it - not what its name says.
struct UiLocation {
  std::wstring country;      // "EE", or empty
  std::wstring isp;          // the network's owner: "Brainoza" (exit_ip.h ShortIsp), or empty
  std::wstring ip;           // the exit's address, for copying
  std::wstring countryName;  // "Эстония", the system's name for `country`; empty: not known
  std::wstring city;         // "Tallinn", as the lookup says; may be empty
  std::wstring cityName;     // "Таллин" (exit_ip.h CityNameRu); empty: not in the table, the head names the country only
  std::wstring hoster;       // who hosts it: "hostbrr.com" (exit_ip.h HosterOf); may be empty
};

// Whether a site opens through a server (delays.h SiteCheck): the label is
// the mark drawn on the server's head, the name what its tip says.
struct UiSite {
  std::wstring label;  // "YT", "TG", "GPT", "IG"
  sovereign::tray::SiteCheck::State state = sovereign::tray::SiteCheck::State::Fail;
  std::wstring name;   // "YouTube"
  std::string logo;    // its logo's id (icons.h ServiceLogo): "youtube" - the site's id is it
};

// The label a site id is drawn as; empty for an id this client doesn't know.
inline std::wstring SiteLabel(const std::string& site) {
  if (site == "youtube") {
    return L"YT";
  }
  if (site == "telegram") {
    return L"TG";
  }
  if (site == "chatgpt") {
    return L"GPT";
  }
  if (site == "instagram") {
    return L"IG";
  }
  return {};
}

// The service's own name, for a tip.
inline std::wstring SiteName(const std::string& site) {
  if (site == "youtube") {
    return L"YouTube";
  }
  if (site == "telegram") {
    return L"Telegram";
  }
  if (site == "chatgpt") {
    return L"ChatGPT";
  }
  if (site == "instagram") {
    return L"Instagram";
  }
  return {};
}

// A device of the local network, or an address let into it, as the
// settings list them (lan.h LanEntry).
struct UiLanHost {
  std::wstring address;
  std::wstring name;  // what it was let in under, or the user's own; may be empty
  std::wstring mac;
  bool router = false;
  bool allowed = false;
  bool covered = false;  // not let in itself, but in a subnet that is
  bool seen = false;     // around now
};

// A server of a configuration, as its page lists it.
struct UiServer {
  // protocol_choice.h ServerLines: "AnyTLS + REALITY" and "TCP 443", or "Германия" and "VLESS · REALITY".
  std::wstring name;
  std::wstring label;
  bool enabled = true;
  std::wstring tag{};  // its name in the config: what a right click copies, a tip where the row says it otherwise
};

// "Свой сервер" on its page (own_flow.h ScreenOf): a row - a dot, a title, a line under it, a value.
struct UiOwnRow {
  int mark = 1;  // own_flow.h OwnMark: 0 waits, 1 says, 2 runs, 3 ok, 4 worth a look, 5 failed
  std::wstring title;
  std::wstring detail;
  std::wstring value;
};

// A thing to put on the server, or a way to set it up.
struct UiOwnSwitch {
  std::wstring title;
  std::wstring detail;
  bool on = false;
  bool enabled = true;
  bool server = false;  // under "Сервер", not "Протоколы"
};

// The flow at its stage, as the page shows it.
struct UiOwnFlow {
  int stage = 0;  // own_flow.h OwnStage
  int strip = 0;  // the strip's cell: 0 Вход, 1 Осмотр, 2 Выбор, 3 Установка, 4 Итог
  bool stripFailed = false;
  bool busy = false;         // a thread is on it: the buttons wait
  bool entering = false;     // Failed while getting in
  bool hostChanged = false;  // Trust: the server's key isn't the one it was
  bool canNext = false;      // Look: on to the choice
  bool canInstall = false;   // Choose: something to do
  bool stopAsked = false;
  bool vpnOn = false;
  bool subscription = false;  // a subscription from one's own server: only the look
  bool installed = false;     // the VPN went on it before
  std::wstring login;         // "root@203.0.113.7", its port too unless it's 22: the page's line of facts
  std::wstring message;       // a paragraph under the rows
  std::vector<UiOwnRow> rows;  // the stage's facts, or the install's steps
  std::vector<UiOwnSwitch> choices;
  std::wstring note;          // Choose: what goes away, how long
  std::wstring logHead;       // Installing: "Журнал сервера · строка 214, 2 с назад"
  std::wstring log;           // its last lines
  std::wstring banner;        // Done: "VPN на сервере работает · за 3:12"
  std::vector<UiOwnRow> changes;
  std::wstring without;       // Failed: the protocol "Без …" leaves out; empty: none
};

// A link of the own server to hand on (share_links.h ServerLink): its QR code and its text.
struct UiShareLink {
  std::wstring label;  // "Подписка", "VLESS", "Telegram"
  std::wstring name;   // the name after '#'; empty: none
  std::wstring where;  // "hysteria2 · vpn.example.com:443" - no secret in it
  std::string link;    // the link itself: a secret, drawn only as a QR code when asked
  int kind = 2;        // share_links.h ServerLink::Kind: 0 the subscription, 1 sing-box's, 2 a VPN key, 3 Telegram
};

// "Поделиться" (UiPage::Share): the own server's links, read from it over ssh.
struct UiShare {
  bool busy = false;   // being read
  bool read = false;   // read once since the tray started
  std::wstring error;  // why they weren't
  std::vector<UiShareLink> links;
};

// A configuration (profiles.h): its line in the list and its page.
struct UiProfile {
  std::string id;          // which one a page shows, across updates
  std::wstring name;
  std::wstring detail;     // the list's line: "подписка · 8 серверов · 30.09 14:20"
  bool enabled = true;     // its servers are in the config the box runs
  bool subscription = false;
  std::wstring ownHost;    // set: a server of the user's own, at this host (profiles.h OwnServer)
  UiOwnFlow own;           // its flow, when ownHost is set
  UiShare share;           // its links to hand on, when ownHost is set
  bool failed = false;     // its last refresh failed
  std::wstring host;       // the subscription server's name only - the URL's path is a secret
  std::wstring updated;    // "30.09 14:20" / "ещё не загружена"
  bool autoUpdate = true;
  std::wstring period;     // "каждые 12 ч"
  std::wstring error;      // why the last refresh failed
  bool edited = false;     // config.json has edits of the user's own (config_sync.h)
  std::wstring configError;  // why the Config page's text wasn't written
  int configSaves = 0;       // how many times it was: the editor's text is on disk once this grows
  bool waiting = false;    // a newer subscription waits for the user's choice
  std::wstring choiceError;
  std::vector<std::wstring> mergeNotes;  // where carrying the edits over met the subscription's changes
  std::vector<UiServer> servers;
  bool heldBack = false;   // not fetched so its server doesn't see the user's IP: "download directly" offered
  bool refreshing = false;  // being downloaded now
  std::wstring via;        // the configuration its servers connect through (its name); empty: directly
  bool viaBroken = false;  // that one is off, gone or chained itself: these servers don't run
  std::wstring usage;      // what its panel said: "трафик 3 ГБ из 100,0 ГБ · оплачено до 01.01.2027"; empty: nothing
  // The same, apart - the main screen's card shows each in its place.
  std::wstring trafficUsed;   // "3,2 ГБ"; empty: the panel didn't say
  std::wstring trafficTotal;  // "100,0 ГБ"; empty: no limit (or not said)
  float trafficShare = -1;    // used of the total, 0..1; -1: no total
  std::wstring paidTill;      // "01.01.2027"; empty: not said
  int daysLeft = -1;          // whole days started till then, 0 once past; -1: not said
  bool paidByHand = false;    // the user said it (their own server), not the panel: theirs to change
  std::size_t serverCount = 0;
  bool support = false;    // its panel gave a link to its support (Support-Url)
};
// The routing's page (routing.h).
struct UiRule {
  std::wstring text;    // "qwen.ai, alicdn.com"
  std::wstring action;  // "напрямую" / "через VPN" / "блокировать" / "через WARP"
  bool warp = false;    // "через WARP": listed in WARP's own card while it's on
};

// A thing on the routing board: a service, a site or a program (a rule), the
// Russian sites (the local network is the settings' only, since 17.10.2026).
// Its bucket is where it goes, a RouteRule::Action's number: 0 directly, 1
// through the proxy, 2 blocked, 3 through WARP.
struct UiChip {
  // Pass: sites let through the filters, by their service's name ("Microsoft") - its sites in
  // `sites`. Not on the board: the settings' "Фильтры" card's "Не закрывать" (05.12.2026).
  // The filters themselves (ads, trackers, cookie windows, malware) were chips in the block
  // from 03.11.2026 to 05.12.2026, as well as the settings' switches: one place now, the
  // settings' (his: "давай A сделаем"), and the block has a line that points there.
  enum class Kind : std::uint8_t { Service, Rule, Russia, Pass };
  Kind kind = Kind::Rule;
  int index = 0;        // Service: into the routing's services; Rule: into its rules
  int bucket = 1;
  std::wstring text;    // "Netflix", "bank.ru", "chrome.exe", "Российские сайты"
  std::wstring detail;  // through a country: "США"
  std::wstring icon;    // a program's exe, for its icon; empty: none known
  std::string logo;     // a service's id, for its logo (icons.h ServiceLogo); empty: none
  // In the bucket everything else goes to, changing nothing - a program there
  // (its rule is the last before that very default), a service there (not
  // through a country of its own), the Russian sites when everything else
  // goes their way and no program goes another (but blocked): kept for the
  // other mode, not shown.
  bool idle = false;
  // Service: the rule of its own program in the same bucket (Telegram.exe by
  // Telegram), folded into it - one thing on the board, its menu moves and
  // removes both; -1: none.
  int program = -1;
  bool vpnMeanwhile = false;  // Service: sent through WARP, which isn't up, and through the VPN till then (routing.h WaitsViaVpn)
  std::wstring sites;  // Pass: the names let through, ", "-separated ("login.live.com, config.edge.skype.com")
  std::vector<std::wstring> programs;  // Rule, Service (not one through a country): the exes that go by it
};
inline constexpr int kBucketDirect = 0;
inline constexpr int kBucketProxy = 1;
inline constexpr int kBucketBlock = 2;
inline constexpr int kBucketWarp = 3;

// A name the box's connections went to lately, the way it took, and the program whose rule sent it
// there ("Telegram.exe"; empty: not a program's doing).
struct UiSeen {
  std::wstring host;
  int bucket = kBucketDirect;
  std::wstring program;
};

// A DNS server worth taking instead of the one in use (dns_times.h AdviseDns), in the window's words.
struct UiDnsAdvice {
  bool direct = false;  // the "DNS напрямую" row's; else the "DNS через VPN" one's
  std::wstring now;     // "Cloudflare"
  std::wstring take;    // "Google"
  int nowMs = 0;        // 0: silent
  int takeMs = 0;
  int pick = 0;  // for the command: RoutingSettings::RemoteDns' or LocalDns' number
};

struct UiRouting {
  int russia = kBucketDirect;  // the Russian sites' way, a bucket; -1: none of their own
  bool blockAds = true;
  bool cookieWindows = false;  // the "accept cookies?" windows of sites, taken off
  bool trackers = true;        // the trackers' and analytics' servers
  bool malware = true;         // malware, phishing and scam domains
  bool closeDoh = true;        // a browser's own DoH/DoT refused while any of the above is on
  int quic = 0;             // RoutingSettings::Quic's number: 0 auto, 1 blocked, 2 let through
  bool quicBlocked = true;  // what it comes to - auto: by the servers
  int hysteriaMbps = 0;     // RoutingSettings::hysteriaMbps
  bool finalDirect = false;
  bool smart = false;  // with finalDirect: "в обход блокировок" (RoutingSettings::smart)
  // What the client decided itself in that mode, newest first, a line each:
  // "linkedin.com — через VPN (сброс)". Empty: nothing yet.
  std::vector<std::wstring> learned;
  std::size_t learnedMore = 0;  // more than these lines
  // In that mode the services sent through the VPN by themselves (routing.h
  // SmartViaVpnServices): their logo's id and name, in order. Empty: none.
  std::vector<std::pair<std::string, std::wstring>> smartVpn;
  bool ipv4Only = true;
  std::wstring remoteDns;  // "Cloudflare"
  std::wstring localDns;   // "Cloudflare (DoH)"
  std::optional<UiDnsAdvice> dnsAdvice{};
  std::vector<UiRule> rules;
  std::wstring lists;      // "списки обновлены 01.10 14:00", "скачиваются: 2 из 4"
  bool listsFailed = false;
  // Cloudflare WARP (warp.h).
  bool warp = false;  // on
  bool warpRegistered = false;  // its device is there; on without one: it waits for the VPN, its things go as the rest
  // How its tunnel is (main.cpp WatchWarp): "поверх VPN, работает", "не отвечает",
  // "напрямую: через VPN не прошёл", "включится, когда подключишься"; empty: off.
  // Its tone: 1 green (answers), -1 amber, 0 grey.
  std::wstring warpState;
  int warpTone = 0;
  std::vector<UiChip> board;  // everything sent somewhere, as the board shows it
};

// A check's line (diagnostics.h): no page of its own since 11.11.2026 (his: "в этой вкладке нихуя толком не
// останется") - the protection runs by itself and is said on the overview, where an address goes is the
// routing's (the settings' Internet stop), whether the computer is seen in the network the Network stop's.
struct UiCheck {
  enum class Status : std::uint8_t { NotRun, Running, Ok, Warn, Fail };
  // A failed one's way out (diagnostics.h CheckFix): the overview's banner offers it.
  enum class Fix : std::uint8_t { None, Reconnect, KillSwitch, Routing, Dns };
  std::wstring title;
  std::wstring summary;
  std::wstring detail;
  Status status = Status::NotRun;
  std::wstring hint;  // what it checks and how - its "?"
  Fix fix = Fix::None;
  // The address the route check was asked about and the bucket it went to (kBucket*, -1: not
  // seen): the page offers the other ways under the result. Empty: none was typed.
  std::wstring site;
  int siteWay = -1;
  // How its way ended (diagnostics.h SiteEnd): the road's dot goes as far. None while it's asked.
  enum class End : std::uint8_t { None, Went, Blocked, Filter, NoName, Held, Silent };
  End end = End::None;
  bool canPass = true;  // a way may be picked for it with a click (not what the malware lists closed)
  bool program = false;  // `site` is a program ("Telegram.exe"), not an address
  std::wstring icon{};   // its exe's path, for its icon; empty: not known
};

// UiContent::checks, always all four (main.cpp ContentFrom), by place.
inline constexpr std::size_t kCheckExit = 0;      // what the internet sees: the overview
inline constexpr std::size_t kCheckLeaks = 1;     // DNS, WebRTC, IPv6 as one: the overview
inline constexpr std::size_t kCheckRoute = 2;     // "Куда пойдёт сайт или программа?": over the settings' road
inline constexpr std::size_t kCheckExposure = 3;  // seen in the network: the settings

// The date a calendar on a question's card holds (UiQuestion::calendar).
struct UiCalendar {
  int year = 0;
  int month = 1;  // 1..12
  int day = 1;
  int todayYear = 0;  // marked on the grid; 0: none
  int todayMonth = 0;
  int todayDay = 0;
};

// A password typed on a question's card (MainWindow::AskPassword): one field,
// or two of them for a password being made. What's typed is never here - only
// what the card says about it.
struct UiSecret {
  bool repeat = false;    // twice: the second has to be the same
  std::size_t least = 1;  // characters; shorter isn't taken
  std::wstring hint{};    // under the fields
  std::wstring error{};   // in the hint's place, red, until something is typed
  int focused = -1;       // the field with the caret, for its ring
};

// A question the window asks over itself (MainWindow::Ask) - its own dark
// card in place of the system's light MessageBox. no empty: a note with one
// button (yes).
struct UiQuestion {
  enum class Tone : std::uint8_t { Accent, Warning, Danger };
  std::wstring title;  // "Закрыть Sovereign?"
  std::wstring text;   // what it means, under it
  std::wstring yes;    // "Закрыть"
  std::wstring no = L"Отмена";
  std::wstring other{};  // a second way to go on, under yes and over no; empty: none
  Tone tone = Tone::Accent;
  // A date to pick on the card (MainWindow::AskDate): a month's grid under the
  // title, the day chosen in it; yes takes it, in this field's own place.
  std::optional<UiCalendar> calendar{};
  std::optional<UiSecret> secret{};
  std::wstring glyph{};  // a Segoe Fluent Icons character, in a circle before the title; empty: a "!"
};

// The window's pages: the overview, and the ones it opens (back with Esc).
// Profile: one configuration's page, opened from the list on Subscription.
// Settings: the traffic's road, where it goes on its last stop (UiStop). Config: a
// configuration's config.json, edited (MainWindow::EditConfig). Share: the
// own server's links as QR codes, from its Profile page.
enum class UiPage : std::uint8_t { Overview, Servers, Subscription, Logs, Settings, Profile, Config, Share };
inline constexpr int kUiPageCount = 5;  // the ones Ctrl+1..5 open: Overview to Settings
inline constexpr std::size_t kUiPages = 8;  // all of them
static_assert(static_cast<std::size_t>(UiPage::Share) + 1 == kUiPages);

// The settings are the traffic's road (law.md, the road): its stops from this computer to the internet,
// each with a card of its own that opens under the road, one at a time. None: no card.
enum class UiStop : std::uint8_t { None, Computer, Network, Filters, Dns, Drop, Internet };
inline constexpr int kUiStops = 6;  // without None
static_assert(static_cast<int>(UiStop::Internet) == kUiStops);

// Where a click elsewhere (a balloon) leads: a page, or a stop on the settings' road.
struct UiPlace {
  UiPage page = UiPage::Overview;
  UiStop stop = UiStop::None;
  constexpr UiPlace(UiPage to) : page(to) {}  // a page is a place: Show(UiPage::Logs)
  constexpr explicit UiPlace(UiStop to) : page(UiPage::Settings), stop(to) {}
};
inline constexpr UiPlace kRoutesPlace{UiStop::Internet};  // which way each site and program goes

// The window's size on a page, as the user set it by dragging its border, in DIPs of
// the client area; 0: the page's own (MainWindow fits the window to the page - the
// log as wide as its lines, the settings as tall as they are). A width and a height
// are each the user's or the page's.
struct UiPageSize {
  int width = 0;
  int height = 0;
  bool operator==(const UiPageSize&) const = default;
};
using UiPageSizes = std::array<UiPageSize, kUiPages>;

// A page's name in tray.json's "pageSizes" (settings.h), and back; nullopt: no page.
inline constexpr std::array<std::string_view, kUiPages> kUiPageNames = {
    "overview", "servers", "subscription", "logs", "settings", "profile", "config", "share"};
inline std::optional<UiPage> UiPageNamed(std::string_view name) {
  for (std::size_t i = 0; i < kUiPages; ++i) {
    if (kUiPageNames[i] == name) {
      return static_cast<UiPage>(i);
    }
  }
  return std::nullopt;
}

// What the tray's window shows; built by main.cpp from the worker's view.
// Strings are ready to draw.
struct UiContent {
  Display display = Display::ServiceDown;
  bool on = false;               // the toggle's position (the user's intent)
  std::int64_t onSince = 0;      // unix seconds it's been connected since; 0: not connected
  double down = 0;               // bytes per second, now
  double up = 0;
  // The live traffic round the switch: bytes per second through the VPN,
  // directly, through WARP (up and down together), and the ads blocked so far
  // (a spark a new one).
  double flowVpn = 0;
  double flowDirect = 0;
  double flowWarp = 0;
  std::uint64_t blockedCount = 0;
  // The settings' block instrument: what every block category refused since
  // the box started, from when ("9:12"; empty: before the tray started), its
  // last hour by minutes (the oldest first), how many were refused in the
  // last two minutes (a click lets them through), the ads blocked lately.
  std::uint64_t blockedTotal = 0;
  // Of them, the filters' (all but the Russian sites' block): the routing's block points at them.
  std::uint64_t blockedByFilters = 0;
  std::wstring blockedSince;
  std::array<std::uint32_t, 60> blockedMinutes{};
  std::size_t blockedKnown = 0;  // of those minutes, the last ones counted (60: the whole hour)
  std::wstring blockedFrom;      // when the counting of them began ("9:12")
  std::size_t blockedJustNow = 0;
  // What "Пропустить" let through last, a few minutes after, and when ("9:40"): "Вернуть" takes it back.
  std::vector<std::wstring> passedNames;
  std::wstring passedAt;
  std::vector<std::wstring> blockedLately;
  bool lidUp = false;            // the kill switch's lid lifted for a second click (the window's own)
  std::wstring error;            // why the box doesn't run; empty if it does or is off
  // The service is down and another program is on its pipe (pipe_client.h): its file's name, empty: not known.
  std::optional<std::wstring> pipeStranger;
  // A subscription in trouble (support_report.h SubscriptionTrouble), said on
  // the main screen with its report a click away: "«name»: не отвечает ни один
  // сервер"; empty while all is fine. troubleProfile: its index in profiles.
  std::wstring trouble;
  int troubleProfile = -1;
  // No configuration yet: what the clipboard holds that could be one
  // (DescribeImport: "подписку с packetlab.tech"); empty if nothing.
  std::wstring clipboardOffer;
  bool troubleSupport = false;  // its panel gave a support link
  bool reportPending = false;   // a support report waits for its fresh test of the servers

  // Every configuration; the ones on run together (combine.h).
  std::vector<UiProfile> profiles;
  bool hasConfig = false;        // the ones on make a config to run
  std::wstring combineError;     // why they don't
  std::vector<std::wstring> combineNotes;  // what was left out of it
  UiRouting routing;
  std::vector<UiCheck> checks;  // always the four lines, at kCheckExit .. kCheckExposure
  bool checksRunning = false;
  int protectionMinutes = -1;   // since the protection (kCheckExit, kCheckLeaks) was last looked at; -1: not this connection

  bool appsInclude = false;      // per-app mode: false = all except the list
  std::vector<std::wstring> apps;
  std::vector<std::wstring> appPaths;   // per app: its exe's full path for the icon; empty if unknown
  std::vector<std::wstring> protocols;  // the selector's options; empty = no choice
  // What each option is, by its config (protocol_choice.h ServerTitles):
  // shown instead of its name ("" - unknown: the name). By it its note: the name, when it says more
  // than the title ("4G | Whitelist №2" - not "AnyTLS-REALITY").
  std::vector<std::wstring> protocolTitles;
  // Where each goes in, and its note's own words alone - "4G", no host or port, which the address says
  // (WayFacts).
  std::vector<UiWayAddress> protocolAddresses;
  std::vector<std::wstring> protocolOwnNotes;
  // Which configuration each came from (its id; empty: not told): a way whose exit isn't known goes
  // on the card of the one server the configuration's other ways reach.
  std::vector<std::wstring> protocolSources;
  int protocol = -1;                    // index of the one in use
  std::vector<UiDelay> delays;          // one per protocol (may be shorter: untested)
  std::vector<WayTrace> traces;         // one per protocol (may be shorter): what "где режут?" found, if asked
  std::vector<WayWeek> weeks;           // one per protocol (may be shorter): how it did over the last week
  // The line without the VPN, for comparison (Servers' last line): its opening and UDP from the
  // latency round, its speed run.
  UiDelay directSpeed;
  std::vector<UiLocation> locations;    // one per protocol (may be shorter: not known)
  std::vector<std::vector<UiSite>> sites;  // one per protocol: which sites open through it (empty: not checked)
  bool delaysTesting = false;           // a latency test is running
  std::int64_t nextCheckAt = 0;         // when the next round starts by itself (unix s); 0: none planned
  bool canTestDelays = false;           // the box runs: its servers can be tested
  std::wstring delayError;              // why the last test didn't start
  int autoOption = -1;                  // the protocol that is auto (a URL test), if any
  // Auto on one server (protocol_choice.h AddHostAuto): per protocol, the option that is auto over
  // its server's ways alone - for a way, its server's; for that option, its own index; -1: none.
  // Not listed itself: the server's card stands for it.
  std::vector<int> hostAuto;
  bool autoOneHost = false;             // auto is over one server's ways alone: no server to keep
  std::wstring autoServer;              // the server auto runs on (either auto); empty until measured
  bool autoIsBest = true;               // the best of the last test is on this server (else auto holds on)
  std::wstring selectError;             // why the box couldn't be switched to the pick, said plainly
  std::wstring selectErrorDetail;       // ...and in the core's own words, for its tip
  // The exit through the server in use (while on): address, country.
  std::wstring exitIp;                  // empty until known
  std::wstring exitCountry;             // "NL", or empty
  std::wstring exitCountryName;         // "Нидерланды" - the system's name for it
  bool exitPending = false;             // being looked up
  bool hideExitIp = false;              // the country only
  // The servers' page in full: a server's address, hoster and provider, every
  // site's mark (else only those that don't open), the ways' games and speed
  // columns with "замерить" and their notes, latency with ± (DelayLabel,
  // ProvenMs) and the line without the VPN at the bottom.
  bool delaysDetailed = false;
  bool routeDetailed = false;           // the routing board with "сейчас: …" and the blocked counts (else the scheme alone)
  // The order the servers' page shows them in, indices into protocols (the
  // window's own: kept through a test, while every figure is "…"); empty:
  // ServerOrder's.
  std::vector<std::size_t> serverOrder;
  // The servers' cards opened or folded by their chevrons (the window's own), by the card's key
  // (MainWindow's Servers); one not here is open while the traffic goes to it.
  std::vector<std::pair<std::wstring, bool>> serverFolds;
  UiPageSizes pageSizes{};              // the sizes the user gave pages (tray.json); 0: the page's own
  std::wstring logLevel;                // what the core writes; empty = the config's
  bool killSwitch = false;              // the setting
  bool lanClosed = false;               // the local network closed both ways (settings.h)
  bool lanClosedAlways = false;         // ...with the VPN off too
  bool lanGuard = false;                // the VPN off, and it is shut now
  std::wstring lanGuardError;           // why the service couldn't shut it with the VPN off
  std::vector<UiLanHost> lanHosts;      // the router, what's let in, the rest around (lan.h LanEntries)
  // The subscription relay (relay.h): its host only - the key never reaches the UI.
  std::wstring relayHost;
  bool relaySet = false;
  bool sharedRelay = false;  // Sovereign's own relay chosen (relay.h kSovereignRelayUrl)
  bool killSwitchActive = false;        // the filters are in place
  std::wstring killSwitchError;         // why the service couldn't apply it
  bool autostart = false;               // the tray starts when the user signs in
  LocationAccess location = LocationAccess::Off;  // who may learn from Windows where the computer is
  bool connectAtStartup = true;         // and connects (if it was on), else starts turned off
  UiStop settingsStop = UiStop::None;   // the settings' stop whose card is open (the window's own)
  UiStop settingsLast = UiStop::None;   // ...and the one whose card is still folding away, none being open
  int profileTab = 0;                   // the configurations' tab: 0 subscriptions, 1 own servers (the window's own)
  int sharePick = 0;                    // UiPage::Share: the link its QR code is of (the window's own)
  bool shareShown = false;              // ...and the code shown, not under its cover (the window's own)
  bool addOpen = false;                 // the configurations' add keys rolled out of the "+" (the window's own)
  bool smartOpen = false;               // the scheme's chip of UiRouting::smartVpn unfolded, each on its own (the window's)
  // The names the box's connections went to in the last minutes, newest first (kBucketDirect,
  // kBucketProxy, kBucketWarp): off the box's tracker, one per name and way.
  std::vector<UiSeen> routeSeen;
  // What went each way of the routing in the last minutes (the window's own, from routeSeen and,
  // for the blocked, the log): by bucket (kBucket*), the newest sites first - "apple.com (Telegram)"
  // where a program's rule sent it - and how many more.
  std::array<std::vector<std::wstring>, 4> routeNow;
  std::array<std::size_t, 4> routeNowMore{};
  // How open each fold is while it moves (0 folded .. 1 open; the window's own, law.md --d-fold); -1: at rest,
  // as the flag above says.
  float settingsFold = -1;              // the settings' stop's card
  // The site asked about on its way along the settings' road (the window's own): how far its dot is - a stop's
  // place (0 the computer .. 5 the internet), past that along its way's branch (6 its end); -1: at rest where it
  // ends. `siteThere`: it got there, the answer may be said.
  float siteTrip = -1;
  bool siteThere = true;
  float addFold = -1;                   // the add keys' (their "+" turns into a cross by it)
  std::optional<UiQuestion> question;   // asked over the page (the window's own, MainWindow::Ask)
  bool lockedOut = false;               // on, the kill switch holding the internet shut, nothing getting through
  std::wstring lockoutReason;           // why nothing gets through
  std::wstring localNetwork;            // the user's own network bad around the proxy too: said so; empty if fine
  std::wstring version;                 // Sovereign's, "0.1.0"
  std::wstring boxVersion;              // the sing-box inside, "1.14.1"
  // That sing-box against its newest stable release, once the updater asked:
  // the newest (true) or behind boxLatest - which then waits for a Sovereign
  // release that carries it.
  std::optional<bool> boxIsLatest;
  std::wstring boxLatest;
  UiUpdate update = UiUpdate::Idle;
  UpdateMode updateMode = UpdateMode::Check;  // what the updater does unasked
  int updateQuietMinutes = 2;           // installing unasked waits this long without input
  std::wstring updateVersion;           // the newest release, once known
  std::wstring updateError;
  std::wstring updateCheckedAt;  // when the last check found out, "18:27"; empty: not yet
  bool updateInstalling = false;  // downloaded and checked, handed to the installer: the VPN is off for a half minute
  int updateProgress = -1;     // Downloading: percent, -1 unknown
  int updateSecondsLeft = -1;  // Downloading: seconds to the end at the speed so far, -1 unknown
};

enum class UiCommand : std::uint8_t {
  Toggle,
  PasteSubscription,
  ImportFile,        // a config, keys or a QR code's picture from a file
  SaveAllSettings,     // all of Sovereign's settings into one file, under a password (settings_file.h)
  RestoreAllSettings,  // ...and back from one
  ScanScreen,        // QR codes on the screen
  AddOwnServer,      // a server of the user's own: its address typed over the key
  AddOwnServerText,  // text: [user@]host[:port] (profiles.h ParseOwnAddress)
  // A configuration's, by index into profiles:
  ToggleProfile,     // on or off
  RenameProfile,     // text: the name typed in place
  RefreshProfile,
  ChooseRefreshPeriod,  // anchor: where to open the menu of intervals, "off" among them
  SetRefreshHours,   // text: the hours typed in place
  CopyProfileLink,   // the subscription link onto the clipboard
  SupportReport,     // the report for its support saved, a short one copied, support's link opened (support_report.h)
  RemoveProfile,     // after asking
  ToggleServer,      // sub: index into its servers
  // The routing's:
  ChooseQuic,         // anchor: where to open the menu
  SetHysteriaMbps,      // index: Hysteria 2's speed, Mbit/s (kHysteriaSpeeds); 0: auto (BBR)
  SetRouteMode,        // index: 0 everything through the VPN but what's sent elsewhere, 2 «в обход блокировок» (1, only what's sent through it, is gone)
  ToggleIpv4Only,
  ToggleBlockAds,     // the ads lists, on or off (the settings')
  ToggleCookieWindows,  // the cookie windows' list, on or off
  ToggleTrackers,       // the trackers' lists, on or off
  ToggleMalware,        // the malware and phishing lists, on or off
  ToggleCloseDoh,       // a browser's own DoH/DoT refused, on or off
  BlockedMenu,        // anchor: what was blocked lately - a click lets one through
  BlockedApps,        // anchor: which programs asked for what was blocked (information)
  PassJustNow,        // anchor: what the blocks refused in the last two minutes, to let through: a site broke just now
  PassedMenu,  // anchor: what's let through the filters ("Не закрывать") - a click closes one again, and what
               // PassJustNow let through last goes back in one go (the "Вернуть" key's, till 05.12.2026)
  ToggleWarp,         // on: registers a WARP device first if there's none
  ChooseRemoteDns,    // anchor: where to open the menu
  ChooseLocalDns,     // anchor
  RemoteDnsText,      // text: a DNS server of the user's own, typed over the row (routing.h ParseCustomDns)
  LocalDnsText,       // text: the same, for direct names
  TakeRemoteDns,      // index: RoutingSettings::RemoteDns' number - the one offered for the one in use
  TakeLocalDns,       // index: RoutingSettings::LocalDns' number
  BoardAdd,           // index: a bucket (UiChip::bucket); anchor: what can go there - a site typed across it
  BoardSiteText,      // index: the bucket; text: sites (or subnets) typed
  ChipMenu,           // index: into the board; anchor: where it goes instead, or away
  ChipTo,             // index: into the board; text: the chip's; sub: the bucket it's dragged to
  DropProgram,        // index: the bucket; text: an exe's full path, brought from Explorer
  SmartMenu,          // index: into UiRouting::smartVpn; anchor: a way of its own for what the client sends itself
  SmartTo,            // index: into UiRouting::smartVpn; text: its name; sub: the bucket it's dragged to
  ChipRuleText,       // index: into the board (a rule's chip); text: its sites and programs typed anew
  ChipRuleName,       // index: into the board (a rule's chip); text: its name typed (empty: none)
  // The checks':
  RunChecks,          // index: the line (kCheck*) looked at again - kCheckExposure its own, else the protection
  CheckRoute,         // starts typing an address over the button
  CheckRouteText,     // text: the address
  RouteSite,          // index: the bucket - the address just checked goes there (a rule for it)
  ForgetSite,         // the answer about it put away
  TakeSubscription,  // the waiting subscription replaces the edited config
  KeepConfig,        // the edited config stays
  CarryOverEdits,    // the edits, merged into the waiting subscription
  RevertConfig,      // the config back to the subscription as it arrived
  OpenConfig,        // its config.json on the Config page
  SaveConfigText,    // text: config.json as typed there, checked (config_text.h)
  PastConfigs,       // anchor: the menu of its config.json's past versions - one picked goes into the editor
  ExportConfig,      // text: the editor's text, saved where the user says
  ToggleExitIp,        // show or hide the exit's address
  ToggleDelayDetails,  // the servers' latency in full, or one rounded figure
  ToggleRouteDetails,  // the routing board: the scheme alone, or with what goes each way now and the counts
  ChooseLogLevel,      // anchor: where to open the menu of levels
  ToggleKillSwitch,
  ToggleLanClosed,
  ToggleLanClosedAlways,  // the closed network shut with the VPN off too, or open then
  OpenLan,                // ...open then, whatever it was: a second click doesn't shut it again
  LanChipMenu,        // index into lanHosts: a device let in; anchor: named, shut again
  LanHostName,        // text: the name of the device whose menu asked for it; empty: just its address again
  LanAdd,             // anchor: who to let into the closed network - a device around, an address typed
  AddLanHostText,     // text: the address
  PaidMenu,           // index: a configuration; what the user paid its server till - typed, a month more, none
  // "Свой сервер" (own_flow.h), index: the configuration.
  OwnLogin,         // get in over ssh and look
  OwnTrust,         // the server's key is the user's to trust: trusted
  OwnPassword,      // starts typing root's password over the button
  OwnPasswordText,  // text: the password (once: not kept)
  OwnNext,          // the look -> the choice
  OwnBack,          // the choice -> the look
  OwnPlanToggle,    // sub: the choice's index, on or off
  OwnInstall,       // the choice goes on the server
  OwnStop,          // the install stops after the step it's on
  OwnLog,           // install.log opened
  OwnWithout,       // again, without the protocol that failed
  OwnRetry,         // again: the install, or the getting in
  OwnDone,          // back to the start
  OwnCancel,        // the flow dropped
  OwnShare,         // the server's links read again over ssh (the Share page opens with it)
  OwnShareCopy,     // sub: the link's index on the clipboard; -1: every VPN link, a line each
  ToggleOwnServer,    // index: a configuration of the user's own: mark it as their server (host from its servers) or not
  PaidDateText,       // index: a configuration; text: the date, "15.11" or "15.11.2026"
  EditRelayUrl,       // starts typing the relay's address over its row
  EditRelayUrlText,   // text: the address ("" clears the relay)
  EditRelayKey,       // starts typing the relay's key over its row (shown empty)
  EditRelayKeyText,   // text: the key
  ToggleSharedRelay,  // Sovereign's own relay, on or off
  RefreshDirect,      // index into profiles: fetch it directly - its server sees the user's IP
  ChooseVia,          // index into profiles, anchor: the menu of configurations to connect through
  SetAppsMode,   // index: 0 all except the list, 1 only the list
  RemoveApp,     // index into apps
  AddRunning,    // anchor: where to open the list of running programs
  AddExe,
  SetProtocol,   // index into protocols
  ChooseStartup,       // anchor: where to open the menu
  OpenWithoutVpn,      // off: the kill switch's filters go with it
  TestDelays,
  MeasureSpeed,  // index into protocols, or kDirectWay: a speed run through it, by the click on "замерить"
  TraceWay,      // index into protocols: where the road to its server is cut (way_trace.h); sub: another after it (> 0)
  CheckUpdate,
  InstallUpdate,
  ChooseUpdateQuiet,   // anchor: where to open the menu - the minutes without input before installing unasked
  ChooseUpdates,       // anchor: where to open the menu - looked for unasked or not, installed or not
  OpenFolder,
  OpenFirewall,  // Windows Defender Firewall's panel (the exposure line: it's off, or lets everything in)
  OpenLocationSettings,  // Windows' settings of the location, where it's switched off
  Exit,
  Reconnect,     // the connection stopped and started again with the config as it is (the checks' way out)
  ReportProblem, // a GitHub issue opened with the client's report filled in (problem_report.h)
  SetPageSize,   // index: the UiPage; size: its UiPageSize, the user's drag or a double click's reset (0s)
};

struct UiArgs {
  POINT anchor{};
  int index = 0;
  int sub = 0;  // a second index: a server within a configuration
  std::wstring text;  // what was typed in place (MainWindow::EditInPlace)
  HWND owner = nullptr;  // the window a menu or a dialog belongs to
  UiPageSize size{};  // SetPageSize's
};

// UiArgs::index of ToggleKillSwitch from the overview's banner (not the
// settings' switch): the protection is looked at again after it.
inline constexpr int kFromChecks = 1;

// UiArgs::index of MeasureSpeed (and a Way's) for the line itself, without the VPN.
inline constexpr int kDirectWay = -1;

// Hysteria 2's speeds to pick from (UiCommand::SetHysteriaMbps), Mbit/s; 0: auto (BBR).
inline constexpr std::array kHysteriaSpeeds = {0, 50, 100, 200, 300, 500, 1000};

// A no-break space between a figure and its unit: "130 мс", "2,5 Мбит/с" never part where a
// caption or a tip wraps.
inline constexpr wchar_t kNbsp = L' ';

// The spread a detailed latency shows from (10.12.2026, "154 ±1 мс": "±1 пинг как будто можно
// убрать шум") - a smaller one is below what two measurements a moment apart differ by.
inline constexpr int kJitterShownFrom = 5;

// A wait as the page says it (04.12.2026: one unit across a row - the latency in ms beside an
// opening in "0,19 с" read as two scales): "130 мс", rounded to 5 as the latency; from a second
// "1,4 с".
inline std::wstring WaitText(int ms) {
  const int rounded = ms < 5 ? ms : (ms + 2) / 5 * 5;
  if (rounded < 1000) {
    return std::format(L"{} мс", rounded);
  }
  const int tenths = (ms + 50) / 100;
  return std::format(L"{},{} с", tenths / 10, tenths % 10);
}

// How many of the latency's last digits the measurement doesn't prove (the
// detailed label draws them dim, 05.11.2026): a digit whose place is smaller
// than the mean's error - the half-spread over the root of the requests - is
// noise. "81 ±11" over 15 requests: the error is 2.8, the 1s are noise; "53 ±1"
// over 5: 0.45, all hold. The leading digit always stays.
inline int DelayDimDigits(const UiDelay& delay) {
  if (delay.state != UiDelay::State::Ok || delay.jitter <= 0) {
    return 0;
  }
  const double error = delay.jitter / std::sqrt(static_cast<double>((std::max)(delay.samples, 1)));
  const int digits = static_cast<int>(std::to_wstring((std::max)(delay.ms, 0)).size());
  int dim = 0;
  double place = 1;
  while (dim < digits - 1 && place < error) {
    ++dim;
    place *= 10;
  }
  return dim;
}

// The latency as far as it's proven (wf-spec 24, instead of dim digits): a digit the measurement
// doesn't prove (DelayDimDigits) is rounded off - "81 ±11" over 15 requests reads 80.
inline int ProvenMs(const UiDelay& delay) {
  int step = 1;
  for (int dim = DelayDimDigits(delay); dim > 0; --dim) {
    step *= 10;
  }
  return (delay.ms + step / 2) / step * step;
}

// "48 ±7 мс" (`detailed`, the spread from kJitterShownFrom; a digit it doesn't prove rounded off,
// ProvenMs - "81 ±11" over 15 requests reads "80 ±11") or "50 мс" - rounded to 5 ms: two
// measurements of one server a moment apart differ by more than that (09.10.2026, four
// protocols to one server read 48 to 62 ms) - "нет ответа", "…" or nothing.
inline std::wstring DelayLabel(const UiDelay& delay, bool detailed) {
  switch (delay.state) {
    case UiDelay::State::None: return {};
    case UiDelay::State::Pending: return L"…";
    case UiDelay::State::Ok:
      if (!detailed) {
        return std::format(L"{} мс", delay.ms < 5 ? delay.ms : (delay.ms + 2) / 5 * 5);
      }
      return delay.jitter >= kJitterShownFrom ? std::format(L"{} ±{} мс", ProvenMs(delay), delay.jitter)
                              : std::format(L"{} мс", delay.ms);
    case UiDelay::State::Failed: return L"нет ответа";
  }
  return {};
}

// How many of a measurement's requests got no answer ("сбои"): the loss as a share of the requests.
inline int DelayFailures(const UiDelay& delay) {
  return delay.state == UiDelay::State::Ok ? (delay.loss * delay.samples + 50) / 100 : 0;
}

// Whether any server of the page has answered: the columns (latency, failures) show only then.
inline bool AnyDelayAnswered(const UiContent& c) {
  for (const UiDelay& delay : c.delays) {
    if (delay.state == UiDelay::State::Ok) {
      return true;
    }
  }
  return false;
}

// Why a server gave no answer, short: the core's error is a Go one -
// `Head "https://www.gstatic.com/generate_204": context deadline exceeded` -
// the sort of text nobody reads under a way. One not known is "ошибка ядра" - the core's own words
// go to the way's tip, after "Ядро:" (04.12.2026: a cut Go error under a way read as a crash).
// A reset or an EOF is "обрывается", not "отклонил": it may be the server, a wrong key or the
// provider's filter - the page can't tell which.
inline std::wstring ShortDelayError(const std::wstring& error) {
  const auto has = [&error](const wchar_t* part) { return error.find(part) != std::wstring::npos; };
  if (has(L"x509:")) {  // the server answered, its certificate wouldn't do: nothing of the road
    return L"сертификат не подошёл";
  }
  if (has(L"deadline") || has(L"timeout") || has(L"timed out")) {
    return L"не отвечает";
  }
  if (has(L"refused") || has(L"Application error")) {  // the latter: a QUIC close from the peer
    return L"сервер не принимает соединение";
  }
  if (has(L"reset") || has(L"EOF")) {
    return L"соединение обрывается";
  }
  if (has(L"tls") || has(L"TLS") || has(L"certificate") || has(L"handshake")) {
    return L"не прошёл TLS";
  }
  if (has(L"no such host") || has(L"lookup")) {
    return L"имя сервера не найдено";
  }
  if (has(L"network is unreachable")) {
    return L"нет сети";
  }
  if (has(L"no route to host")) {
    return L"сервер недоступен";
  }
  return L"ошибка ядра";
}

// A rate in kbit/s as people say it: "2,5 Мбит/с", "90 Мбит/с".
inline std::wstring MbitText(int kbps) {
  if (kbps < 10'000) {
    const int tenths = (kbps + 50) / 100;
    return std::format(L"{},{} Мбит/с", tenths / 10, tenths % 10);
  }
  return std::format(L"{} Мбит/с", (kbps + 500) / 1000);
}

// The auto over the ways of protocol i's server alone (UiContent::hostAuto); -1: none.
inline int HostAutoOf(const UiContent& c, std::size_t i) {
  return i < c.hostAuto.size() ? c.hostAuto[i] : -1;
}

// Whether protocol i is one server's auto itself, not a way.
inline bool IsHostAutoOption(const UiContent& c, std::size_t i) {
  return HostAutoOf(c, i) == static_cast<int>(i);
}

// Whether the pick is an auto - over every server or over one's ways: the way then is auto's.
inline bool PickIsAuto(const UiContent& c) {
  return c.protocol >= 0 &&
         (c.protocol == c.autoOption || IsHostAutoOption(c, static_cast<std::size_t>(c.protocol)));
}

// Whether any measured server lost requests: the failures column shows only then.
inline bool AnyDelayFailures(const UiContent& c) {
  for (const UiDelay& delay : c.delays) {
    if (DelayFailures(delay) > 0) {
      return true;
    }
  }
  return false;
}

// The servers as their page lists them, indices into c.protocols, auto left
// out (it has a card of its own): the answering ones fastest first, then the
// ones not measured, then the ones that didn't answer - each in the
// subscription's order among its equals. Fastest is what the ОТКРЫТИЕ column says, a new
// site's wait (the latency where it isn't known): by the latency, which the
// page doesn't show, a card's ways read 0,13 / 0,12 / 0,23 / 0,27 / 0,13 down
// that column (20.11.2026, his screenshot). A server's card goes where its
// first way does: a folded one says "открытие от 120 мс".
inline std::vector<std::size_t> ServerOrder(const UiContent& c) {
  std::vector<std::size_t> order;
  for (std::size_t i = 0; i < c.protocols.size(); ++i) {
    if (static_cast<int>(i) != c.autoOption && !IsHostAutoOption(c, i)) {
      order.push_back(i);
    }
  }
  const auto rank = [&c](std::size_t i) {
    const UiDelay* delay = i < c.delays.size() ? &c.delays[i] : nullptr;
    if (delay == nullptr || (delay->state != UiDelay::State::Ok && delay->state != UiDelay::State::Failed)) {
      return std::tuple{2, 0, 0};
    }
    if (delay->state != UiDelay::State::Ok) {
      return std::tuple{3, 0, 0};
    }
    return delay->connect > 0 ? std::tuple{0, delay->connect, delay->ms} : std::tuple{1, delay->ms, 0};
  };
  std::stable_sort(order.begin(), order.end(), [&rank](std::size_t a, std::size_t b) { return rank(a) < rank(b); });
  return order;
}

// The servers page (06.11.2026, docs/design/servers-concept.html): a server is a machine, its
// protocols are ways to it. Each way's dot says whether it works here, its columns what it's like.
enum class WayTone : std::uint8_t { Ok, Warn, Bad, Idle };  // works, works with trouble, doesn't pass here, not known

inline WayTone WayToneOf(const UiDelay& delay) {
  if (delay.state == UiDelay::State::Failed) {
    return WayTone::Bad;
  }
  if (delay.state != UiDelay::State::Ok) {
    return WayTone::Idle;
  }
  return delay.failedRecently || delay.loss >= 10 ? WayTone::Warn : WayTone::Ok;
}

// What's wrong with a way, in words, under it; empty when nothing is. With `detailed` ("Подробно")
// also what goes with its games and speed columns: that games go by it, the speed run's failure.
inline std::wstring WayNote(const UiDelay& delay, bool detailed) {
  if (delay.state == UiDelay::State::Failed) {
    return ShortDelayError(delay.error);
  }
  std::wstring text;
  const auto add = [&text](const std::wstring& part) { text += (text.empty() ? L"" : L" · ") + part; };
  if (delay.state == UiDelay::State::Ok) {
    if (delay.failedRecently) {
      add(L"не открыл соединение — взял другой");
    }
    if (delay.loss >= 10) {
      add(std::format(L"теряет {}% запросов", delay.loss));
    }
    if (delay.udpWay && detailed) {
      // Games through a stream (UDP inside TCP): the figure is a calm line's, a lossy one stutters
      // (04.12.2026). One line of the narrowest window: a longer one lost its end, the point of it.
      add(delay.udpInTcp ? L"игры через него, при потерях подвисают"
                         : L"игры и звонки идут через него");
    }
  }
  if (!delay.speedError.empty() && detailed) {  // said plainly already (main.cpp ContentFrom)
    add(L"замер не вышел: " + delay.speedError);
  }
  return text;
}

// ОТКРЫТИЕ: how long a new site waits for its first byte through the way - "190 мс", "1,2 с";
// empty: not known.
inline std::wstring OpenText(const UiDelay& delay) {
  if (delay.state != UiDelay::State::Ok || delay.connect <= 0) {
    return {};
  }
  return WaitText(delay.connect);
}

// ИГРЫ: the spread of UDP through it, what a game feels - "±3 мс", "<1 мс" (the core's whole
// milliseconds say 0: steadier than it can tell); "−12%" (that many packets lost), "нет UDP" (the
// protocol carries none), "нет" (it should, and didn't answer - "не отвечает" didn't fit the
// column: "не отве…", 12.11.2026); empty: not measured.
inline std::wstring GamesText(const UiDelay& delay) {
  if (delay.state != UiDelay::State::Ok) {
    return {};
  }
  if (delay.udpError == L"no udp") {
    return L"нет UDP";
  }
  if (delay.udpMs > 0) {
    if (delay.udpLoss >= 10) {
      return std::format(L"−{}%", delay.udpLoss);
    }
    return delay.udpJitter > 0 ? std::format(L"±{} мс", delay.udpJitter) : std::wstring(L"<1 мс");
  }
  return delay.udpError.empty() ? std::wstring() : std::wstring(L"нет");
}

// The games' figure is one to mind: a stutter (from 15 ms) or a tenth lost.
inline bool GamesWarn(const UiDelay& delay) {
  return delay.state == UiDelay::State::Ok && delay.udpMs > 0 && (delay.udpJitter >= 15 || delay.udpLoss >= 10);
}

// СКОРОСТЬ: the run's figure; "меряю…", then the speed so far with "…", while a run goes; empty:
// not measured (the page offers "замерить"). Not what it carried in the last hour: that's what the
// programs asked of it, and "1,7 Мбит/с" in white beside measured figures read as a slow way
// (20.11.2026, his screenshot) - it's said in the key's tip (MeasureKey).
inline std::wstring SpeedText(const UiDelay& delay) {
  if (delay.measuring) {  // the core's last second while it runs: the figure grows on the page
    return delay.measuredKbps > 0 ? MbitText(delay.measuredKbps) + L"…" : std::wstring(L"меряю…");
  }
  return delay.measuredKbps > 0 ? MbitText(delay.measuredKbps) : std::wstring();
}

// "способ", "способа" or "способов" after the number `n`.
inline const wchar_t* WaysWord(std::size_t n) {
  const std::size_t last = n % 10;
  const std::size_t lastTwo = n % 100;
  if (last == 1 && lastTwo != 11) {
    return L"способ";
  }
  return last >= 2 && last <= 4 && (lastTwo < 12 || lastTwo > 14) ? L"способа" : L"способов";
}

// "день", "дня" or "дней" after the number `n`.
inline const wchar_t* DaysWord(std::int64_t n) {
  const std::int64_t last = n % 10;
  const std::int64_t lastTwo = n % 100;
  if (last == 1 && lastTwo != 11) {
    return L"день";
  }
  if (last >= 2 && last <= 4 && (lastTwo < 12 || lastTwo > 14)) {
    return L"дня";
  }
  return L"дней";
}

// "сервер", "сервера" or "серверов" after the number `n`.
inline const wchar_t* ServersWord(std::int64_t n) {
  const std::int64_t last = n % 10;
  const std::int64_t lastTwo = n % 100;
  if (last == 1 && lastTwo != 11) {
    return L"сервер";
  }
  if (last >= 2 && last <= 4 && (lastTwo < 12 || lastTwo > 14)) {
    return L"сервера";
  }
  return L"серверов";
}

// "осталось 6 дней", "остался 1 день" - till a payment.
inline std::wstring DaysLeftText(std::int64_t n) {
  return std::format(L"{} {} {}", n % 10 == 1 && n % 100 != 11 ? L"остался" : L"осталось", n, DaysWord(n));
}

// ---- The servers page redesigned (A:\work\sovereign-servers, wf-spec 11-27): its words, built
// here before the page draws them.

// A piece of a line in its colour: the page's grey, a trouble's yellow, a failure's red; a figure in
// the words ("отклик 127 мс", wf-spec 38) - its digits white and heavy, its unit the line's grey.
enum class UiInk : std::uint8_t { Plain, Warn, Bad, Value };
struct UiRun {
  std::wstring text;
  UiInk ink = UiInk::Plain;
};
using UiRuns = std::vector<UiRun>;

// The runs as one text, for a tip or a test.
inline std::wstring RunsText(const UiRuns& runs) {
  std::wstring text;
  for (const UiRun& run : runs) {
    text += run.text;
  }
  return text;
}

// One more fact on a line: " · " before it when there's one already, the dot kept with the word before.
inline void AddFact(UiRuns& to, const UiRuns& fact) {
  if (fact.empty()) {
    return;
  }
  if (!to.empty()) {
    to.push_back({.text = std::wstring{kNbsp} + L"· "});
  }
  to.insert(to.end(), fact.begin(), fact.end());
}

// A clock time as the page says it, local: "09:47"; 0: empty.
inline std::wstring ClockText(std::int64_t unixSeconds) {
  if (unixSeconds <= 0) {
    return {};
  }
  const auto time = static_cast<std::time_t>(unixSeconds);
  std::tm local{};
  if (localtime_s(&local, &time) != 0) {
    return {};
  }
  return std::format(L"{:02}:{:02}", local.tm_hour, local.tm_min);
}

// "a", "a и b", "a, b и c".
inline std::wstring JoinAnd(const std::vector<std::wstring>& parts) {
  std::wstring text;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    text += (i == 0 ? L"" : i + 1 == parts.size() ? L" и " : L", ") + parts[i];
  }
  return text;
}

// A way's port as the page says it: "UDP 20000–20100", "TCP 443"; empty: not told.
inline std::wstring WayPortText(const UiWayAddress& address) {
  if (address.port.empty()) {
    return {};
  }
  return std::wstring(address.udp ? L"UDP" : L"TCP") + kNbsp + address.port;
}

// The host most of a card's ways go to (the first of equals): a way to another says its own.
inline std::wstring CardHost(const UiContent& c, const std::vector<std::size_t>& ways) {
  std::wstring best;
  std::size_t bestCount = 0;
  for (const std::size_t i : ways) {
    if (i >= c.protocolAddresses.size() || c.protocolAddresses[i].host.empty()) {
      continue;
    }
    const std::wstring& host = c.protocolAddresses[i].host;
    const auto count = static_cast<std::size_t>(std::count_if(ways.begin(), ways.end(), [&](std::size_t j) {
      return j < c.protocolAddresses.size() && c.protocolAddresses[j].host == host;
    }));
    if (count > bestCount) {
      best = host;
      bestCount = count;
    }
  }
  return best;
}

// A way's words beside its name (wf-spec 13): its port, its host when not the card's, its note's own
// words - "UDP 443 · 4G"; no ":443" in the note any more.
inline std::wstring WayFacts(const UiContent& c, std::size_t i, const std::wstring& cardHost) {
  std::wstring text;
  const auto add = [&text](const std::wstring& part) {
    if (!part.empty()) {
      text += (text.empty() ? L"" : L" · ") + part;
    }
  };
  if (i < c.protocolAddresses.size()) {
    add(WayPortText(c.protocolAddresses[i]));
    if (c.protocolAddresses[i].host != cardHost) {
      add(c.protocolAddresses[i].host);
    }
  }
  if (i < c.protocolOwnNotes.size()) {
    add(c.protocolOwnNotes[i]);
  }
  return text;
}

// A way's title (ServerTitles'), or its tag where there's none.
inline std::wstring WayTitle(const UiContent& c, std::size_t i) {
  if (i < c.protocolTitles.size() && !c.protocolTitles[i].empty()) {
    return c.protocolTitles[i];
  }
  return i < c.protocols.size() ? c.protocols[i] : std::wstring();
}

struct UiPortDiagnosis {
  std::wstring host;
  std::wstring port;                 // "443"; "TCP 443" when UDP 443 answers
  std::vector<std::size_t> ways;     // the dead ways on it, indices into protocols, in the card's order
  std::vector<std::wstring> others;  // the host's ports that answer, in the card's order: "2053", "UDP 443"
  bool own = false;                  // the user's own server: the guess is said
  std::int64_t since = 0;            // the earliest of their failures (UiDelay::failedSince); 0: not known
  std::vector<std::wstring> errors;  // the core's words: one when all say the same, else "title: error" per way
};

// A port that doesn't pass to a server that answers on others (wf-spec 14): two ways or more on it
// failed alike - ShortDelayError's words, not the core's - while a way on another port of the same
// host answers. The line's doing, likely, not the server's. A port is its number for TCP and UDP
// alike ("Порт 443": the mockup lists Hysteria 2 · UDP under it); when one of them answers on it,
// the other one's ways are "TCP 443" of their own.
inline std::vector<UiPortDiagnosis> PortDiagnoses(const UiContent& c, const std::vector<std::size_t>& ways, bool own) {
  const auto addressOf = [&c](std::size_t i) {
    return i < c.protocolAddresses.size() ? c.protocolAddresses[i] : UiWayAddress{};
  };
  const auto delayOf = [&c](std::size_t i) { return i < c.delays.size() ? c.delays[i] : UiDelay{}; };
  // The port's label as the diagnosis says it, by whether it's one for both networks.
  const auto label = [](const UiWayAddress& a, bool split) { return split ? WayPortText(a) : a.port; };
  std::vector<UiPortDiagnosis> found;
  std::vector<std::pair<std::wstring, std::wstring>> seen;  // host and port looked at
  for (const std::size_t i : ways) {
    const UiWayAddress a = addressOf(i);
    if (a.host.empty() || a.port.empty() ||
        std::find(seen.begin(), seen.end(), std::pair{a.host, a.port}) != seen.end()) {
      continue;
    }
    seen.emplace_back(a.host, a.port);
    // Its ways on this port, by network (TCP, UDP): a network that answers on it splits the port in two.
    std::array<std::vector<std::size_t>, 2> onPort;
    std::array<bool, 2> answers{};
    for (const std::size_t j : ways) {
      const UiWayAddress b = addressOf(j);
      if (b.host == a.host && b.port == a.port) {
        const std::size_t net = b.udp ? 1 : 0;
        onPort.at(net).push_back(j);
        answers.at(net) = answers.at(net) || delayOf(j).state == UiDelay::State::Ok;
      }
    }
    const bool split = answers[0] != answers[1] && !onPort[0].empty() && !onPort[1].empty();
    for (std::size_t net = 0; net < 2; ++net) {
      std::vector<std::size_t> dead = split ? onPort.at(net) : onPort[0];
      if (!split) {
        if (net == 1) {
          break;
        }
        dead.insert(dead.end(), onPort[1].begin(), onPort[1].end());
        std::ranges::sort(dead, [&ways](std::size_t x, std::size_t y) {
          return std::ranges::find(ways, x) < std::ranges::find(ways, y);
        });
      } else if (answers.at(net)) {
        continue;
      }
      // Failed together: two or more, all failed, in the same words.
      const bool together = dead.size() >= 2 && std::ranges::all_of(dead, [&](std::size_t j) {
        return delayOf(j).state == UiDelay::State::Failed &&
               ShortDelayError(delayOf(j).error) == ShortDelayError(delayOf(dead.front()).error);
      });
      if (!together) {
        continue;
      }
      UiPortDiagnosis d{.host = a.host,
                      .port = label(addressOf(dead.front()), split),
                      .ways = dead,
                      .others = {},
                      .own = own,
                      .since = 0,
                      .errors = {}};
      for (const std::size_t j : ways) {
        const UiWayAddress b = addressOf(j);
        const bool samePort = b.port == a.port && (!split || b.udp == (net == 1));
        if (b.host != a.host || samePort || delayOf(j).state != UiDelay::State::Ok) {
          continue;
        }
        const std::wstring other = label(b, b.port == a.port);
        if (std::ranges::find(d.others, other) == d.others.end()) {
          d.others.push_back(other);
        }
      }
      if (d.others.empty()) {
        continue;  // nothing of the host answers: the server, not a port
      }
      bool alike = true;
      for (const std::size_t j : dead) {
        const UiDelay delay = delayOf(j);
        if (delay.failedSince > 0 && (d.since == 0 || delay.failedSince < d.since)) {
          d.since = delay.failedSince;
        }
        alike = alike && delay.error == delayOf(dead.front()).error;
      }
      for (const std::size_t j : dead) {
        const std::wstring error = delayOf(j).error;
        if (alike) {
          if (!error.empty()) {
            d.errors.push_back(error);
          }
          break;
        }
        d.errors.push_back(WayTitle(c, j) + L": " + error);
      }
      found.push_back(std::move(d));
    }
  }
  return found;
}

// Whether a diagnosis is said as the past (wf-spec 50): its ways are being tested again, or the VPN
// is off - what was found then, not what is.
inline bool DiagnosisPast(const UiContent& c, const UiPortDiagnosis& d) {
  return c.display != Display::On || std::ranges::any_of(d.ways, [&c](std::size_t i) {
           return i < c.delays.size() && (c.delays[i].stale || c.delays[i].state == UiDelay::State::Pending);
         });
}

// Its handle: "Порт 443 " and, red, "не проходит" / "не проходил".
inline UiRuns DiagnosisTitle(const UiPortDiagnosis& d, bool past) {
  return {{.text = std::wstring(L"Порт") + kNbsp + d.port + L" ", .ink = UiInk::Plain},
          {.text = past ? L"не проходил" : L"не проходит", .ink = UiInk::Bad}};
}

// Under the handle.
inline std::wstring DiagnosisSummary(bool past) {
  return past ? L"на других портах сервер отвечал" : L"на других портах сервер отвечает";
}

// What "где режут?" found for a way, if it was asked and the way still fails: one that answers again
// needs no diagnosis. nullptr: nothing to show.
inline const WayTrace* ShownTrace(const UiContent& c, std::size_t i) {
  return i < c.traces.size() && i < c.delays.size() && c.delays[i].state == UiDelay::State::Failed && TraceKnown(c.traces[i])
             ? &c.traces[i]
             : nullptr;
}
// Why a failing way fails: the step a walk saw it break off at, else what the core's error tells - of
// silence only that it's silent (22.12.2026, he: "пишет не прошёл TLS только, но там и TCP есть").
inline std::wstring FailedReason(const UiContent& c, std::size_t i) {
  if (const WayTrace* trace = ShownTrace(c, i)) {
    if (std::wstring reason = TraceReason(*trace); !reason.empty()) {
      return reason;
    }
  }
  return i < c.delays.size() ? ShortDelayError(c.delays[i].error) : std::wstring();
}
// One walk at a time (the core's rule): the others' keys wait.
inline bool TraceGoing(const UiContent& c) {
  return std::ranges::any_of(c.traces, [](const WayTrace& t) { return t.pending; });
}
// The ways of a diagnosis whose roads are walked by one click: the first over TCP and the first over
// UDP - the same port, but cut by different means.
inline std::vector<std::size_t> TracedWays(const UiContent& c, const UiPortDiagnosis& d) {
  std::vector<std::size_t> asked;
  for (const bool udp : {false, true}) {
    const auto way = std::ranges::find_if(d.ways, [&](std::size_t i) {
      return i < c.protocolAddresses.size() && c.protocolAddresses[i].udp == udp;
    });
    if (way != d.ways.end()) {
      asked.push_back(*way);
    }
  }
  std::ranges::sort(asked);
  return asked;
}

// The guess, the user's own server only (a subscription's could be its provider's doing):
// "похоже, режут по дороге: на 2053 и 20000–20100 этот же сервер отвечает".
inline std::wstring DiagnosisGuess(const UiPortDiagnosis& d) {
  if (!d.own || d.others.empty()) {
    return {};
  }
  return L"похоже, режут по дороге: на " + JoinAnd(d.others) + L" этот же сервер отвечает";
}

// A dead way in its list: "AnyTLS + REALITY · TCP" - the port is the handle's.
inline std::wstring DiagnosisWayText(const UiContent& c, std::size_t i) {
  std::wstring title = WayTitle(c, i);
  if (i >= c.protocolAddresses.size() || c.protocolAddresses[i].port.empty()) {
    return title;
  }
  return title + (c.protocolAddresses[i].udp ? L" · UDP" : L" · TCP");
}

// The days a WayWeek is of: "за неделю", "за 3 дня".
inline std::wstring WeekPeriod(int days) {
  return days >= kHistoryDays ? std::wstring(L"за неделю")
         : days <= 1          ? std::wstring(L"за сутки")
                              : std::format(L"за {} {}", days, DaysWord(days));
}

// The same at a sentence's start.
inline std::wstring WeekPeriodFirst(int days) {
  std::wstring text = WeekPeriod(days);
  text.front() = L'З';
  return text;
}

inline std::wstring WeekFailures(const WayWeek& week) {
  return week.failed == 0 ? std::wstring(L"без сбоев") : std::format(L"сбоев {} из {}", week.failed, week.rounds);
}

// How a way did, for its tip: "За неделю: открытие в среднем 180 мс, сбоев 3 из 84"; empty: not known.
inline std::wstring WeekTip(const WayWeek& week) {
  if (week.rounds == 0) {
    return {};
  }
  const std::wstring period = WeekPeriodFirst(week.days);
  if (week.failed == week.rounds) {
    return period + std::format(L": ни разу не ответил, проверок {}", week.rounds);
  }
  return period + L": открытие в среднем " + WaitText(week.openMs) +
         (week.loss > 0 ? std::format(L", потерь {}%", week.loss) : std::wstring()) + L", " + WeekFailures(week) +
         (week.failed == 0 ? std::format(L", проверок {}", week.rounds) : std::wstring());
}

// The week's best way, under the servers: "За неделю лучше всех: Hysteria 2 — открытие 120 мс, без
// сбоев"; where it is, too, when the ways are in several places, its port when another way there has its
// name. Empty: not known yet, or nothing to compare.
inline std::wstring WeekLine(const UiContent& c) {
  const WeekBest best = BestOfWeek(c.weeks);
  if (!best.known) {
    return {};
  }
  if (!best.way) {
    int days = 1;
    for (const WayWeek& week : c.weeks) {
      days = (std::max)(days, week.days);
    }
    return WeekPeriodFirst(days) + L" явно лучшего способа нет";
  }
  const std::size_t way = *best.way;
  const auto placeOf = [&c](std::size_t i) { return i < c.locations.size() ? c.locations[i].countryName : std::wstring(); };
  bool places = false;
  bool twins = false;
  for (std::size_t i = 0; i < c.weeks.size(); ++i) {
    if (i == way || c.weeks[i].rounds == 0) {
      continue;
    }
    const bool here = placeOf(i) == placeOf(way);
    places = places || !here;
    twins = twins || (here && WayTitle(c, i) == WayTitle(c, way));
  }
  std::wstring name = WayTitle(c, way);
  if (const std::wstring port = way < c.protocolAddresses.size() ? WayPortText(c.protocolAddresses[way]) : std::wstring();
      twins && !port.empty()) {
    name += L" (" + port + L")";
  }
  if (places && !placeOf(way).empty()) {
    name = placeOf(way) + L", " + name;
  }
  const WayWeek& week = c.weeks[way];
  return WeekPeriodFirst(week.days) + L" лучше всех: " + name + L"\u00A0— открытие " + WaitText(week.openMs) + L", " +
         WeekFailures(week);
}

// Since when and till when: "не отвечает с 09:47 · проверка около 11:09" (a server), "не отвечают
// с 10:12 · …" (`many`: a diagnosis's ways); a time not known is left out.
inline std::wstring FailedSinceText(bool many, std::int64_t since, std::int64_t nextCheckAt) {
  std::wstring text = many ? L"не отвечают" : L"не отвечает";
  if (since > 0) {
    text += L" с " + ClockText(since);
  }
  if (nextCheckAt > 0) {
    text += L" · проверка около " + ClockText(nextCheckAt);
  }
  return text;
}

// A server in its head's facts (wf-spec 17): "2 способа, оба работают" only when every way answers;
// else "работают 3 из 6", then the ports that don't pass, red - "· 443 не проходит"; none answering:
// "не отвечает с 09:47 · проверка около 11:09"; "проверяю…" while a way waits for its first answer.
// A way with trouble answers: its figure's colour and its row say the trouble. One way that works -
// nothing (the head's figures say it), one with trouble - what ("теряет 12% запросов"). A way not
// tried yet (UiDelay::State::None) isn't one that fails: it is out of the count, and none tried at
// all or only ones that answer so far - nothing.
inline UiRuns CardSummary(const UiContent& c, const std::vector<std::size_t>& ways) {
  std::size_t ok = 0;
  std::size_t failed = 0;
  std::size_t pending = 0;
  std::int64_t since = 0;
  for (const std::size_t i : ways) {
    const UiDelay delay = i < c.delays.size() ? c.delays[i] : UiDelay{};
    ok += delay.state == UiDelay::State::Ok ? 1 : 0;
    pending += delay.state == UiDelay::State::Pending ? 1 : 0;
    if (delay.state == UiDelay::State::Failed) {
      ++failed;
      since = delay.failedSince > 0 && (since == 0 || delay.failedSince < since) ? delay.failedSince : since;
    }
  }
  const std::size_t n = ways.size();
  if (n == 0) {
    return {};
  }
  if (pending > 0) {
    return {{.text = L"проверяю…", .ink = UiInk::Plain}};
  }
  if (failed == n) {
    // The verdict red, since when and the next check the line's grey.
    const std::wstring said = FailedSinceText(false, since, c.nextCheckAt);
    const std::wstring verdict = L"не отвечает";
    UiRuns runs{{.text = verdict, .ink = UiInk::Bad}};
    if (said.size() > verdict.size()) {
      runs.push_back({.text = said.substr(verdict.size())});
    }
    return runs;
  }
  if (n == 1) {
    const UiDelay delay = ways.front() < c.delays.size() ? c.delays[ways.front()] : UiDelay{};
    if (WayToneOf(delay) == WayTone::Warn) {
      return {{.text = WayNote(delay, false), .ink = UiInk::Warn}};
    }
    return {};
  }
  UiRuns runs;
  if (ok == n) {
    runs.push_back({.text = std::format(L"{} {}, {}", n, WaysWord(n), n == 2 ? L"оба работают" : L"все работают")});
    return runs;
  }
  if (failed == 0) {
    return {};
  }
  runs.push_back({.text = std::format(L"{} {} из {}", ok % 10 == 1 && ok % 100 != 11 ? L"работает" : L"работают", ok,
                                      ok + failed)});
  std::vector<std::wstring> ports;
  for (const UiPortDiagnosis& d : PortDiagnoses(c, ways, false)) {
    ports.push_back(d.port);
  }
  if (!ports.empty()) {
    runs.push_back({.text = L" · "});
    runs.push_back({.text = JoinAnd(ports) + (ports.size() == 1 ? L" не проходит" : L" не проходят"), .ink = UiInk::Bad});
  }
  return runs;
}

// The sites that don't open through a server, in words (wf-spec 18): "не открываются YouTube и
// Instagram", "не открывается YouTube", the verdict red; empty when all open or none was checked.
inline UiRuns SitesText(const std::vector<UiSite>& sites) {
  std::vector<std::wstring> names;
  for (const UiSite& site : sites) {
    if (site.state != SiteCheck::State::Ok) {
      names.push_back(site.name.empty() ? site.label : site.name);
    }
  }
  if (names.empty()) {
    return {};
  }
  return {{.text = names.size() == 1 ? L"не открывается" : L"не открываются", .ink = UiInk::Bad},
          {.text = L" " + JoinAnd(names)}};
}

// A subscription's group head (wf-spec 21): "подписка · 6 серверов · осталось 27 дней" - the days
// yellow from a week left, red from three days, "закончилась" red; `daysLeft` -1: not said.
inline UiRuns GroupFacts(std::size_t servers, int daysLeft) {
  UiRuns runs{{.text = std::format(L"подписка · {} {}", servers, ServersWord(static_cast<std::int64_t>(servers)))}};
  if (daysLeft >= 0) {
    runs.push_back({.text = L" · "});
    runs.push_back({.text = daysLeft == 0 ? std::wstring(L"закончилась") : DaysLeftText(daysLeft),
                    .ink = daysLeft <= 3 ? UiInk::Bad : daysLeft <= 7 ? UiInk::Warn : UiInk::Plain});
  }
  return runs;
}

// A way's games line, when it's news (wf-spec 23, as GamesWarn judges): "игры и звонки дёргаются ·
// ±20 мс", "игры и звонки теряют 12%", "игры и звонки не проходят" - the verdict yellow, the figure
// grey; nothing below that, nor for a protocol that carries no UDP (its line says so as it is).
inline UiRuns GamesNews(const UiDelay& delay) {
  if (delay.state != UiDelay::State::Ok || delay.udpError == L"no udp") {
    return {};
  }
  if (delay.udpMs <= 0) {
    return delay.udpError.empty() ? UiRuns{} : UiRuns{{.text = L"игры и звонки не проходят", .ink = UiInk::Warn}};
  }
  if (delay.udpLoss >= 10) {
    return {{.text = L"игры и звонки теряют", .ink = UiInk::Warn}, {.text = std::format(L" {}%", delay.udpLoss)}};
  }
  if (delay.udpJitter >= 15) {
    return {{.text = L"игры и звонки дёргаются", .ink = UiInk::Warn},
            {.text = std::format(L" · ±{}{}мс", delay.udpJitter, kNbsp)}};
  }
  return {};
}

// ОТКРЫТИЕ's cell (wf-spec 25, 49): its figure; "ждёт" for a way not measured yet, no "—"; empty
// for one that failed - its line says why.
inline std::wstring OpenCellText(const UiDelay& delay) {
  if (delay.state == UiDelay::State::None || delay.state == UiDelay::State::Pending) {
    return L"ждёт";
  }
  return OpenText(delay);
}

// The columns band's words for a card (wf-spec 43): "замер в 11:04" - when its last round came;
// "идёт замер · 3 из 7" - its ways done of its ways (the line without the VPN isn't a card's);
// "первый замер · Авто выберет после него" - a first round under Auto; empty with the VPN off.
inline std::wstring SeamText(const UiContent& c, const std::vector<std::size_t>& ways) {
  if (c.display != Display::On || ways.empty()) {
    return {};
  }
  std::size_t done = 0;
  bool before = false;  // a figure from a round before this one
  std::int64_t last = 0;
  for (const std::size_t i : ways) {
    const UiDelay delay = i < c.delays.size() ? c.delays[i] : UiDelay{};
    const bool known = delay.state == UiDelay::State::Ok || delay.state == UiDelay::State::Failed;
    done += known && !delay.stale ? 1 : 0;
    before = before || (known && delay.stale);
    last = known ? (std::max)(last, delay.measuredAt) : last;
  }
  if (c.delaysTesting && done < ways.size()) {
    if (!before && PickIsAuto(c)) {
      return L"первый замер · Авто выберет после него";
    }
    return std::format(L"идёт замер · {} из {}", done, ways.size());
  }
  return last > 0 ? L"замер в " + ClockText(last) : std::wstring();
}

// The label under a server's figure when it's news (wf-spec 26): Auto holds on to it though another
// measured a little faster (JudgeAuto's threshold).
inline std::wstring HoldNews(const UiContent& c, bool autoRunsHere) {
  return autoRunsHere && PickIsAuto(c) && !c.autoIsBest ? L"другой сервер чуть быстрее, но разница мала"
                                                         : std::wstring();
}

// The banner's line under "VPN выключен" (wf-spec 22): "цифры на 11:04 · в прошлый раз Авто выбрало
// США" - when the page's figures are from, and where Auto went last (its country, else its server's
// title); each part only when known.
inline std::wstring BannerFacts(const UiContent& c) {
  std::int64_t last = 0;
  for (const UiDelay& delay : c.delays) {
    last = (std::max)(last, delay.measuredAt);
  }
  std::wstring text = last > 0 ? L"цифры на " + ClockText(last) : std::wstring();
  if (PickIsAuto(c) && !c.autoServer.empty()) {
    const auto it = std::ranges::find(c.protocols, c.autoServer);
    const auto i = static_cast<std::size_t>(it - c.protocols.begin());
    std::wstring where = i < c.locations.size() && !c.locations[i].countryName.empty() ? c.locations[i].countryName
                         : it != c.protocols.end()                                    ? WayTitle(c, i)
                                                                                      : std::wstring();
    // "выбрало Германию": a country's one-word feminine name takes -ю or -у (routing.cpp CountryNameVia's
    // turn); США, Нидерланды, Кипр, a way's title and a name of more words stay.
    if (i < c.locations.size() && where == c.locations[i].countryName && where.find(L' ') == std::wstring::npos) {
      for (const auto& [from, to] : {std::pair{L'я', L'ю'}, std::pair{L'а', L'у'}}) {
        if (where.ends_with(from)) {
          where.back() = to;
          break;
        }
      }
    }
    if (!where.empty()) {
      text += (text.empty() ? L"" : L" · ") + std::wstring(L"в прошлый раз Авто выбрало ") + where;
    }
  }
  return text;
}

// The way a server's head figure is of (wf-spec 19): the one that opens fastest of those that
// answer; -1: none.
inline int FastestWay(const UiContent& c, const std::vector<std::size_t>& ways) {
  int best = -1;
  for (const std::size_t i : ways) {
    if (i < c.delays.size() && c.delays[i].state == UiDelay::State::Ok && c.delays[i].connect > 0 &&
        (best < 0 || c.delays[i].connect < c.delays[static_cast<std::size_t>(best)].connect)) {
      best = static_cast<int>(i);
    }
  }
  return best;
}

// "1,5 МБ/с": a Russian fraction, as everywhere on the window.
inline std::wstring FormatRate(double bytesPerSecond) {
  if (bytesPerSecond < 1024) {
    return std::format(L"{:.0f} Б/с", bytesPerSecond);
  }
  const bool kilo = bytesPerSecond < 1024 * 1024;
  std::wstring text = std::format(L"{:.1f}", bytesPerSecond / (kilo ? 1024 : 1024 * 1024));
  std::replace(text.begin(), text.end(), L'.', L',');
  return text + (kilo ? L" КБ/с" : L" МБ/с");
}

// A name as a menu's item: Windows takes a lone "&" for the next letter's underline and a tab for
// where the shortcut's column begins - a server called "A&B" would stand there as "AB".
inline std::wstring MenuText(const std::wstring& text) {
  std::wstring shown;
  shown.reserve(text.size());
  for (const wchar_t c : text) {
    shown += c == L'\t' ? L' ' : c;
    if (c == L'&') {
      shown += c;
    }
  }
  return shown;
}

}  // namespace sovereign::tray
