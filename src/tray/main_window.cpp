#include "main_window.h"

#include <windowsx.h>
#include <commctrl.h>
#include <d2d1.h>
#include <dwmapi.h>
#include <dwrite_3.h>
#include <richedit.h>
#include <shellscalingapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <uxtheme.h>
#include <wincodec.h>

#include <wil/com.h>
#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <deque>
#include <filesystem>
#include <format>
#include <fstream>
#include <initializer_list>
#include <map>
#include <numbers>
#include <numeric>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "clipboard.h"
#include "config_text.h"
#include "diagnostics.h"
#include "flags.h"
#include "icons.h"
#include "log_events.h"
#include "own_flow.h"
#include "program_drop.h"
#include "qr_codes.h"
#include "resource.h"
#include "ui_style.h"
#include "vitrine.h"

namespace sovereign::tray {

namespace {

using ui::FromColorRef;
using ui::Rgb;

constexpr wchar_t kClassName[] = L"SovereignMainWindow";

// Layout, in DIPs (1/96 inch): render targets work in DIPs at the window's
// DPI, so nothing below is scaled by hand.
constexpr float kDefaultWidth = 420;   // the window, its borders with it: the overview's, every page's width
constexpr float kDefaultHeight = 660;  // ...and the shortest a page opens at (Fit)
constexpr float kMinWidth = 360;
constexpr float kMinHeight = 440;
constexpr float kScreenGap = 12;  // from the work area's edges, where the window is put (Place) and grows to (Fit)
constexpr float kPad = 16;         // the page's margins
constexpr float kCaption = 36;     // our own title bar (Painter::Caption): the system's is gone
constexpr float kMaxPage = 560;    // wider windows keep the page at this, centered
constexpr float kRow = 44;         // a list row
constexpr float kSettingsRow = 34;  // a row of the settings: at 44 they did not fit a screen (30.10.2026, his: "не помещаются")
constexpr float kLatencyRow = 56;  // a server to pick: its name and latency, what the measurement is made of
constexpr float kProfileRow = 54;  // a configuration's row: its name and its state
constexpr float kPillPad = 8;      // a Pill's text from its edge, each side
constexpr float kCheckRow = 42;    // a check: its title and "?", its result on the right
constexpr float kSwitchRow = 48;   // a switch whose explanation is in its "?"
constexpr float kHint = 18;        // a "?" that shows a tip when pointed at
constexpr float kSwitchSides = 92; // what a Switch row keeps from its words: 16 before them, the switch and its air after

constexpr float kCheckWord = 100;  // a check's "Проверить", a word, not an arrow
constexpr float kStackLine = 18;     // what a row grows by when its value stands under its title (2026-11-03: words wrap, they aren't cut with "…")
constexpr float kLinkRow = 52;     // a link on the Share page: its label, where it leads under it
constexpr float kLinkText = 46;    // ...its words from the row's left: the radio mark before them
constexpr float kQrSide = 264;     // the Share page's code at most: a phone across a desk reads it
constexpr float kButton = 34;
constexpr float kGap = 8;          // between cards (the law's 8)
constexpr float kSettingsGap = 8;   // between the settings' cards
constexpr float kRadius = 8;
constexpr float kFindText = 36;  // where a search well's words start, typed or not: past its magnifier
constexpr float kTypedIn = 8;    // the text's own margin in an edit box (BeginEdit)
constexpr float kWellRound = 6;  // a search well's corners (Kind::Find), and its plate's while typed in
constexpr float kWheelStep = 64;
constexpr float kAppIcon = 20;     // a program's icon in the per-app list
constexpr float kTag = 32;         // a thing on the routing scheme, and its "+"
constexpr float kFoldKey = 32;     // ...after the words of one that unfolds: 8, its chevron's 16, 8
constexpr float kBarePlus = 28;    // the "+" on the name's own line, where the way has nothing: the line's height
constexpr float kTypeRoom = 160;   // from a "+" to the scheme's right: less is too little to type an address in
// The routing scheme (Routing): its lines down a strip at the page's left, the words and things
// past it (the metro map he took, 03.11.2026: "симуляция веток метро"; a trunk and its branches since
// 20.11.2026, his "3", the block's end the metro's sign).
constexpr float kSchemeIndent = 36;  // the words and things, from the page's left
constexpr float kLineX = 10;         // the trunk, from the page's left
constexpr float kLineTurn = 12;      // a branch's turn off it: its radius
constexpr float kBranchEnd = 30;     // a branch's arrow tip, from the page's left
constexpr float kModeHeight = 34;    // the routing mode's switch: its groove
constexpr float kModeInset = 3;      // its keys in the groove
constexpr ULONGLONG kToggleGraceMs = 400;  // a tray click right after the window lost focus hides it

// The log page: a row's height (an event: what happened, and with what under
// it), and how many lines it keeps (the tray keeps no more either).
constexpr float kLogRow = 44;
constexpr std::size_t kLogKeep = 5000;
// Its scrollbar: the strip at its right edge a press takes - wider than the
// thumb drawn. The middle button's scrolling: a frame, the still zone round
// where it was pressed, and held this long (or moved) it ends on release.
constexpr float kLogBar = 14;
constexpr UINT_PTR kPanTimer = 3;
constexpr UINT_PTR kFlowTimer = 5;   // the routing scheme's traffic runs (MainWindow's Flowing)
constexpr UINT kFlowFrameMs = 40;    // its frames: the dots go 10 px a second, 25 a second is smooth
constexpr UINT_PTR kLidTimer = 4;    // the kill switch's lid lifted (ItemAction::LiftLid): it shuts again after this
constexpr UINT kLidUpMs = 5000;
constexpr UINT_PTR kCodeTimer = 6;   // the Config page's text checked: this long after the last key
constexpr UINT kCodeCheckMs = 500;
constexpr UINT kPanFrameMs = 16;
constexpr UINT_PTR kRestTimer = 7;  // the window is hidden: this long after, the video card is given back (Painter::GiveBack)
constexpr UINT kRestMs = 60'000;
constexpr float kPanStill = 10;
constexpr ULONGLONG kPanHoldMs = 300;

// The edit box typed in lost the focus: keep what's in it (posted - the box
// can't be destroyed inside its own message).
constexpr UINT kEndEditMessage = WM_APP + 41;
constexpr UINT kCodeKeyMessage = WM_APP + 42;  // wParam: a key the Config page's text left to the page (Esc)

// The log's right-click menu.
constexpr UINT kLogMenuCopy = 1;
constexpr UINT kLogMenuCopyAll = 2;
constexpr UINT kLogMenuSelectAll = 3;
constexpr UINT kLogMenuSave = 4;
constexpr UINT kLogMenuClear = 5;
constexpr UINT kLogMenuLevel = 6;  // the "⋯" key's: how much the core writes (UiCommand::ChooseLogLevel)
constexpr UINT kLogMenuOnly = 7;   // "Только такие" / "Все записи"
constexpr UINT kLogMenuServer = 8;  // "Показать сервер"
constexpr UINT kLogMenuSaveAll = 9;  // the whole log, while what's shown is narrowed
constexpr UINT kLogMenuWay = 20;   // + a bucket (kBucketDirect...): the site that way, a rule for it

// A right-click menu's items, on anything but the log (ItemMenu).
constexpr UINT kMenuOpen = 101;
constexpr UINT kMenuTestDelays = 103;
constexpr UINT kMenuCopyName = 104;
constexpr UINT kMenuCopyIp = 105;
constexpr UINT kMenuToggle = 106;
constexpr UINT kMenuRefresh = 107;
constexpr UINT kMenuCopyLink = 108;
constexpr UINT kMenuRename = 109;
constexpr UINT kMenuRemove = 110;
constexpr UINT kMenuRun = 111;
constexpr UINT kMenuCopyResult = 112;
constexpr UINT kMenuCopyAll = 113;
constexpr UINT kMenuToggleExitIp = 114;
constexpr UINT kMenuCopyValue = 115;
constexpr UINT kMenuRefreshDirect = 116;
constexpr UINT kMenuCheckProtection = 117;
constexpr UINT kMenuBlockedApps = 118;
constexpr UINT kMenuHysteriaSpeed = 120;  // + its index in kHysteriaSpeeds
constexpr UINT kMenuSupport = 140;     // a configuration's "Ещё" (ProfileMoreMenu), these three
constexpr UINT kMenuRevert = 141;
constexpr UINT kMenuOwnServer = 142;

// A tip (TipText) shows when its item is pointed at this long; a "?"'s at once.
constexpr UINT_PTR kTipTimer = 1;
constexpr UINT kTipDelayMs = 500;
// The connect case's motion (vitrine.h): quick frames while the glass
// breaks or mends and while the spiral flows, slow ones for the idle gloss.
constexpr UINT_PTR kVitrineTimer = 2;
constexpr UINT kVitrineFrameMs = 15;
constexpr UINT kVitrineIdleFrameMs = 33;  // the gloss and the motes are slow: 30 frames a second are plenty
constexpr UINT kUnseenCheckMs = 250;  // no frames while nobody can see them (MainWindow's Unseen): only a look whether that's over
constexpr ULONGLONG kVitrineHitMs = 2000; // a click's spot on the glass, kept for the state it asked for
constexpr UINT kQuestionInMs = 170;  // MainWindow::Ask's card coming in
constexpr UINT kFoldMs = 240;        // a fold opening or closing (law.md --d-fold)
constexpr UINT kHandMs = 160;        // the pointer coming to a key or leaving it, a press let go (--d-state)
constexpr UINT kPressMs = 90;        // a key going in (--d-press)
constexpr float kCarryFrom = 5;      // DIPs a chip is dragged before it's taken off its place: less is a click
constexpr float kWordsCome = 14;     // a settings' card's words come in from this far to the side of its stop

// Segoe Fluent Icons (Windows 11; the same code points in Segoe MDL2 Assets).
constexpr const wchar_t* kGlyphSync = L"\xE895";
constexpr const wchar_t* kGlyphBack = L"\xE72B";
constexpr const wchar_t* kGlyphChevron = L"\xE76C";
constexpr const wchar_t* kGlyphChevronDown = L"\xE70D";  // a fold that opens
constexpr const wchar_t* kGlyphChevronUp = L"\xE70E";    // ...and closes
constexpr const wchar_t* kGlyphLog = L"\xE8A5";
constexpr const wchar_t* kGlyphSettings = L"\xE713";
constexpr const wchar_t* kGlyphClose = L"\xE8BB";  // ChromeClose
constexpr const wchar_t* kGlyphMinimize = L"\xE921";  // ChromeMinimize
constexpr const wchar_t* kGlyphPower = L"\xE7E8";
constexpr const wchar_t* kGlyphPaste = L"\xE77F";
constexpr const wchar_t* kGlyphRefresh = L"\xE72C";
constexpr const wchar_t* kGlyphRemove = L"\xE711";
constexpr const wchar_t* kGlyphAdd = L"\xE710";
constexpr const wchar_t* kGlyphPlus = L"\xE109";  // the configurations' head's "+": ours, bolder and smaller than kGlyphAdd (DrawLineIcon)
constexpr const wchar_t* kGlyphFile = L"\xE8E5";
constexpr const wchar_t* kGlyphFolder = L"\xE8B7";
constexpr const wchar_t* kGlyphCopy = L"\xE8C8";
constexpr const wchar_t* kGlyphCheck = L"\xE73E";
constexpr const wchar_t* kGlyphWarning = L"\xE7BA";
constexpr const wchar_t* kGlyphProgram = L"\xE7C4";
constexpr const wchar_t* kGlyphStopwatch = L"\xE916";
constexpr const wchar_t* kGlyphDownload = L"\xE896";
constexpr const wchar_t* kGlyphPause = L"\xE769";
constexpr const wchar_t* kGlyphPlay = L"\xE768";
constexpr const wchar_t* kGlyphMore = L"\xE712";    // "⋯": what else can be done here
constexpr const wchar_t* kGlyphSearch = L"\xE721";
constexpr const wchar_t* kGlyphLock = L"\xE72E";  // a password typed in (Interaction::editSecret, UiSecret)
constexpr const wchar_t* kGlyphSaveAll = L"\xE74E";     // all the settings into a file (Save)
constexpr const wchar_t* kGlyphRestoreAll = L"\xE777";  // ...and back from one (UpdateRestore)
constexpr const wchar_t* kGlyphQrCode = L"\xED14";
constexpr const wchar_t* kGlyphRename = L"\xE8AC";
constexpr const wchar_t* kGlyphClock = L"\xE917";
constexpr const wchar_t* kGlyphShield = L"\xEA18";
constexpr const wchar_t* kGlyphLightning = L"\xE945";   // auto: the fastest server by itself
constexpr const wchar_t* kGlyphDiagnostic = L"\xE9D9";  // the measurements in full
constexpr const wchar_t* kGlyphScheme = L"\xE1D3";  // the routing in full: the scheme in small, ours (DrawLineIcon)
constexpr const wchar_t* kGlyphCalendar = L"\xE787";
constexpr const wchar_t* kGlyphReport = L"\xEBE8";
constexpr const wchar_t* kGlyphServer = L"\xE839";  // Network: a server of one's own

// The four ways to add a configuration, each a key of its own with its tip
// where there was one "+" with a list dropping from it (his, 30.10.2026:
// 'вместо кнопки добавить и плюсика эти 3 расположить и подсказку на каждую'). On the card they roll
// out of a bare "+" (18.11.2026) with the short `word` after the icon; the tip says it in full.
struct AddWay {
  const wchar_t* name;
  const wchar_t* glyph;
  UiCommand command;
  const wchar_t* tip;
  const wchar_t* word;
};
const std::array<AddWay, 4> kAddWays = {{
    {L"Вставить из буфера", kGlyphPaste, UiCommand::PasteSubscription,
     L"Вставить из буфера: ссылка подписки, ключ или конфиг", L"Буфер"},
    {L"QR-код с экрана", kGlyphQrCode, UiCommand::ScanScreen, L"QR-код с экрана: найти его и добавить подписку",
     L"QR-код"},
    {L"Из файла…", kGlyphFile, UiCommand::ImportFile, L"Из файла: конфиг, ключи или картинка с QR-кодом", L"Файл"},
    {L"Свой сервер…", kGlyphServer, UiCommand::AddOwnServer,
     L"Свой сервер: адрес VPS (root@1.2.3.4), клиент зайдёт на него по ssh и поставит VPN", L"Сервер"},
}};

enum class Kind : std::uint8_t {
  Card,          // a rounded panel behind other items
  Divider,       // a line across a card
  Title,         // the page's title
  Heading,       // a card's title
  Text,          // one line
  Muted,         // one line, secondary
  Wrap,          // wrapped paragraph, secondary
  Caption,       // wrapped paragraph, secondary, small
  ErrorText,     // wrapped paragraph with a warning glyph, red
  Field,         // a label on the left, a value on the right
  Power,         // the overview's on/off button
  ServerCard,    // the server in use: flag and name, its network and latency; opens the servers
  Banner,        // a one-line call to action, lit (`checked`: what's wrong, amber)
  Button,        // a normal button
  AccentButton,  // the page's main action
  DangerButton,  // quit
  IconButton,    // a square button with a glyph; `checked`: a dot on it (something new there)
  Switch,        // a row with a toggle switch
  Choice,        // a pickable row with a radio mark
  ProfileRow,    // a configuration: name, its state under it (`warn`: in red), dimmed when off (!`checked`)
  Toggle,        // just a switch, no text (`checked`: on)
  CheckRow,      // a check: a dot in its status' colour (index: UiCheck::Status), title, result, what it means
  Segment,       // half of a two-way switch
  Chip,          // an on/off filter: tinted when on
  AppRow,        // a program in the per-app list
  LogBox,        // the log's lines
  Hint,          // a "?": pointed at, its text shows in a tip
  ValueRow,      // a setting with its value on the right and a chevron: a click picks another
  Meter,         // a thin bar: how much is used (index: per mille)
  Tag,           // a thing on the routing board: a program's icon (text2: its exe), its name, a detail after it
  AppTitle,      // our title bar's name, after the app's icon (text2: the exe it's taken from)
  Question,      // MainWindow::Ask's card, the window dimmed round it (index: its UiQuestion::Tone)
  Pill,          // a small label in a rounded outline, not a button (`warn`: amber)
  Day,           // a calendar's key on a question's card: a day (text: its number, checked: chosen, sub 1: today) or a step (glyph set, sub: -1 back, 1 on)
  ModeTrack,     // the routing mode's switch: the groove its two keys lie in
  ModePlate,     // the raised plate under the key of the mode on, a bar at its foot (mid: 0 the VPN's, 1 direct and VPN)
  ModeKey,       // one of its keys, a word (`checked`: the mode on; lit: the plate on its way over it)
  Route,         // a line of the routing scheme (rail: its way; sub: kRouteSpine, kRouteStation, kRouteEnd)
  GhostAdd,      // a dashed square "+" adding to a way (rail: the way)
  ServerColumns, // the heads of a server's ways' columns: ОТКРЫТИЕ, СКОРОСТЬ, over them
  Way,           // a way to a server (index: protocols; checked: the traffic goes by it, sub 1: pinned by hand): dot, name, figures
  Link,          // a word that is a button, white as the text (a way's "замерить", "вернуть Авто")
  Instrument,    // a Settings card's head: a lamp (lamp), the name, what it does now under it (detail; `loud`: in white),
                 // on the right a switch (sub 1; `lid`: under a lid), a count (sub 3) or a button (sub 4) - circle = state
  Dot,           // an on/off filter as a thing: a hairline rectangle, a dot in it that's lit when on (`checked`)
  Trace,         // the last hour of blocks, a bar a minute (text2: one wchar per minute, its height in 0..1000)
  Readout,       // a big number with its unit under it, right-aligned (text: the number, detail: the unit)
  Find,          // the log's search: a box typed in on a click (text: what's sought; empty: what can be)
  Days,          // a configuration's days left: a capsule, a lit dot, filled by how much of a month is left
                 // (fold: its share, 0..1; sub: 0 plenty, 1 running out, 2 almost gone or gone, 3 not known: a dashed
                 // one with a calendar's glyph); clickable where the date is the user's to say
  FlowStep,      // a cell of "Свой сервер"'s strip (sub: 0 done, 1 the one it's on, 2 ahead, 3 it stopped there)
  FlowRow,       // a row of "Свой сервер": a dot (index: own_flow.h OwnMark), the title, what it means wrapped
                 // under it, a value on the right (text2); a Command: a switch on the right, no dot (`checked`: on)
  FlowLog,       // the server's last lines, monospaced on a dark plate
  CodeBox,       // the Config page's text: a window of its own lies over it (Layout::codeBox); a snapshot,
                 // having none, draws the lines it would show (text)
  LinkRow,       // a link of the own server on the Share page: a radio mark (`checked`: its code is the one
                 // shown), its label, where it leads under it
  QrCode,        // that link's QR code on a white plate (index: the configuration, sub: its link - the link
                 // itself, a secret, never in an item); not `checked`: under a cover that a click lifts
  Rail,          // the servers' page: a 3 px line in the VPN's blue at a card's left edge over the rows the traffic goes by
  ServerGroup,   // the servers' page: a configuration's head over its servers - its name, what it is and how many
                 // under it, a fold's chevron (fold); a click folds it (ToggleServer), sub: its UiContent::profiles
                 // index for the menu (-1: none)
  Diagnosis,     // the servers' page: a server's ways that fail together on a port (wf-spec 50) - a red dot, the
                 // title "Порт 443 не проходит" (text; sub: where its red starts), what the rest of the server does
                 // under it (detail), a fold's chevron (fold); the whole row folds it (ToggleServer)
  Verdict,       // the settings' first words: a dot (lamp), how it all is (text), what to do about it wrapped under
                 // it (detail)
  Stop,          // the settings' road: a stop on it (index: UiStop) - its icon on a tile (mid, side), its name in the
                 // largest of three sizes the six fit in (step), how it is now (detail); the line on from it (sub), a
                 // dot at its corner (lamp), `checked`: its card is open; `lid`: the kill switch will shut the
                 // internet, its shield's check. Its rect is what it takes a click by; the six are drawn at once
                 // (Painter::DrawStops)
};

// The road's line on from a stop (Kind::Stop's sub): a way's (kBucketDirect, kBucketProxy), nothing getting
// through, both ways at once, or none - past the road's end.
constexpr int kRoadNone = -1;
constexpr int kRoadShut = kBucketBlock;
constexpr int kRoadBoth = 16;

// A dot of news, white: Item::lamp of a Verdict and a Stop, past the Instrument's.
constexpr int kLampNews = 4;

// A stop, from its top: its tile, its name, its state, and the room under them to where its card starts.
constexpr float kStopTop = 10;
constexpr float kStopName = 18;
constexpr float kStopState = 15;
constexpr float kStopFoot = 8;
constexpr float kStopWide = 72;    // a sixth of the road from this wide on: room round the words in their tab
constexpr float kStopApart = 8;    // two stops' words, no nearer than this
constexpr float kVerdictText = 20;  // the verdict's words, right of its dot
constexpr float kSchemeInset = 20;  // the scheme in the card of the road's last stop: on the card's line

// "Куда пойдёт сайт или программа?": the one asked about, null with none.
inline const UiCheck* AskedSite(const UiContent& c) {
  if (c.checks.size() <= kCheckRoute) {
    return nullptr;
  }
  const UiCheck& check = c.checks[kCheckRoute];
  return check.status == UiCheck::Status::NotRun || check.site.empty() ? nullptr : &check;
}

// How far it gets, as UiContent::siteTrip counts: the stop it ends at, or its way's end on the scheme when that's
// in sight. Not known yet: it waits at the filters, where the first of the answers is.
constexpr int kTripStops = kUiStops - 1;  // the last stop's place
constexpr int kTripEnd = kUiStops;        // the end of its way's branch
constexpr int TripGoal(UiCheck::End end, bool scheme) {
  switch (end) {
    case UiCheck::End::Went:
    case UiCheck::End::Blocked: return scheme ? kTripEnd : kTripStops;
    case UiCheck::End::NoName: return static_cast<int>(UiStop::Dns) - 1;
    case UiCheck::End::Held: return static_cast<int>(UiStop::Drop) - 1;
    case UiCheck::End::Silent: return kTripStops;
    case UiCheck::End::None:
    case UiCheck::End::Filter: break;
  }
  return static_cast<int>(UiStop::Filters) - 1;
}

// The routing scheme's lines (Kind::Route's sub). The trunk, all the traffic, runs from the mode
// down to the last way; each way branches off it in its colour, an arrow at its end, the block's a
// "no entry" sign.
constexpr int kRouteSpine = 0;    // the trunk: rect.top the mode's node, rect.bottom where the last branch turns off
constexpr int kRouteStation = 1;  // a branch to the name on the middle of its rect
constexpr int kRouteEnd = 2;      // the block's branch: it ends in the sign

// A Muted line with a lamp (Item::lamp): the dot's room before the text.
constexpr float kMutedLamp = 13;

// EditName: the configuration `index`'s name, typed over the page's title.
// Hint: nothing on a click - it's there to be pointed at.
enum class ItemAction : std::uint8_t {
  None,
  Command,
  Page,
  OpenProfile,
  EditName,
  LogFilter,   // the log's filter (index: kLogFilterNames)
  PauseLogs,
  SaveLogs,
  CopyLogs,    // the log's lines as the core wrote them (index 0: the selected rows', 1: all)
  LogMore,     // the log's "⋯": save, how much the core writes, clear
  FindLog,     // the log's search box: typed in
  LogOnly,     // the selected row's lines one by one, nothing else; or back to all
  RouteLog,    // the routing board's "ещё N": the log of the sites that went that way (index: bucket)
  LogServer,   // the servers' page, for the selected row's server
  LogRaw,      // the card's "Подробнее": the core's line shown or hidden (the window's own)
  LogSite,     // the card's "Направить…": the selected site's way, a rule for it
  ProfileMore,  // a configuration's "Ещё" (index: which): its link, support, name, owner, removing it
  ToggleAdd,   // the configurations' "+": the add keys rolled out or put away (the window's own)
  ProfileTab,  // the configurations' tab (index: 0 subscriptions, 1 own servers; the window's own)
  ToggleServer,  // a server's card opened or folded (text2: its key, index: open now; the window's own)
  ToggleSmart,  // the scheme's chip of what the client sends through the VPN itself: unfolded or not (the window's own)
  Hide,        // our title bar's cross: the window away to the tray
  Hint,
  Answer,      // a question's button (index: 1 yes, 0 no); while one is open, the only ones that take a click
  LiftLid,     // the kill switch's lid: lifted for 5 s, the next click turns the switch (the window's own)
  SharePick,   // the Share page's link whose code is shown (index: the link; the window's own)
  ShareReveal,  // the Share page's code: its cover lifted, or put back (the window's own)
  PickStop,    // the settings' road: a stop's card opened, or put away (index: UiStop; the window's own)
  OpenStop     // the settings opened at a stop (index: UiStop), from anywhere
};

struct Item {
  Kind kind = Kind::Text;
  D2D1_RECT_F rect{};
  std::wstring_view glyph;  // empty: none (never a null pointer - /analyze)
  std::wstring text;
  std::wstring detail;
  std::wstring text2;  // a third line where a kind has one (CheckRow: what the result means)
  std::wstring tip;    // what's in it and what a click does, where its label doesn't say: shown pointed at a while
  std::string logo;    // a Tag's service logo (icons.h ServiceLogo): the service's id; a ValueRow's, before its title
  ItemAction action = ItemAction::None;
  UiCommand command = UiCommand::Toggle;
  int index = 0;
  int sub = 0;  // a second index for the command: a server within a configuration
  int target = -1;  // the command's index where it isn't `index`: a server's head (its figures a way's) that takes
                    // the server's own auto; -1: `index`
  bool checked = false;
  bool enabled = true;
  bool warn = false;    // something's wrong with it (a ProfileRow's refresh failed)
  bool glass = false;   // a Card on the main screen: see-through - the light and the streams behind it show
  bool scrolls = true;  // lives in the page (scrolls, clipped), not in the rail
  bool hinted = false;  // a ValueRow with a "?" after its title: the value starts after that
  bool stacked = false;  // a ValueRow or CheckRow whose value didn't fit beside its title: it stands under it, the row taller (kStackLine)
  bool key = false;     // an IconButton drawn as a key with height (DrawKey), not flat
  bool chrome = false;  // an IconButton of the title bar (DrawChrome): its pill inset from the bar's edges
  bool engraved = false;  // a Muted label set as engraved capitals (engraved_)
  int rail = -1;        // a Card or Pill of the routing board: the way it's of (a bucket, BucketColor); -1: none
  bool quiet = false;   // a Card with a rail: only the rail, no panel - an empty way, a line to find; a Link: grey at rest
  int tick = -1;        // a Switch or ValueRow of known fate (a bucket, BucketColor): its mark on the card's edge; -1: none
  bool tickAlways = false;  // the mark stays with the switch off (a DNS way); else it burns while the switch is on
  float fold = -1;      // a fold's handle: how open it is (0..1), its chevron turned by it; -1: not a fold's
  float clip = -1;      // a fold's row while the fold moves: seen and clicked above this line only; -1: whole
  float linkTop = -1;   // a Card that is a link: lit and clicked below this line only, the head above has keys of its own; -1: whole
  float indent = 0;     // a row (ValueRow, Switch, Divider) in an instrument's card: in by this, under its name
  int step = 0;         // a Stop's name: 0 body, 1 caption, 2 micro - one size for the six
  float mid = 0;        // a Stop's tile: its middle, whole,
  float side = 0;       // ...and its side
  float wide = 0;       // a Stop picked: the tab it stands on, round its words
  std::optional<COLORREF> tone;  // a Stop where the site asked about ended: its tile's ring and its state in it
  int lamp = 0;         // an Instrument's lamp: 0 none (nothing to check), 1 works, 2 worth fixing, 3 triggered
  int verdict = 0;      // a Card's outline: 0 none, 2 amber (worth fixing), 3 red (triggered)
  bool shy = false;     // drawn only while pointed at (it or what it sits on) or focused: a ↻, a "?"
  bool lid = false;     // an Instrument's switch under a lid: a click lifts it first
  bool lifted = false;  // the lid up: a click turns the switch now (its hinge drawn over the switch)
  bool loud = false;    // an Instrument's detail in white (it tells what's wrong), a wrapped answer too
  bool found = false;   // a line of what a check found (TraceBlock), asked for and being read: a neighbour's tip keeps off it
  UiRuns runs;            // `detail` in its inks (Say): a server's head, its group's, a way's; empty: all grey
  std::wstring figure;    // a server's folded head (Choice): its fastest way's opening, at the right (wf-spec 41)
  std::wstring figureNote;  // what's news of the figure, a label under it
  UiInk figureInk = UiInk::Value;  // the figure's verdict: white, yellow, red
  bool figureOld = false;  // the figure is a round before's, or the VPN is off: grey
  bool logos = false;     // a server's head (Choice): the checked sites' marks after the name ("Подробно")
  int profile = -1;       // a server's head (Choice): its configuration, no head over it - for its menu
  float keyRoom = 0;      // a server's head (Choice) with no figure: a word-button in its place, this wide ("где режут?")
  bool noteBelow = false;  // a Way: its port on a line under its name, as every one of its card (wf-spec 45)
  bool lone = false;      // a server's head (Choice) of one way: its menu is the way's (Hysteria 2's bandwidth)
  bool grouped = false;   // a server's head (Choice) in a configuration's group: its name a step down (14/400, wf-spec 37)
  int flag = -1;          // a server's head (Choice): its country's flag in the sprite (flags.h FlagIndex), drawn
                          // before the name on the line 20 - not an emoji in it; -1: none
  std::wstring icon;      // the settings' well (Find) with a program asked about: its exe's path, its icon for the magnifier
  std::uint64_t who = 0;  // the settings': what it is, the same from one layout to the next (Drift); 0: not followed
  float seen = 1;         // how much of it is there while it comes in or goes out (Drift)
  float aloft = 0;        // a Tag in the hand or on its way to another way: raised off the page, edged in its way's colour
  float lit = -1;         // a ModeKey: how far the plate is over it while that goes; -1: at rest, `checked` says
  bool under = false;     // on its way over others (Drift): the card's colour under it, so that they don't show through
  bool loose = false;     // a Tag that can be dragged to another way (MainWindow::Impl::Carry)
};

// What an item is, from one layout to the next (Item::who): what names it, one after another (FNV-1a).
constexpr std::uint64_t kWhoSeed = 14695981039346656037ULL;
constexpr std::uint64_t Who(std::uint64_t was, std::uint64_t next) { return (was ^ next) * 1099511628211ULL; }
constexpr std::uint64_t Who(std::uint64_t was, std::wstring_view next) {
  for (const wchar_t ch : next) {
    was = Who(was, static_cast<std::uint64_t>(ch));
  }
  return was;
}

// What of an item is seen: its rectangle, a moving fold's row cut at the fold's foot.
inline D2D1_RECT_F Seen(const Item& it) {
  D2D1_RECT_F r = it.rect;
  if (it.clip >= 0) {
    r.bottom = std::min(r.bottom, it.clip);
  }
  return r;
}

// Where a click lands: what is seen, and of a card that is a link only what lies below its head (`linkTop`).
inline D2D1_RECT_F Hit(const Item& it) {
  D2D1_RECT_F r = Seen(it);
  if (it.linkTop >= 0) {
    r.top = std::max(r.top, it.linkTop);
  }
  return r;
}

// How open a fold is: while it moves, the window's number; at rest, its flag.
inline float FoldOf(bool open, float moving) { return moving >= 0 ? moving : (open ? 1.0f : 0.0f); }


// A way's colour on the routing board: a rail down its card's left edge and
// a dot on its labels - the traffic's own (ui_style.h), the case's blue and
// the dots flying out of it, not a palette of the board's. Dull where it's
// drawn (30.10.2026, his: "менее цвета неоновые"): kRailAlpha. By bucket: 0
// directly, 1 through the VPN, 2 blocked, 3 WARP.
constexpr COLORREF BucketColor(int bucket) {
  switch (bucket) {
    case kBucketDirect: return ui::kDirect;
    case kBucketBlock: return ui::kDanger;
    case kBucketWarp: return ui::kWarp;
    default: return ui::kVpn;
  }
}
constexpr float kRailAlpha = 0.7f;
constexpr float kRailQuiet = 12;  // an empty way's rail: a short stroke, not a pale long one
// One line for every drawn icon - the title bar's, a row's chevron and "+",
// the "?"'s ring, a switch's groove: a family of one weight (30.10.2026, a
// review's "иконки смешаны по стилю").
constexpr float kIconStroke = 1.3f;
constexpr float kSiteIcon = 16;  // a site's mark on a server's head (DrawSiteIcon)
constexpr float kServerFold = 32;  // a server's chevron (opens its card) at its head's right, the latency left of it
// A server's head (Kind::Choice), from its left (4 in from the card), as the mockup's (servers redesign
// S3a): its flag on the card's line 20, the name at 44 - over its ways' names.
constexpr float kHeadFlag = 16;
constexpr float kHeadName = 40;
// A configuration's head on the servers' page (Kind::ServerGroup), from its left (4 in from the card): the
// name on the line 20, its chevron in the servers' chevrons' column (its middle 24 from the head's right).
constexpr float kGroupText = 16;
constexpr float kGroupFold = 40;
// A banner of the law (wf-spec 52): its words 20 in from the plate's sides - the cards' line.
constexpr float kBannerPad = 20;
// One with a glyph: its words after the glyph, up to its chevron (Painter::PushBanner).
constexpr float kBannerWords = 44;
constexpr float kBannerChevron = 36;

// A Settings card as an instrument (docs/design/settings-instruments.html, 11.11.2026): its head a lamp,
// the name and what it does now, its rows in under the name. From the head's left (4 in from the card):
// the lamp's middle on 20, the name on 34 - the line 38 its rows' text keeps (kInstrumentIndent past 20).
constexpr float kInstrumentLamp = 20;
constexpr float kInstrumentText = 34;
constexpr float kInstrumentIndent = 18;
constexpr float kInstrumentHead = 56;  // at least: a detail that wraps makes it taller
constexpr float kDotInk = 31;          // a Dot chip's room besides its word: 9 + the dot 6 + 6 + the word + 10
constexpr float kDotHeight = 28;
constexpr float kTraceBars = 22;       // the hour's bars; under them "час назад" and "сейчас"
constexpr float kTraceHeight = 42;

constexpr float kReadoutWidth = 110;   // a count read off on an instrument's right: "12 345" over "закрыто с 9:12"

// What an Instrument's right keeps for its control: a switch, a count (sub 3: a Readout laid over it), a button (sub 4).
constexpr float kHeadButtonWidth = 112;  // a button on an instrument's right: "Проверить", "Проверяю…", "Обновить"
constexpr float InstrumentControl(const Item& it) {
  switch (it.sub) {
    case 1: return 16 + 40 + 12;
    case 3: return 16 + kReadoutWidth + 10;
    case 4: return 16 + kHeadButtonWidth + 10;
    default: return 16;
  }
}

// What an item's tip says: a "?"'s text, its own tip, an icon button's name;
// empty: it has none.
std::wstring_view TipText(const Item& it) {
  if (!it.tip.empty()) {
    return it.tip;
  }
  return it.kind == Kind::Hint || it.kind == Kind::IconButton ? std::wstring_view(it.text) : std::wstring_view();
}

// The settings' road and the card of the stop picked on it, one plate: the stop stands on the card's tab
// (Painter::DrawTab). With none picked there is the road alone.
struct RoadFigure {
  std::size_t stops = 0;  // the first of its kUiStops items; the others follow it
  float left = 0;
  float right = 0;
  float top = 0;
  float base = 0;    // the road's foot, the card's top
  float bottom = 0;  // the card's foot; `base` with none
  float mid = 0;     // the picked stop's
  float wide = 0;
  float open = 0;    // how far the card is unfolded, 0..1
  int stop = 0;      // whose card it is (UiStop); 0: none
  std::size_t first = 0;  // what's on the card: items [first, last)
  std::size_t last = 0;
  int verdict = 0;   // its edge (Item::verdict)
};

struct Layout {
  std::vector<Item> items;
  std::optional<RoadFigure> road;
  float contentHeight = 0;  // the page's full height from viewTop, for scrolling
  float scroll = 0;         // how far the page is scrolled
  float viewTop = 0;        // the scrolling viewport, in window DIPs
  float viewBottom = 0;
  std::optional<D2D1_RECT_F> logBox;
  std::optional<D2D1_RECT_F> codeBox;  // the Config page's text: where its window lies
  std::optional<D2D1_RECT_F> glow;  // the main screen's switch: a light behind it, under it all (DrawBackdrop)
  float boardLeft = 0;              // the routing scheme's ways, left to right: a site is typed across them
  float boardRight = 0;
  std::array<D2D1_RECT_F, 4> ways{};  // ...and each one's place on it, by bucket: a chip is let go there; empty: no scheme
};

// A fold's body built in full from `from` to `to`, shown as far as the fold has opened: its
// card ends at the foot, the rows over it are cut there and the ones past it are gone.
// Returns the foot. (law.md: the disclosure runs 240 ms, --d-fold.)
inline float FoldBody(Layout& l, std::size_t first, float from, float to, float open) {
  if (open >= 1) {
    return to;
  }
  const float foot = from + (to - from) * std::max(open, 0.0f);
  l.items.erase(std::remove_if(l.items.begin() + static_cast<std::ptrdiff_t>(first), l.items.end(),
                               [&](const Item& it) { return it.rect.top >= foot; }),
                l.items.end());
  for (std::size_t i = first; i < l.items.size(); ++i) {
    if (l.items[i].rect.bottom > foot) {
      l.items[i].clip = foot;
    }
  }
  return foot;
}

// The log page's filters (logs-concept.html, variant A): everything, what
// went wrong (warnings, errors), the servers' ways, the sites.
constexpr int kLogFilters = 4;
constexpr const wchar_t* kLogFilterNames[kLogFilters] = {L"Всё", L"Проблемы", L"Серверы", L"Сайты"};

bool InLogFilter(const LogEvent& event, int filter) {
  switch (filter) {
    case 1: return event.tone == LogTone::Warn || event.tone == LogTone::Bad;
    case 2: return event.topic == LogTopic::Server;
    case 3: return event.topic == LogTopic::Site;
    default: return true;
  }
}

// The site a row is about, to send another way (its title: log_events.h LogEvent::route); null: none.
const std::wstring* SiteOf(const LogEvent& event) {
  return event.topic == LogTopic::Site && event.route != LogRoute::None && !event.title.empty() &&
                 event.title.find(L' ') == std::wstring::npos
             ? &event.title
             : nullptr;
}

// `what` in `text`, as a person reads it: case aside ("YouTube", "youtube").
bool HasText(std::wstring_view text, std::wstring_view what) {
  if (what.empty()) {
    return true;
  }
  if (text.size() < what.size()) {
    return false;
  }
  return FindNLSStringEx(LOCALE_NAME_USER_DEFAULT, FIND_FROMSTART | NORM_IGNORECASE, text.data(),
                         static_cast<int>(text.size()), what.data(), static_cast<int>(what.size()), nullptr, nullptr,
                         nullptr, 0) >= 0;
}

// The servers' ways as the log's events name them: the core's tag, what it
// is, where its server is (UiContent's protocols, protocolTitles, locations).
std::vector<LogWay> WaysOf(const UiContent& c) {
  std::vector<LogWay> ways;
  for (std::size_t i = 0; i < c.protocols.size(); ++i) {
    LogWay way;
    way.tag = c.protocols[i];
    way.title = i < c.protocolTitles.size() ? c.protocolTitles[i] : std::wstring();
    if (i < c.locations.size()) {
      const UiLocation& at = c.locations[i];
      way.where = at.ip;
      if (!at.countryName.empty()) {
        way.where = way.where.empty() ? at.countryName : way.where + L" · " + at.countryName;
      }
    }
    ways.push_back(std::move(way));
  }
  return ways;
}

// The log page's state: the core's lines as it wrote them (newest last -
// what's copied, saved and goes into a report) and each read as an event
// (log_events.h); the rows the filter and the search show, one per kind of
// event with how many times it came ("Только такие": that kind's one by
// one), how far they are scrolled and which are selected - from anchor to
// caret, inclusive, as rows. Paused, new lines wait in `held` and the view
// stays still.
struct LogView {
  std::deque<std::wstring> lines;
  std::deque<LogEvent> events;  // one per line
  std::vector<LogWay> ways;     // what the events name the servers' ways by
  std::vector<int> shown;       // a row's newest line, oldest row first
  std::vector<int> repeats;     // how many times a row happened: its lines, each with its count (folded repeats)
  std::vector<char> kinfolk;    // a row of a numbered site's kind with more than one of them: titled by the kind (LogEvent::kin)
  static constexpr int kMaxRepeats = 1'000'000'000;
  int filter = 0;               // kLogFilterNames
  std::wstring only;            // a kind's key: its lines one by one, nothing else; empty: all
  std::wstring onlyTitle;       // what that kind is
  LogRoute route = LogRoute::None;  // only the sites that went this way (the routing board's "ещё N"); None: all
  std::wstring search;          // only the rows with it in their words or lines
  std::array<int, kLogFilters> counts{};  // kinds of event per filter
  bool paused = false;
  std::vector<std::wstring> held;
  float scroll = 0;     // DIPs from the first row
  bool follow = true;   // stays at the bottom as lines come
  int anchor = -1;      // -1: no selection
  int caret = -1;
  // The line the card shows: the caret row's newest when it was picked, kept while the row is - its kind's
  // later lines don't swap it under the reader (Pin). -1: none yet.
  int pinned = -1;
  int pinnedRow = -1;
  std::vector<std::wstring> order;  // the rows' kinds as last built, top down (kinds together only)
  bool barHot = false;  // the pointer on the scrollbar, or dragging it: drawn wider
  std::optional<D2D1_POINT_2F> pan;  // the middle button's scrolling: where it was pressed

  int Count() const { return static_cast<int>(shown.size()); }
  const std::wstring& Line(int i) const { return lines[static_cast<std::size_t>(shown[static_cast<std::size_t>(i)])]; }
  const LogEvent& Event(int i) const { return events[static_cast<std::size_t>(shown[static_cast<std::size_t>(i)])]; }
  int Repeats(int i) const { return repeats[static_cast<std::size_t>(i)]; }
  // What the row says: its newest line's title, or the kind of the numbered sites it holds.
  const std::wstring& Title(int i) const {
    const LogEvent& event = Event(i);
    return kinfolk[static_cast<std::size_t>(i)] != 0 ? event.kin : event.title;
  }
  bool HasSelection() const { return anchor >= 0 && caret >= 0 && caret < Count(); }
  bool Selected(int i) const { return HasSelection() && i >= std::min(anchor, caret) && i <= std::max(anchor, caret); }
  float Height() const { return static_cast<float>(shown.size()) * kLogRow; }
  // A row about one of the servers' ways: there's a server to show.
  bool AboutWay(int i) const {
    const std::wstring& way = Event(i).way;
    return !way.empty() && std::any_of(ways.begin(), ways.end(), [&](const LogWay& w) { return w.tag == way; });
  }

  void Push(std::wstring line) {
    events.push_back(EventOf(line, ways));
    lines.push_back(std::move(line));
  }

  // The oldest `n` lines gone.
  void Cut(std::size_t n) {
    n = std::min(n, lines.size());
    lines.erase(lines.begin(), lines.begin() + static_cast<std::ptrdiff_t>(n));
    events.erase(events.begin(), events.begin() + static_cast<std::ptrdiff_t>(n));
    for (int& line : shown) {
      line -= static_cast<int>(n);  // a row's line gone: below 0, its row found again by its kind
    }
    pinned = pinned >= static_cast<int>(n) ? pinned - static_cast<int>(n) : -1;
  }

  // The line the card shows for the caret's row: the one it showed while the row is the same and
  // that line still of it; else the row's newest.
  int Pin() {
    if (!HasSelection()) {
      pinned = pinnedRow = -1;
      return -1;
    }
    const int newest = shown[static_cast<std::size_t>(caret)];
    const bool same = pinnedRow == caret && pinned >= 0 && static_cast<std::size_t>(pinned) < events.size() &&
                      (only.empty() ? events[static_cast<std::size_t>(pinned)].key == Event(caret).key : pinned == newest);
    if (!same) {
      pinned = newest;
      pinnedRow = caret;
    }
    return pinned;
  }

  // The lines of the selected rows (`selectedOnly`) or of all shown, oldest first: a row of kinds
  // together brings all of its kind's that the filter and the search let through.
  std::vector<int> LinesOf(bool selectedOnly) const {
    std::vector<int> out;
    if (!only.empty()) {
      for (int r = 0; r < Count(); ++r) {
        if (!selectedOnly || Selected(r)) {
          out.push_back(shown[static_cast<std::size_t>(r)]);
        }
      }
      return out;
    }
    std::unordered_set<std::wstring_view> keys;
    for (int r = 0; r < Count(); ++r) {
      if (!selectedOnly || Selected(r)) {
        keys.insert(Event(r).key);
      }
    }
    for (std::size_t i = 0; i < events.size(); ++i) {
      const LogEvent& event = events[i];
      if (!event.hidden && keys.contains(event.key) && (route == LogRoute::None || event.route == route) &&
          InLogFilter(event, filter) && Matches(i)) {
        out.push_back(static_cast<int>(i));
      }
    }
    return out;
  }

  // Filtered, found or one kind alone: what's shown is not all there is.
  bool Narrowed() const { return filter != 0 || !search.empty() || !only.empty() || route != LogRoute::None; }

  void Clear() {
    lines.clear();
    events.clear();
  }

  // The servers' ways changed (a refresh, a renamed server): the lines read again. False: the same.
  bool SetWays(std::vector<LogWay> fresh) {
    if (fresh == ways) {
      return false;
    }
    ways = std::move(fresh);
    for (std::size_t i = 0; i < lines.size(); ++i) {
      events[i] = EventOf(lines[i], ways);
    }
    return true;
  }

  bool Matches(std::size_t i) const {
    if (search.empty()) {
      return true;
    }
    const LogEvent& event = events[i];
    return HasText(event.title, search) || HasText(event.detail, search) || HasText(lines[i], search);
  }

  // The rows again, from the newest line back: a kind seen already adds to its row. The
  // selection stays on its kinds where they are still shown. `keepOrder` (new lines while the
  // reader is up the list or on a row): the kinds that were rows stay where they were, only
  // counting up; new kinds come under them - nothing moves under the reader.
  void Rebuild(bool keepOrder = false) {
    // A selected row's newest line and its kind (none: -1, empty).
    const auto lineOf = [this](int row) { return row >= 0 && row < Count() ? shown[static_cast<std::size_t>(row)] : -1; };
    const auto keyOf = [this](int line) {
      return line >= 0 && static_cast<std::size_t>(line) < events.size() ? events[static_cast<std::size_t>(line)].key
                                                                          : std::wstring();
    };
    const bool selection = HasSelection();
    const int anchorLine = selection ? lineOf(anchor) : -1;
    const int caretLine = selection ? lineOf(caret) : -1;
    const std::wstring anchorKey = keyOf(anchorLine);
    const std::wstring caretKey = keyOf(caretLine);
    shown.clear();
    repeats.clear();
    kinfolk.clear();
    counts.fill(0);
    std::array<std::unordered_set<std::wstring_view>, kLogFilters> kinds;
    std::unordered_map<std::wstring_view, std::size_t> rows;
    const bool merge = only.empty();
    for (std::size_t i = events.size(); i-- > 0;) {
      const LogEvent& event = events[i];
      if (event.hidden) {
        continue;
      }
      for (std::size_t f = 0; f < kinds.size(); ++f) {
        if (InLogFilter(event, static_cast<int>(f)) && kinds[f].insert(event.key).second) {
          ++counts[f];
        }
      }
      if (route != LogRoute::None && event.route != route) {
        continue;
      }
      if (merge ? !InLogFilter(event, filter) : event.key != only) {
        continue;
      }
      if (!Matches(i)) {
        continue;
      }
      if (merge) {
        if (const auto [at, fresh] = rows.try_emplace(event.key, shown.size()); !fresh) {
          repeats[at->second] = std::min(repeats[at->second], kMaxRepeats - event.count) + event.count;
          if (!event.kin.empty() && events[static_cast<std::size_t>(shown[at->second])].title != event.title) {
            kinfolk[at->second] = 1;
          }
          continue;
        }
      }
      shown.push_back(static_cast<int>(i));
      repeats.push_back(event.count);
      kinfolk.push_back(0);
    }
    std::reverse(shown.begin(), shown.end());
    std::reverse(repeats.begin(), repeats.end());
    std::reverse(kinfolk.begin(), kinfolk.end());
    if (merge && keepOrder && !order.empty()) {
      std::unordered_map<std::wstring_view, std::size_t> was;
      for (std::size_t r = 0; r < order.size(); ++r) {
        was.try_emplace(order[r], r);
      }
      std::vector<std::size_t> rank(shown.size());
      for (std::size_t r = 0; r < shown.size(); ++r) {
        const auto at = was.find(events[static_cast<std::size_t>(shown[r])].key);
        rank[r] = at != was.end() ? at->second : order.size() + r;  // new kinds: under, in their own order
      }
      std::vector<std::size_t> by(shown.size());
      std::iota(by.begin(), by.end(), std::size_t{0});
      std::stable_sort(by.begin(), by.end(), [&](std::size_t a, std::size_t b) { return rank[a] < rank[b]; });
      std::vector<int> rowsLines(shown.size());
      std::vector<int> times(shown.size());
      std::vector<char> kin(shown.size());
      for (std::size_t r = 0; r < by.size(); ++r) {
        rowsLines[r] = shown[by[r]];
        times[r] = repeats[by[r]];
        kin[r] = kinfolk[by[r]];
      }
      shown = std::move(rowsLines);
      repeats = std::move(times);
      kinfolk = std::move(kin);
    }
    order.clear();
    if (merge) {
      order.reserve(shown.size());
      for (const int line : shown) {
        order.push_back(events[static_cast<std::size_t>(line)].key);
      }
    }
    // The selection: on the same lines where they are rows still (one by one), else on the same kinds.
    const auto rowOf = [this](int line, const std::wstring& key) {
      int byKey = -1;
      for (int r = 0; r < Count(); ++r) {
        if (shown[static_cast<std::size_t>(r)] == line) {
          return r;
        }
        if (byKey < 0 && !key.empty() && Event(r).key == key) {
          byKey = r;
        }
      }
      return byKey;
    };
    if (selection) {
      caret = rowOf(caretLine, caretKey);
      anchor = rowOf(anchorLine, anchorKey);
      if (caret < 0 || anchor < 0) {
        anchor = caret = -1;
      }
    } else {
      anchor = caret = -1;
    }
  }
};

// The log's scrollbar thumb in `box` - its strip's width, the drawn part is
// thinner; none while every line fits.
std::optional<D2D1_RECT_F> LogThumb(D2D1_RECT_F box, const LogView& log) {
  const float view = box.bottom - box.top;
  if (log.Height() <= view + 1) {
    return std::nullopt;
  }
  const float thumb = std::max(32.0f, view * view / log.Height());
  const float top = box.top + (view - thumb) * (log.scroll / (log.Height() - view));
  return D2D1_RECT_F{box.right - kLogBar, top, box.right, top + thumb};
}

// What the log page's layout shows of the log's state.
struct LogState {
  bool paused = false;
  std::size_t held = 0;
  std::array<int, kLogFilters> counts{};
  int filter = 0;
  std::wstring search;
  bool only = false;       // a kind's lines one by one (LogView::only)
  std::wstring onlyTitle;  // that kind
  std::wstring route;      // the sites of one way only (LogView::route): which, in words; empty: all
  bool selected = false;   // a row is: its card under the list
  std::wstring title;      // the card's: what happened, in Russian
  std::wstring about;      // under it: with what, how many times since when; or what was just done with it
  std::wstring detail;     // its line under "Подробнее" (ReadableLine)
  bool rawOpen = false;    // "Подробнее" unfolded
  bool site = false;       // a site's row: "Направить…"
  bool server = false;     // it's about one of the servers' ways: "Показать сервер"
  UiPage back = UiPage::Overview;  // where the log's "Назад" leads: the routing board's "ещё N" opened it from there
};

// What the Config page's layout shows of its editor (the text itself is a window over Layout::codeBox).
struct ConfigState {
  bool dirty = false;     // typed in since it was opened or written
  bool saved = false;     // written, nothing typed since
  std::wstring error;     // what the check says is wrong, with the line; empty: it's a config
  std::wstring note;      // a past version is in it: which, and how to get one's own back
  std::wstring preview;   // a snapshot's: the lines the window would show
};

std::string Utf8Of(std::wstring_view text) {
  std::string utf8;
  if (text.empty()) {
    return utf8;
  }
  const int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  if (n > 0) {
    utf8.resize(static_cast<std::size_t>(n));
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), n, nullptr, nullptr);
  }
  return utf8;
}

// The check's verdict as the page says it: "Строка 12: …"; empty for a config.
std::wstring CheckWords(const ConfigTextCheck& check) {
  return check.ok ? std::wstring() : check.line > 0 ? std::format(L"Строка {}: {}", check.line, check.error) : check.error;
}

// Between two of a colour's or a number's values.
constexpr float Lerp(float a, float b, float t) { return a + (b - a) * t; }
constexpr D2D1_COLOR_F Lerp(const D2D1_COLOR_F& a, const D2D1_COLOR_F& b, float t) {
  return {Lerp(a.r, b.r, t), Lerp(a.g, b.g, t), Lerp(a.b, b.b, t), Lerp(a.a, b.a, t)};
}
constexpr D2D1_COLOR_F WithAlpha(const D2D1_COLOR_F& c, float share) { return {c.r, c.g, c.b, c.a * share}; }

// The hand on an item, each 0..1 and on its way there while it changes (law.md: 160 ms, a press 90): the
// pointer on it, the button down on it.
struct Hand {
  float hover = 0;
  float press = 0;
  bool On() const { return hover > 0 || press > 0; }
  // Something of it as it is at rest, pointed at, pressed.
  template <typename T>
  T At(const T& rest, const T& over, const T& down) const {
    return Lerp(Lerp(rest, over, hover), down, press);
  }
  template <typename T>
  T Over(const T& rest, const T& over) const {
    return Lerp(rest, over, hover);
  }
};

// The settings' road between two stops: where the light and its tab are now, how tall the card is, and how much
// of its words is there, coming in from `side` (-1 left, 1 right).
struct RoadMotion {
  float mid = 0;
  float wide = 0;
  float tall = 0;
  float words = 1;
  float side = 0;
  float lift = 0;  // the page still up by this much: it was scrolled further than the new card lets it
};
RoadMotion RestingRoad(const RoadFigure& road) {
  return {.mid = road.mid, .wide = road.wide, .tall = road.bottom - road.base};
}
// s of the way (0..1, eased) from there to where the layout has it.
RoadMotion RoadBetween(const RoadMotion& from, const RoadFigure& to, float s) {
  return {.mid = Lerp(from.mid, to.mid, s),
          .wide = Lerp(from.wide, to.wide, s),
          .tall = Lerp(from.tall, to.bottom - to.base, s),
          .words = s,
          .side = from.side,
          .lift = from.lift * (1 - s)};
}

// What a paint depends on besides the layout.
struct Interaction {
  // The items the hand comes to or leaves just now. One that isn't here is as `hover` and `pressed` say.
  struct Warmth {
    int item = -1;
    Hand hand;
    float shown = 0;  // a shy one's (Item::shy)
  };
  std::vector<Warmth> warm;
  std::optional<RoadMotion> road;  // none: at rest where the layout has it
  std::optional<float> shield;     // the check on the kill switch's shield while it's drawn or goes; none: at rest
  const Warmth* WarmOf(int item) const {
    const auto at = std::ranges::find(warm, item, &Warmth::item);
    return at != warm.end() ? &*at : nullptr;
  }
  Hand On(int item) const {
    const Warmth* now = WarmOf(item);
    return now != nullptr ? now->hand : Hand{item == hover ? 1.0f : 0.0f, item == pressed ? 1.0f : 0.0f};
  }

  int hover = -1;
  int head = -1;  // the settings' card head (Kind::Instrument) the pointer is on: its shy "?" and ↻ show
  int pressed = -1;
  int focus = -1;
  bool focusVisible = false;
  int tip = -1;  // the item whose tip shows: a "?" pointed at, anything else with one (TipText) pointed at a while
  // A way's line typed over (MainWindow::EditInPlace): the plate the native box sits on, rounded and
  // ringed in the way's colour; what it covers (the "+", a chip) is not drawn. editWay -1: no colour of its own.
  std::optional<D2D1_RECT_F> edit;
  int editWay = -1;
  // A search well typed in (EditInWell): the plate is the whole well, its corners and its magnifier;
  // one over the page's head (the log's) is drawn with the head, not under the scrolled part's clip.
  bool editFind = false;
  bool editScrolls = true;
  // The own server's root password typed in: the plate is the keys' whole row, a lock and kSecretLabel on it
  // before the box (SecretPlate).
  bool editSecret = false;
  // A row typed over whole (a device of the local network, EditRow): as it was, for its sign on the plate.
  std::optional<Item> editRow;
  std::optional<VitrineFrame> vitrine;  // the switch mid-motion (vitrine.h); none: at rest in its state's pose
  float flow = 0;  // the routing scheme's traffic: seconds on a clock, its dots' place along their lines (DrawRoute)
  float pulse = 1;  // the stop the asked site waits at: its ring's light, 0..1 (DrawTrip)
  // A chip in the hand: the ways it can be let go on, faintly edged (`shown`, 0..1), and the one it's over lit.
  struct Zones {
    float shown = 0;
    std::array<float, 4> lit{};
    int home = -1;  // the way it's from: not one of them
  };
  std::optional<Zones> zones;
};

// Which way it goes, by bucket, as a sentence has it.
constexpr std::array<const wchar_t*, 4> kWayWords = {L"напрямую", L"через VPN", L"в блоке", L"через WARP"};

bool Contains(const D2D1_RECT_F& r, float x, float y) { return x >= r.left && x < r.right && y >= r.top && y < r.bottom; }

D2D1_RECT_F Inflate(const D2D1_RECT_F& r, float by) { return {r.left - by, r.top - by, r.right + by, r.bottom + by}; }

// The settings' page from one layout to the next (law.md, «Единственное движение с содержанием — переезд фишки»):
// what stands elsewhere now goes there, a chip put on another way over the rest; what's new comes in once there's
// room for it, what's gone goes at once. The layout itself is there from the start - clicks, tips and the keyboard
// go by it; only what's painted is on the way (At). Rectangles are the page's here, its scroll added.
class Drift {
 public:
  using Time = std::chrono::steady_clock::time_point;

  // `lift`: how far the page jumped up under the eye with it, not by the wheel.
  void Note(const Layout& before, const Layout& after, float lift, Time now) {
    Rest(before);
    const std::vector<Mover> old = std::exchange(here_, {});
    const std::vector<Match> was = Matches(before, after);
    here_.resize(after.items.size());
    std::vector<bool> stays(before.items.size(), false);
    bool changed = false;
    for (std::size_t i = 0; i < after.items.size(); ++i) {
      const Item& it = after.items[i];
      if (it.who == 0) {
        continue;
      }
      const Place to = PlaceOf(it, after.scroll);
      Mover& m = here_[i];
      if (was[i].item < 0) {
        m = {.from = to, .to = to, .at = now, .since = now + std::chrono::milliseconds(kPressMs), .dim = 0};
        const auto back = std::ranges::find_if(gone_, [&](const Gone& g) { return g.item.who == it.who; });
        if (back != gone_.end()) {  // on its way out still: from there
          m.from = Where(back->mover, now);
          m.dim = There(back->mover, now);
          m.since = now;
          gone_.erase(back);
        }
        changed = true;
        continue;
      }
      const auto from = static_cast<std::size_t>(was[i].item);
      stays[from] = true;
      m = old[from];
      const bool flying = m.over && Moved(m, now) < 1;
      const bool away = was[i].same && before.items[from].rail != it.rail;
      if (!away && Near(m.to, to)) {
        m.to = to;  // there, or on its way there
        continue;
      }
      m.from = Where(m, now);
      m.to = to;
      m.at = now;
      m.over = flying || away;
      m.held = flying;
      changed = true;
    }
    std::erase_if(gone_, [&](const Gone& g) { return There(g.mover, now) <= 0; });
    for (std::size_t i = 0; i < before.items.size(); ++i) {
      if (before.items[i].who == 0 || stays[i] || There(old[i], now) <= 0) {
        continue;
      }
      Mover m = old[i];
      m.over = m.over && Moved(m, now) < 1;
      m.held = m.over;
      m.dim = There(m, now);
      m.lit = 0;
      m.from = m.to = Where(m, now);
      m.at = m.since = now;
      m.ms = kPressMs;
      gone_.push_back({before.items[i], m});
      changed = true;
    }
    if (before.road && after.road) {
      if (const Place to = PlaceOf(after); !Near(road_.to, to)) {
        road_ = {.from = Where(road_, now), .to = to, .at = now};
        changed = true;
      }
    } else {
      road_ = {.from = PlaceOf(after), .to = PlaceOf(after)};
    }
    if (std::abs(lift) > 0.01f) {
      lift_ = Lifted(now) + lift;
      liftAt_ = now;
      changed = true;
    }
    if (changed) {
      until_ = std::max(until_, now + std::chrono::milliseconds(std::max(kFoldMs, kPressMs + kHandMs)));
    }
  }

  // Item `item` of the layout is in the hand, at `at` of the page: it's from there that it goes on.
  void Hold(const Layout& l, std::size_t item, const D2D1_RECT_F& at, Time now) {
    Rest(l);
    Mover& m = here_[item];
    m.from = m.to = {.rect = at};
    m.at = now;
    m.over = m.held = true;
    until_ = std::max(until_, now + std::chrono::milliseconds(kFoldMs));
  }

  // Item `item`, new in the layout just noted, comes from `at` of the page, not out of nothing: it was let go there.
  void Land(std::size_t item, const D2D1_RECT_F& at, Time now) {
    if (item >= here_.size()) {
      return;
    }
    Mover& m = here_[item];
    m.from = {.rect = at, .mid = m.to.mid};
    m.at = m.since = now;
    m.dim = 1;
    m.over = m.held = true;
    until_ = std::max(until_, now + std::chrono::milliseconds(kFoldMs));
  }

  bool Moving(Time now) const { return now < until_; }
  void Stop() { *this = {}; }

  // What's painted of `to` just now, on whole pixels of the screen (`scale` of them in a DIP). Items past the
  // layout's own are the ones going out and the chips over the rest.
  Layout At(const Layout& to, float scale, Time now) const {
    Layout l = to;
    if (here_.size() != to.items.size()) {
      return l;
    }
    const auto whole = [scale](float v) { return std::round(v * scale) / scale; };
    const float lift = whole(Lifted(now));
    std::vector<Item> over;
    for (std::size_t i = 0; i < to.items.size(); ++i) {
      Item& it = l.items[i];
      if (it.who == 0) {
        continue;
      }
      const Mover& m = here_[i];
      const Place at = Where(m, now);
      const D2D1_RECT_F by{whole(at.rect.left - m.to.rect.left), whole(at.rect.top - m.to.rect.top),
                           whole(at.rect.right - m.to.rect.right), whole(at.rect.bottom - m.to.rect.bottom)};
      const bool grows = it.kind == Kind::Card || it.kind == Kind::Route || it.kind == Kind::ModePlate ||
                         it.action == ItemAction::ToggleSmart;
      it.rect.left += by.left;
      it.rect.top += by.top - lift;
      it.rect.right += grows ? by.right : by.left;
      it.rect.bottom += (grows ? by.bottom : by.top) - lift;
      it.mid += at.mid - m.to.mid;
      it.seen = There(m, now);
      it.under = it.kind == Kind::Tag && (by.left != 0 || by.top != 0);
      if (m.over && Moved(m, now) < 1) {
        over.push_back(it);
        over.back().aloft = Aloft(m, now);
        it.seen = 0;
      }
    }
    if (const auto plate = std::ranges::find(l.items, Kind::ModePlate, &Item::kind); plate != l.items.end()) {
      const D2D1_RECT_F under = plate->rect;
      for (Item& it : l.items) {
        if (it.kind == Kind::ModeKey) {
          const float on = std::min(it.rect.right, under.right) - std::max(it.rect.left, under.left);
          it.lit = std::clamp(on / std::max(1.0f, it.rect.right - it.rect.left), 0.0f, 1.0f);
        }
      }
    }
    for (const Gone& g : gone_) {
      if (const float seen = There(g.mover, now); seen > 0) {
        Item it = g.item;
        const D2D1_RECT_F& r = g.mover.from.rect;
        const float up = to.scroll + lift;
        it.rect = {r.left, whole(r.top - up), r.right, whole(r.bottom - up)};
        it.seen = seen;
        it.aloft = g.mover.over ? Aloft(g.mover, now) : 0;
        over.push_back(std::move(it));
      }
    }
    l.items.insert(l.items.end(), std::make_move_iterator(over.begin()), std::make_move_iterator(over.end()));
    if (l.road) {
      const Place at = Where(road_, now);
      l.road->top += whole(at.rect.top - road_.to.rect.top) - lift;
      l.road->base += whole(at.rect.left - road_.to.rect.left) - lift;
      l.road->bottom += whole(at.rect.bottom - road_.to.rect.bottom) - lift;
      l.contentHeight += at.rect.right - road_.to.rect.right;
    }
    l.scroll += lift;
    return l;
  }

 private:
  struct Place {
    D2D1_RECT_F rect{};
    float mid = 0;
  };
  struct Mover {
    Place from{};
    Place to{};
    Time at{};     // it went then
    Time since{};  // it began to come in or to go out, `dim` of it there
    float dim = 1;
    float lit = 1;  // how much of it is to be there
    UINT ms = kHandMs;
    bool over = false;  // to another way: over the rest, raised
    bool held = false;  // ...raised already as it went: out of the hand
  };
  struct Gone {
    Item item;
    Mover mover;
  };
  struct Match {
    int item = -1;
    bool same = false;  // the same thing, not another one said on the same spot
  };

  static float Part(Time from, UINT ms, Time now) {
    return std::clamp(std::chrono::duration<float, std::milli>(now - from).count() / static_cast<float>(ms), 0.0f, 1.0f);
  }
  static float Moved(const Mover& m, Time now) { return EaseOut(Part(m.at, kFoldMs, now)); }
  static float There(const Mover& m, Time now) { return Lerp(m.dim, m.lit, Part(m.since, m.ms, now)); }
  static float Aloft(const Mover& m, Time now) {
    return (m.held ? 1.0f : Part(m.at, kPressMs, now)) * (1 - Moved(m, now));
  }
  static Place Where(const Mover& m, Time now) {
    const float s = Moved(m, now);
    const D2D1_RECT_F& a = m.from.rect;
    const D2D1_RECT_F& b = m.to.rect;
    return {.rect = {Lerp(a.left, b.left, s), Lerp(a.top, b.top, s), Lerp(a.right, b.right, s), Lerp(a.bottom, b.bottom, s)},
            .mid = Lerp(m.from.mid, m.to.mid, s)};
  }
  static bool Near(const Place& a, const Place& b) {
    const auto near_by = [](float x, float y) { return std::abs(x - y) < 0.01f; };
    return near_by(a.rect.left, b.rect.left) && near_by(a.rect.top, b.rect.top) && near_by(a.rect.right, b.rect.right) &&
           near_by(a.rect.bottom, b.rect.bottom) && near_by(a.mid, b.mid);
  }
  static Place PlaceOf(const Item& it, float scroll) {
    return {.rect = {it.rect.left, it.rect.top + scroll, it.rect.right, it.rect.bottom + scroll}, .mid = it.mid};
  }
  // The road's plate and the page's height: its foot and that height in the two sides it has no need of.
  static Place PlaceOf(const Layout& l) {
    Place at;
    if (l.road) {
      at.rect = {l.road->base + l.scroll, l.road->top + l.scroll, l.contentHeight, l.road->bottom + l.scroll};
    }
    return at;
  }

  float Lifted(Time now) const { return lift_ * (1 - EaseOut(Part(liftAt_, kFoldMs, now))); }

  // Nothing known of `l` yet: all of it is where it stands.
  void Rest(const Layout& l) {
    if (here_.size() == l.items.size()) {
      return;
    }
    Stop();
    here_.reserve(l.items.size());
    for (const Item& it : l.items) {
      const Place at = PlaceOf(it, l.scroll);
      here_.push_back({.from = at, .to = at});
    }
    road_ = {.from = PlaceOf(l), .to = PlaceOf(l)};
  }

  // Which of the items before each one is: the same thing on the same way, the same one on another way, or the
  // line that stood on that very spot - words that changed where they stand don't go out and come in.
  static std::vector<Match> Matches(const Layout& before, const Layout& after) {
    std::vector<Match> was(after.items.size());
    std::vector<bool> taken(before.items.size(), false);
    const auto pass = [&](bool same, const auto& is) {
      for (std::size_t i = 0; i < after.items.size(); ++i) {
        const Item& it = after.items[i];
        for (std::size_t j = 0; it.who != 0 && was[i].item < 0 && j < before.items.size(); ++j) {
          if (const Item& old = before.items[j]; !taken[j] && old.who != 0 && old.kind == it.kind && is(old, it)) {
            was[i] = {static_cast<int>(j), same};
            taken[j] = true;
          }
        }
      }
    };
    pass(true, [](const Item& a, const Item& b) { return a.who == b.who && a.rail == b.rail; });
    pass(true, [](const Item& a, const Item& b) { return a.who == b.who; });
    pass(false, [&](const Item& a, const Item& b) {
      return std::abs(a.rect.left - b.rect.left) < 0.5f &&
             std::abs(a.rect.top + before.scroll - b.rect.top - after.scroll) < 0.5f;
    });
    return was;
  }

  std::vector<Mover> here_;  // one per item of the layout; what isn't followed has one for nothing
  std::vector<Gone> gone_;
  Mover road_;
  float lift_ = 0;
  Time liftAt_{};
  Time until_{};
};

// The own server's password: typed on a plate over the whole row its key is in ("Отмена" too), from the row's
// first key to its own right edge, behind a lock and these words. Over the key alone it was a bare white-ringed
// box beside "Отмена", with nothing saying what it was for (09.12.2026: "можно проворонить окно ввода пароля").
constexpr const wchar_t* kSecretLabel = L"Пароль root";
D2D1_RECT_F SecretPlate(const std::vector<Item>& items, const Item& key) {
  D2D1_RECT_F plate = key.rect;
  for (const Item& it : items) {
    const bool aKey = it.kind == Kind::Button || it.kind == Kind::AccentButton;
    if (aKey && std::abs(it.rect.top - key.rect.top) < 0.5f && it.rect.left < plate.left) {
      plate.left = it.rect.left;
    }
  }
  return plate;
}

// Where a ValueRow's words start: past its sign, if it has one.
constexpr float kRowPad = 16;
constexpr float kRowSign = 22;  // the sign's 16 and the air after it
float RowWords(const Item& row) { return row.rect.left + kRowPad + row.indent + (row.logo.empty() ? 0 : kRowSign); }

// A ValueRow typed over (EditRow): the plate from just before its sign, or its words, to its arrow's far side.
// The whole row put a ring right at the card's own.
D2D1_RECT_F RowPlate(const Item& row) {
  return {row.rect.left + kRowPad + row.indent - 10, row.rect.top + 2, row.rect.right - 8, row.rect.bottom - 2};
}

// A shy item (a ↻, a "?" of an instrument) is seen while the pointer is on it or on what it lies on.
bool ShyShown(const Layout& l, int item, const Interaction& in) {
  const D2D1_RECT_F r = l.items[static_cast<std::size_t>(item)].rect;
  const float x = (r.left + r.right) / 2;
  const float y = (r.top + r.bottom) / 2;
  const auto on = [&](int at) {
    if (at < 0 || static_cast<std::size_t>(at) >= l.items.size()) {
      return false;
    }
    const D2D1_RECT_F h = l.items[static_cast<std::size_t>(at)].rect;
    return x >= h.left && x <= h.right && y >= h.top && y <= h.bottom;
  };
  return item == in.hover || on(in.hover) || on(in.head);
}

// A road's stop's icon tile.
D2D1_RECT_F TileOf(const Item& stop) {
  const float top = stop.rect.top + kStopTop;
  return {stop.mid - stop.side / 2, top, stop.mid + stop.side / 2, top + stop.side};
}

// What a key shows of itself: the head's "+" is a 28 px zone to hit but a 22 px plate to see (hover, focus ring); a
// road's stop has its tile.
D2D1_RECT_F Plate(const Item& it) {
  if (it.kind == Kind::Stop) {
    return TileOf(it);
  }
  if (it.glyph != kGlyphPlus) {
    return it.rect;
  }
  const float mx = (it.rect.left + it.rect.right) / 2;
  const float my = (it.rect.top + it.rect.bottom) / 2;
  return {std::floor(mx - 11), std::floor(my - 11), std::floor(mx - 11) + 22, std::floor(my - 11) + 22};
}

// The calendar on a question's card (UiCalendar): dates as days since
// 1970-01-01 in the Gregorian calendar, to move by days and by months.
// A calendar key's Item::index as an answer (below them: 0 no, 1 yes, 2 other).
constexpr int kAnswerMonthBack = 10;
constexpr int kAnswerMonthOn = 11;
constexpr int kAnswerYearBack = 12;
constexpr int kAnswerYearOn = 13;
constexpr int kAnswerDay = 100;  // + the day of the month
constexpr int kCalendarFirstYear = 2000;
constexpr int kCalendarLastYear = 2099;
constexpr std::array<const wchar_t*, 12> kMonthNames = {L"Январь", L"Февраль", L"Март",    L"Апрель",
                                                        L"Май",    L"Июнь",    L"Июль",    L"Август",
                                                        L"Сентябрь", L"Октябрь", L"Ноябрь",  L"Декабрь"};
constexpr std::array<const wchar_t*, 7> kWeekdayNames = {L"пн", L"вт", L"ср", L"чт", L"пт", L"сб", L"вс"};

std::int64_t DaysFromCivil(int year, int month, int day) {
  const int y = year - (month <= 2 ? 1 : 0);
  const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
  const auto yoe = static_cast<std::int64_t>(y - era * 400);
  const std::int64_t shifted = month > 2 ? month - 3 : month + 9;
  const std::int64_t doy = (153 * shifted + 2) / 5 + day - 1;
  const std::int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + doe - 719468;
}

void CivilFromDays(std::int64_t days, int& year, int& month, int& day) {
  const std::int64_t z = days + 719468;
  const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const std::int64_t doe = z - era * 146097;
  const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const std::int64_t mp = (5 * doy + 2) / 153;
  day = static_cast<int>(doy - (153 * mp + 2) / 5 + 1);
  month = static_cast<int>(mp < 10 ? mp + 3 : mp - 9);
  year = static_cast<int>(yoe + era * 400 + (month <= 2 ? 1 : 0));
}

int DaysInMonth(int year, int month) {
  constexpr std::array<int, 12> days = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
  return days.at(static_cast<std::size_t>(std::clamp(month, 1, 12) - 1)) + (month == 2 && leap ? 1 : 0);
}

// 0 for Monday: 1970-01-01 was a Thursday.
int WeekdayOf(int year, int month, int day) {
  return static_cast<int>(((DaysFromCivil(year, month, day) + 3) % 7 + 7) % 7);
}

// Days on, no further than the calendar's first and last: the year alone held, 31.12 went on to 01.01 of the same one.
void CalendarShiftDays(UiCalendar& c, int days) {
  const std::int64_t to = std::clamp(DaysFromCivil(c.year, c.month, c.day) + days, DaysFromCivil(kCalendarFirstYear, 1, 1),
                                     DaysFromCivil(kCalendarLastYear, 12, 31));
  CivilFromDays(to, c.year, c.month, c.day);
}

// A month or a year on: the day stays, or the month's last if it has fewer.
void CalendarShiftMonths(UiCalendar& c, int months) {
  const int total = std::clamp(c.year * 12 + (c.month - 1) + months, kCalendarFirstYear * 12,
                               kCalendarLastYear * 12 + 11);
  c.year = total / 12;
  c.month = total % 12 + 1;
  c.day = std::min(c.day, DaysInMonth(c.year, c.month));
}

std::wstring_view Glyph(const wchar_t* glyph) { return glyph != nullptr ? std::wstring_view(glyph) : std::wstring_view(); }

Item Make(Kind kind, D2D1_RECT_F rect, std::wstring text = {}, const wchar_t* glyph = nullptr) {
  Item i;
  i.kind = kind;
  i.rect = rect;
  i.text = std::move(text);
  i.glyph = Glyph(glyph);
  return i;
}

// What a check's result keeps clear on the right of its row: its button's room
// (Item::checked), or just the edge.
float CheckButtonRoom(const Item& it) {
  if (!it.checked) {
    return 16;  // the line 20 from the card, the row being 4 in
  }
  const bool word = it.index == static_cast<int>(UiCheck::Status::NotRun);  // CheckLine's "Проверить"
  return word ? 16 + kCheckWord + 8 : 44;  // the word's button ends on the line 20; a key's zone on 14
}

Item CommandItem(Kind kind, D2D1_RECT_F rect, std::wstring text, const wchar_t* glyph, UiCommand command, int index = 0) {
  Item i = Make(kind, rect, std::move(text), glyph);
  i.action = ItemAction::Command;
  i.command = command;
  i.index = index;
  return i;
}

// A configuration's report for support; while one waits for its test of the
// servers, says so and takes no clicks.
Item ReportButton(const UiContent& c, bool support, D2D1_RECT_F rect, int index) {
  Item i = CommandItem(Kind::Button, rect,
                       c.reportPending ? L"Проверяю серверы…"
                       : support       ? L"Написать в поддержку"
                                       : L"Отчёт для поддержки",
                       kGlyphDownload, UiCommand::SupportReport, index);
  i.enabled = !c.reportPending;
  i.tip = support ? L"Проверить серверы, сохранить отчёт, открыть поддержку"
                  : L"Проверить серверы и сохранить отчёт для поддержки";
  return i;
}

bool Interactive(const Item& item) { return item.action != ItemAction::None && item.enabled; }

std::wstring StateDetailBase(const UiContent& c);

// The overview's words over the case - the case's pose says the state, so
// only what it can't: what's wrong and what to do about it, and when the
// kill switch holds the internet closed, that. Empty while all is well.
std::wstring StateDetail(const UiContent& c) {
  std::wstring detail = StateDetailBase(c);
  const auto add = [&detail](std::wstring_view line) {
    detail += detail.empty() ? L"" : L"\n";
    detail += line;
  };
  if (c.killSwitchActive && c.display != Display::On && c.display != Display::Off) {
    add(L"Интернет закрыт Kill switch'ем, пока подключение не восстановится.");
  } else if (c.display == Display::ServiceDown && c.killSwitch) {
    add(L"Если включён kill switch, интернета нет, пока служба не запустится; снять вручную: "
        L"sovereign-core.exe --unblock от администратора.");
  }
  return detail;
}

// No configuration to run, but one that's on is being downloaded: it will be there in a moment.
bool FirstDownloads(const UiContent& c) {
  return !c.hasConfig && std::any_of(c.profiles.begin(), c.profiles.end(),
                                     [](const UiProfile& p) { return p.enabled && p.refreshing; });
}

std::wstring StateDetailBase(const UiContent& c) {
  switch (c.display) {
    case Display::ServiceDown:
      if (c.pipeStranger) {
        return L"Вместо службы Sovereign отвечает другая программа" +
               (c.pipeStranger->empty() ? std::wstring() : L": " + *c.pipeStranger) +
               L". Ей ничего не отправлено. Закрой её, и служба ответит сама в течение минуты.";
      }
      return L"sovereign-core не отвечает. Установи службу от администратора: sovereign-core.exe --install";
    case Display::Off:
      // Nothing to run: why (no configuration at all - the first screen says it).
      return c.hasConfig || c.profiles.empty() ? std::wstring()
             : FirstDownloads(c)               ? std::wstring(L"Подписка скачивается…")
                                               : L"Включи конфигурацию: " + c.combineError;
    case Display::Starting: return FirstDownloads(c) ? std::wstring(L"Подписка скачивается…") : std::wstring();
    case Display::On: return {};
    case Display::Error: return c.error.empty() ? std::wstring(L"ядро не запустилось") : c.error;
  }
  return {};
}

// What's wrong, each in a few words for the main screen's one line and in
// full, in red, at the top of the log (30.10.2026, his: "эту хуйню красную
// уберем ... ошибки красные в журнале писать"). The subscription's trouble
// last: its report button goes under it.
struct Issue {
  std::wstring brief;
  std::wstring full;
};

std::vector<Issue> Issues(const UiContent& c) {
  std::vector<Issue> issues;
  if (c.display == Display::ServiceDown) {
    issues.push_back({c.pipeStranger ? L"Вместо службы отвечает другая программа" : L"Служба Sovereign не отвечает",
                      StateDetail(c)});
  } else if (c.display == Display::Error) {
    issues.push_back({L"Не удалось подключиться", StateDetail(c)});
  }
  if (c.lockedOut) {
    issues.push_back({L"Интернет закрыт Kill switch'ем",
                      L"Интернет закрыт Kill switch'ем: подключиться не удаётся — " + c.lockoutReason +
                          L". Так настоящий IP не утечёт, но и интернета нет."});
  }
  if (!c.killSwitchError.empty()) {
    issues.push_back({L"Kill switch не включился", L"Kill switch: " + c.killSwitchError});
  }
  if (!c.localNetwork.empty()) {
    issues.push_back({L"Сбоит твоя сеть, а не VPN", c.localNetwork});
  }
  if (!c.trouble.empty() && c.troubleProfile >= 0) {
    issues.push_back({L"Проблема с подпиской", c.trouble});
  }
  return issues;
}

bool AnyWaiting(const UiContent& c) {
  return std::any_of(c.profiles.begin(), c.profiles.end(), [](const UiProfile& p) { return p.waiting; });
}

// Where a page's "back" (and Esc) leads: a configuration to the list, the
// rest to the overview.
UiPage BackOf(UiPage page, UiPage logFrom = UiPage::Overview) {
  switch (page) {
    case UiPage::Profile: return UiPage::Subscription;
    case UiPage::Config:  // the configuration it's the text of
    case UiPage::Share: return UiPage::Profile;  // ...whose server it hands on
    case UiPage::Logs: return logFrom;  // the board's "ещё N" opened it: back to the board, not round by the overview
    default: return UiPage::Overview;  // the settings and the log too: the title bar's keys open them
  }
}

// "Скачиваю версию 0.5.113 · 42% · ещё 12 с"; once downloaded, the installer's half minute.
std::wstring DownloadingText(const UiContent& c) {
  if (c.updateInstalling) {
    return L"Ставлю версию " + c.updateVersion + L" · около 30 с, VPN на это время отключится";
  }
  std::wstring text = L"Скачиваю версию " + c.updateVersion;
  if (c.updateProgress >= 0) {
    text += L" · " + std::to_wstring(c.updateProgress) + L"%";
    if (c.updateSecondsLeft >= 0) {
      text += c.updateSecondsLeft >= 60 ? L" · ещё " + std::to_wstring((c.updateSecondsLeft + 59) / 60) + L" мин"
                                        : L" · ещё " + std::to_wstring(c.updateSecondsLeft) + L" с";
    }
  } else {
    text += L"…";
  }
  return text;
}

std::wstring UpdateStatus(const UiContent& c) {
  switch (c.update) {
    case UiUpdate::Idle:
      return c.updateMode == UpdateMode::Off       ? L"Обновления: только кнопкой справа."
             : c.updateMode == UpdateMode::Install ? L"Обновления ставятся сами."
                                                   : L"Обновления — раз в 12 часов.";
    case UiUpdate::Checking: return L"Проверяю…";
    case UiUpdate::UpToDate: return L"Это последняя версия.";
    case UiUpdate::Available:
      return c.updateError.empty() ? L"Доступна версия " + c.updateVersion : L"Не удалось: " + c.updateError;
    case UiUpdate::Downloading: return DownloadingText(c);
    case UiUpdate::Waiting: return L"Версия " + c.updateVersion + L" скачана, ждёт паузы.";
    case UiUpdate::Failed: return L"Не удалось проверить: " + c.updateError;
    case UiUpdate::Off: return L"Сборка для разработки: обновления не проверяются.";
  }
  return {};
}

// The sprite's flag `index` (flags.h) in `place`: a small enamel badge, not a
// bare rectangle - rounded corners, the flag inset a pixel of the sprite (no
// neighbour's colour at the edge), a gloss down from the top, a dark hairline
// round it and a light one inside.
void DrawFlagSprite(ID2D1RenderTarget* target, ID2D1Bitmap* sprite, std::size_t index, D2D1_RECT_F place) {
  const auto n = static_cast<float>(index);
  const float column = std::fmod(n, static_cast<float>(kFlagColumns));
  const float row = std::floor(n / static_cast<float>(kFlagColumns));
  const D2D1_RECT_F source{column * kFlagWidth, row * kFlagHeight, (column + 1) * kFlagWidth, (row + 1) * kFlagHeight};
  const D2D1_RECT_F inner{source.left + 1, source.top + 1, source.right - 1, source.bottom - 1};
  const float scaleX = (place.right - place.left) / (inner.right - inner.left);
  const float scaleY = (place.bottom - place.top) / (inner.bottom - inner.top);
  wil::com_ptr<ID2D1BitmapBrush> brush;
  if (FAILED(target->CreateBitmapBrush(
          sprite, D2D1::BitmapBrushProperties(D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP,
                                              D2D1_BITMAP_INTERPOLATION_MODE_LINEAR),
          D2D1::BrushProperties(1.0f, D2D1::Matrix3x2F::Scale(scaleX, scaleY) *
                                          D2D1::Matrix3x2F::Translation(place.left - inner.left * scaleX,
                                                                        place.top - inner.top * scaleY)),
          brush.put()))) {
    target->DrawBitmap(sprite, place, 1.0f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, &source);
    return;
  }
  const float radius = std::max(1.5f, (place.bottom - place.top) * 0.17f);
  const D2D1_ROUNDED_RECT shape{place, radius, radius};
  target->FillRoundedRectangle(shape, brush.get());
  wil::com_ptr<ID2D1SolidColorBrush> ink;
  if (SUCCEEDED(target->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1, 0.16f), ink.put()))) {
    const D2D1_ROUNDED_RECT light{D2D1::RectF(place.left + 0.5f, place.top + 0.5f, place.right - 0.5f, place.bottom - 0.5f),
                                  radius - 0.5f, radius - 0.5f};
    target->DrawRoundedRectangle(light, ink.get(), 1.0f);
    ink->SetColor(D2D1::ColorF(0, 0, 0, 0.45f));
    const D2D1_ROUNDED_RECT dark{D2D1::RectF(place.left - 0.5f, place.top - 0.5f, place.right + 0.5f, place.bottom + 0.5f),
                                 radius + 0.5f, radius + 0.5f};
    target->DrawRoundedRectangle(dark, ink.get(), 1.0f);
  }
  wil::com_ptr<ID2D1GradientStopCollection> stops;
  wil::com_ptr<ID2D1LinearGradientBrush> gloss;
  const std::array<D2D1_GRADIENT_STOP, 2> pair{{{0, D2D1::ColorF(1, 1, 1, 0.22f)}, {1, D2D1::ColorF(1, 1, 1, 0)}}};
  if (SUCCEEDED(target->CreateGradientStopCollection(pair.data(), 2, stops.put())) &&
      SUCCEEDED(target->CreateLinearGradientBrush(
          D2D1::LinearGradientBrushProperties({place.left, place.top},
                                              {place.left, place.top + (place.bottom - place.top) * 0.55f}),
          stops.get(), gloss.put()))) {
    target->FillRoundedRectangle(shape, gloss.get());
  }
}

// A flag emoji in a text layout (flags.h FindFlagEmoji), drawn as the
// sprite's flag, 4:3, centered on the text's capitals. Kept next to the
// layout it's in and outliving it, so AddRef and Release count nothing.
// Without a target - a layout only measured - it takes its room and draws
// nothing.
class FlagInline final : public IDWriteInlineObject {
 public:
  FlagInline(float fontSize, std::size_t index, ID2D1RenderTarget* target, ID2D1Bitmap* sprite)
      : fontSize_(fontSize), height_(std::round(fontSize * 0.86f)), index_(index), target_(target), sprite_(sprite) {}

  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** object) noexcept override {
    if (object == nullptr) {
      return E_POINTER;
    }
    if (riid == __uuidof(IUnknown) || riid == __uuidof(IDWriteInlineObject)) {
      *object = static_cast<IDWriteInlineObject*>(this);
      return S_OK;
    }
    *object = nullptr;
    return E_NOINTERFACE;
  }
  ULONG STDMETHODCALLTYPE AddRef() noexcept override { return 1; }
  ULONG STDMETHODCALLTYPE Release() noexcept override { return 1; }

  HRESULT STDMETHODCALLTYPE Draw(void* /*context*/, IDWriteTextRenderer* /*renderer*/, FLOAT originX, FLOAT originY,
                                 BOOL /*sideways*/, BOOL /*rightToLeft*/, IUnknown* /*effect*/) noexcept override {
    if (target_ == nullptr || sprite_ == nullptr) {
      return S_OK;
    }
    DrawFlagSprite(target_, sprite_, index_, D2D1_RECT_F{originX + 1, originY, originX + 1 + Width(), originY + height_});
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE GetMetrics(DWRITE_INLINE_OBJECT_METRICS* metrics) noexcept override {
    // The flag's middle where the capitals' is: about 0.35 em over the baseline.
    *metrics = {.width = Width() + 3, .height = height_, .baseline = height_ / 2 + fontSize_ * 0.35f,
                .supportsSideways = FALSE};
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE GetOverhangMetrics(DWRITE_OVERHANG_METRICS* overhangs) noexcept override {
    *overhangs = {};
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE GetBreakConditions(DWRITE_BREAK_CONDITION* before,
                                               DWRITE_BREAK_CONDITION* after) noexcept override {
    *before = DWRITE_BREAK_CONDITION_NEUTRAL;
    *after = DWRITE_BREAK_CONDITION_NEUTRAL;
    return S_OK;
  }

 private:
  float Width() const { return std::round(height_ * 4 / 3); }

  float fontSize_;
  float height_;
  std::size_t index_;
  ID2D1RenderTarget* target_;
  ID2D1Bitmap* sprite_;
};

// `text` laid out in `format` with its flag emoji as flags, drawn onto
// `target` from `sprite` (none: measured only). The flags are kept in
// `flags`, which must outlive the layout. Null if DirectWrite fails.
wil::com_ptr<IDWriteTextLayout> MakeTextLayout(IDWriteFactory* dwrite, std::wstring_view text, IDWriteTextFormat* format,
                                               float width, float height, std::vector<FlagInline>& flags,
                                               ID2D1RenderTarget* target = nullptr, ID2D1Bitmap* sprite = nullptr) {
  wil::com_ptr<IDWriteTextLayout> layout;
  if (FAILED(dwrite->CreateTextLayout(text.data(), static_cast<UINT32>(text.size()), format, std::max(width, 0.0f),
                                      std::max(height, 0.0f), layout.put()))) {
    return nullptr;
  }
  const std::vector<FlagEmoji> found = FindFlagEmoji(text);
  flags.clear();
  flags.reserve(found.size());  // no reallocation below: the layout holds their addresses
  for (const FlagEmoji& flag : found) {
    flags.emplace_back(format->GetFontSize(), flag.index, target, sprite);
    layout->SetInlineObject(&flags.back(), {static_cast<UINT32>(flag.at), 4});
  }
  return layout;
}

// `text` in `format` with every digit as wide as the others (OpenType tnum): a column of figures
// that doesn't jitter as they change - "111 мс" was narrower than "888 мс" (03.12.2026). No flags:
// figures have none. Null if DirectWrite fails.
wil::com_ptr<IDWriteTextLayout> MakeNumbersLayout(IDWriteFactory* dwrite, std::wstring_view text, IDWriteTextFormat* format,
                                                  float width, float height) {
  wil::com_ptr<IDWriteTextLayout> layout;
  if (FAILED(dwrite->CreateTextLayout(text.data(), static_cast<UINT32>(text.size()), format, std::max(width, 0.0f),
                                      std::max(height, 0.0f), layout.put()))) {
    return nullptr;
  }
  wil::com_ptr<IDWriteTypography> typography;
  if (SUCCEEDED(dwrite->CreateTypography(typography.put())) &&
      SUCCEEDED(typography->AddFontFeature({DWRITE_FONT_FEATURE_TAG_TABULAR_FIGURES, 1}))) {
    layout->SetTypography(typography.get(), {0, static_cast<UINT32>(text.size())});
  }
  return layout;
}

// Geist's file, from the exe's resources: the painter's collection is made of it, and the edit boxes' font. Null if
// the exe has none (a test's).
struct FontFile {
  void* data = nullptr;
  DWORD bytes = 0;
};

FontFile GeistFile() {
  const HRSRC found = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_FONT_TEXT), MAKEINTRESOURCEW(10));  // RT_RCDATA
  const HGLOBAL loaded = found != nullptr ? LoadResource(nullptr, found) : nullptr;
  void* const data = loaded != nullptr ? LockResource(loaded) : nullptr;
  return data != nullptr ? FontFile{data, SizeofResource(nullptr, found)} : FontFile{};
}

// Device-independent resources and everything between content and pixels:
// the layout of a page and its drawing onto any Direct2D target - a window's
// or, for snapshots, a WIC bitmap's.
class Painter {
 public:
  // MainWindow::Ask's card coming in (0..1): the dimming deepens, the card
  // grows to its size from a little smaller.
  float questionShown = 1;

  Painter() {
    THROW_IF_FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                        reinterpret_cast<IUnknown**>(dwrite_.put())));
    wic_ = wil::CoCreateInstanceNoThrow<IWICImagingFactory>(CLSID_WICImagingFactory);
    fonts_ = LoadFontCollection(dwrite_.get());
    THROW_IF_FAILED(dwrite_->CreateEllipsisTrimmingSign(MakeFormat(Text(), 14).get(), ellipsis_.put()));
    state_ = MakeFormat(Display(), ui::kTTitle, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    delay_ = MakeFormat(Text(), 14, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    delay_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
    heading_ = MakeFormat(Text(), 15.75f, DWRITE_FONT_WEIGHT_SEMI_BOLD);  // 14 x 1.125: the scale caption 12.5 / body 14 / heading 15.75 / title 20
    body_ = MakeFormat(Text(), 14);
    caption_ = MakeFormat(Text(), 12.5f);
    button_ = MakeFormat(Text(), 14);
    button_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    mode_ = MakeFormat(Text(), 13.5f, DWRITE_FONT_WEIGHT_MEDIUM);
    mode_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    chip_ = MakeFormat(Text(), 12.5f);
    chip_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    micro_ = MakeFormat(Text(), ui::kTMicro);
    microCenter_ = MakeFormat(Text(), ui::kTMicro);
    microCenter_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    center_ = MakeFormat(Text(), 14, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    center_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    wrap_ = MakeFormat(Text(), 14, DWRITE_FONT_WEIGHT_NORMAL, true);
    captionWrap_ = MakeFormat(Text(), 12.5f, DWRITE_FONT_WEIGHT_NORMAL, true);
    mono_ = MakeFormat(L"Consolas", 12.5f);
    monoWrap_ = MakeFormat(L"Consolas", 12.5f, DWRITE_FONT_WEIGHT_NORMAL, true);
    code_ = MakeFormat(L"Consolas", 13);  // the editor's (FontCode), from the top as it shows its text
    code_->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
    const DWRITE_TRIMMING cut{DWRITE_TRIMMING_GRANULARITY_NONE, 0, 0};  // cut at the edge, no "…"
    code_->SetTrimming(&cut, nullptr);
    trailing_ = MakeFormat(Text(), 12.5f);
    trailing_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
    pill_ = MakeFormat(Text(), 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    engraved_ = MakeFormat(Text(), ui::kTMicro, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    columnHead_ = MakeFormat(Text(), ui::kTMicro, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    columnHead_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
    hint_ = MakeFormat(Text(), 11, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    hint_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    tip_ = MakeFormat(Text(), 12.5f, DWRITE_FONT_WEIGHT_NORMAL, true);
    ask_ = MakeFormat(Display(), ui::kTLead, DWRITE_FONT_WEIGHT_SEMI_BOLD, true);
    const std::wstring glyphs = ui::GlyphFamily(dwrite_.get());
    glyph_ = MakeFormat(glyphs.c_str(), 16);
    glyph_->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
  }

  // Direct2D's factory and the strokes that are no one target's: made as a target is asked for, and again after
  // GiveBack. Null if Direct2D fails.
  ID2D1Factory* D2d() const {
    if (!d2d_) {
      // A ghost key's outline: dashes of 3 and gaps of 3 at a width of 1.
      constexpr std::array<float, 2> kDashes = {3, 3};
      wil::com_ptr<ID2D1Factory> factory;
      if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, factory.put())) ||
          FAILED(factory->CreateStrokeStyle(
              D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND), nullptr, 0,
              roundCaps_.put())) ||
          FAILED(factory->CreateStrokeStyle(
              D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT,
                                          D2D1_LINE_JOIN_ROUND, 10, D2D1_DASH_STYLE_CUSTOM, 0),
              kDashes.data(), static_cast<UINT32>(kDashes.size()), dashed_.put()))) {
        return nullptr;
      }
      d2d_ = std::move(factory);
    }
    return d2d_.get();
  }

  // The video card given back: its device, and with it the driver's memory and threads, lives as long as anything
  // the factory made does - the target let go alone frees nothing. The target goes first, it's the window's.
  void GiveBack() const {
    ForgetIcons();
    flowDots_.reset();
    dashed_.reset();
    roundCaps_.reset();
    d2d_.reset();
  }

  bool HoldsDevice() const { return d2d_ != nullptr; }

  // The layout of `page` in a client area of `width` x `height` DIPs, the
  // page scrolled by `scroll` (clamped here).
  Layout Build(const UiContent& c, UiPage page, const std::string& profile, float width, float height, float& scroll,
               const LogState& logState, const ConfigState& config = ConfigState{}) const {
    Layout l;
    // The log and the config take a wide window whole: their lines are long.
    const bool wide = page == UiPage::Logs || page == UiPage::Config;
    const float pageWidth = std::min(wide ? width : kMaxPage, std::max(280.0f, width - 2 * kPad));
    const float x0 = std::max(kPad, (width - pageWidth) / 2);
    const float x1 = x0 + pageWidth;
    l.viewTop = kCaption;  // the page scrolls under our title bar
    l.viewBottom = height;
    // fixed: before the page's items, which scroll
    const bool nameWhole = Caption(l, c, width, page, HeadOf(c, page, profile), logState.back);
    const std::size_t first = l.items.size();

    // An inner page's first line 12 under the bar: its name is the bar's now.
    float y = kCaption + (page == UiPage::Overview ? 8.0f : 12.0f);
    switch (page) {
      case UiPage::Overview: y = Overview(l, c, x0, x1, y, l.viewBottom - kPad); break;
      case UiPage::Servers: y = Servers(l, c, x0, x1, y); break;
      case UiPage::Subscription: y = Subscription(l, c, x0, x1, y); break;
      case UiPage::Logs: y = Logs(l, c, logState, x0, x1, y, height); break;
      case UiPage::Settings: y = Settings(l, c, x0, x1, y); break;
      case UiPage::Profile: y = ProfilePage(l, c, profile, x0, x1, y, nameWhole); break;
      case UiPage::Config: y = ConfigPage(l, c, profile, config, x0, x1, y, height); break;
      case UiPage::Share: y = SharePage(l, c, profile, x0, x1, y); break;
    }
    if (page == UiPage::Settings) {  // what hasn't said itself what it is (Board does): by what it does, or its words
      for (std::size_t i = first; i < l.items.size(); ++i) {
        if (Item& it = l.items[i]; it.who == 0 && it.scrolls) {
          it.who = Who(Who(Who(kWhoSeed, 256 + static_cast<std::uint64_t>(it.kind)), static_cast<std::uint64_t>(it.action)),
                       static_cast<std::uint64_t>(it.command));
          it.who = Who(Who(it.who, static_cast<std::uint64_t>(it.index)),
                       it.action == ItemAction::Command ? std::wstring_view() : std::wstring_view(it.text));
        }
      }
    }
    l.contentHeight = y + kPad - l.viewTop;  // from under our title bar, as the viewport

    scroll = std::clamp(scroll, 0.0f, std::max(0.0f, l.contentHeight - (l.viewBottom - l.viewTop)));
    l.scroll = scroll;
    for (std::size_t i = first; i < l.items.size(); ++i) {
      l.items[i].rect.top -= scroll;
      l.items[i].rect.bottom -= scroll;
    }
    for (D2D1_RECT_F& way : l.ways) {
      way.top -= scroll;
      way.bottom -= scroll;
    }
    if (l.logBox) {
      l.logBox->top -= scroll;
      l.logBox->bottom -= scroll;
    }
    if (l.codeBox) {
      l.codeBox->top -= scroll;
      l.codeBox->bottom -= scroll;
    }
    if (l.road) {
      l.road->top -= scroll;
      l.road->base -= scroll;
      l.road->bottom -= scroll;
    }
    if (l.glow) {
      l.glow->top -= scroll;
      l.glow->bottom -= scroll;
    }
    if (c.question) {
      // Over everything, the page's clip off: its card, then its buttons as
      // they stand, left to right (Tab's order).
      const UiQuestion& q = *c.question;
      const AskBoxes box = AskBox(q, width, height);
      Item card = Make(Kind::Question, box.card, q.title);
      card.index = static_cast<int>(q.tone);
      card.scrolls = false;
      l.items.push_back(std::move(card));
      Item yes = Make(q.tone == UiQuestion::Tone::Danger ? Kind::DangerButton : Kind::AccentButton, box.yes, q.yes);
      yes.action = ItemAction::Answer;
      yes.index = 1;
      yes.sub = static_cast<int>(q.tone);
      yes.scrolls = false;
      l.items.push_back(std::move(yes));
      if (!q.other.empty()) {
        Item other = Make(Kind::Button, box.other, q.other);
        other.action = ItemAction::Answer;
        other.index = 2;
        other.scrolls = false;
        l.items.push_back(std::move(other));
      }
      if (!q.no.empty()) {
        Item no = Make(Kind::Button, box.no, q.no);
        no.action = ItemAction::Answer;
        no.scrolls = false;
        l.items.push_back(std::move(no));
      }
      if (q.calendar) {
        // The calendar's keys are answers too (kAnswerMonth.. and a day's
        // kAnswerDay + number): they keep the card open, Answer moves the date.
        const UiCalendar& cal = *q.calendar;
        const CalendarKeys keys = CalendarHead(box.calHead);
        const auto step = [&](D2D1_RECT_F rect, int index, int direction) {
          Item it = Make(Kind::Day, rect, {}, kGlyphChevron);
          it.action = ItemAction::Answer;
          it.index = index;
          it.sub = direction;
          it.scrolls = false;
          l.items.push_back(std::move(it));
        };
        step(keys.monthBack, kAnswerMonthBack, -1);
        step(keys.monthOn, kAnswerMonthOn, 1);
        step(keys.yearBack, kAnswerYearBack, -1);
        step(keys.yearOn, kAnswerYearOn, 1);
        const int firstWeekday = WeekdayOf(cal.year, cal.month, 1);
        for (int day = 1; day <= DaysInMonth(cal.year, cal.month); ++day) {
          Item it = Make(Kind::Day, CalendarDay(box.calGrid, firstWeekday, day), std::to_wstring(day));
          it.action = ItemAction::Answer;
          it.index = kAnswerDay + day;
          it.checked = day == cal.day;
          it.sub = cal.year == cal.todayYear && cal.month == cal.todayMonth && day == cal.todayDay ? 1 : 0;
          it.scrolls = false;
          l.items.push_back(std::move(it));
        }
      }
    }
    return l;
  }

  // Where MainWindow::Ask's card and what's on it go in a window of
  // width x height: a little above the middle, a glyph in a circle, the
  // title and what it means beside it, the buttons on a band at the bottom -
  // yes first, as Windows' own dialogs have it.
  struct AskBoxes {
    D2D1_RECT_F card{};
    D2D1_RECT_F circle{};
    D2D1_RECT_F title{};
    D2D1_RECT_F text{};
    float band = 0;  // the buttons' band's top
    D2D1_RECT_F yes{};
    D2D1_RECT_F other{};
    D2D1_RECT_F no{};
    std::array<D2D1_RECT_F, 2> fields{};  // a password's plates (UiSecret), and what's said under them
    D2D1_RECT_F note{};
    D2D1_RECT_F calHead{};  // a calendar's month and year keys; the weekdays' row and the days' grid under it
    D2D1_RECT_F calWeek{};
    D2D1_RECT_F calGrid{};
  };
  // A calendar's parts in the card's inner width (AskBoxes::calHead): the
  // month's name between its two steps on the left, the year's on the right.
  static constexpr float kCalCell = 26;  // a day's row
  static constexpr int kCalRows = 6;
  struct CalendarKeys {
    D2D1_RECT_F monthBack, monthName, monthOn, yearBack, yearName, yearOn;
  };
  static CalendarKeys CalendarHead(D2D1_RECT_F head) {
    const float step = 28;
    const float month = std::round((head.right - head.left - 8) * 0.56f);  // 8: the gap between the groups
    const float yearLeft = head.left + month + 8;
    return {{head.left, head.top, head.left + step, head.bottom},
            {head.left + step, head.top, head.left + month - step, head.bottom},
            {head.left + month - step, head.top, head.left + month, head.bottom},
            {yearLeft, head.top, yearLeft + step, head.bottom},
            {yearLeft + step, head.top, head.right - step, head.bottom},
            {head.right - step, head.top, head.right, head.bottom}};
  }
  // The cell of day `day` of a month starting on `firstWeekday` (0: Monday).
  static D2D1_RECT_F CalendarDay(D2D1_RECT_F grid, int firstWeekday, int day) {
    const int slot = firstWeekday + day - 1;
    const float width = (grid.right - grid.left) / 7;
    const int column = slot % 7;
    const int row = slot / 7;
    const float left = grid.left + width * static_cast<float>(column);
    const float top = grid.top + kCalCell * static_cast<float>(row);
    return {left + 3, top + 1, left + width - 3, top + kCalCell - 1};
  }
  static constexpr std::array<const wchar_t*, 2> kSecretNames{L"Пароль", L"Ещё раз"};
  // Where a password's letters go on its plate: after the lock and the names, one edge for both.
  D2D1_RECT_F SecretLetters(D2D1_RECT_F plate) const {
    const float names = std::max(BodyWidth(kSecretNames[0]), BodyWidth(kSecretNames[1]));
    return {plate.left + 40 + names + 8, plate.top, plate.right - 6, plate.bottom};
  }
  AskBoxes AskBox(const UiQuestion& q, float width, float height) const {
    constexpr float kAskPad = 22;
    constexpr float kCircle = 38;
    constexpr float kBand = 68;
    constexpr float kAskButton = 34;
    const float w = std::min(392.0f, width - 2 * kPad);
    const float besideCircle = kAskPad + kCircle + 14;
    const float titleWidth = w - besideCircle - kAskPad;
    const float titleHeight = TextHeight(q.title, ask_.get(), titleWidth);
    // The title's first line centred on the circle.
    const float titleTop = kAskPad + (kCircle - 24) / 2;
    float textLeft = besideCircle;
    float textTop = titleTop + titleHeight + 6;
    float textHeight = q.text.empty() ? 0.0f : TextHeight(q.text, wrap_.get(), w - textLeft - kAskPad);
    // With a second way on, the buttons go in two rows: yes across the card,
    // then the other and no side by side.
    // A calendar goes under it all, and with it the three buttons stand in one
    // row (the card has to fit the window's least height).
    const bool rows = !q.other.empty() && !q.calendar;
    const float calendar = q.calendar ? 14 + 30 + 22 + kCalCell * kCalRows : 0.0f;
    constexpr float kSecretStep = kAskButton + 8;
    const float secret = q.secret ? 14 + kSecretStep * (q.secret->repeat ? 2.0f : 1.0f) + 18 : 0.0f;
    const float under = calendar + secret + kAskPad + kBand + (rows ? kAskButton + 8 : 0.0f);
    // The buttons have to be in the window, however small it is made: a text too long for a place beside the circle
    // goes under it, the whole of the card wide; one longer still is cut at a line.
    const float most = height - (kCaption + 8) - 8 - under;
    if (!q.text.empty() && textTop + textHeight > most) {
      textLeft = kAskPad;
      textTop = std::max(kAskPad + kCircle, titleTop + titleHeight) + 10;
      textHeight = TextHeight(q.text, wrap_.get(), w - 2 * kAskPad);
      if (textTop + textHeight > most) {
        const float line = TextHeight(L"Х", wrap_.get(), w);
        textHeight = line * std::max(1.0f, std::floor((most - textTop) / line));
      }
    }
    const float body = std::max(kAskPad + kCircle, q.text.empty() ? titleTop + titleHeight : textTop + textHeight);
    const float h = body + under;
    const float left = std::round((width - w) / 2);
    const float top = std::round(std::max(kCaption + 8, (height - h) * 0.42f));
    AskBoxes b;
    b.card = {left, top, left + w, top + h};
    b.circle = {left + kAskPad, top + kAskPad, left + kAskPad + kCircle, top + kAskPad + kCircle};
    b.title = {left + besideCircle, top + titleTop, left + besideCircle + titleWidth, top + titleTop + titleHeight};
    b.text = {left + textLeft, top + textTop, left + w - kAskPad, top + textTop + textHeight};
    if (q.calendar) {
      const float inner = left + kAskPad;
      const float headTop = top + body + 14;
      b.calHead = {inner, headTop, left + w - kAskPad, headTop + 30};
      b.calWeek = {inner, headTop + 30, left + w - kAskPad, headTop + 52};
      b.calGrid = {inner, headTop + 52, left + w - kAskPad, headTop + 52 + kCalCell * kCalRows};
    }
    if (q.secret) {
      const float first = top + body + 14;
      b.fields[0] = {left + kAskPad, first, left + w - kAskPad, first + kAskButton};
      if (q.secret->repeat) {
        b.fields[1] = {left + kAskPad, first + kSecretStep, left + w - kAskPad, first + kSecretStep + kAskButton};
      }
      const float note = top + body + secret - 18;
      b.note = {left + kAskPad + 2, note, left + w - kAskPad, note + 18};
    }
    b.band = top + body + calendar + secret + kAskPad;
    const float buttonTop = b.band + (kBand - kAskButton) / 2;
    const float half = (w - 2 * kAskPad - 8) / 2;
    // Alone (a note), its one button takes the right half.
    b.yes = q.no.empty() ? D2D1_RECT_F{left + w - kAskPad - half, buttonTop, left + w - kAskPad, buttonTop + kAskButton}
                         : D2D1_RECT_F{left + kAskPad, buttonTop, left + kAskPad + half, buttonTop + kAskButton};
    b.no = {left + w - kAskPad - half, buttonTop, left + w - kAskPad, buttonTop + kAskButton};
    if (rows) {
      const float lower = buttonTop + kAskButton + 8;
      b.yes = {left + kAskPad, buttonTop, left + w - kAskPad, buttonTop + kAskButton};
      b.other = {left + kAskPad, lower, left + kAskPad + half, lower + kAskButton};
      b.no = {left + w - kAskPad - half, lower, left + w - kAskPad, lower + kAskButton};
    }
    if (q.calendar && !q.other.empty()) {
      const float third = (w - 2 * kAskPad - 16) / 3;
      const float x = left + kAskPad;
      b.yes = {x, buttonTop, x + third, buttonTop + kAskButton};
      b.other = {x + third + 8, buttonTop, x + 2 * third + 8, buttonTop + kAskButton};
      b.no = {x + 2 * third + 16, buttonTop, left + w - kAskPad, buttonTop + kAskButton};
    }
    return b;
  }

  // Draws a layout.
  void Draw(ID2D1RenderTarget* t, const Layout& l, const UiContent& c, const Interaction& in, const LogView& log) const {
    wil::com_ptr<ID2D1SolidColorBrush> brush;
    if (FAILED(t->CreateSolidColorBrush(Rgb(0, 0, 0), brush.put()))) {
      return;
    }
    // A site asked about: the road is dimmed under its way, and once it's there the scheme's other ways are too.
    const UiCheck* asked = AskedSite(c);
    const bool ended = asked != nullptr && c.siteThere && c.siteTrip < 0 && c.settingsFold < 0 &&
                       (asked->end == UiCheck::End::Went || asked->end == UiCheck::End::Blocked);
    Canvas k{t,       brush.get(),        dwrite_.get(),  Flags(t), in.vitrine ? &*in.vitrine : nullptr,
             in.flow, asked != nullptr, ended ? asked->siteWay : -1};
    const D2D1_SIZE_F size = t->GetSize();
    t->Clear(FromColorRef(ui::kWindowColor));
    if (l.glow) {
      DrawBackdrop(t, size, *l.glow, c.display == Display::On);
    }

    bool clipped = false;
    // Fixed items after the page's (the switch standing up over the
    // navigation): drawn once the page's clip is off, over everything.
    std::vector<std::size_t> over;
    // A question coming in (questionShown): its card and buttons grow from
    // a little smaller round the card's middle, fading in.
    std::optional<D2D1_POINT_2F> askAt;
    for (const Item& it : l.items) {
      if (it.kind == Kind::Question) {
        askAt = D2D1::Point2F((it.rect.left + it.rect.right) / 2, (it.rect.top + it.rect.bottom) / 2);
      }
    }
    const float shown = EaseOut(std::clamp(questionShown, 0.0f, 1.0f));
    const auto draw = [&](std::size_t i) {
      const Item& it = l.items[i];
      const auto n = static_cast<int>(i);
      if (l.road && l.road->open > 0 && i == l.road->first) {
        return;  // the plate of the settings' card: drawn with the road (DrawStops)
      }
      Canvas own = k;
      if (it.shy && !(n == in.focus && in.focusVisible)) {
        const Interaction::Warmth* now = in.WarmOf(n);
        own.fade = now != nullptr ? now->shown : ShyShown(l, n, in) ? 1.0f : 0.0f;
      }
      own.fade *= it.seen;
      if (own.fade <= 0) {
        return;
      }
      // On a settings' card giving way to another: its words come in from the side the light goes to, cut at the
      // card's foot of now; what stands under the card goes along with the foot.
      D2D1_MATRIX_3X2_F still{};
      const bool sliding = in.road && l.road && it.scrolls;
      const bool words = sliding && i >= l.road->first && i < l.road->last;
      if (sliding) {
        const float foot = l.road->base + in.road->tall;
        t->GetTransform(&still);
        const auto move = [&](float x, float y) {
          t->SetTransform(D2D1::Matrix3x2F::Translation(x, k.Pixel(y - in.road->lift)) * still);
        };
        move(0, !words && i >= l.road->last ? foot - l.road->bottom : 0.0f);
        if (words) {
          own.fade *= in.road->words;
          t->PushAxisAlignedClip({l.road->left, l.road->base, l.road->right, foot - 1}, D2D1_ANTIALIAS_MODE_ALIASED);
          move(kWordsCome * in.road->side * (1 - in.road->words), 0);
        }
      }
      const auto rest = wil::scope_exit([&] {
        if (words) {
          t->PopAxisAlignedClip();
        }
        if (sliding) {
          t->SetTransform(still);
        }
      });
      if (in.edit && (it.kind == Kind::GhostAdd || it.kind == Kind::Tag) && it.rect.left < in.edit->right &&
          it.rect.right > in.edit->left && it.rect.top < in.edit->bottom && it.rect.bottom > in.edit->top) {
        return;  // under the line being typed
      }
      if (in.editRow && it.kind == in.editRow->kind && it.command == in.editRow->command && it.index == in.editRow->index) {
        return;  // the row typed over: its light would show around the plate
      }
      if (it.kind == Kind::Question) {
        k.Fill({0, 0, size.width, size.height}, Rgb(0, 0, 0, 0.58f * shown));  // the page dimmed under it
      }
      wil::com_ptr<ID2D1Layer> layer;
      D2D1_MATRIX_3X2_F was{};
      if (askAt && shown < 1 && (it.kind == Kind::Question || it.action == ItemAction::Answer) &&
          SUCCEEDED(t->CreateLayer(nullptr, layer.put()))) {
        const float scale = 0.95f + 0.05f * shown;
        t->GetTransform(&was);
        t->SetTransform(D2D1::Matrix3x2F::Scale(scale, scale, *askAt) * was);
        t->PushLayer(D2D1::LayerParameters(D2D1::InfiniteRect(), nullptr, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
                                           D2D1::IdentityMatrix(), shown),
                     layer.get());
      }
      if (it.clip >= 0) {  // a row of a fold that is moving: cut at its foot
        t->PushAxisAlignedClip({0, l.viewTop, size.width, std::max(l.viewTop, it.clip)}, D2D1_ANTIALIAS_MODE_ALIASED);
      }
      if (it.kind == Kind::LogBox && l.logBox) {
        DrawLog(k, *l.logBox, log);
      } else {
        DrawItem(own, it, c, in.On(n));
      }
      if (it.clip >= 0) {
        t->PopAxisAlignedClip();
      }
      if (n == in.focus && in.focusVisible) {
        // A title bar key's ring goes round its pill: the cell runs to the window's edges.
        const float radius = it.chrome ? 10 : kRadius;
        t->DrawRoundedRectangle(D2D1::RoundedRect(Inflate(it.chrome ? KeyPill(it) : Plate(it), 2), radius, radius),
                                SetColor(brush.get(), Rgb(255, 255, 255, 0.9f)), 2);
      }
      if (layer) {
        t->PopLayer();
        t->SetTransform(was);
      }
    };
    for (std::size_t i = 0; i < l.items.size(); ++i) {
      const Item& it = l.items[i];
      if (!it.scrolls && clipped) {
        over.push_back(i);
        continue;
      }
      if (it.scrolls && !clipped) {
        t->PushAxisAlignedClip({0, l.viewTop, size.width, l.viewBottom}, D2D1_ANTIALIAS_MODE_ALIASED);
        clipped = true;
      }
      if (l.road && i == l.road->stops) {  // here for its card too, the road itself scrolled out of sight
        D2D1_MATRIX_3X2_F still{};
        t->GetTransform(&still);
        t->SetTransform(D2D1::Matrix3x2F::Translation(0, in.road ? -k.Pixel(in.road->lift) : 0.0f) * still);
        DrawStops(k, l, in);
        t->SetTransform(still);
        if (in.zones) {
          DrawZones(k, l, *in.zones);
        }
      }
      const float slack = in.road && l.road ? std::abs(l.road->base + in.road->tall - l.road->bottom) + in.road->lift : 0;
      if (it.scrolls && (it.rect.bottom < l.viewTop - slack || it.rect.top > l.viewBottom + slack)) {
        continue;
      }
      draw(i);
    }
    const auto plate = [&] {
      const float round = in.editFind || in.editRow ? kWellRound : kRadius;
      k.Round(*in.edit, round, FromColorRef(ui::kCardColor));
      k.Outline(*in.edit, round,
                in.editWay >= 0 ? FromColorRef(BucketColor(in.editWay), 0.7f) : Rgb(255, 255, 255, 0.3f));
      if (in.editFind) {
        const float cy = (in.edit->top + in.edit->bottom) / 2;
        k.Text(kGlyphSearch, glyph_.get(), {in.edit->left + 6, cy - 10, in.edit->left + 30, cy + 10},
               FromColorRef(ui::kSecondaryText));
      }
      if (in.editRow) {
        const Item& row = *in.editRow;
        const float cy = (in.edit->top + in.edit->bottom) / 2;
        const float sign = RowWords(row) - kRowSign;
        if (ID2D1Bitmap* logo = row.logo.empty() ? nullptr : Logo(k.t, row.logo); logo != nullptr) {
          k.t->DrawBitmap(logo, {sign, cy - 8, sign + 16, cy + 8}, k.fade);
        }
      }
      if (in.editSecret) {
        const float cy = (in.edit->top + in.edit->bottom) / 2;
        k.Text(kGlyphLock, glyph_.get(), {in.edit->left + 12, cy - 10, in.edit->left + 36, cy + 10},
               FromColorRef(ui::kSecondaryText));
        k.Text(kSecretLabel, body_.get(), {in.edit->left + 40, cy - 10, in.edit->right - 8, cy + 10},
               FromColorRef(ui::kSecondaryText));
      }
    };
    if (asked != nullptr) {
      DrawTrip(k, l, c, *asked, in.pulse, in.road.has_value());
    }
    if (in.edit && in.editScrolls) {
      plate();
    }
    if (clipped) {
      // The scroll position, when there is somewhere to scroll.
      const float view = l.viewBottom - l.viewTop;
      if (l.contentHeight > view + 1) {
        const float thumb = std::max(32.0f, view * view / l.contentHeight);
        const float top = l.viewTop + (view - thumb) * (l.scroll / (l.contentHeight - view));
        k.Round({size.width - 7, top + 4, size.width - 4, top + thumb - 4}, 1.5f, Rgb(255, 255, 255, 0.22f));
      }
      t->PopAxisAlignedClip();
    }
    for (const std::size_t i : over) {
      draw(i);
    }
    if (in.edit && !in.editScrolls) {
      plate();
    }
    if (in.tip >= 0 && static_cast<std::size_t>(in.tip) < l.items.size()) {
      DrawTip(k, l, l.items[static_cast<std::size_t>(in.tip)], size, in.edit);
    }
  }

  IWICImagingFactory* Wic() const { return wic_.get(); }

  // How wide a line of body text is: for what the window lays over the page.
  float BodyWidth(std::wstring_view text) const { return TextWidth(text, body_.get()); }

  // A layout as text, an item a line - its kind, rectangle, text - with "!"
  // where a line of text needs more room than the item gives it (it's cut
  // with "…" then), and "x" where two clickable items overlap other than a
  // "?" or a button over its row, ">" where it leaves the window, and "e"
  // where its edge from the card that holds it is off the law's three lines
  // (OnTheLines). For tests/ui: the layout checked without looking at pictures.
  //
  // docs/design/law.md, Grid Logic: from a card's edge a row's zone lies 4
  // off it, a plate (a segment) 8, the content - text, things, dividers - 20,
  // and a key, whose zone reaches 6 past its ink, 14. `left` and `right` are
  // the distances from the card's edges. What flows (text, things, a count)
  // may lie anywhere inside the content's lines.
  static bool OnTheLines(const Item& it, float left, float right) {
    const auto at = [](float v, float line) { return std::abs(v - line) <= 0.5f; };
    switch (it.kind) {
      case Kind::Switch:
      case Kind::Choice:
      case Kind::ValueRow:
      case Kind::CheckRow:
      case Kind::AppRow:
      case Kind::ServerCard:
      case Kind::Way:
      case Kind::Instrument:
      case Kind::ServerGroup:
      case Kind::Diagnosis:
      case Kind::FlowRow: return at(left, 4) && at(right, 4);
      case Kind::LinkRow: return at(left, 4) && right >= 4 - 0.5f;  // cut short by its copy key
      case Kind::FlowLog: return at(left, 8) && at(right, 8);  // a plate
      case Kind::Link:  // in a way's speed cell, on the row's inner edge
      case Kind::ServerColumns: return right >= 16 - 0.5f;  // over a way's figures: their right edges
      case Kind::ProfileRow: return at(left, 4) && right >= 4 - 0.5f;  // cut short by its switch
      case Kind::Toggle: return at(right, 8);  // a plate 64 wide round a switch 40: the switch's ink on 20
      case Kind::Divider: return at(left, 20 + it.indent) && at(right, 20);  // under an instrument's name: in by it
      case Kind::Segment: return at(left, 8) || at(right, 8);  // the outer edge on the line 8, the inner 4 off the middle
      case Kind::IconButton: {  // the zone reaches past the glyph, which keeps off the line 20
        const float bleed = (it.rect.right - it.rect.left - 16) / 2;
        return std::min(left, right) + bleed >= 20 - 0.5f;
      }
      case Kind::Rail: return at(left, 0);  // on the card's very edge
      case Kind::Banner:
      case Kind::LogBox:
      case Kind::CodeBox: return true;  // not on a card's lines: a card of its own, or the page's
      default: return left >= 20 - 0.5f && right >= 20 - 0.5f;
    }
  }
  static std::wstring OneLine(std::wstring_view text, std::size_t max) {
    std::wstring line(text.substr(0, max));
    std::replace(line.begin(), line.end(), L'\n', L' ');
    return line;
  }
  std::wstring Describe(const Layout& l, const UiContent& content, float width, float height) const {
    static constexpr std::array<const wchar_t*, 59> kNames = {
        L"Card",     L"Divider",  L"Title",    L"Heading",  L"Text",     L"Muted",  L"Wrap",   L"Caption",
        L"Error",    L"Field",    L"Power",    L"Server",   L"Banner",
        L"Button",   L"Accent",   L"Danger",   L"Icon",     L"Switch",   L"Choice", L"Profile", L"Toggle",
        L"Check",    L"Segment",  L"Chip",     L"App",      L"Log",      L"Hint",   L"Value",   L"Meter",  L"Tag",
        L"AppTitle", L"Question", L"Pill",     L"Day",      L"Track",  L"Plate",   L"Mode",   L"Route",  L"Ghost",
        L"Columns",  L"Way",      L"Link",     L"Instrument", L"Dot",  L"Trace",
        L"Readout",  L"Find",     L"Days",     L"FlowStep", L"FlowRow",  L"FlowLog",  L"Code",
        L"LinkRow",  L"QrCode",   L"Rail",     L"Group",    L"Diagnosis", L"Verdict", L"Stop"};
    // One per Kind, in its order: a kind added or gone shifts every name after it.
    static_assert(kNames.size() == static_cast<std::size_t>(Kind::Stop) + 1);
    std::wstring out;
    for (std::size_t i = 0; i < l.items.size(); ++i) {
      const Item& it = l.items[i];
      const D2D1_RECT_F r = Seen(it);
      const float w = r.right - r.left;
      // Room for the text on the item's line, as DrawItem gives it.
      float room = 0;
      float need = 0;
      switch (it.kind) {
        case Kind::Title:
        case Kind::Heading: room = w; need = TextWidth(it.text, heading_.get()); break;
        case Kind::ModeKey: room = w; need = TextWidth(it.text, mode_.get()); break;
        case Kind::Button:
        case Kind::AccentButton:
        case Kind::DangerButton:
          room = w - 4;
          need = TextWidth(it.text, body_.get()) + (it.glyph.empty() ? 0.0f : 26.0f);
          break;
        case Kind::Switch:
          room = w - kSwitchSides - it.indent;
          need = TextWidth(it.text, body_.get());
          if (!it.detail.empty()) {  // on the title's line, or on a line of its own under it
            need = r.bottom - r.top < kSettingsRow ? need + 12 + TextWidth(it.detail, trailing_.get())
                                                   : std::max(need, TextWidth(it.detail, caption_.get()));
          }
          break;
        case Kind::Instrument: room = w - kInstrumentText - InstrumentControl(it); need = TextWidth(it.text, heading_.get()); break;
        case Kind::Dot: room = w - kDotInk; need = TextWidth(it.text, caption_.get()); break;
        case Kind::Verdict: room = w - kVerdictText; need = TextWidth(it.text, state_.get()); break;
        case Kind::Stop:
          room = std::max(w, it.wide);
          need = std::max(TextWidth(it.text, StopName(it.step)), TextWidth(it.detail, microCenter_.get()));
          break;
        case Kind::Choice:
          room = PlaceHead(it, content, r).nameRight - (r.left + kHeadName);
          need = HeadNameWidth(it);
          break;
        case Kind::ServerGroup: room = w - kGroupText - kGroupFold; need = TextWidth(it.text, heading_.get()); break;
        case Kind::Diagnosis: room = w - kWayLeft - kGroupFold; need = TextWidth(it.text, body_.get()); break;
        case Kind::Banner:
          if (it.glyph.empty()) {  // a banner of the law: its title in the padding, left of its verb
            room = w - 2 * kBannerPad - BannerVerbWidth(it);
            need = TextWidth(it.text, body_.get());
          } else if (r.bottom - r.top <= 40.5f) {  // a higher one wraps (PushBanner)
            room = w - kBannerWords - kBannerChevron;
            need = TextWidth(it.text, body_.get());
          }
          break;
        case Kind::Way: {  // where PlaceWay puts the words: only what's wider than the whole row is cut
          const WayWords words = PlaceWay(it, w, content.delaysDetailed);
          room = words.stacked ? w - kWayLeft - kWayText : w - kWayLeft - WayColumnsWidth(content.delaysDetailed) - 8;
          const float line = words.nameWidth + (words.noteLine == 0 && words.noteWidth > 0 ? 8 + words.noteWidth : 0.0f);
          need = line - 2;
          // A note on a line of its own has the row's whole width: checked there if it overflows more.
          if (const float whole = w - kWayLeft - kWayText;
              words.noteLine == 2 && words.noteWidth - 2 - whole > need - room) {
            room = whole;
            need = words.noteWidth - 2;
          }
          break;
        }
        case Kind::Link: room = w; need = TextWidthNumbers(it.text, trailing_.get()); break;
        case Kind::ProfileRow: room = w - 14 - 28; need = TextWidth(it.text, body_.get()); break;
        case Kind::LinkRow:
          room = w - kLinkText - 8;
          need = std::max(TextWidth(it.text, body_.get()), TextWidth(it.detail, caption_.get()));
          break;
        case Kind::ServerCard: room = w - 16 - 34; need = TextWidth(it.text, heading_.get()); break;
        case Kind::ValueRow:
          room = w - 16 - 30 - it.indent;
          need = it.stacked  // the value under the title: each on a line of its own
                     ? std::max(TextWidth(it.text, body_.get()) + (it.hinted ? kHint + 6 : 0.0f),
                                TextWidth(it.detail, trailing_.get()))
                     : TextWidth(it.text, body_.get()) + 12 + TextWidth(it.detail, trailing_.get()) +
                           (it.logo.empty() ? 0.0f : 22.0f) + (it.hinted ? kHint + 6 : 0.0f);
          break;
        case Kind::Segment: room = w - 8; need = TextWidth(it.text, button_.get()); break;
        case Kind::CheckRow:
          room = w - 34 - CheckButtonRoom(it);
          need = it.stacked ? std::max(TextWidth(it.text, body_.get()) + 6 + kHint, TextWidth(it.detail, trailing_.get()))
                            : TextWidth(it.text, body_.get()) + 6 + kHint + 8 + TextWidth(it.detail, trailing_.get());
          break;
        case Kind::FlowStep: room = w; need = TextWidth(it.text, micro_.get()); break;
        case Kind::Muted:  // a line of its own; a taller one wraps
          if (it.rect.bottom - it.rect.top <= 24 && it.text.find(L'\n') == std::wstring::npos) {
            room = w;
            need = TextWidth(it.text, caption_.get()) + (it.lamp > 0 ? kMutedLamp : 0.0f);
          }
          break;
        case Kind::Question:  // by its lines: AskBox cuts what the window has no height for
          if (content.question) {
            const D2D1_RECT_F said = AskBox(*content.question, width, height).text;
            room = said.bottom - said.top;
            need = content.question->text.empty() ? 0.0f : TextHeight(content.question->text, wrap_.get(), said.right - said.left);
          }
          break;
        default: break;
      }
      bool overlaps = false;
      if (Interactive(it) && it.kind != Kind::Hint) {
        for (std::size_t j = i + 1; j < l.items.size(); ++j) {
          const Item& o = l.items[j];
          const D2D1_RECT_F s = Seen(o);
          const bool over = Interactive(o) && s.left < r.right && s.right > r.left && s.top < r.bottom && s.bottom > r.top;
          // A card that is a link holds buttons and lines that are links of their own: they take the click.
          // A question's buttons lie over the page, which takes no click while it's open.
          const bool allowed = o.kind == Kind::Hint || o.action == ItemAction::Answer ||
                               (o.kind == Kind::IconButton &&
                                (it.kind == Kind::Title || it.kind == Kind::Card || it.kind == Kind::Instrument)) ||
                               (o.action == ItemAction::ToggleServer && it.kind == Kind::Choice) ||  // a server's chevron
                               (o.kind == Kind::Link && (it.kind == Kind::Way || it.kind == Kind::Choice)) ||
                               ((o.kind == Kind::Muted || o.kind == Kind::Button || o.kind == Kind::Chip ||
                                 o.kind == Kind::Days) &&
                                it.kind == Kind::Card);
          overlaps = overlaps || (over && !allowed);
        }
      }
      const bool asked = it.kind == Kind::Question || it.action == ItemAction::Answer;  // over the page, which scrolls under it
      const bool outside = r.left < 0 || r.right > width + 0.5f || (asked && r.bottom > height + 0.5f);
      // The card that holds it: the nearest one before it that has it inside. A question's buttons and the
      // calendar's days lie over the page, not on a card.
      bool off = false;
      if (it.kind != Kind::Card && it.kind != Kind::Question && it.kind != Kind::Day && it.action != ItemAction::Answer) {
        for (std::size_t j = i; j-- > 0;) {
          const D2D1_RECT_F c = l.items[j].rect;
          if (l.items[j].kind != Kind::Card || c.left > r.left + 0.5f || c.right < r.right - 0.5f ||
              c.top > r.top + 0.5f || c.bottom < r.bottom - 0.5f) {
            continue;
          }
          off = !OnTheLines(it, r.left - c.left, c.right - r.right);
          if (it.kind == Kind::Tag) {  // things flow: the first of a row on the line 20, the rest 4 after the one before
            const Item* before = nullptr;
            const Item* name = nullptr;  // in the scheme: a branch's things, on the line of its name, 8 apart
            bool scheme = false;
            for (std::size_t k = i; k-- > j + 1;) {
              const Item& o = l.items[k];
              before = before == nullptr && name == nullptr && o.kind == Kind::Tag ? &o : before;
              name = name == nullptr && o.kind == Kind::Heading ? &o : name;
              scheme = scheme || o.kind == Kind::Route;
            }
            const float apart = scheme ? 8.0f : 4.0f;
            const float start = scheme && name != nullptr ? name->rect.left : c.left + 20;
            const bool sameRow = before != nullptr && std::abs(before->rect.top - r.top) <= 0.5f;
            const bool first = std::abs(r.left - start) <= 0.5f;
            off = off || (sameRow ? std::abs(before->rect.right + apart - r.left) > 0.5f
                                  : !first || (before != nullptr && std::abs(before->rect.bottom + apart - r.top) > 0.5f));
          }
          break;
        }
      }
      out += std::format(L"{}{}{}{} {:<12} [{:6.1f} {:6.1f} {:6.1f} {:6.1f}] {}", need > room + 0.5f ? L"!" : L" ",
                         overlaps ? L"x" : L" ", outside ? L">" : L" ", off ? L"e" : L" ",
                         kNames[static_cast<std::size_t>(it.kind)], r.left, r.top, r.right, r.bottom, OneLine(it.text, 60));
      if (need > room + 0.5f) {
        out += std::format(L"   (needs {:.0f}, has {:.0f})", need, room);
      }
      if (!it.detail.empty() && it.kind != Kind::AppRow) {
        out += L"  | " + OneLine(it.detail, 50);
      }
      out += L"\n";
    }
    return out;
  }

  // How wide a client area the log's rows want, in DIPs (MainWindow's Fit): a row's words with its
  // count's badge, or the line under them, whole (DrawLog's places) - for nine of the newest ten
  // rows: one address of a mile doesn't widen the window for every other.
  float LogWidth(const LogView& log) const {
    constexpr int kRows = 200;
    std::vector<float> widths;
    const int count = log.Count();
    for (int i = std::max(0, count - kRows); i < count; ++i) {
      const std::wstring& title = log.Title(i);
      float w = TextWidth(title.empty() ? std::wstring_view(log.Line(i)) : std::wstring_view(title), body_.get());
      if (const int times = log.Repeats(i); times > 1) {
        w += TextWidth(std::format(L"×{}", times), chip_.get()) + 14 + 8;
      }
      if (const LogEvent& event = log.Event(i); !event.detail.empty()) {
        w = std::max(w, TextWidth(event.detail, caption_.get()));
      }
      widths.push_back(w);
    }
    if (widths.empty()) {
      return 0;
    }
    const auto tenth = widths.begin() + static_cast<std::ptrdiff_t>(widths.size() * 9 / 10);
    std::nth_element(widths.begin(), tenth, widths.end());
    // The page's padding, the box's edge, the time and the dot before the words, the scrollbar's strip.
    return 2 * kPad + 1 + 12 + 60 + std::ceil(*tenth) + kLogBar + 1 + 4;
  }

  // How wide a client area the config's text wants, in DIPs (Fit): its lines whole in the editor's
  // font (Consolas 13, as FontCode) beside a scrollbar `bar` wide - all but the longest twentieth:
  // a certificate's one line doesn't take the screen.
  float CodeWidth(std::wstring_view text, float bar) const {
    std::vector<std::size_t> lengths;
    std::size_t at = 0;
    while (at < text.size()) {
      const std::size_t end = std::min(text.find(L'\n', at), text.size());
      lengths.push_back(end - at);
      at = end + 1;
    }
    if (lengths.empty()) {
      return 0;
    }
    const auto twentieth = lengths.begin() + static_cast<std::ptrdiff_t>(lengths.size() * 19 / 20);
    std::nth_element(lengths.begin(), twentieth, lengths.end());
    // Consolas: every character as wide as an "m"; tabs aren't JSON's way.
    const float glyph = TextWidth(L"mmmmmmmmmm", code_.get()) / 10;
    // The page's padding, the card's inset, the editor's margins, a little air.
    return 2 * kPad + 2 * 8 + 2 * 4 + glyph * static_cast<float>(*twentieth) + bar + 6;
  }

  // The program icons and the flags are the render target's: a new target
  // needs new ones.
  void ForgetIcons() const {
    icons_.clear();
    logos_.clear();
    flags_.reset();
    flagsLoaded_ = false;
    vitrine_.reset();  // its bitmaps hold the old target
  }

 private:
  // Geist, in the exe (a resource); Segoe UI if it could not be loaded (a
  // test's exe has none).
  const wchar_t* Display() const { return fonts_ ? L"Geist" : L"Segoe UI Variable Display"; }
  const wchar_t* Text() const { return fonts_ ? L"Geist" : L"Segoe UI Variable Text"; }

  // The fonts of the exe's resources as a collection; null if any is missing.
  static wil::com_ptr<IDWriteFontCollection> LoadFontCollection(IDWriteFactory* factory) {
    wil::com_ptr<IDWriteFactory5> factory5;
    if (FAILED(factory->QueryInterface(IID_PPV_ARGS(factory5.put())))) {
      return nullptr;
    }
    // The loader must outlive every format that uses the collection.
    static wil::com_ptr<IDWriteInMemoryFontFileLoader> loader;
    if (!loader) {
      if (FAILED(factory5->CreateInMemoryFontFileLoader(loader.put())) ||
          FAILED(factory5->RegisterFontFileLoader(loader.get()))) {
        loader.reset();
        return nullptr;
      }
    }
    wil::com_ptr<IDWriteFontSetBuilder1> builder;
    if (FAILED(factory5->CreateFontSetBuilder(builder.put()))) {
      return nullptr;
    }
    const auto [data, bytes] = GeistFile();
    wil::com_ptr<IDWriteFontFile> file;
    if (data == nullptr ||
        FAILED(loader->CreateInMemoryFontFileReference(factory5.get(), data, bytes, nullptr, file.put())) ||
        FAILED(builder->AddFontFile(file.get()))) {
      return nullptr;
    }
    wil::com_ptr<IDWriteFontSet> set;
    wil::com_ptr<IDWriteFontCollection1> collection;
    if (FAILED(builder->CreateFontSet(set.put())) ||
        FAILED(factory5->CreateFontCollectionFromFontSet(set.get(), collection.put()))) {
      return nullptr;
    }
    return collection.query<IDWriteFontCollection>();
  }

  // Drawing helpers over one reusable brush.
  struct Canvas {
    ID2D1RenderTarget* t;
    ID2D1SolidColorBrush* b;
    IDWriteFactory* dwrite;  // for text with flags in it
    ID2D1Bitmap* sprite;     // the flags (flags.h); null if it couldn't be had
    const VitrineFrame* vitrine;  // the switch's frame mid-motion; null: its state's at rest (vitrine.h)
    float flow;                   // Interaction::flow
    bool asked;                   // a site's way is drawn over the settings' road: the road itself dimmed
    int only;                     // the scheme's way it went, the others dimmed; -1: none
    float fade = 1;               // all it draws at this share: words coming in (no layer: they keep their ClearType)

    ID2D1Brush* Color(D2D1_COLOR_F c) const { return SetColor(b, WithAlpha(c, fade)); }
    // A length or a place on whole pixels of the screen.
    float Pixel(float dip) const {
      float x = 0;
      float y = 0;
      t->GetDpi(&x, &y);
      return y > 0 ? std::round(dip * y / 96) * 96 / y : dip;
    }
    void Fill(D2D1_RECT_F r, D2D1_COLOR_F c) const { t->FillRectangle(r, Color(c)); }
    void Round(D2D1_RECT_F r, float radius, D2D1_COLOR_F c) const {
      t->FillRoundedRectangle(D2D1::RoundedRect(r, radius, radius), Color(c));
    }
    void Outline(D2D1_RECT_F r, float radius, D2D1_COLOR_F c, float width = 1) const {
      t->DrawRoundedRectangle(D2D1::RoundedRect(Inflate(r, -width / 2), radius, radius), Color(c), width);
    }
    void Line(D2D1_POINT_2F a, D2D1_POINT_2F z, D2D1_COLOR_F c, float width = 1) const {
      t->DrawLine(a, z, Color(c), width);
    }
    // Metal under a light from above: a face of `r`, a bright 1 px edge along
    // its top, a dark one along its bottom, a hairline round it. Pressed, the
    // light is gone and the face sinks (a dark edge on top instead).
    void Bevel(D2D1_RECT_F r, float radius, float face, bool pressed) const {
      Round(r, radius, Rgb(255, 255, 255, pressed ? face * 0.5f : face));
      Outline(r, radius, Rgb(255, 255, 255, 0.07f));
      const float inset = radius * 0.8f;
      if (pressed) {
        Line({r.left + inset, r.top + 1.5f}, {r.right - inset, r.top + 1.5f}, Rgb(0, 0, 0, 0.40f));
      } else {
        Line({r.left + inset, r.top + 1.5f}, {r.right - inset, r.top + 1.5f}, Rgb(255, 255, 255, 0.11f));
        Line({r.left + inset, r.bottom - 1.5f}, {r.right - inset, r.bottom - 1.5f}, Rgb(0, 0, 0, 0.32f));
      }
    }
    // A pilot lamp: a point of `c` in a halo that thins out.
    void Led(D2D1_POINT_2F at, float radius, D2D1_COLOR_F c) const {
      for (const auto [grow, alpha] : {std::pair{3.0f, 0.07f}, std::pair{2.0f, 0.12f}, std::pair{1.0f, 0.22f}}) {
        t->FillEllipse(D2D1::Ellipse(at, radius + grow, radius + grow), Color({c.r, c.g, c.b, c.a * alpha}));
      }
      t->FillEllipse(D2D1::Ellipse(at, radius, radius), Color(c));
    }
    // `s` in colour `c`, but the `count` characters from `from` in `dim`
    // (a latency's digits the measurement doesn't prove).
    void TextDimmed(std::wstring_view s, IDWriteTextFormat* f, D2D1_RECT_F r, D2D1_COLOR_F c, UINT32 from, UINT32 count,
                    D2D1_COLOR_F dim) const {
      wil::com_ptr<IDWriteTextLayout> layout;
      wil::com_ptr<ID2D1SolidColorBrush> dimBrush;
      if (s.empty() || count == 0 || FAILED(dwrite->CreateTextLayout(s.data(), static_cast<UINT32>(s.size()), f, r.right - r.left,
                                                                    r.bottom - r.top, layout.put())) ||
          FAILED(t->CreateSolidColorBrush(WithAlpha(dim, fade), dimBrush.put()))) {
        Text(s, f, r, c);
        return;
      }
      layout->SetDrawingEffect(dimBrush.get(), {from, count});
      t->DrawTextLayout({r.left, r.top}, layout.get(), Color(c), D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }
    // A figure (MakeNumbersLayout: digits of one width), the `count` characters from `from` in `dim`
    // as TextDimmed does; Painter::TextWidthNumbers measures it.
    void TextNumbers(std::wstring_view s, IDWriteTextFormat* f, D2D1_RECT_F r, D2D1_COLOR_F c, UINT32 from = 0,
                     UINT32 count = 0, D2D1_COLOR_F dim = {}) const {
      if (s.empty()) {
        return;
      }
      const auto layout = MakeNumbersLayout(dwrite, s, f, r.right - r.left, r.bottom - r.top);
      if (!layout) {
        Text(s, f, r, c);
        return;
      }
      wil::com_ptr<ID2D1SolidColorBrush> dimBrush;
      if (count > 0 && SUCCEEDED(t->CreateSolidColorBrush(WithAlpha(dim, fade), dimBrush.put()))) {
        layout->SetDrawingEffect(dimBrush.get(), {from, count});
      }
      t->DrawTextLayout({r.left, r.top}, layout.get(), Color(c), D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }
    // A piece of a line drawn its own way: its ink, its weight, either kept where not set.
    struct InkRun {
      UINT32 from = 0;
      UINT32 count = 0;
      std::optional<D2D1_COLOR_F> ink;
      std::optional<DWRITE_FONT_WEIGHT> weight;
    };
    // `s` in `c`, its `runs` their own way - a way's verdict yellow before its grey figure, a city
    // lighter after its country, a latency's "мс" after its digits. No flags.
    void TextRuns(std::wstring_view s, IDWriteTextFormat* f, D2D1_RECT_F r, D2D1_COLOR_F c,
                  const std::vector<InkRun>& runs, bool numbers = false) const {
      if (s.empty()) {
        return;
      }
      wil::com_ptr<IDWriteTextLayout> layout;  // `numbers`: a figure's digits of one width (MakeNumbersLayout)
      if (numbers) {
        layout = MakeNumbersLayout(dwrite, s, f, r.right - r.left, r.bottom - r.top);
      } else if (FAILED(dwrite->CreateTextLayout(s.data(), static_cast<UINT32>(s.size()), f, std::max(r.right - r.left, 0.0f),
                                                 std::max(r.bottom - r.top, 0.0f), layout.put()))) {
        layout.reset();  // drawn plain below
      }
      if (!layout) {
        Text(s, f, r, c);
        return;
      }
      for (const InkRun& run : runs) {
        if (run.count == 0) {
          continue;
        }
        wil::com_ptr<ID2D1SolidColorBrush> brush;  // the layout keeps its own reference
        if (run.ink && SUCCEEDED(t->CreateSolidColorBrush(WithAlpha(*run.ink, fade), brush.put()))) {
          layout->SetDrawingEffect(brush.get(), {run.from, run.count});
        }
        if (run.weight) {
          layout->SetFontWeight(*run.weight, {run.from, run.count});
        }
      }
      t->DrawTextLayout({r.left, r.top}, layout.get(), Color(c), D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }
    void Text(std::wstring_view s, IDWriteTextFormat* f, D2D1_RECT_F r, D2D1_COLOR_F c) const {
      if (s.empty()) {
        return;
      }
      if (sprite == nullptr || FindFlagEmoji(s).empty()) {
        t->DrawText(s.data(), static_cast<UINT32>(s.size()), f, r, Color(c), D2D1_DRAW_TEXT_OPTIONS_CLIP);
        return;
      }
      std::vector<FlagInline> flags;
      if (const auto layout = MakeTextLayout(dwrite, s, f, r.right - r.left, r.bottom - r.top, flags, t, sprite)) {
        t->DrawTextLayout({r.left, r.top}, layout.get(), Color(c), D2D1_DRAW_TEXT_OPTIONS_CLIP);
      }
    }
  };

  static ID2D1Brush* SetColor(ID2D1SolidColorBrush* b, D2D1_COLOR_F c) {
    b->SetColor(c);
    return b;
  }

  wil::com_ptr<IDWriteTextFormat> MakeFormat(const wchar_t* family, float size,
                                             DWRITE_FONT_WEIGHT weight = DWRITE_FONT_WEIGHT_NORMAL,
                                             bool wrap = false) const {
    wil::com_ptr<IDWriteTextFormat> f;
    THROW_IF_FAILED(dwrite_->CreateTextFormat(family, fonts_ && wcscmp(family, L"Geist") == 0 ? fonts_.get() : nullptr, weight, DWRITE_FONT_STYLE_NORMAL,
                                              DWRITE_FONT_STRETCH_NORMAL, size, L"ru-ru", f.put()));
    if (wrap) {
      f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
      f->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
    } else {
      f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
      f->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
      if (ellipsis_) {
        const DWRITE_TRIMMING trimming{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
        f->SetTrimming(&trimming, ellipsis_.get());
      }
    }
    return f;
  }

  // This exe's path: the app's icon is taken from it (Kind::AppTitle).
  static const std::wstring& SelfPath() {
    static const std::wstring path = [] {
      std::wstring buffer(MAX_PATH, L'\0');
      const DWORD n = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
      buffer.resize(n > 0 && n < buffer.size() ? n : 0);
      return buffer;
    }();
    return path;
  }

  // A program's icon from its exe, at the target's DPI; null if the path is
  // unknown or the file has none. Loaded once per path (a miss too).
  ID2D1Bitmap* ProgramIcon(ID2D1RenderTarget* target, const std::wstring& path) const {
    if (path.empty() || !wic_) {
      return nullptr;
    }
    const auto [it, fresh] = icons_.try_emplace(path);
    if (!fresh) {
      return it->second.get();
    }
    FLOAT dpiX = 96;
    FLOAT dpiY = 96;
    target->GetDpi(&dpiX, &dpiY);
    const auto size = static_cast<UINT>(std::lround(kAppIcon * dpiX / 96.0f));
    HICON extracted = nullptr;
    if (FAILED(SHDefExtractIconW(path.c_str(), 0, 0, &extracted, nullptr, size)) || extracted == nullptr) {
      return nullptr;
    }
    const wil::unique_hicon icon(extracted);
    wil::com_ptr<IWICBitmap> source;
    wil::com_ptr<IWICFormatConverter> converter;
    if (SUCCEEDED(wic_->CreateBitmapFromHICON(icon.get(), source.put())) &&
        SUCCEEDED(wic_->CreateFormatConverter(converter.put())) &&
        SUCCEEDED(converter->Initialize(source.get(), GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr,
                                        0, WICBitmapPaletteTypeCustom))) {
      target->CreateBitmapFromWicBitmap(converter.get(), nullptr, it->second.put());
    }
    return it->second.get();
  }

  // A service's logo (icons.h ServiceLogo), 16 DIPs at the target's DPI;
  // null if it has none. Drawn once per id (a miss too).
  ID2D1Bitmap* Logo(ID2D1RenderTarget* target, const std::string& id) const {
    const auto [it, fresh] = logos_.try_emplace(id);
    if (!fresh) {
      return it->second.get();
    }
    FLOAT dpiX = 96;
    FLOAT dpiY = 96;
    target->GetDpi(&dpiX, &dpiY);
    const auto size = static_cast<int>(std::lround(16 * dpiX / 96.0f));
    const std::vector<std::uint32_t> pixels = ServiceLogo(id, size);
    if (!pixels.empty()) {
      const auto side = static_cast<UINT32>(size);
      target->CreateBitmap({side, side}, pixels.data(), side * 4,
                           D2D1::BitmapProperties(
                               D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED), dpiX, dpiY),
                           it->second.put());
    }
    return it->second.get();
  }

  // The flags sprite (flags.h) from the exe's resources, as a bitmap of
  // `target` at 96 DPI - so a flag's source rectangle is its pixels. Null if
  // it can't be had; tried once per target.
  ID2D1Bitmap* Flags(ID2D1RenderTarget* target) const {
    if (!flagsLoaded_) {
      flagsLoaded_ = true;
      flags_ = ResourceBitmap(target, IDR_FLAGS);
    }
    return flags_.get();
  }

  // An RCDATA resource of the exe, as it lies there; empty if there's none
  // (a test's exe without the .rc).
  static std::span<const std::byte> ResourceBytes(int id) {
    HMODULE module = GetModuleHandleW(nullptr);
    HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(id), MAKEINTRESOURCEW(10));  // RT_RCDATA
    HGLOBAL data = resource != nullptr ? LoadResource(module, resource) : nullptr;
    const void* bytes = data != nullptr ? LockResource(data) : nullptr;
    if (bytes == nullptr) {
      return {};
    }
    return {static_cast<const std::byte*>(bytes), SizeofResource(module, resource)};
  }

  // A picture in the exe's resources (RCDATA: PNG or JPEG) as a bitmap of
  // `target` at 96 DPI - its pixels are DIPs. Null if it can't be had.
  wil::com_ptr<ID2D1Bitmap> ResourceBitmap(ID2D1RenderTarget* target, int id) const {
    wil::com_ptr<ID2D1Bitmap> bitmap;
    const std::span<const std::byte> bytes = ResourceBytes(id);
    if (bytes.empty() || !wic_) {
      return bitmap;
    }
    wil::com_ptr<IWICStream> stream;
    wil::com_ptr<IWICBitmapDecoder> decoder;
    wil::com_ptr<IWICBitmapFrameDecode> frame;
    wil::com_ptr<IWICFormatConverter> converter;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast): WIC reads the bytes, never writes them
    auto* first = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(bytes.data()));
    if (SUCCEEDED(wic_->CreateStream(stream.put())) &&
        SUCCEEDED(stream->InitializeFromMemory(first, static_cast<DWORD>(bytes.size()))) &&
        SUCCEEDED(wic_->CreateDecoderFromStream(stream.get(), nullptr, WICDecodeMetadataCacheOnLoad, decoder.put())) &&
        SUCCEEDED(decoder->GetFrame(0, frame.put())) && SUCCEEDED(wic_->CreateFormatConverter(converter.put())) &&
        SUCCEEDED(converter->Initialize(frame.get(), GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr,
                                        0, WICBitmapPaletteTypeCustom))) {
      const D2D1_BITMAP_PROPERTIES props =
          D2D1::BitmapProperties(D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED), 96, 96);
      target->CreateBitmapFromWicBitmap(converter.get(), &props, bitmap.put());
    }
    return bitmap;
  }

  // The height `text` takes wrapped to `width` in `format`.
  float TextHeight(std::wstring_view text, IDWriteTextFormat* format, float width) const {
    const auto metrics = Metrics(text, format, width, 10000);
    return metrics ? std::ceil(metrics->height) : 20;
  }

  // What `text` takes in `format` within width x height, laid out as
  // Canvas::Text lays it out - flags and all. Nullopt if DirectWrite fails.
  std::optional<DWRITE_TEXT_METRICS> Metrics(std::wstring_view text, IDWriteTextFormat* format, float width,
                                             float height) const {
    std::vector<FlagInline> flags;
    const auto layout = MakeTextLayout(dwrite_.get(), text, format, width, height, flags);
    DWRITE_TEXT_METRICS metrics{};
    if (!layout || FAILED(layout->GetMetrics(&metrics))) {
      return std::nullopt;
    }
    return metrics;
  }

  /* ---- layout ---- */

  // How wide `text` is on one line in `format`.
  float TextWidth(std::wstring_view text, IDWriteTextFormat* format) const {
    const auto m = Metrics(text, format, 10000, 100);
    return m ? m->widthIncludingTrailingWhitespace : 0.0f;
  }
  // How wide a figure is drawn by Canvas::TextNumbers (digits of one width).
  float TextWidthNumbers(std::wstring_view text, IDWriteTextFormat* format) const {
    DWRITE_TEXT_METRICS metrics{};
    const auto layout = MakeNumbersLayout(dwrite_.get(), text, format, 10000, 100);
    return layout && SUCCEEDED(layout->GetMetrics(&metrics)) ? metrics.widthIncludingTrailingWhitespace
                                                              : TextWidth(text, format);
  }

  // A "?" at `x`, centered on `cy`: pointed at, `text` shows in a tip.
  static void AddHint(Layout& l, float x, float cy, std::wstring text, bool scrolls = true) {
    Item hint = Make(Kind::Hint, {x, cy - kHint / 2, x + kHint, cy + kHint / 2}, std::move(text));
    hint.action = ItemAction::Hint;
    hint.scrolls = scrolls;
    l.items.push_back(std::move(hint));
  }

  // A "?" right after `text` drawn in `format` from `left` (as far as `right`
  // lets it), on the line centered on `cy`.
  void HintAfter(Layout& l, std::wstring_view text, IDWriteTextFormat* format, float left, float right, float cy,
                 std::wstring hint) const {
    const float x = std::min(left + TextWidth(text, format) + 6, right - kHint);
    AddHint(l, x, cy, std::move(hint));
  }

  // An inner page's name and what it is for (its "?"): the title bar's, in
  // place of the app's icon and name, back before it (03.11.2026, his:
  // "стрелочка назад ... делать ее в шапке вместо иконки и названия клиента";
  // the page's own top row of back and title is gone). `rename`: the
  // configuration it names - a click on it renames it; -1 else.
  struct PageHead {
    std::wstring title;
    std::wstring hint;
    int rename = -1;
  };
  static PageHead HeadOf(const UiContent& c, UiPage page, const std::string& profile) {
    switch (page) {
      case UiPage::Overview: return {};
      case UiPage::Servers:
        return {L"Серверы",
                L"Флаг и страна — где сервер на самом деле: его выход, узнанный через него самого, а не то, что "
                L"написано в названии. Синяя черта слева — трафик идёт через него.\n\nЩелчок по строке сервера берёт "
                L"его, а способ выбирает Авто: перестанет работать — возьмёт другой способ этого же сервера, не "
                L"другой сервер. Стрелка справа показывает способы, не переключаясь. Щелчок по способу закрепляет "
                L"его: при сбое клиент сам не переключится. «вернуть Авто» под способом отдаёт выбор обратно.\n\n"
                L"Точка у способа: зелёная — работает, жёлтая — с перебоями, красная — не проходит; без точки — ещё "
                L"не проверен. «Порт 443 не проходит» — несколько способов на одном порту не отвечают, а другие "
                L"порты того же сервера отвечают: скорее всего, порт режут по пути. Разверни — какие способы и с "
                L"каких пор. «где режут?» у способа, который не отвечает, проходит дорогу до сервера по шагам — "
                L"интернет без VPN, порт, TLS или QUIC, сам VPN — и говорит, на каком она обрывается.\n\nЦифра справа — открытие: сколько новый сайт ждёт первого ответа; у свёрнутого "
                L"сервера — самого быстрого способа. По нему и порядок способов. «Отклик» — время одного запроса по "
                L"уже открытому соединению, по нему выбирает Авто. Он округлён до 5 мс, с «Подробно» — точнее, с "
                L"разбросом (±), когда тот от 5 мс. Серая цифра — прошлый замер: идёт новый или VPN выключен. "
                L"Когда мерили, написано над способами.\n\nКлючи в заголовке: «Замерить заново» — все серверы сразу; "
                L"«Подробно» — ещё адрес, хостинг и провайдер, значки сайтов, скорость способов (её запускает "
                L"«замерить») и внизу «Без VPN»: твоя линия напрямую, для сравнения (это не режим); «Авто» — "
                L"берёт сервер с лучшим откликом и стабильностью: с переставшего отвечать уходит сразу, а на просто "
                L"более быстрый — когда тот заметно быстрее два замера подряд. Нажать его, когда он горит, — "
                L"остаться на нынешнем сервере, способ по-прежнему выберет Авто; нажать ещё раз — Авто снова "
                L"выберет и сервер.\n\nПравый клик по способу Hysteria 2 — её полоса: подбирать самой или держать "
                L"постоянную."};
      case UiPage::Subscription:
        // Two tabs (12.11.2026): what services gave, and VPS of one's own.
        return {L"Подписки и серверы",
                L"«Подписки» — то, что дали сервисы: ссылка, QR-код или файл с конфигом. «Мои серверы» — свои VPS: "
                L"клиент заходит на них по ssh, проверяет и ставит на них VPN.\n\nВключённые работают вместе: их "
                L"серверы — в общем списке «Серверы».\n\nНажми на запись — имя, обновление, её серверы. Правый "
                L"клик — обновить, копировать ссылку, удалить."};
      case UiPage::Profile: {
        const auto found =
            std::find_if(c.profiles.begin(), c.profiles.end(), [&](const UiProfile& p) { return p.id == profile; });
        if (found == c.profiles.end()) {
          return {L"Конфигурация", {}};
        }
        return {found->name, {}, static_cast<int>(found - c.profiles.begin())};
      }
      case UiPage::Logs: return {L"Журнал", {}};
      case UiPage::Config: {
        // No "?": its tip would fall under the text's window; the line under the text says it instead.
        const auto found =
            std::find_if(c.profiles.begin(), c.profiles.end(), [&](const UiProfile& p) { return p.id == profile; });
        return {found == c.profiles.end() ? std::wstring(L"Конфиг") : L"Конфиг · " + found->name, {}};
      }
      case UiPage::Share:
        // 10.12.2026, his: "не могу поделиться подпиской своего сервера только костылями через джейсон редактор ...
        // надо куар сделать и ссылку".
        return {L"Поделиться",
                L"Ссылки с твоего сервера — их отдаёт packetlab, клиент читает их по ssh, когда открыта эта "
                L"страница, и нигде не сохраняет.\n\n«Подписка» — все протоколы сервера одной ссылкой: приложение "
                L"само подтянет, если на сервере что-то поменяется. «sing-box» — она же для приложения sing-box: "
                L"камера телефона откроет его и добавит профиль. Ключ протокола — один способ, без обновлений: для "
                L"клиентов без подписок. «Telegram» — прокси только для Telegram.\n\nУ кого ссылка, тот ходит через "
                L"твой сервер: отдавай только своим. QR-код спрятан, пока не нажмёшь, — чтобы не попал на "
                L"скриншот или стрим."};
      case UiPage::Settings:
        return {L"Настройки",
                L"Дорога твоего трафика: от этого компьютера до интернета. Нажми на место — под дорогой откроется "
                L"то, что там настраивается; ещё раз — закроется.\n\nКрестик закрывает клиент совсем, чёрточка "
                L"прячет окно в трей. Подключение остаётся и после крестика: им управляет служба.\n\nВсё "
                L"настроенное здесь, конфиги и их история лежат в «Папке данных» — она в «Компьютере»."};
    }
    return {};
  }

  // A card's heading, a "?" after it with `hint`.
  float Heading(Layout& l, const std::wstring& text, float x0, float x1, float y, std::wstring hint = {}) const {
    l.items.push_back(Make(Kind::Heading, {x0, y, x1, y + 28}, text));
    if (!hint.empty()) {
      HintAfter(l, text, heading_.get(), x0, x1, y + 14, std::move(hint));
    }
    return y + 28 + 6;
  }

  // A card of switches, one row each; one with a hint has a "?" after its
  // title and no line under it, unless it has a detail too.
  struct SwitchRow {
    std::wstring title;
    std::wstring detail;  // a state worth a line ("при обрыве..."); empty: the title alone
    std::wstring hint;
    bool on = false;
    UiCommand command = UiCommand::Toggle;
    int index = 0;
    bool enabled = true;
  };
  static SwitchRow Row(std::wstring title, std::wstring hint, bool on, UiCommand command, std::wstring detail = {},
                       int index = 0, bool enabled = true) {
    SwitchRow row;
    row.title = std::move(title);
    row.hint = std::move(hint);
    row.on = on;
    row.command = command;
    row.detail = std::move(detail);
    row.index = index;
    row.enabled = enabled;
    return row;
  }
  float Switches(Layout& l, const std::vector<SwitchRow>& rows, float x0, float x1, float y) const {
    float h = 0;
    for (const SwitchRow& row : rows) {
      h += row.detail.empty() ? kSwitchRow : 60;
    }
    l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
    float top = y;
    for (std::size_t i = 0; i < rows.size(); ++i) {
      const SwitchRow& row = rows[i];
      const float rowHeight = row.detail.empty() ? kSwitchRow : 60;
      if (i > 0) {
        l.items.push_back(Make(Kind::Divider, {x0 + 20, top, x1 - 20, top + 1}));
      }
      Item item = CommandItem(Kind::Switch, {x0 + 4, top + 2, x1 - 4, top + rowHeight - 2}, row.title, nullptr,
                              row.command, row.index);
      item.detail = row.detail;
      item.checked = row.on;
      item.enabled = row.enabled;
      l.items.push_back(std::move(item));
      if (!row.hint.empty()) {
        // Where Kind::Switch draws the title: 16 in, on the row's middle or its top line.
        const float cy = row.detail.empty() ? top + rowHeight / 2 : top + 2 + 10 + 12;
        HintAfter(l, row.title, body_.get(), x0 + 20, x1 - 80, cy, row.hint);
      }
      top += rowHeight;
    }
    return y + h;
  }

  // The routing scheme (03.11.2026 a metro line, his "симуляция веток метро ... ахуенно"; 20.11.2026 a
  // trunk and its branches, his "3"): the mode's switch on top (two keys, ModeKey), its node on the
  // trunk beside it; the trunk down the left in grey - all the traffic - and off it a branch to each
  // way, the rest's last, in the way's colour, ending in an arrow by its name (the block's: the
  // metro's "no entry" sign). A way's name and what goes there by it - chips, a dashed "+" after
  // them (BoardAdd: what can go there, a site typed across the ways); a click on a chip: where it
  // goes instead, or away (ChipMenu); dragged onto another way it goes there (Item::loose, Layout::ways).
  // Each mode keeps its own lists (RoutingSettings); the way everything else goes shows what's named there
  // anyway, quieter (UiChip::idle). What each thing here is, is said (Item::who): it goes to its new place
  // when that changes (Drift). Returns the foot.
  float Board(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    const UiRouting& r = c.routing;
    // The VPN off (20.11.2026, the routing page's audit): none of it works - everything goes directly.
    // An amber line over the scheme says so, its lines go faint, and nothing "just now" is shown.
    const bool off = !c.on;
    const bool live = c.routeDetailed && !off;  // "Подробно" while it runs: what goes each way, the counts
    const int mode = r.finalDirect ? kBucketDirect : kBucketProxy;
    const float left = x0 + kSchemeIndent;
    l.boardLeft = left;
    l.boardRight = x1;
    const std::size_t lines = l.items.size();  // the scheme's lines go in here, under all of it
    // A way's part from one layout to the next. The other mode puts "напрямую" and "через VPN" in each other's
    // place: they'd fly through one another, so there one goes out and the other comes in.
    enum class Part : std::uint8_t { Plate, Trunk, Branch, Name, Aside, TurnOn, Own, Plus, Filters, Shut, Now, More, Chip };
    const auto whose = [&](Part part, int way) {
      const bool swaps = way == kBucketDirect || way == kBucketProxy;
      return Who(Who(Who(kWhoSeed, static_cast<std::uint64_t>(part)), static_cast<std::uint64_t>(way)),
                 swaps ? static_cast<std::uint64_t>(mode) + 1 : std::uint64_t{0});
    };
    const auto chipWho = [](UiChip::Kind kind, std::wstring_view text, std::wstring_view icon) {
      return Who(Who(Who(Who(kWhoSeed, static_cast<std::uint64_t>(Part::Chip)), static_cast<std::uint64_t>(kind)), text),
                 icon);
    };

    // The mode: two keys in a groove, the one on raised, its way's colour under its word, and a line
    // under them of what it means (20.11.2026, his "A": the sentence "Всё идёт [через VPN ▾]" and its
    // menu were a key that read as a heading). Two modes since 0.6.19: "напрямую" alone (only the list
    // «Через VPN» through it) is RoutingFromJson's «в обход блокировок» now.
    struct ModeChoice {
      std::wstring word;
      std::wstring narrow;  // where the groove can't hold both words whole
      const wchar_t* tip;
      int command;  // UiCommand::SetRouteMode's index
      bool on;
    };
    const std::array<ModeChoice, 2> modes = {{
        {L"Всё через VPN", L"Через VPN", L"Всё через сервер VPN, кроме списка «Напрямую»", 0, !r.finalDirect},
        // Sovereign tries each site directly and through the VPN at once, keeps directly what opens (gocore/smart.go).
        {L"В обход блокировок", L"В обход", L"Напрямую, а что не открывается — через VPN", 2, r.smart},
    }};
    l.items.push_back(Make(Kind::ModeTrack, {left, y, x1, y + kModeHeight}));
    const auto groove = static_cast<std::ptrdiff_t>(l.items.size());  // the plate lies here, under both words
    std::optional<Item> plate;
    const float inner = x1 - left - 2 * kModeInset;
    std::array<float, 2> need{};
    bool narrow = false;
    for (int pass = 0; pass < 2; ++pass) {
      for (std::size_t i = 0; i < modes.size(); ++i) {
        need[i] = std::ceil(TextWidth(narrow ? modes[i].narrow : modes[i].word, mode_.get()));
      }
      if (need[0] + need[1] + 4 * 8 <= inner || narrow) {
        break;
      }
      narrow = true;
    }
    // As wide as its word and an even share of what's left, each.
    const float spare = std::max(0.0f, inner - need[0] - need[1]) / 2;
    float kx = left + kModeInset;
    for (std::size_t i = 0; i < modes.size(); ++i) {
      const ModeChoice& m = modes[i];
      const float w = i + 1 == modes.size() ? x1 - kModeInset - kx : need[i] + spare;
      Item key = CommandItem(Kind::ModeKey, {kx, y + kModeInset, kx + w, y + kModeHeight - kModeInset},
                             narrow ? m.narrow : m.word, nullptr, UiCommand::SetRouteMode, m.command);
      key.checked = m.on;
      if (m.on) {
        plate = Make(Kind::ModePlate, key.rect);
        plate->mid = m.command == 2 ? 1.0f : 0.0f;  // the colour at its foot: the VPN's, or direct then the VPN's
        plate->who = Who(kWhoSeed, static_cast<std::uint64_t>(Part::Plate));
      }
      key.tip = m.tip;
      l.items.push_back(std::move(key));
      kx += w;
    }
    if (plate) {
      l.items.insert(l.items.begin() + groove, std::move(*plate));
    }
    const float nodeY = y + kModeHeight / 2;
    y = Paragraph(l, Kind::Caption,
                  r.smart ? L"Напрямую, а что не открывается — само через VPN." : L"Мимо VPN — только список «Напрямую».", left,
                  x1, y + kModeHeight + 8);
    if (off) {
      const std::wstring said = L"VPN выключен — всё напрямую";
      const std::wstring turnOn = L"включить";
      const float saidWidth = std::ceil(TextWidth(said, caption_.get())) + kMutedLamp + 4;
      y += 4;
      Item note = Make(Kind::Muted, {left, y, std::min(x1, left + saidWidth), y + 22}, said);
      note.lamp = 2;
      note.action = ItemAction::Hint;
      note.tip = L"Пока VPN выключен, схема не действует: всё идёт напрямую, как без клиента, и блок ничего не "
                 L"закрывает. Включишь VPN — всё пойдёт по ней.";
      l.items.push_back(std::move(note));
      if (c.hasConfig) {  // (nothing to run: the key would do nothing)
        const float keyWidth = std::ceil(TextWidthNumbers(turnOn, trailing_.get())) + 2;
        float keyX = left + saidWidth + 8;
        if (keyX + keyWidth > x1) {  // narrow: under it, by the words
          keyX = left + kMutedLamp;
          y += 22;
        }
        Item key = CommandItem(Kind::Link, {keyX, y, keyX + keyWidth, y + 22}, turnOn, nullptr, UiCommand::Toggle);
        key.tip = L"Включить VPN";
        l.items.push_back(std::move(key));
      }
      y += 22;
    }
    // No "кроме того, что в списках ниже" under it: the line's end says "всё остальное" (03.11.2026).
    y += 20;
    struct Way {
      const wchar_t* name;
      const wchar_t* where;  // where a thing on it goes, after a dash: "YouTube — через VPN"
      std::wstring hint;
    };
    // By bucket: direct, proxy, block, WARP.
    const std::array<Way, 4> ways = {{
        {L"Напрямую", L"напрямую",
         r.smart ? std::wstring(L"Что названо здесь — мимо VPN, как без него, и без проверки на блокировку. Для банков "
                                L"и сайтов, которым VPN мешает.\n\nВсё остальное клиент пробует напрямую, а что "
                                L"закрыто — пускает через VPN.")
                 : std::wstring(L"Мимо VPN, как без него. Для банков и сайтов, которым VPN мешает.")},
        {L"Через VPN", L"через VPN",
         r.smart ? std::wstring(L"Всегда через сервер VPN, без проверки напрямую. Для сайтов, которые не должны видеть "
                                L"твой настоящий адрес, или тех, что клиент не распознаёт как закрытые.")
                 : std::wstring(L"Через сервер VPN: сайт видит адрес сервера, провайдер — только связь с ним.")},
        {L"Блок", L"в блоке",
         L"Сайт или программа останутся без сети: не откроются ни через VPN, ни напрямую. Например, сайт, который не "
         L"хочешь открывать, или назойливый апдейтер.\n\nРекламу, трекеры, баннеры cookie и вредоносные сайты "
         L"закрывают фильтры: они в «Настройках», там же то, что пропущено мимо них.\n\nОсторожно с «Microsoft»: "
         L"в этот список входят GitHub, Windows Update, OneDrive и Office."},
        {L"Через WARP", L"через WARP",
         L"Через Cloudflare WARP поверх VPN. Для сайтов, которые не пускают с адреса VPN: сайт видит адрес "
         L"Cloudflare.\n\nGoogle его адреса не любит: Gemini и поиск через WARP упрутся в капчу. Не отвечает поверх "
         L"VPN — Sovereign проверит его напрямую и, если там отвечает, пустит так, пока через VPN не пройдёт снова."},
    }};
    const bool warpUp = r.warp && r.warpRegistered;  // else its things go as the rest does
    // The exceptions first, the mode's own way last: the spine runs down to it.
    const std::array<int, 4> order = r.finalDirect
                                         ? std::array<int, 4>{kBucketProxy, kBucketWarp, kBucketBlock, kBucketDirect}
                                         : std::array<int, 4>{kBucketDirect, kBucketWarp, kBucketBlock, kBucketProxy};
    const auto idle = std::count_if(r.board.begin(), r.board.end(), [](const UiChip& chip) { return chip.idle; });
    std::vector<Item> routes;  // the trunk, then the branches over it
    float restY = nodeY;
    for (const int id : order) {
      const Way& way = ways.at(static_cast<std::size_t>(id));
      const bool rest = id == mode;
      const float cy = y + 14;  // the name's line: its station on it
      const float nameWidth = std::ceil(TextWidth(way.name, heading_.get()));
      // Nothing on it (22.12.2026, his "давай" to a tidier scheme): the way is one line, its "+" by the
      // name. Till then a dashed "+ сайт, сервис или программа" a row high stood under each empty way.
      const bool byItself = r.smart && id == kBucketProxy && !r.smartVpn.empty();  // (its quiet chip, below)
      const bool bare = !byItself && std::none_of(r.board.begin(), r.board.end(), [&](const UiChip& chip) {
        return chip.bucket == id && !(rest && chip.idle) && chip.kind != UiChip::Kind::Pass;
      });
      Item head = Make(Kind::Heading, {left, y, left + nameWidth + 4, y + 28}, way.name);
      head.action = ItemAction::Hint;  // a tip, no key
      head.rail = id;
      head.who = whose(Part::Name, id);
      head.tip = rest && idle > 0 ? way.hint + L"\n\n" + RestHint(idle) : way.hint;
      const std::wstring_view butServices = std::ranges::any_of(r.board, &UiChip::vpnMeanwhile)
                                                ? L", а сервисы, которым нужен VPN, — через него."
                                                : L".";
      if (id == kBucketWarp && !r.warp) {
        head.tip += std::format(L"\n\nСейчас WARP выключен: то, что здесь, идёт как всё остальное{}", butServices);
      } else if (id == kBucketWarp && !warpUp && !bare) {
        head.tip += std::format(L"\n\nWARP ещё не включился: ему нужен ключ от Cloudflare, Sovereign берёт его сам и "
                                L"только через VPN. До тех пор то, что здесь, идёт как всё остальное{}",
                                butServices);
      }
      l.items.push_back(std::move(head));
      float top = y + 28;
      // What's said by the name: the rest's "всё, что не попало выше", how WARP goes. Beside it while
      // it fits whole, else a line of its own under it. What the ISP closes "не открывается": "закрыто"
      // is the block's word on this page («фильтры закрыли»), and "заблокированное" just under «Блок»
      // read as if the ads went through the VPN (20.11.2026). The block's count "закрыто с подключения"
      // stood here till 05.12.2026: it was the filters' mostly, they have a line of their own now.
      // WARP with nothing on it: how it goes is no one's concern, unless it doesn't.
      const std::wstring aside = rest && r.smart ? std::wstring(L"всё остальное; что не открывается — через VPN")
                                 : rest           ? std::wstring(L"всё остальное")
                                 : id == kBucketWarp && (!bare || !warpUp || r.warpTone < 0) ? r.warpState
                                                                                             : std::wstring();
      // WARP off with things on it (turned off in the JSON): they go as the rest does, and a key turns it
      // back on - nothing else on the page did (20.11.2026, the routing page's audit).
      const bool warpIdle = id == kBucketWarp && !r.warp && !aside.empty();
      const std::wstring turnOn = L"включить";
      const float turnOnWidth = warpIdle ? std::ceil(TextWidthNumbers(turnOn, trailing_.get())) + 2 : 0.0f;
      const auto turnOnKey = [&](float kx, float ky) {
        Item key = CommandItem(Kind::Link, {kx, ky, kx + turnOnWidth, ky + 22}, turnOn, nullptr, UiCommand::ToggleWarp);
        key.tip = L"Включить WARP: то, что в этом списке, снова пойдёт через него";
        key.who = whose(Part::TurnOn, id);
        l.items.push_back(std::move(key));
      };
      float after = left + nameWidth + 12;  // where the name's line is free: an empty way's "+"
      if (!aside.empty()) {
        const float asideLeft = left + nameWidth + 8;
        // WARP's state has a lamp: green while it answers, amber while it doesn't.
        const int lamp = id == kBucketWarp ? (r.warpTone > 0 ? 1 : r.warpTone < 0 ? 2 : 0) : 0;
        const float lampRoom = lamp > 0 ? kMutedLamp : 0.0f;
        const float asideWidth = std::ceil(TextWidth(aside, caption_.get())) + lampRoom + 4;
        if (asideLeft + asideWidth + (warpIdle ? 8 + turnOnWidth : 0.0f) <= x1) {
          after = asideLeft + asideWidth + 8;
          Item note = Make(Kind::Muted, {asideLeft, y, warpIdle || bare ? asideLeft + asideWidth : x1, y + 28}, aside);
          note.lamp = lamp;
          note.who = whose(Part::Aside, id);
          l.items.push_back(std::move(note));
          if (warpIdle) {
            turnOnKey(after, y + 3);
            after += turnOnWidth + 12;
          }
        } else if (lamp > 0 && !warpIdle && left + asideWidth <= x1) {  // under the name on one line: the lamp stays
          Item note = Make(Kind::Muted, {left, top, x1, top + 18}, aside);
          note.lamp = lamp;
          note.who = whose(Part::Aside, id);
          l.items.push_back(std::move(note));
          top += 18;
        } else {
          const float h = TextHeight(aside, captionWrap_.get(), x1 - left);
          l.items.push_back(Make(Kind::Caption, {left, top, x1, top + h}, aside));
          l.items.back().who = whose(Part::Aside, id);
          top += h;
          if (warpIdle) {
            turnOnKey(left, top);
            top += 22;
          }
        }
      }
      // Its things, then the "+", in rows from the left, wrapped at the right.
      std::vector<std::pair<std::size_t, D2D1_RECT_F>> placed;
      float cx = left;
      float rowTop = top + 8;
      float rowHeight = kTag;  // the tallest of the row: a chip wider than the page wraps
      const auto place = [&](float w, float h) {
        if (cx > left && cx + w > x1) {
          cx = left;
          rowTop += rowHeight + 8;
          rowHeight = kTag;
        }
        rowHeight = std::max(rowHeight, h);
        const D2D1_RECT_F at{cx, rowTop, cx + w, rowTop + h};
        cx += w + 8;
        return at;
      };
      for (std::size_t n = 0; n < r.board.size(); ++n) {
        const UiChip& chip = r.board[n];
        if (chip.bucket != id || (rest && chip.idle) ||
            chip.kind == UiChip::Kind::Pass) {  // (what only goes here anyway: no word of it, the line ends here; a pass: its own row)
          continue;
        }
        // Whole pixels up: a chip as wide as its text to the last float got its
        // last letters trimmed to "…" (brave.exe -> "brave.e…", 30.10.2026).
        const bool counted = live && !chip.detail.empty();  // (the scheme alone: no figure after the name)
        float w = 32 + std::ceil(TextWidth(chip.text, body_.get())) + 12 +
                  (counted ? 8 + std::ceil(TextWidth(chip.detail, caption_.get())) : 0.0f);
        float h = kTag;
        if (w > x1 - left) {  // wider than the page: the whole width, the text wrapped, the detail under it
          w = x1 - left;
          h = ChipWrappedHeight(chip, w);
        }
        placed.emplace_back(n, place(w, h));
      }
      for (const auto& [n, at] : placed) {
        const UiChip& chip = r.board[n];
        Item tag = CommandItem(Kind::Tag, at, chip.text, nullptr, UiCommand::ChipMenu, static_cast<int>(n));
        // What it does, read off its way: "X — way", no verb, that fits "Яндекс" and "Российские сайты"
        // alike ("Российские сайты идёт напрямую" before 0.6.43). A program keeps the sites that have a
        // way of their own; so do the Russian sites - the user's sites, the block's lists and the
        // services go before them (routing.cpp): Яндекс through WARP while they go directly.
        const std::wstring_view meanwhile = chip.vpnMeanwhile ? L"через VPN" : L"как всё остальное";
        tag.tip = id == kBucketWarp && !r.warp  // (WARP off: it doesn't, it goes as the rest does)
                      ? std::format(L"{} — через WARP, но он выключен: пока {}", chip.text, meanwhile)
                  : id == kBucketWarp && !warpUp
                      ? std::format(L"{} — через WARP, но он ещё не включился: пока {}", chip.text, meanwhile)
                  : chip.kind == UiChip::Kind::Russia
                      ? std::format(L"{} — {}, кроме сайтов и сервисов со своим путём{}", chip.text, way.where,
                                    id == kBucketBlock ? L"" : L" и того, что закрывают «Блок» и фильтры")
                  : !chip.icon.empty() && id != kBucketBlock  // (icon: a program's exe)
                      ? std::format(L"{} — {}, кроме сайтов и сервисов, у которых свой путь", chip.text, way.where)
                      : std::format(L"{} — {}", chip.text, way.where);
        if (off) {
          tag.tip += L"\nСейчас VPN выключен: всё идёт напрямую.";
        }
        tag.detail = live ? chip.detail : std::wstring();
        tag.stacked = at.bottom - at.top > kTag + 0.5f;
        tag.text2 = chip.icon;
        tag.logo = chip.logo;
        tag.quiet = chip.idle || (id == kBucketWarp && !warpUp);  // (WARP off: they don't go through it)
        tag.rail = id;
        tag.who = chipWho(chip.kind, chip.text, chip.icon);
        tag.loose = true;
        l.items.push_back(std::move(tag));
      }
      // «В обход блокировок»: what the client sends through the VPN by itself, a race can't
      // see shut (routing.h SmartViaVpnServices) - one quiet chip, the first two named, all
      // of them in its tip. They went there unseen before 0.6.19 (15.11.2026). Pressed, it unfolds: each
      // on its own, to be sent another way as any other thing here (24.12.2026, his "делаем"; till then
      // that took the other way's "+" and its list). One alone needs no fold.
      const bool folds = byItself && r.smartVpn.size() > 1;
      if (folds) {
        const std::size_t named = std::min<std::size_t>(2, r.smartVpn.size());
        std::wstring text;
        std::wstring all;
        for (std::size_t i = 0; i < r.smartVpn.size(); ++i) {
          if (i < named) {
            text += (i > 0 ? L", " : L"") + r.smartVpn[i].second;
          }
          all += (i > 0 ? L", " : L"") + r.smartVpn[i].second;
        }
        if (r.smartVpn.size() > named) {
          text += std::format(L" и ещё {}", r.smartVpn.size() - named);
        }
        const std::wstring title = L"Клиент пускает сам";
        const float shut = std::min(x1 - left, 32 + std::ceil(TextWidth(text, body_.get())) + kFoldKey);
        const float open = std::min(x1 - left, 12 + std::ceil(TextWidth(title, body_.get())) + kFoldKey);
        // Its place is found by the wider of the two: pressed again without moving the hand, it folds.
        D2D1_RECT_F at = place(std::max(shut, open), kTag);
        at.right = at.left + (c.smartOpen ? open : shut);
        cx = at.right + 8;
        Item tag = Make(Kind::Tag, at, c.smartOpen ? title : text);
        tag.text2 = c.smartOpen ? text : title;  // what it says the other way round: one gives way to the other
        tag.checked = c.smartOpen;
        tag.mid = c.smartOpen ? 1.0f : 0.0f;  // (how open it is as it goes, Drift)
        tag.action = ItemAction::ToggleSmart;
        tag.tip = (c.smartOpen ? std::wstring(L"Эти сервисы клиент сам пускает через VPN.")
                               : L"Клиент сам пускает их через VPN: " + all + L".") +
                  L"\n\nНапрямую их не проверить: Telegram и WhatsApp закрыты по адресам, YouTube замедлен, а "
                  L"TikTok, ИИ и стриминги сами не пускают из России.\n\n" +
                  (c.smartOpen ? L"Нажми, чтобы свернуть." : L"Нажми, чтобы увидеть каждый и выбрать ему другой путь.");
        tag.logo = r.smartVpn.front().first;
        tag.who = whose(Part::Own, id);
        tag.quiet = true;
        tag.rail = id;
        l.items.push_back(std::move(tag));
      }
      if (byItself && (c.smartOpen || !folds)) {
        for (std::size_t n = 0; n < r.smartVpn.size(); ++n) {
          const auto& [service, name] = r.smartVpn[n];
          const float w = std::min(x1 - left, 32 + std::ceil(TextWidth(name, body_.get())) + 12);
          Item tag = CommandItem(Kind::Tag, place(w, kTag), name, nullptr, UiCommand::SmartMenu, static_cast<int>(n));
          tag.tip = std::format(L"{} — через VPN: так решил сам клиент.\nНужно иначе — нажми или перетащи на другой путь.",
                                name);
          if (off) {
            tag.tip += L"\nСейчас VPN выключен: всё идёт напрямую.";
          }
          tag.logo = service;
          tag.quiet = true;
          tag.rail = id;
          tag.who = chipWho(UiChip::Kind::Service, name, {});  // the same thing once it has a way of its own
          tag.loose = true;
          l.items.push_back(std::move(tag));
        }
      }
      // The "+": a square after the things; with none, on the name's own line while that has the room.
      // The way everything else goes to has it too (20.11.2026, the routing page's second audit): what's
      // put there is an exception to a list above - one Russian site through the VPN while the rest go
      // directly, a bank directly without the race. Before 0.6.43 an empty one had no "+": such a site
      // took two steps, in by another way's "+" and moved by its chip.
      const bool inLine = bare && after + kTypeRoom <= x1;  // (typed from the "+" on: never over the name)
      {
        const D2D1_RECT_F at = inLine ? D2D1::RectF(after, y, after + kBarePlus, y + kBarePlus) : place(kTag, kTag);
        Item add = CommandItem(Kind::GhostAdd, at, L"", nullptr, UiCommand::BoardAdd, id);
        add.rail = id;
        add.who = whose(Part::Plus, id);
        add.tip = id == kBucketBlock ? std::wstring(L"Отрезать сайт или программу")
                  : !rest         ? std::wstring(L"Добавить сайт, сервис или программу")
                  : r.finalDirect ? std::wstring(L"Добавить то, что пойдёт напрямую без проверки: банки и сайты, "
                                                 L"которым VPN мешает")
                                  : std::wstring(L"Добавить исключение: сайт, который пойдёт через VPN, хоть он и в "
                                                 L"списке выше — например, один российский сайт");
        l.items.push_back(std::move(add));
      }
      // The last line's bottom: what comes under goes from here. (An empty way's line is taller than its words.)
      float foot = inLine ? top - 4 : rowTop + rowHeight;
      // Under the block: what the filters shut besides, and where they are - the settings' "Фильтры"
      // (05.12.2026, his: "давай A сделаем посмотрим че из этого выйдет"): the block is the user's own
      // things only, the filters' chips and their passes ("Не закрывать") went there. Said, or the
      // scheme lies: an ad cut off and no word of it under «Блок». One line, its first word the way
      // there, no count: the stop above has it (23.12.2026).
      if (id == kBucketBlock && (r.blockAds || r.trackers || r.cookieWindows || r.malware)) {
        const auto list = [&](const wchar_t* ads, const wchar_t* cookies, const wchar_t* bad) {
          std::wstring names;
          const auto name = [&](bool on, const wchar_t* what) {
            if (on) {
              names += (names.empty() ? L"" : L", ") + std::wstring(what);
            }
          };
          name(r.blockAds, ads);
          name(r.trackers, L"трекеры");
          name(r.cookieWindows, cookies);
          name(r.malware, bad);
          return names;
        };
        const std::wstring go = L"Фильтры";
        const float goWidth = std::ceil(TextWidth(go, trailing_.get())) + 2;
        const float ly = foot + 6;
        const float goLeft = left - 2;  // (a link's words end at its right: its first letter on the line)
        const float textLeft = goLeft + goWidth + 4;
        std::wstring text = L"закрывают ещё " + list(L"рекламу", L"окна cookie", L"опасные сайты");
        if (textLeft + std::ceil(TextWidth(text, caption_.get())) + 4 > x1) {  // narrow: the names alone
          text = L"— " + list(L"реклама", L"cookie", L"опасные");
        }
        Item link = Make(Kind::Link, {goLeft, ly, goLeft + goWidth, ly + 22}, go);
        link.action = ItemAction::OpenStop;
        link.index = static_cast<int>(UiStop::Filters);
        link.tip = L"Остановка «Фильтры» на дороге: включить и выключить, что пропущено мимо них";
        link.who = whose(Part::Filters, id);
        l.items.push_back(std::move(link));
        l.items.push_back(Make(Kind::Muted, {textLeft, ly, x1, ly + 22}, text));
        l.items.back().who = whose(Part::Shut, id);
        foot = ly + 22;
      }
      // What goes this way just now, off the log: a few sites, the rest counted; "ещё N" opens the log of them.
      // Not the block's (05.12.2026): what it shut just now was the filters' mostly - its line says them.
      const auto& now = c.routeNow.at(static_cast<std::size_t>(id));
      if (live && !now.empty() && id != kBucketBlock) {
        const std::wstring prefix = L"сейчас: ";
        const std::size_t total = now.size() + c.routeNowMore.at(static_cast<std::size_t>(id));
        std::size_t shown = now.size();
        std::wstring text;
        std::wstring more;
        for (; shown >= 1; --shown) {  // as many as the line holds, one at least
          text = prefix;
          for (std::size_t i = 0; i < shown; ++i) {
            text += (i > 0 ? L", " : L"") + now[i];
          }
          more = total > shown ? std::format(L"ещё {}", total - shown) : std::wstring();
          if (!more.empty()) {
            text += L" и";
          }
          const float used = std::ceil(TextWidth(text, caption_.get())) + 4 +
                             (more.empty() ? 0.0f : std::ceil(TextWidthNumbers(more, trailing_.get())));
          if (used <= x1 - left || shown == 1) {
            break;
          }
        }
        const float ly = foot + 6;
        const float linkWidth = more.empty() ? 0.0f : std::ceil(TextWidthNumbers(more, trailing_.get())) + 2;
        // One site longer than the row: cut there, its "ещё N" still inside.
        const float textWidth = std::min(std::ceil(TextWidth(text, caption_.get())) + 4, x1 - left - linkWidth);
        l.items.push_back(Make(Kind::Muted, {left, ly, left + textWidth, ly + 22}, text));
        l.items.back().who = whose(Part::Now, id);
        if (!more.empty()) {
          Item link = Make(Kind::Link, {left + textWidth, ly, left + textWidth + linkWidth, ly + 22}, more);
          link.action = ItemAction::RouteLog;
          link.index = id;
          link.tip = L"Открыть журнал: только такие сайты";
          link.who = whose(Part::More, id);
          l.items.push_back(std::move(link));
        }
        foot = ly + 22;
      }
      // Its branch off the trunk, the rest's too: the trunk runs down to the last one's turn.
      Item route = Make(Kind::Route, {x0, cy - kLineTurn, x0 + kSchemeIndent - 4, cy + kLineTurn});
      route.rail = id;
      route.sub = id == kBucketBlock ? kRouteEnd : kRouteStation;
      route.checked = !off && !now.empty();  // sites went this way just now: its dots run (DrawRoute)
      route.quiet = off;
      route.who = whose(Part::Branch, id);
      routes.push_back(std::move(route));
      restY = cy;
      l.ways.at(static_cast<std::size_t>(id)) = {x0 - 6, y - 6, x1 + 6, foot + 6};
      y = foot + 20;
    }
    // What the client worked out itself in «в обход блокировок»: the sites its first way
    // couldn't open and where they go now - a line each, under the board.
    if (live && r.smart && !r.learned.empty()) {
      const float nameWidth = std::ceil(TextWidth(L"Клиент решил сам", heading_.get()));
      Item head = Make(Kind::Heading, {left, y, left + nameWidth + 4, y + 28}, L"Клиент решил сам");
      head.action = ItemAction::Hint;
      head.tip = L"Сайты, которые напрямую не открылись: клиент проверил сам и пускает их через VPN. "
                 L"Запоминает на 6 часов; потом проверит снова.";
      l.items.push_back(std::move(head));
      std::wstring text;
      for (const std::wstring& line : r.learned) {
        text += (text.empty() ? L"" : L"\n") + line;
      }
      if (r.learnedMore > 0) {
        text += std::format(L"\nи ещё {}", r.learnedMore);
      }
      const float h = TextHeight(text, captionWrap_.get(), x1 - left);
      l.items.push_back(Make(Kind::Caption, {left, y + 32, x1, y + 32 + h}, text));
      y += 32 + h + 20;
    }
    // The trunk: from the mode's node down to the last branch's turn; first, the branches go over it.
    Item spine = Make(Kind::Route, {x0, nodeY, x0 + kSchemeIndent - 4, restY - kLineTurn});
    spine.rail = mode;
    spine.sub = kRouteSpine;
    spine.checked = !off;  // the traffic runs down it
    spine.quiet = off;
    spine.who = Who(kWhoSeed, static_cast<std::uint64_t>(Part::Trunk));
    routes.insert(routes.begin(), std::move(spine));
    l.items.insert(l.items.begin() + static_cast<std::ptrdiff_t>(lines), std::make_move_iterator(routes.begin()),
                   std::make_move_iterator(routes.end()));
    return y - 20;
  }

  // What the hidden things on the way everything else goes to say of
  // themselves (UiChip::idle); empty with none.
  static std::wstring RestHint(std::ptrdiff_t idle) {
    return idle > 0 ? std::wstring(L"Сюда идёт всё, что не названо выше. Названное здесь скрыто: оно шло бы сюда "
                                   L"и без записи, поэтому ничего не меняет. Если переключить режим наверху, "
                                   L"оно появится в своём списке.")
                    : std::wstring();
  }
  float Paragraph(Layout& l, Kind kind, const std::wstring& text, float x0, float x1, float y) const {
    const float indent = kind == Kind::ErrorText ? 28.0f : 0.0f;
    const float h =
        std::max(20.0f, TextHeight(text, kind == Kind::Caption ? captionWrap_.get() : wrap_.get(), x1 - x0 - indent));
    l.items.push_back(Make(kind, {x0, y, x1, y + h}, text, kind == Kind::ErrorText ? kGlyphWarning : nullptr));
    return y + h;
  }

  // Our own title bar (the system's is gone - Impl's WM_NCCALCSIZE): the
  // name on the left, the report and a new version by it; on the right the
  // cross, hiding the window to the tray, and where they belong: on the main
  // screen the log and the settings; on the configurations' list adding one (the
  // clipboard, a QR code, a file) - the main screen has it on its
  // subscription card. Inside the settings they were in the way (he asked
  // them gone, 16.10.2026). A new version found, its key on every page (it
  // was the main screen's banner till 24.10.2026). The rest of it drags the
  // window (WM_NCHITTEST).
  // On an inner page back and the page's name (HeadOf) stand where the icon and the name are; the
  // report goes after the name, as it does after the app's. Returns false when the name (a configuration's) did not
  // fit: the bar says "Конфигурация" and the page carries the name, wrapped.
  bool Caption(Layout& l, const UiContent& c, float width, UiPage page, const PageHead& head,
               UiPage logFrom) const {
    // Keys of one width, the cross's too (it was Windows' 46): their pills
    // (DrawChrome) a step apart, the cross's as far from the window's right
    // edge as from its top. Its cell still runs to the edge - a throw of the
    // mouse into the corner finds it.
    float right = width - 40;  // the next key's right edge, leftwards from the cross
    const auto chrome = [](Item item) {
      item.scrolls = false;
      item.chrome = true;
      return item;
    };
    // The cross closes the client (the connection stays: the service holds
    // it); the dash beside it only puts the window away to the tray.
    Item close = chrome(CommandItem(Kind::IconButton, {right, 0, width, kCaption}, L"Закрыть клиент (подключение останется)",
                                 kGlyphClose, UiCommand::Exit));
    close.tip = L"Закрыть клиент. VPN останется: его держит служба";
    Item hide = chrome(Make(Kind::IconButton, {right - 40, 0, right, kCaption}, L"Свернуть в трей", kGlyphMinimize));
    hide.action = ItemAction::Hide;
    hide.tip = L"Убрать окно в трей. VPN работает дальше";
    right -= 40;
    // The keys between them a step closer (36): on the main screen they,
    // the name, the report and a new version's pill fit into 360.
    constexpr float kKey = 36;
    std::vector<Item> keys;
    const auto page_key = [&](const wchar_t* text, const wchar_t* glyph, UiPage to, const wchar_t* tip) {
      Item key = chrome(Make(Kind::IconButton, {right - kKey, 0, right, kCaption}, text, glyph));
      key.action = ItemAction::Page;
      key.index = static_cast<int>(to);
      key.tip = tip;
      keys.push_back(std::move(key));
      right -= kKey;
    };
    // On the main screen what is opened now and then a click away (the
    // wrench's menu of 17.10 gone, 30.10.2026, his: "журнал и маршруты рядом
    // с шестиренкой"). The log moved to the left, by the report (18.11.2026, his: "журнал на лево"): both
    // are about what went wrong. The routing went into the settings, the last stop of their road (22.12.2026,
    // his: "маршруты в настройки можно перенести опять теперь они вписаться хорошо должны").
    if (page == UiPage::Overview) {
      page_key(L"Настройки", kGlyphSettings, UiPage::Settings,
               L"Настройки: маршруты, фильтры, Kill switch, локальная сеть, обновления");
    }
    // The configurations' ways to add are their tabs' own keys, words beside the icons (12.11.2026:
    // three bare icons in the title said nothing), not the title's.
    if (page == UiPage::Servers) {
      // The test is the title's key, never a line on the page (one pushed the list down and back each
      // round): while a round runs it stays lit and only says so; with nothing to test by - the VPN
      // off - it says why. Neither is pressable then: a press changed nothing and said nothing.
      Item test = chrome(CommandItem(Kind::IconButton, {right - kKey, 0, right, kCaption}, L"Замерить заново",
                                     kGlyphStopwatch, UiCommand::TestDelays));
      test.tip = L"Замерить заново все серверы: отклик, открытие, сайты";
      if (c.delaysTesting) {
        test.checked = true;
        test.action = ItemAction::Hint;
        test.tip = L"Идёт замер…";
      } else if (!c.canTestDelays) {
        test.action = ItemAction::Hint;
        test.tip = L"Замерить заново — сначала включи VPN";
      }
      keys.push_back(std::move(test));
      right -= kKey;
      // `keys` is read backwards: the page in full, then auto, then the test. In full it was only "±"
      // and a figure 2 ms off (05.12.2026, his: "пинг на 2 уменьшается и все") - now it is what the
      // page shows: off, a server's place, its latency and its ways' opening; on, all the rest.
      Item details = chrome(CommandItem(Kind::IconButton, {right - kKey, 0, right, kCaption}, L"Подробно",
                                        kGlyphDiagnostic, UiCommand::ToggleDelayDetails));
      details.checked = c.delaysDetailed;
      details.tip = c.delaysDetailed
                        ? L"Скрыть подробности: у сервера оставить страну, отклик и что с ним не так; "
                          L"у способов — открытие"
                        : L"Показать подробно: адрес, хостинг и провайдера сервера, значки сайтов, скорость "
                          L"способов, разброс отклика и линию без VPN";
      keys.push_back(std::move(details));
      right -= kKey;
      if (c.autoOption >= 0 && static_cast<std::size_t>(c.autoOption) < c.protocols.size()) {
        Item autoKey = chrome(CommandItem(Kind::IconButton, {right - kKey, 0, right, kCaption}, L"Авто",
                                          kGlyphLightning, UiCommand::SetProtocol, c.autoOption));
        // Lit while Auto picks the server too (17.12.2026, his: "а если я хочу только на 1 сервере авто
        // режим, а не из всех"): pressed then, it keeps the server it runs on and goes on picking that
        // server's way (its own auto, AddHostAuto; a lone way is pinned); unlit, Auto picks both again.
        autoKey.checked = c.protocol == c.autoOption;
        const bool idle = c.display == Display::Off || c.display == Display::ServiceDown;
        if (autoKey.checked) {
          const auto at = std::find(c.protocols.begin(), c.protocols.end(), c.autoServer);
          const auto way = static_cast<std::size_t>(at - c.protocols.begin());
          // What it does, not "самый быстрый": it weighs the latency and how steady a server is. One
          // server alone: only its way is Auto's, and there's no server to keep.
          const wchar_t* const picks = c.autoOneHost ? L"Авто выбирает способ" : L"Авто выбирает сервер и способ";
          autoKey.tip = std::wstring(picks) + L": лучший по отклику и стабильности, и сменит его, если он "
                                              L"перестанет работать";
          if (at == c.protocols.end()) {
            autoKey.action = ItemAction::Hint;  // nothing to keep yet
            autoKey.tip += idle ? L".\nВыберет при включении VPN" : L".\nВыберет после первого замера";
          } else if (c.autoOneHost) {
            autoKey.action = ItemAction::Hint;
            autoKey.tip = std::wstring(picks) + (idle ? L" — в прошлый раз " : L" — сейчас ") +
                          WithoutFlagEmoji(OptionTitle(c, way)) +
                          L": лучший по отклику и стабильности, и сменит его, если он перестанет работать";
          } else {
            const int own = HostAutoOf(c, way);
            autoKey.index = own >= 0 ? own : static_cast<int>(way);
            const std::wstring place = ServerPlace(c, way);
            autoKey.tip = std::wstring(L"Авто выбирает сервер и способ — ") + (idle ? L"в прошлый раз " : L"сейчас ") +
                          (place.empty() ? L"" : place + L", ") + WithoutFlagEmoji(OptionTitle(c, way)) +
                          (own >= 0 ? std::wstring(L".\nНажми — останешься на этом сервере, способ по-прежнему "
                                                   L"выберет Авто")
                                    : std::wstring(L".\nНажми — закрепишь этот способ, Авто выключится"));
          }
        } else {
          const bool server = c.protocol >= 0 && IsHostAutoOption(c, static_cast<std::size_t>(c.protocol));
          autoKey.tip = c.protocol < 0 ? L"Нажми — выбирать будет Авто: лучший по отклику и стабильности, и "
                                         L"сменит, если перестанет работать"
                        : server ? L"Сервер выбрал ты, способ выбирает Авто.\nНажми — Авто снова выберет и сервер"
                        : c.autoOneHost
                            ? L"Способ выбрал ты.\nНажми — Авто снова выберет его сам: лучший по отклику и "
                              L"стабильности, и сменит, если перестанет работать"
                            : L"Сервер и способ выбрал ты.\nНажми — Авто снова выберет их сам: лучший по отклику и "
                              L"стабильности, и сменит, если перестанет работать";
        }
        keys.push_back(std::move(autoKey));
        right -= kKey;
      }
    }
    const bool inner = page != UiPage::Overview;
    // By the name: the app's own icon, its name, and the report beside them
    // (his: "сообщить о проблеме около иконки приложения"). On an inner page
    // the report follows the page's name the same way, not the keys on the
    // right (11.11.2026: one place to find it). Its glyph a speech bubble;
    // on a bad day - the kill switch closed the internet - its words too,
    // where they fit.
    Item name = Make(Kind::AppTitle, {12, 0, right - 14, kCaption}, L"Sovereign");
    name.text2 = SelfPath();
    name.scrolls = false;
    float left = 12 + 24 + TextWidth(name.text, caption_.get()) + 6;
    const std::wstring reportWords = L"Сообщить о проблеме";
    const float wideReport = 44 + std::ceil(TextWidth(reportWords, caption_.get()));
    Item report = chrome(CommandItem(Kind::IconButton, {left, 0, left + kKey, kCaption}, reportWords, kGlyphReport,
                                     UiCommand::ReportProblem));
    report.tip = L"Сообщить о проблеме: отчёт без ключей и адресов, его можно прочитать перед отправкой";
    // Where it goes, as far as `reach`: its width.
    const auto placeReport = [&](float at, float reach) {
      const bool loud = c.lockedOut && at + wideReport <= reach;
      const float w = loud ? wideReport : kKey;
      report.rect = {at, 0, at + w, kCaption};
      report.loud = loud;
      report.detail = loud ? reportWords : std::wstring();
      return w;
    };
    if (!inner) {
      left += placeReport(left, right - 4);
    }
    // The log after the report, on the main screen: its key's window lamps (amber) while the screen says
    // something is wrong (Issues: the same words as the banner), and the tip says what.
    std::optional<Item> log;
    if (page == UiPage::Overview) {
      log = chrome(Make(Kind::IconButton, {left, 0, left + kKey, kCaption}, L"Журнал", kGlyphLog));
      log->action = ItemAction::Page;
      log->index = static_cast<int>(UiPage::Logs);
      log->tip = L"Журнал: что делает ядро, ошибки";
      if (const std::vector<Issue> issues = Issues(c); !issues.empty()) {
        log->checked = true;
        log->warn = true;
        log->tip = L"Журнал: " + issues.front().brief + (issues.size() > 1 ? std::format(L" и ещё {}", issues.size() - 1) : L"");
      }
      left += kKey;
    }
    // A new version: the pill after the report, solid accent with its
    // version on it where there's room, the arrow alone where there isn't
    // (DrawChrome). Downloading, a click opens the settings, where the
    // update's state is told in full. Waiting for a quiet moment, a click
    // installs it now.
    // Not on the settings: their first words there say it and have its button - two buttons for one
    // update were one too many (11.11.2026).
    std::optional<Item> update;
    if (page != UiPage::Settings &&
        (c.update == UiUpdate::Available || c.update == UiUpdate::Downloading || c.update == UiUpdate::Waiting)) {
      // On an inner page the arrow alone, left of the report: the room is the page's name's.
      const float wide = 4 + 22 + TextWidth(c.updateVersion, pill_.get()) + 12;
      const float w = !inner && left + wide <= right - 4 ? wide : kKey;
      const float at = inner ? right - kKey : left;
      if (inner) {
        right -= kKey;
      }
      update = chrome(CommandItem(Kind::IconButton, {at, 0, at + w, kCaption}, L"Обновить до " + c.updateVersion,
                                  kGlyphDownload, UiCommand::InstallUpdate));
      update->checked = true;
      if (w > kKey) {
        update->detail = c.updateVersion;
      }
      if (c.update == UiUpdate::Downloading) {
        update->action = ItemAction::OpenStop;
        update->index = static_cast<int>(UiStop::Computer);
        update->tip = DownloadingText(c);
      } else if (c.update == UiUpdate::Waiting) {
        update->tip = L"Версия " + c.updateVersion +
                      L" скачана и поставится, когда компьютер будет свободен. Нажми, чтобы поставить сейчас";
      } else if (!c.updateError.empty()) {
        update->tip = L"Обновление не удалось: " + c.updateError + L". Нажми, чтобы повторить";
      } else {
        update->tip = L"Доступна версия " + c.updateVersion + L". Нажми, чтобы обновить";
      }
    }
    bool whole = true;
    if (inner) {
      // Back on the left edge, a key's cell like the cross's on the right; the
      // name after it, the "?" after the name. A name too long for what's
      // left says "Конфигурация" and goes on the page.
      Item back = chrome(Make(Kind::IconButton, {0, 0, 40, kCaption}, L"Назад", kGlyphBack));
      back.action = ItemAction::Page;
      back.index = static_cast<int>(BackOf(page, logFrom));
      back.tip = L"Назад (Esc)";
      l.items.push_back(std::move(back));
      constexpr float kTitleLeft = 44;
      // The page's name before the keys that are elsewhere too (05.12.2026, 360 wide: "Серверы" had 24
      // of its 70, "Подписки и серверы" 132 of 162): the update's arrow goes first - the main screen and
      // the settings have it - then the "?", its words the name's tip. Only where that makes it fit.
      bool hinted = !head.hint.empty();
      const auto titleRoom = [&] { return right - 8 - kTitleLeft - (hinted ? 6 + kHint : 0.0f) - (4 + kKey); };
      if (const float want = std::ceil(TextWidth(head.title, heading_.get())); want > titleRoom()) {
        const float spare = (update ? kKey : 0.0f) + (hinted ? 6 + kHint : 0.0f);
        if (want <= titleRoom() + spare) {
          if (update) {
            update.reset();
            right += kKey;
          }
          hinted = hinted && want <= titleRoom();
        }
      }
      const float room = titleRoom();
      std::wstring title = head.title;
      if (head.rename >= 0 && std::ceil(TextWidth(title, heading_.get())) > room) {
        title = L"Конфигурация";
        whole = false;
      }
      const float titleWidth = std::min(std::ceil(TextWidth(title, heading_.get())), std::max(room, 0.0f));
      // The report after the name and its "?".
      placeReport(kTitleLeft + titleWidth + 4 + (hinted ? 2 + kHint : 0.0f), right - 4);
      Item named = Make(Kind::Title, {kTitleLeft, 0, kTitleLeft + titleWidth + 4, kCaption}, title);
      named.scrolls = false;
      if (head.rename >= 0) {  // a click on the name renames it
        named.action = ItemAction::EditName;
        named.index = head.rename;
        named.tip = L"Нажми, чтобы переименовать";
      } else if (!hinted) {
        named.tip = head.hint;  // the "?" gave way: its words on the name
      }
      l.items.push_back(std::move(named));
      if (hinted) {
        AddHint(l, kTitleLeft + titleWidth + 6, kCaption / 2, head.hint, false);
      }
    } else {
      name.rect.right = report.rect.left;
      l.items.push_back(std::move(name));
    }
    // Left to right, as Tab goes: the report, the log, the update, the page keys or "+", the cross.
    l.items.push_back(std::move(report));
    if (log) {
      l.items.push_back(std::move(*log));
    }
    if (update) {
      l.items.push_back(std::move(*update));
    }
    for (auto it = keys.rbegin(); it != keys.rend(); ++it) {
      l.items.push_back(std::move(*it));
    }
    l.items.push_back(std::move(hide));
    l.items.push_back(std::move(close));
    return whole;
  }

  // The one screen for every day, top to bottom: the state, what waits for a
  // click (a new subscription), the switch, the server it runs on and
  // where it comes out, and what the quiet protection check found (a banner
  // with its fix). The rest of the window - routing, the log, the kill
  // switch - is in the settings, a key in the title bar.
  float Overview(Layout& l, const UiContent& c, float x0, float x1, float y, float bottom) const {
    // The state is the case's: words only when there's something to say.
    // What's wrong is one quiet line, the whole of it in the log (Issues).
    if (const std::vector<Issue> issues = Issues(c); !issues.empty()) {
      std::wstring brief = issues.front().brief;
      if (issues.size() > 1) {
        brief += std::format(L" и ещё {}", issues.size() - 1);
      }
      Item line = Make(Kind::Banner, {x0, y, x1, y + 40}, brief, kGlyphWarning);
      line.checked = true;
      line.action = ItemAction::Page;
      line.index = static_cast<int>(UiPage::Logs);
      line.tip = L"Подробности — в журнале";
      y = PushBanner(l, std::move(line)) + 8;
    } else if (const std::wstring detail = StateDetail(c); !detail.empty()) {
      const float h = TextHeight(detail, captionWrap_.get(), x1 - x0);
      l.items.push_back(Make(Kind::Caption, {x0, y, x1, y + h}, detail));
      y += h + kGap;
    }

    // What waits for a click: one line each (a new version: a key in the title bar).
    if (AnyWaiting(c)) {
      Item waiting = Make(Kind::Banner, {x0, y, x1, y + 40}, L"Новая версия подписки — выбрать", kGlyphSync);
      waiting.action = ItemAction::Page;
      waiting.index = static_cast<int>(UiPage::Subscription);
      y = PushBanner(l, std::move(waiting)) + 8;
    }

    // Locked out: on, the kill switch holding the internet shut, nothing
    // getting through (main.cpp UpdateLockout) - why, and the way out.
    if (c.lockedOut) {
      y = PushBanner(l, CommandItem(Kind::Banner, {x0, y, x1, y + 40}, L"Открыть интернет без VPN", kGlyphWarning,
                                    UiCommand::OpenWithoutVpn)) + 8;
    }
    // The VPN off, the local network shut all the same: what doesn't open is why, and its way out is the plate.
    if (c.lanGuard && !c.on) {
      Item shut = CommandItem(Kind::Banner, {x0, y, x1, y + kLatencyRow}, L"Локальная сеть закрыта", nullptr,
                              UiCommand::OpenLan);
      shut.text2 = L"открыть";
      shut.detail = ShutOut(c);
      shut.tip = L"Открыть локальную сеть, пока VPN выключен\n\nС включённым VPN она закроется снова. Держать её "
                 L"закрытой и без VPN: Настройки → Сеть";
      shut.rect.bottom = y + BannerHeight(shut, x1 - x0);
      y = shut.rect.bottom + 8;
      l.items.push_back(std::move(shut));
    }
    y = ProtectionBanners(l, c, x0, x1, y);

    y = SubscriptionCard(l, c, x0, x1, y);

    // Nothing to connect with yet: the way to fix that comes first.
    // The first screen: what the clipboard holds is offered as it is ("Добавить
    // подписку с packetlab.tech"); else how to bring one - pasted, a QR code on
    // the screen, a file.
    if (c.profiles.empty()) {
      const bool offer = !c.clipboardOffer.empty();
      const std::wstring hint = offer ? L"В буфере обмена есть " + c.clipboardOffer + L"."
                                      : L"Скопируй ссылку подписки, ключ или конфиг — клиент найдёт его в буфере сам.";
      const float hintH = TextHeight(hint, captionWrap_.get(), x1 - x0 - 32);
      const float h = 12 + 26 + hintH + 12 + kButton + 8 + kButton + 14;
      const float mid = (x0 + x1) / 2;
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
      l.items.push_back(Make(Kind::Text, {x0 + 16, y + 12, x1 - 16, y + 38}, L"Добавь подписку"));
      float top = Paragraph(l, Kind::Caption, hint, x0 + 16, x1 - 16, y + 38) + 12;
      l.items.push_back(CommandItem(Kind::AccentButton, {x0 + 16, top, x1 - 16, top + kButton},
                                    offer ? L"Добавить " + c.clipboardOffer : std::wstring(L"Вставить из буфера"),
                                    kGlyphPaste, UiCommand::PasteSubscription));
      top += kButton + 8;
      Item qr = CommandItem(Kind::Button, {x0 + 16, top, mid - 4, top + kButton}, L"QR-код с экрана", kGlyphQrCode,
                            UiCommand::ScanScreen);
      qr.tip = L"Найти на экране QR-код подписки и добавить её";
      l.items.push_back(std::move(qr));
      l.items.push_back(
          CommandItem(Kind::Button, {mid + 4, top, x1 - 16, top + kButton}, L"Из файла…", kGlyphFile, UiCommand::ImportFile));
      y += h + kGap;
    }

    // The server at the foot; the switch in the middle of what's between:
    // the relic under glass (vitrine.h), as big as the room lets its whole
    // scene be - the spiral's top to the plinth's foot - a light behind it
    // (DrawBackdrop); the traffic is the spiral's own. No words: the glass
    // says the state. The button is the hood.
    // The switch's room no more than its least size wants: more, and two
    // subscriptions on a short window made the page scroll by a few pixels.
    constexpr float kServerCard = 60;
    constexpr float kLeastCase = 130;
    constexpr float kSpan = vitrine::kDrawnBottom - vitrine::kDrawnTop;
    const float serverTop = std::max(y + kLeastCase + 24, bottom - kServerCard);
    const float room = serverTop - y;
    const float scale = std::clamp(std::min((room - 16) / kSpan, (x1 - x0) / 480), 0.2f, 0.5f);
    const float drawnTop = y + std::max(0.0f, (room - kSpan * scale) / 2);
    const D2D1_RECT_F hood = vitrine::HoodBounds();
    VitrinePlace place;
    place.scale = scale;
    place.origin = {(x0 + x1) / 2 - (hood.left + hood.right) / 2 * scale, drawnTop - vitrine::kDrawnTop * scale};
    Item power = CommandItem(Kind::Power, FromScene(place, hood), {}, kGlyphPower, UiCommand::Toggle);
    power.checked = c.on;
    // On, how much goes through the box each way (all of it, as the case's spiral has it).
    power.tip = c.display == Display::On ? L"Отключить VPN\n↓ " + FormatRate(c.down) + L" · ↑ " + FormatRate(c.up)
                : c.on                   ? std::wstring(L"Отключить VPN")
                                         : std::wstring(L"Подключить VPN");
    l.items.push_back(std::move(power));
    l.glow = FromScene(place, vitrine::BoxBounds());
    return ServerCard(l, c, x0, x1, serverTop);
  }

  // What it connects with, over the switch: a card of glass that is a link
  // to the configurations (refreshed, added, switched there; "+" in the
  // title bar adds one too) - every configuration on, the subscriptions
  // first, a line each: its name, till when it's paid (the panel's word, or
  // the user's for their own server: a click - paid again, another date),
  // and only what's wrong besides (a failed refresh, the traffic running
  // out). No buttons: the card says, it doesn't ask. Nothing before there's
  // one on.
  float SubscriptionCard(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    std::vector<std::size_t> shown;
    for (const bool subscription : {true, false}) {
      for (std::size_t i = 0; i < c.profiles.size(); ++i) {
        if (c.profiles[i].enabled && c.profiles[i].subscription == subscription) {
          shown.push_back(i);
        }
      }
    }
    if (shown.empty()) {
      return y;
    }
    // A line's height: the name, and a line more where the traffic runs out. The paid date went into the
    // days' capsule on the right and the failed refresh into the head (18.11.2026, his: "оплачено до и выбор
    // даты в этот овал", "подписка не обновилась сверху").
    constexpr float kHeader = 40;
    constexpr float kLine = 46;
    const auto rowHeight = [&](const UiProfile& p) { return kLine + (p.trafficShare >= 0.8f ? 20.0f : 0.0f); };
    float h = kHeader + 1;
    for (const std::size_t i : shown) {
      h += rowHeight(c.profiles[i]);
    }
    const float left = x0 + 20;  // the content's line (law.md, Grid Logic)
    const float right = x1 - 20;

    Item card = Make(Kind::Card, {x0, y, x1, y + h}, L"Конфигурации");
    card.action = ItemAction::Page;
    card.index = static_cast<int>(UiPage::Subscription);
    card.glass = true;
    // The rows are the link, the head is not: its "+" and its keys are targets of their own, not a corner of
    // a plate that lights from edge to edge (18.11.2026, his: "при наводке подсвечивается все окно, можно
    // мискликнуть по крестику"). No arrow on the rows either: the lit plate says it.
    card.linkTop = y + kHeader + 2;
    card.tip = L"Конфигурации: обновить, выключить отдельные серверы";
    l.items.push_back(std::move(card));

    // The head: how many, a bare "+" after it, and, on a click, the four ways to add another configuration
    // (the clipboard, a QR code, a file, a server of one's own) rolling out to its right, each an icon and
    // a word, its tip the full name (his, 18.11.2026: "плюсик справа от конфигурации при нажатии выкатывает
    // эти кнопки", no circle round it). The label stays while all fits; else it fades as they roll out, and
    // then they lose their words. On the right, what's wrong: a refresh that failed.
    const float open = FoldOf(c.addOpen, c.addFold);
    // No dot between the word and the count (18.11.2026, his: "а че жа точка между словом и 1?").
    const std::wstring labelText = std::format(L"КОНФИГУРАЦИИ  {}", shown.size());
    const float labelWidth = std::ceil(TextWidth(Spaced(labelText), engraved_.get())) + 2;
    constexpr float kPlusZone = 28;   // the "+"'s zone (its ink 11, the zone reaches past it)
    constexpr float kChipHeight = 24;
    constexpr float kChipGap = 4;
    constexpr float kChipSquare = 30;  // a key with no word
    std::array<float, kAddWays.size()> wordChip{};
    float wordsWidth = 0;
    for (std::size_t n = 0; n < kAddWays.size(); ++n) {
      wordChip[n] = 22 + std::ceil(TextWidth(kAddWays[n].word, micro_.get())) + 10;
      wordsWidth += wordChip[n] + (n > 0 ? kChipGap : 0.0f);
    }
    const float plusByLabel = left + labelWidth - 2;  // the zone's left behind the label
    const float plusAtEdge = left - 6;                // ...and with the label gone: its ink on the line 20
    const bool allFits = labelWidth - 2 + kPlusZone + 2 + wordsWidth <= right - left;
    const bool wordy = allFits || kPlusZone - 4 + wordsWidth <= right - left;
    const float plusLeft = allFits ? plusByLabel : plusByLabel + (plusAtEdge - plusByLabel) * open;
    // A square of its own, 28: pointed at, its plate lights alone (the card's no longer does over the head).
    Item plus = Make(Kind::IconButton, {plusLeft, y + 6, plusLeft + kPlusZone, y + kHeader - 6},
                     L"Добавить конфигурацию", kGlyphPlus);
    plus.action = ItemAction::ToggleAdd;
    plus.fold = open;
    plus.tip = c.addOpen ? L"Свернуть"
                         : L"Добавить конфигурацию: из буфера, QR-код с экрана, из файла, свой сервер";
    l.items.push_back(std::move(plus));
    if (open > 0) {
      // They unroll from the "+": each as wide as `open` of its width (a row that stays inside the card
      // whatever the "+"'s place on its way), the keys' insides cut to it.
      float chipLeft = plusLeft + kPlusZone + 2;
      const float chipTop = y + (kHeader - kChipHeight) / 2;
      for (std::size_t n = 0; n < kAddWays.size(); ++n) {
        const AddWay& way = kAddWays[n];
        const float w = (wordy ? wordChip[n] : kChipSquare) * open;
        Item chip = CommandItem(Kind::Chip, {chipLeft, chipTop, chipLeft + w, chipTop + kChipHeight}, way.word,
                                way.glyph, way.command);
        chip.tip = way.tip;
        chip.sub = wordy ? 0 : 1;
        chip.fold = open < 1 ? open : -1.0f;
        l.items.push_back(std::move(chip));
        chipLeft += w + kChipGap * open;
      }
    }
    const float labelGone = allFits ? 0.0f : open;
    if (labelGone < 1) {
      Item label = Make(Kind::Muted, {left, y + 9, left + labelWidth + 4, y + kHeader - 9}, labelText);
      label.engraved = true;
      label.fold = labelGone > 0 ? labelGone : -1.0f;
      l.items.push_back(std::move(label));
    }
    // What's wrong, in the room right of the "+": one failed - which; more - how many; as short as it must
    // be to fit. It's gone while the keys are out.
    std::vector<const UiProfile*> failed;
    for (const std::size_t i : shown) {
      if (c.profiles[i].failed) {
        failed.push_back(&c.profiles[i]);
      }
    }
    if (!failed.empty() && open < 1) {
      const float room = right - (plusByLabel + kPlusZone + 8);
      const std::array<std::wstring, 3> candidates =
          failed.size() == 1
              ? std::array<std::wstring, 3>{failed.front()->name + L": подписка не обновилась",
                                            L"Подписка не обновилась", L"Не обновилась"}
              : std::array<std::wstring, 3>{std::format(L"Подписки не обновились: {}", failed.size()),
                                            std::format(L"Не обновились: {}", failed.size()), L"Не обновились"};
      for (const std::wstring& text : candidates) {
        const float w = kMutedLamp + std::ceil(TextWidth(text, caption_.get())) + 2;
        if (w <= room) {
          Item wrong = Make(Kind::Muted, {right - w, y + 9, right, y + kHeader - 9}, text);
          wrong.warn = true;
          wrong.lamp = 3;
          wrong.fold = open > 0 ? open : -1.0f;
          l.items.push_back(std::move(wrong));
          break;
        }
      }
    }
    l.items.push_back(Make(Kind::Divider, {left, y + kHeader, right, y + kHeader + 1}));

    float top = y + kHeader + 1;
    for (const std::size_t i : shown) {
      const auto index = static_cast<int>(i);
      const UiProfile& p = c.profiles[i];
      const float rowTop = top;
      const float rowHeightNow = rowHeight(p);
      if (i != shown.front()) {
        l.items.push_back(Make(Kind::Divider, {left, rowTop, right, rowTop + 1}));
      }
      // Right to left: the days left, and the name stops short of them.
      const float mid = rowTop + kLine / 2;
      float nameRight = right;
      // The days left in a capsule with the date behind it: pointed at, it says it; the ones whose date
      // is the user's to say (their own server's, or one no panel gives) open the calendar on a click.
      const bool editable = p.paidByHand || p.paidTill.empty();
      std::wstring days;
      int tone = 0;
      if (p.daysLeft >= 0) {
        days = p.daysLeft == 0 ? std::wstring(L"закончилась") : std::format(L"{} {}", p.daysLeft, DaysWord(p.daysLeft));
        tone = p.daysLeft <= 3 ? 2 : p.daysLeft <= 7 ? 1 : 0;
      } else if (p.paidTill.empty()) {
        days = L"Указать дату";
        tone = 3;
      }
      if (!days.empty()) {
        const float w = 22 + std::ceil(TextWidth(days, caption_.get())) + 10;
        const D2D1_RECT_F rect{right - w, mid - 12, right, mid + 12};
        Item capsule = editable ? CommandItem(Kind::Days, rect, days, kGlyphCalendar, UiCommand::PaidMenu, index)
                                : Make(Kind::Days, rect, days, kGlyphCalendar);
        capsule.sub = tone;
        capsule.fold = tone == 3 ? 0.0f : std::clamp(static_cast<float>(p.daysLeft) / 30.0f, 0.06f, 1.0f);
        if (tone == 3) {
          capsule.tip = L"Подписка не говорит, до какого числа оплачено: нажми и укажи";
        } else if (p.paidByHand) {
          capsule.tip = L"Сервер оплачен до " + p.paidTill + L": нажми, чтобы продлить на месяц или указать другую дату";
        } else if (p.paidTill.empty()) {
          capsule.tip = L"Оплата кончается через " + days + L": нажми и укажи, до какого числа оплачено";
        } else {
          capsule.tip = L"Оплачено до " + p.paidTill;
        }
        nameRight = capsule.rect.left - 8;
        l.items.push_back(std::move(capsule));
      }
      // The name, and what kind of configuration it is after it - if there's room.
      const float nameWidth = std::min(TextWidth(p.name, heading_.get()) + 2, nameRight - left);
      l.items.push_back(Make(Kind::Heading, {left, mid - 13, left + nameWidth, mid + 13}, p.name));
      // One's own first: a subscription from one's own server is on "Мои серверы" too (12.11.2026).
      const std::wstring badge = !p.ownHost.empty() ? L"свой сервер" : p.subscription ? L"подписка" : L"свой конфиг";
      const float badgeWidth = TextWidth(badge, caption_.get()) + 2 * kPillPad;
      if (left + nameWidth + 8 + badgeWidth <= nameRight) {
        l.items.push_back(Make(Kind::Pill, {left + nameWidth + 8, mid - 11, left + nameWidth + 8 + badgeWidth, mid + 11},
                               badge));
      }
      if (p.trafficShare >= 0.8f) {
        Item traffic = Make(Kind::Muted, {left, rowTop + kLine - 10, right, rowTop + kLine + 10},
                            L"Трафик: " + p.trafficUsed + L" из " + p.trafficTotal);
        traffic.warn = true;
        l.items.push_back(std::move(traffic));
      }
      top += rowHeightNow;
    }
    return y + h + kGap;
  }

  // The server the box runs on as a card: the flag of where it really is,
  // its name, its network and latency; a click opens the servers. With auto,
  // the server auto picked.
  float ServerCard(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    const float h = 60;
    Item glass = Make(Kind::Card, {x0, y, x1, y + h});
    glass.glass = true;
    l.items.push_back(std::move(glass));
    Item card = Make(Kind::ServerCard, {x0 + 4, y + 2, x1 - 4, y + h - 2}, {}, kGlyphChevron);
    card.action = ItemAction::Page;
    card.index = static_cast<int>(UiPage::Servers);
    if (c.protocols.empty()) {
      // No servers (every configuration or server switched off): the card
      // leads to the configurations, where they are switched on again - not a
      // dead end with nothing to click.
      card.index = static_cast<int>(UiPage::Subscription);
      card.text = c.profiles.empty() ? L"Нет серверов" : L"Выбора сервера нет";
      card.detail = c.profiles.empty() ? L"добавь конфигурацию" : L"включи конфигурацию с серверами";
      l.items.push_back(std::move(card));
      return y + h;
    }
    // The server: the pick, or what auto runs on.
    int shown = c.protocol;
    const bool isAuto = c.protocol >= 0 && c.protocol == c.autoOption;
    // A server taken by hand, its way Auto's (AddHostAuto): the way, or before it's picked the server's first.
    const bool serverAuto = c.protocol >= 0 && IsHostAutoOption(c, static_cast<std::size_t>(c.protocol));
    if ((isAuto || serverAuto) && !c.autoServer.empty()) {
      const auto it = std::find(c.protocols.begin(), c.protocols.end(), c.autoServer);
      shown = it == c.protocols.end() ? c.protocol : static_cast<int>(it - c.protocols.begin());
    }
    for (std::size_t j = 0; serverAuto && shown == c.protocol && j < c.protocols.size(); ++j) {
      if (HostAutoOf(c, j) == c.protocol && !IsHostAutoOption(c, j)) {
        shown = static_cast<int>(j);
      }
    }
    const auto i = static_cast<std::size_t>(std::max(shown, 0));
    // Off, nothing runs: the name stays grey. Auto picks nothing until it's on - its last pick with its
    // network and latency read as if it already ran (20.11.2026); it says what it will do instead.
    const bool idle = c.display == Display::Off || c.display == Display::ServiceDown;
    // A server by hand, its way Auto's, before Auto took one (off, or not measured yet): the server,
    // not one of its ways as if that were picked.
    const bool serverOnly = serverAuto && (idle || c.autoServer.empty());
    std::wstring name = shown >= 0 && i < c.protocols.size() ? OptionTitle(c, i) : std::wstring(L"выбор сервера");
    if (serverOnly) {
      if (std::wstring place = ServerPlace(c, i); !place.empty()) {
        name = std::move(place);
      }
    }
    const UiLocation* location = shown >= 0 && i < c.locations.size() ? &c.locations[i] : nullptr;
    std::wstring country = location != nullptr ? location->country : std::wstring();
    if (country.empty() && c.display == Display::On) {
      country = c.exitCountry;  // where it comes out, until its own lookup is in
    }
    if (country.size() == 2) {
      if (const std::wstring flag =
              FlagEmojiFor(std::string{static_cast<char>(country[0]), static_cast<char>(country[1])});
          !flag.empty()) {
        name = flag + L" " + WithoutFlagEmoji(name);
      }
    }
    card.quiet = idle;
    if (idle && isAuto) {
      card.text = L"Авто";
      card.detail = L"при включении выберет лучший";
      card.tip = L"Выбрать сервер; Авто само берёт лучший по отклику и стабильности";
      if (!c.autoServer.empty()) {
        card.tip += L"\n\nВ прошлый раз выбрал: " + WithoutFlagEmoji(name);
      }
      l.items.push_back(std::move(card));
      return y + h;
    }
    if (idle && serverAuto) {
      card.text = name;
      card.detail = L"способ выберет Авто при включении VPN";
      card.tip = L"Выбрать сервер; на этом способ берёт Авто — лучший по отклику и стабильности";
      if (const auto last = std::find(c.protocols.begin(), c.protocols.end(), c.autoServer);
          last != c.protocols.end()) {
        card.tip += L"\n\nВ прошлый раз выбрал: " +
                    WithoutFlagEmoji(OptionTitle(c, static_cast<std::size_t>(last - c.protocols.begin())));
      }
      l.items.push_back(std::move(card));
      return y + h;
    }
    std::vector<std::wstring> parts;
    if (isAuto) {
      parts.emplace_back(c.autoServer.empty() ? L"авто: выберет после замера" : L"авто");
    } else if (serverAuto) {
      parts.emplace_back(c.autoServer.empty() ? L"способ — авто, выберет после замера" : L"способ — авто");
    }
    // Where the traffic comes out - unless hidden (the right-click menu).
    if (c.display == Display::On && !c.hideExitIp) {
      if (!c.exitIp.empty()) {
        parts.push_back(c.exitIp);
      } else if (c.exitPending) {
        parts.emplace_back(L"определяю IP…");
      }
    }
    if (location != nullptr && !location->isp.empty()) {
      parts.push_back(location->isp);
    }
    if (static_cast<std::size_t>(c.protocol) < c.delays.size()) {
      if (std::wstring delay = DelayLabel(c.delays[static_cast<std::size_t>(c.protocol)], c.delaysDetailed); !delay.empty()) {
        parts.push_back(std::move(delay));
      }
    }
    std::wstring detail;
    for (const std::wstring& part : parts) {
      detail += (detail.empty() ? L"" : L" · ") + part;
    }
    card.text = std::move(name);
    card.detail = detail.empty() ? std::wstring(L"нажми, чтобы выбрать сервер") : std::move(detail);
    card.tip = L"Выбрать сервер; Авто само берёт лучший по отклику и стабильности";
    // What the quiet check found (main.cpp ScheduleProtectionCheck) and how long ago: the place
    // where the checks' page said it, the exit known here anyway.
    if (c.display == Display::On && c.checks.size() > kCheckLeaks) {
      const UiCheck& exit = c.checks[kCheckExit];
      const UiCheck& leaks = c.checks[kCheckLeaks];
      if (exit.status == UiCheck::Status::Running || leaks.status == UiCheck::Status::Running) {
        card.tip += L"\n\nЗащита: проверяю…";
      } else if (exit.status != UiCheck::Status::NotRun) {
        const std::wstring when = c.protectionMinutes < 0   ? std::wstring()
                                  : c.protectionMinutes < 1 ? std::wstring(L" только что")
                                                            : std::format(L" {} мин назад", c.protectionMinutes);
        card.tip += L"\n\nЗащита проверена" + when + L": выход — " + exit.summary + L", утечки — " +
                    (leaks.summary.empty() ? std::wstring(L"—") : leaks.summary) +
                    L". Проверяется сама после подключения, при смене сервера и раз в полчаса.";
      }
    }
    l.items.push_back(std::move(card));
    return y + h;
  }

  // Whether a hoster's domain names the network's owner: "hetzner.com" and "Hetzner Online" -
  // its first label in the owner's letters and digits (or theirs in it), case aside.
  static bool SameCompany(std::wstring_view hoster, std::wstring_view isp) {
    const auto squeeze = [](std::wstring_view s) {
      std::wstring out;
      for (const wchar_t ch : s) {
        if ((ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9')) {
          out.push_back(ch);
        } else if (ch >= L'A' && ch <= L'Z') {
          out.push_back(static_cast<wchar_t>(ch - L'A' + L'a'));
        }
      }
      return out;
    };
    const std::wstring name = squeeze(hoster.substr(0, hoster.find(L'.')));
    const std::wstring owner = squeeze(isp);
    return name.size() >= 3 && !owner.empty() &&
           (owner.find(name) != std::wstring::npos || (owner.size() >= 3 && name.find(owner) != std::wstring::npos));
  }

  // What option `i` is (UiContent::protocolTitles), or its name if that's unknown.
  static std::wstring OptionTitle(const UiContent& c, std::size_t i) {
    if (i < c.protocolTitles.size() && !c.protocolTitles[i].empty()) {
      return c.protocolTitles[i];
    }
    return i < c.protocols.size() ? c.protocols[i] : std::wstring();
  }

  // The servers of the subscription's selector (06.11.2026, docs/design/servers-concept.html): a
  // server is a machine - one card, its latency, a click takes its fastest way; its protocols are
  // ways to it, laid out under the one in use: whether each works here (the dot), how fast it opens
  // a site, how steady its UDP is for games, its speed. The other servers are a line each.

  // "14:32": the local time of `unix` (seconds); empty when it isn't known.
  static std::wstring ClockAt(std::int64_t unix) {
    if (unix <= 0) {
      return {};
    }
    const auto at = static_cast<std::time_t>(unix);
    std::tm local{};
    if (localtime_s(&local, &at) != 0) {
      return {};
    }
    return std::format(L"{}:{:02}", local.tm_hour, local.tm_min);
  }

  // A way said as the page names it: where its server is (the country; the network where that isn't
  // known), the way and its note - "Германия · Hysteria 2, порты 20000-20100". Two "Hysteria 2" on the
  // card, "PFWeb Solutions · Hysteria 2" didn't say which, nor which was "Германия" (20.11.2026). The
  // tag itself where it's not an option of the list.
  // Where way i's server is: its country, else its network; empty while not known.
  static std::wstring ServerPlace(const UiContent& c, std::size_t i) {
    const UiLocation* loc = i < c.locations.size() ? &c.locations[i] : nullptr;
    return loc == nullptr                ? std::wstring()
           : !loc->countryName.empty() ? loc->countryName
           : !loc->country.empty()     ? loc->country
                                       : loc->isp;
  }

  // A lamp and what's wrong, its tip the why; `link` (its text, command or page set; may be null)
  // beside it to put it right - under it where the window is narrow. Routing's "VPN выключен — всё
  // напрямую · включить" the same way.
  float LampLine(Layout& l, const std::wstring& said, std::wstring tip, int lamp, Item* link, float x0, float x1,
                 float y) const {
    const float saidWidth = std::ceil(TextWidth(said, caption_.get())) + kMutedLamp + 4;
    const float keyWidth = link != nullptr ? std::ceil(TextWidthNumbers(link->text, trailing_.get())) + 2 : 0.0f;
    float keyX = x0 + kMutedLamp;  // the link's place: under the words, by them
    float keyY = y + 22;
    if (saidWidth > x1 - x0) {  // longer than the line: the words wrap, without the lamp
      keyY = Paragraph(l, Kind::Caption, said, x0, x1, y);
      keyX = x0;
      l.items.back().action = ItemAction::Hint;
      l.items.back().tip = std::move(tip);
    } else {
      Item note = Make(Kind::Muted, {x0, y, x0 + saidWidth, y + 22}, said);
      note.lamp = lamp;
      note.action = ItemAction::Hint;
      note.tip = std::move(tip);
      l.items.push_back(std::move(note));
      if (x0 + saidWidth + 8 + keyWidth <= x1) {  // room beside them
        keyX = x0 + saidWidth + 8;
        keyY = y;
      }
    }
    if (link == nullptr) {
      return l.items.back().rect.bottom;
    }
    link->rect = {keyX, keyY, keyX + keyWidth, keyY + 22};
    l.items.push_back(std::move(*link));
    return keyY + 22;
  }

  // A banner of the law (wf-spec 52, a Banner without a glyph): its verb's room on the title's line,
  // 8 from the title; its height - min 56, 8 over the title's line of 20, the facts under it wrapped
  // in the padding, 8 under them.
  float BannerVerbWidth(const Item& banner) const {
    return banner.text2.empty() ? 0.0f : std::ceil(TextWidth(banner.text2, caption_.get())) + 2 + 8;
  }
  float BannerFactsHeight(const Item& banner, float width) const {
    return banner.detail.empty() ? 0.0f : TextHeight(banner.detail, captionWrap_.get(), width - 2 * kBannerPad);
  }
  float BannerHeight(const Item& banner, float width) const {
    return std::max(kLatencyRow, std::ceil(8 + 20 + BannerFactsHeight(banner, width) + 8));
  }

  // A banner of a line with a glyph: 40 high, higher where its words need more than one - the way out is said
  // last, and in a narrow window it was what "…" ate. Returns its bottom.
  float PushBanner(Layout& l, Item banner) const {
    const float room = banner.rect.right - banner.rect.left - kBannerWords - kBannerChevron;
    if (TextWidth(banner.text, body_.get()) > room) {
      banner.rect.bottom = banner.rect.top + std::ceil(TextHeight(banner.text, wrap_.get(), room)) + 20;
    }
    const float bottom = banner.rect.bottom;
    l.items.push_back(std::move(banner));
    return bottom;
  }

  // Words over the list and a link after them: on their line where it fits, else under them.
  float NoteWithLink(Layout& l, const std::wstring& said, Item link, float x0, float x1, float y) const {
    const float keyWidth = std::ceil(TextWidthNumbers(link.text, trailing_.get())) + 2;  // drawn so (Kind::Link)
    const float saidWidth = std::ceil(TextWidth(said, caption_.get())) + 2;
    if (saidWidth + 8 + keyWidth <= x1 - x0) {
      l.items.push_back(Make(Kind::Muted, {x0, y, x0 + saidWidth, y + 22}, said));
      link.rect = {x0 + saidWidth + 8, y, x0 + saidWidth + 8 + keyWidth, y + 22};
      l.items.push_back(std::move(link));
      return y + 22;
    }
    y = Paragraph(l, Kind::Caption, said, x0, x1, y);
    link.rect = {x0, y, x0 + keyWidth, y + 22};
    l.items.push_back(std::move(link));
    return y + 22;
  }

  // A configuration's id as the servers' sources carry it (main.cpp: Widen, from UTF-8).
  static std::wstring WideId(const std::string& id) {
    if (id.empty()) {
      return {};
    }
    const int n = MultiByteToWideChar(CP_UTF8, 0, id.data(), static_cast<int>(id.size()), nullptr, 0);
    std::wstring wide(static_cast<std::size_t>(std::max(n, 0)), L'\0');
    if (n > 0) {
      MultiByteToWideChar(CP_UTF8, 0, id.data(), static_cast<int>(id.size()), wide.data(), n);
    }
    return wide;
  }

  float Servers(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    // What stands in the way, over the list (the measuring's key is the title bar's; while it runs the
    // key says so - a line here pushed the list down and back each round).
    const bool idle = c.display == Display::Off || c.display == Display::ServiceDown;
    if (!c.selectError.empty()) {
      y = LampLine(l, c.selectError, L"Как ответило ядро: " + c.selectErrorDetail, 2, nullptr, x0, x1, y) + kGap;
    }
    if (c.display == Display::ServiceDown) {
      y = LampLine(l, L"Служба Sovereign не отвечает",
                   L"Без службы VPN не работает и серверы не проверить. Перезапусти Sovereign; не поможет — "
                   L"«Сообщить о проблеме»",
                   3, nullptr, x0, x1, y) +
          kGap;
    } else if (c.display == Display::Off && !c.protocols.empty()) {
      // A banner of the law, not a lamp (wf-spec 52): the VPN off is one's choice, not trouble - no yellow
      // dot. The whole plate turns it on, its verb where a banner's chevron is: it acts in place, leads
      // nowhere. Under it when the figures are from and where Auto went last (BannerFacts), wrapped.
      // No configuration on: nothing to turn on - no verb, no click.
      Item banner = c.hasConfig ? CommandItem(Kind::Banner, {x0, y, x1, y + kLatencyRow}, L"VPN выключен", nullptr,
                                              UiCommand::Toggle)
                                : Make(Kind::Banner, {x0, y, x1, y + kLatencyRow}, L"VPN выключен");
      banner.text2 = c.hasConfig ? L"включить" : L"";
      banner.detail = BannerFacts(c);
      banner.tip = std::wstring(c.hasConfig ? L"Включить VPN\n\n" : L"") +
                   L"Серверы проверяются через VPN. Цифры ниже — последний замер, пока VPN был включён";
      if (!c.hasConfig) {
        banner.action = ItemAction::Hint;
      }
      banner.rect.bottom = y + BannerHeight(banner, x1 - x0);
      y = banner.rect.bottom + kGap;
      l.items.push_back(std::move(banner));
    } else if (!c.canTestDelays && !c.protocols.empty()) {
      y = Paragraph(l, Kind::Caption,
                    c.display == Display::Error ? L"VPN не запустился — отклик не проверить"
                                                : L"VPN включается — отклик проверю, как поднимется",
                    x0, x1, y) +
          kGap;
    } else if (!c.delayError.empty() && !c.delaysTesting) {
      y = LampLine(l, L"Не удалось начать замер", L"Как ответила служба: " + c.delayError, 2, nullptr, x0,
                   x1, y) +
          kGap;
    }
    if (c.protocols.empty()) {
      // Nothing to pick: where it's put right, not a dead end (ServerCard's way).
      const std::size_t card = l.items.size();
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + 56}));
      const std::wstring said = c.hasConfig ? L"В этой конфигурации нет серверов на выбор"
                                            : L"Ни одна конфигурация не включена";
      Item open = Make(Kind::Link, {}, L"Открыть конфигурации");
      open.action = ItemAction::Page;
      open.index = static_cast<int>(UiPage::Subscription);
      const float bottom = NoteWithLink(l, said, std::move(open), x0 + 16, x1 - 16, y + 17);
      l.items[card].rect.bottom = std::max(y + 56, bottom + 17);  // round the words and the link, however they lay
      return l.items[card].rect.bottom;
    }
    // Auto over every server; or over one's ways (`serverAuto`, AddHostAuto: the server by hand, its
    // way Auto's) - either way the way in use is Auto's (`wayAuto`), not pinned.
    const bool onAuto = c.autoOption >= 0 && c.protocol == c.autoOption;
    const bool serverAuto = c.protocol >= 0 && IsHostAutoOption(c, static_cast<std::size_t>(c.protocol));
    const bool wayAuto = onAuto || serverAuto;
    // The way the traffic goes by now: auto's pick, or the one picked by hand.
    int now = c.protocol;
    if (wayAuto) {
      const auto at = std::find(c.protocols.begin(), c.protocols.end(), c.autoServer);
      now = at == c.protocols.end() ? -1 : static_cast<int>(at - c.protocols.begin());
    }
    // What Auto took and what is pinned, with "вернуть Авто": on the server's card, where the traffic goes
    // (serverRow, Way; wf-spec 47) - not a line over the cards. The VPN off: the banner (BannerFacts).
    const std::vector<std::size_t> order = c.serverOrder.empty() ? ServerOrder(c) : c.serverOrder;
    // One physical server is one row: the exit's address tells them apart; without it, network and
    // country. A way with neither (it doesn't connect, so its exit is never seen) goes with its
    // configuration's other ways when they all reach one server - AnyTLS + ECH failing stood as a
    // server of its own (12.11.2026, his: "почему он отдельно"); else it is a server of its own, and
    // two or more such that don't connect are one row (`dead`).
    const auto groupKey = [&](std::size_t i) -> std::wstring {
      const UiLocation* loc = i < c.locations.size() ? &c.locations[i] : nullptr;
      if (loc != nullptr && !loc->ip.empty()) {
        return loc->ip;
      }
      if (loc != nullptr && !loc->isp.empty()) {
        return loc->country + L"/" + loc->isp;
      }
      return {};
    };
    const auto sourceOf = [&](std::size_t i) {
      return i < c.protocolSources.size() ? c.protocolSources[i] : std::wstring();
    };
    // A configuration's servers on one card under its name (11.12.2026, his screenshot: a subscription's
    // nine servers mixed in with his own server's card - "балаган ... надо групировать ... что все эти
    // сервера к ней пристыкованы были"): the configurations in their list's order, ways of none known
    // last. One configuration: its card without the head.
    struct Server {
      std::wstring key;  // its fold's (serverFolds): the configuration's id, then the address
      std::vector<std::size_t> ways;
      bool dead = false;  // the ways that don't connect and aren't placed, two or more: one row
    };
    struct Section {
      std::wstring source;  // the configuration's id (protocolSources); empty: not known
      int profile = -1;     // its UiContent::profiles index; -1: none
      std::vector<Server> servers;
      std::vector<std::size_t> unplaced;
    };
    std::vector<Section> sections;
    sections.reserve(c.profiles.size() + 1);
    for (std::size_t p = 0; p < c.profiles.size(); ++p) {
      sections.push_back({WideId(c.profiles[p].id), static_cast<int>(p), {}, {}});
    }
    for (const std::size_t i : order) {
      if (i >= c.protocols.size() || static_cast<int>(i) == c.autoOption || IsHostAutoOption(c, i)) {
        continue;
      }
      const std::wstring source = sourceOf(i);
      auto section = std::find_if(sections.begin(), sections.end(), [&](const Section& s) { return s.source == source; });
      if (section == sections.end()) {
        sections.push_back({source, -1, {}, {}});
        section = sections.end() - 1;
      }
      const std::wstring key = groupKey(i);
      if (key.empty()) {
        section->unplaced.push_back(i);
        continue;
      }
      std::wstring full = source;
      full += L'\n';
      full += key;
      const auto server = std::find_if(section->servers.begin(), section->servers.end(),
                                       [&](const Server& s) { return s.key == full; });
      if (server == section->servers.end()) {
        section->servers.push_back({full, {i}, false});
      } else {
        server->ways.push_back(i);
      }
    }
    for (Section& section : sections) {
      // One's own configuration is one server, placed or not: none of its ways ever answered - it's still
      // that server under its name, not a row of ways that don't connect.
      const std::wstring own =
          section.profile >= 0 ? c.profiles[static_cast<std::size_t>(section.profile)].ownHost : std::wstring();
      if (section.servers.empty() && !section.unplaced.empty() && !own.empty()) {
        section.servers.push_back({section.source + L"\n" + own, {}, false});
      }
      const bool oneServer = section.servers.size() == 1 && !section.source.empty();
      std::vector<std::size_t> failing;
      for (const std::size_t i : section.unplaced) {
        if (oneServer) {
          section.servers.front().ways.push_back(i);
        } else if (i < c.delays.size() && c.delays[i].state == UiDelay::State::Failed) {
          failing.push_back(i);
        } else {
          section.servers.push_back({section.source + L"\n#" + c.protocols[i], {i}, false});
        }
      }
      // Ways that don't connect and can't be placed: one row of them, not a server each - three of a
      // subscription's stood among its servers as servers (11.12.2026, his screenshot).
      if (failing.size() == 1) {
        section.servers.push_back({section.source + L"\n#" + c.protocols[failing.front()], failing, false});
      } else if (!failing.empty()) {
        section.servers.push_back({section.source + L"\n#dead", std::move(failing), true});
      }
    }
    std::erase_if(sections, [](const Section& s) { return s.servers.empty(); });
    if (sections.empty()) {
      return y - kGap;
    }
    // A server taken by hand whose way Auto hasn't picked yet (not measured) is the one in use all the same.
    const auto holds = [&](const Server& server) {
      if (now < 0) {
        return serverAuto && std::any_of(server.ways.begin(), server.ways.end(),
                                         [&](std::size_t w) { return HostAutoOf(c, w) == c.protocol; });
      }
      return std::find(server.ways.begin(), server.ways.end(), static_cast<std::size_t>(now)) != server.ways.end();
    };
    // Open: the server the traffic goes to (none yet - the first), and the ones opened by their
    // chevrons to look in without switching (12.11.2026, his: "не могу посмотреть что на сервере не
    // переключившись на него"); folded by it, the one in use too. The ways that don't connect stay
    // folded unless the traffic is on one of them.
    std::wstring openKey;
    for (const Section& section : sections) {
      for (const Server& server : section.servers) {
        if (holds(server) || (openKey.empty() && !server.dead)) {
          openKey = server.key;
        }
      }
    }
    const auto opened = [&](const std::wstring& key, bool byDefault) {
      for (const auto& [at, open] : c.serverFolds) {
        if (at == key) {
          return open;
        }
      }
      return byDefault;
    };
    const bool columns = AnyDelayAnswered(c);
    // "Подробно" (05.12.2026, his: "должна прятать показывать нужную не нужную инфу"): off, a server is
    // where it is and its latency, its ways their opening; on, the facts under its name, every site's
    // mark, the games and speed columns, the latency's spread, the line without the VPN.
    const bool detailed = c.delaysDetailed;
    // The order shown stays put between rounds (Update); a click on a server takes its fastest way by
    // the figures as they are now, not as they were when the list was laid.
    const std::vector<std::size_t> liveOrder = ServerOrder(c);
    const float detailWidth = (x1 - 4) - (x0 + 4) - kHeadName - 16;
    // More than a line under the name (the summary, or facts that wrap): the head grows, the name stays
    // (PlaceHead: the name's line 9 under its top, the detail from 29, 9 under it).
    const auto grow = [&](Item& head) {
      if (const float lines = TextHeight(head.detail, captionWrap_.get(), detailWidth);
          !head.detail.empty() && lines > TextHeight(L"0", captionWrap_.get(), detailWidth) + 1) {
        head.stacked = true;
        head.rect.bottom = std::max(head.rect.bottom, std::ceil(head.rect.top + 29 + lines + 9));
      }
    };
    // A chevron on the head's first line, at the card's right: opens and folds the row (over the head:
    // the later item takes the click).
    const auto chevron = [&](const std::wstring& key, bool expanded, float cy, const wchar_t* openTip) {
      Item it = Make(Kind::IconButton, {x1 - 12 - kServerFold, cy - 14, x1 - 12, cy + 14},
                     expanded ? L"Свернуть" : L"Показать способы", expanded ? kGlyphChevronUp : kGlyphChevronDown);
      it.action = ItemAction::ToggleServer;
      it.text2 = key;
      it.index = expanded ? 1 : 0;
      it.tip = expanded ? L"Свернуть" : openTip;
      l.items.push_back(std::move(it));
    };
    // An open row's ways under the seam (the mockup's 2 px: a dark line and a light one), then a band
    // of 24: when the figures came at the left (SeamText), the columns' heads over the figures where
    // there are any; the ways right under it, row to row. The traffic's ways first (wf-spec 35): the one
    // it goes by, then the one games and calls take when that's another (udpWay); the rest by opening as
    // they come. `carried`: the last of them's bottom, for the rail (0: none).
    float carried = 0;
    // `card`: every way of the server, for its host (CardHost).
    const auto waysUnder = [&](const std::vector<std::size_t>& ways, const std::vector<std::size_t>& card, bool heads,
                               float top) {
      l.items.push_back(Make(Kind::Divider, {x0 + 20, top, x1 - 20, top + 2}));
      top += 2;
      const std::wstring when = SeamText(c, ways);
      if (heads || !when.empty()) {
        // Each head says what its column means when pointed at (20.11.2026: "ИГРЫ" with "нет UDP"
        // under it told him nothing): right-aligned over its figures, a head wider than its
        // column reaching left. Off "Подробно", the opening's alone. Games have no column since
        // S3a: a way says them under its name when they're news.
        static constexpr std::array<std::pair<const wchar_t*, const wchar_t*>, 2> kColumns{{
            {L"ОТКРЫТИЕ", L"Открытие: сколько новый сайт ждёт первого ответа через этот способ. Меньше — "
                          L"быстрее открываются страницы. По нему и порядок способов"},
            {L"СКОРОСТЬ", L"Скорость загрузки через способ: 8 секунд скачивания.\n"
                          L"Пусто — ещё не мерили; «замерить» в этой колонке, когда VPN включён"},
        }};
        const auto cells = WayCells(x1 - 4, 0, 0, detailed);  // their edges; the band's top comes below
        const std::size_t shown = heads ? (detailed ? kColumns.size() : 1) : 0;
        std::array<float, kColumns.size()> widths{};
        float headsLeft = x1 - 20;
        for (std::size_t k = 0; k < shown; ++k) {
          widths.at(k) = std::ceil(TextWidth(Spaced(kColumns.at(k).first), columnHead_.get())) + 2;  // as drawn
          headsLeft = std::min(headsLeft, cells.at(k).right - widths.at(k));
        }
        // The time beside the heads where it fits; else a line of its own over them - "идёт замер · 0 и"
        // was cut by them at 400 (19.12.2026), "первый замер · Авто выберет после него" never fits there.
        if (!when.empty()) {
          const float right = x0 + 44 + std::ceil(TextWidth(when, caption_.get())) + 2;
          l.items.push_back(Make(Kind::Muted, {x0 + 44, top, std::min(right, x1 - 20), top + 24}, when));
          top += right <= headsLeft - 8 || shown == 0 ? 0.0f : 24.0f;
        }
        for (std::size_t k = 0; k < shown; ++k) {
          Item column = Make(Kind::ServerColumns, {cells.at(k).right - widths.at(k), top, cells.at(k).right, top + 24},
                             kColumns.at(k).first);
          column.action = ItemAction::Hint;
          column.tip = kColumns.at(k).second;
          l.items.push_back(std::move(column));
        }
        top += 24;
      }
      const auto rank = [&](std::size_t i) {
        return static_cast<int>(i) == now ? 0 : i < c.delays.size() && c.delays[i].udpWay ? 1 : 2;
      };
      std::vector<std::size_t> sorted = ways;
      std::stable_sort(sorted.begin(), sorted.end(), [&](std::size_t a, std::size_t b) { return rank(a) < rank(b); });
      carried = 0;
      const std::wstring host = CardHost(c, card);
      const bool below = std::ranges::any_of(sorted, [&](std::size_t i) {
        const Item way = WayRow(c, i, host);
        const WayWords words = PlaceWay(way, (x1 - 4) - (x0 + 4), detailed);
        return !way.text2.empty() && (words.stacked || words.noteLine != 0);
      });
      for (const std::size_t i : sorted) {
        top = Way(l, c, i, now, wayAuto, host, below, x0 + 4, x1 - 4, top);
        if (now >= 0 && rank(i) < 2) {
          carried = top;
        }
      }
      return top;
    };
    // The rail (wf-spec 34): the rows the traffic goes by - the server's head and, open, the ways it takes
    // (first: waysUnder) - a line of the VPN's blue on the card's left edge, 8 in from the first one's top
    // and the last one's bottom. Not the configuration's head over it. None with the VPN off: nothing goes
    // by them then.
    const auto rail = [&](float top, float headBottom, bool expanded) {
      if (!idle) {
        const float bottom = expanded && carried > headBottom ? carried : headBottom;
        l.items.push_back(Make(Kind::Rail, {x0, top + 8, x0 + 3, bottom - 8}));
      }
    };
    // The ways that don't connect: a red lamp, how many and why, no figure; their rows under the
    // chevron, each with its own reason.
    const auto deadRow = [&](const Server& server, float top) {
      const bool expanded = opened(server.key, holds(server));
      std::vector<std::wstring> why;
      for (const std::size_t i : server.ways) {
        const std::wstring said = FailedReason(c, i);
        if (!said.empty() && std::find(why.begin(), why.end(), said) == why.end()) {
          why.push_back(said);
        }
      }
      Item head = Make(Kind::Choice, {x0 + 4, top, x1 - 4, top + kLatencyRow}, L"Не подключаются");
      head.index = -1;  // no way's figure or sites
      head.action = ItemAction::Hint;
      head.lamp = 3;
      head.fold = expanded ? 1.0f : 0.0f;
      head.detail = std::format(L"{} {}", server.ways.size(), WaysWord(server.ways.size()));
      for (std::size_t k = 0; k < why.size(); ++k) {
        head.detail += (k == 0 ? L": " : L", ") + why[k];
      }
      grow(head);
      head.tip = L"Эти способы не подключились при последней проверке — где их серверы, не узнать.\n"
                 L"Разверни: у каждого своя причина";
      const float headBottom = head.rect.bottom;
      const float cy = head.rect.top + 19;  // on the name's line (PlaceHead: 9 to 29)
      l.items.push_back(std::move(head));
      chevron(server.key, expanded, cy, L"Показать способы, которые не подключаются");
      const float bottom = expanded ? waysUnder(server.ways, server.ways, false, headBottom) : headBottom;
      if (holds(server)) {
        rail(top, headBottom, expanded);
      }
      return bottom;
    };
    // A server's ways that fail together on one port while others of it answer (PortDiagnoses): under its
    // ways, past the seam, one row says it - "Порт 443 не проходит", what the rest does under it (wf-spec 50)
    // - not a dead row each. Open, a block under a seam (wf-spec 51): the guess (one's own server), which
    // ways, since when and till the next check; paragraphs 8 apart, in 8/20/12/44.
    const auto diagnosis = [&](const std::wstring& serverKey, const UiPortDiagnosis& d, float top) {
      const std::wstring key = serverKey + L"\n#port " + d.port;
      const bool expanded = opened(key, false);
      const bool past = DiagnosisPast(c, d);
      const UiRuns title = DiagnosisTitle(d, past);
      l.items.push_back(Make(Kind::Divider, {x0 + 20, top, x1 - 20, top + 2}));
      top += 2;
      Item row = Make(Kind::Diagnosis, {x0 + 4, top, x1 - 4, top + kLatencyRow}, RunsText(title));
      row.sub = static_cast<int>(title.front().text.size());  // the verdict red from here
      row.detail = DiagnosisSummary(past);
      const float textWidth = (x1 - 4) - (x0 + 4) - kWayLeft - kGroupFold;
      if (const float lines = TextHeight(row.detail, captionWrap_.get(), textWidth);
          lines > TextHeight(L"0", captionWrap_.get(), textWidth) + 1) {
        row.rect.bottom = std::ceil(row.rect.top + 29 + lines + 9);  // as a server's head (grow)
      }
      row.action = ItemAction::ToggleServer;
      row.text2 = key;
      row.index = expanded ? 1 : 0;
      row.fold = expanded ? 1.0f : 0.0f;
      // The core's own words in the tip: the block says what was found, not how the core put it.
      row.tip = expanded ? L"Свернуть" : L"Показать, какие способы и с каких пор";
      if (!d.errors.empty()) {
        row.tip += L"\n\nЯдро:";
        for (const std::wstring& error : d.errors) {
          row.tip += (d.errors.size() == 1 ? L" " : L"\n") + error;
        }
      }
      top = row.rect.bottom;
      l.items.push_back(std::move(row));
      if (!expanded) {
        return top;
      }
      l.items.push_back(Make(Kind::Divider, {x0 + 20, top, x1 - 20, top + 2}));
      top += 2 + 8;
      std::wstring ways;
      for (const std::size_t i : d.ways) {
        ways += (ways.empty() ? L"" : L"\n") + DiagnosisWayText(c, i);
      }
      const float width = (x1 - 20) - (x0 + 44);
      bool first = true;
      // Once a road was walked, what it showed takes the guess's place.
      const std::vector<std::size_t> traced = TracedWays(c, d);
      const bool found = std::ranges::any_of(d.ways, [&](std::size_t i) {
        const WayTrace* trace = ShownTrace(c, i);
        return trace != nullptr && !trace->pending && trace->error.empty();
      });
      for (const std::wstring& paragraph :
           {found ? std::wstring() : DiagnosisGuess(d), ways, FailedSinceText(true, d.since, c.nextCheckAt)}) {
        if (paragraph.empty()) {
          continue;
        }
        top += first ? 0.0f : 8.0f;
        first = false;
        const float h = TextHeight(paragraph, captionWrap_.get(), width);
        l.items.push_back(Make(Kind::Caption, {x0 + 44, top, x1 - 20, top + h}, paragraph));
        top += h;
      }
      for (const std::size_t i : d.ways) {
        const std::wstring whose = traced.size() > 1 ? DiagnosisWayText(c, i) + L":" : std::wstring();
        if (const float bottom = TraceBlock(l, c, i, whose, x0 + 44, x1 - 20, top + 12); bottom > top + 12) {
          top = bottom;
        }
      }
      if (c.canTestDelays && !traced.empty()) {
        Item walk = TraceKey(c, traced.front(), L"проверить, где режут", traced.size() > 1 ? traced[1] : 0);
        // Its words end at its right edge, 2 of slack before them: on the texts' line.
        walk.rect = {x0 + 42, top + 6, x0 + 42 + walk.rect.right, top + 6 + 26};
        top = walk.rect.bottom - 4;
        l.items.push_back(std::move(walk));
      }
      return top + 12;
    };
    // A server: its head - where it is, its latency, the sites' marks - and, open, its ways. `room`: a
    // lone way's head keeps the chevrons' column where another server of its card has one, its
    // figure in one column with theirs. `mine`: a server of the user's own - a diagnosis guesses why.
    const auto serverRow = [&](const Server& server, bool room, int profile, float top) {
      const bool mine = profile >= 0 && !c.profiles[static_cast<std::size_t>(profile)].ownHost.empty();
      const std::vector<std::size_t>& ways = server.ways;
      std::size_t first = ways.front();
      if (const auto best = std::find_if(liveOrder.begin(), liveOrder.end(),
                                         [&](std::size_t i) { return std::find(ways.begin(), ways.end(), i) != ways.end(); });
          best != liveOrder.end()) {
        first = *best;
      }
      const UiLocation* loc = ways.front() < c.locations.size() ? &c.locations[ways.front()] : nullptr;
      // The flag a mark of its own before the name (PlaceHead), not an emoji in it: on the card's
      // line 20, the names of the heads and the ways at one left.
      std::optional<std::size_t> sprite;
      if (loc != nullptr && loc->country.size() == 2) {
        sprite = FlagIndex(std::string{static_cast<char>(loc->country[0]), static_cast<char>(loc->country[1])});
      }
      const int flag = sprite ? static_cast<int>(*sprite) : -1;
      // Its name: where it is - the flag, the country, the city (11.11.2026, his: "флаг, название
      // страны, ip, хостинг, провайдера, задержку до него, а ниже уже протоколы"); under it its
      // address, who hosts it and whose network it's in. Not placed yet: a lone way's own name.
      const bool placed = loc != nullptr && !loc->country.empty();
      std::wstring name;
      if (placed) {
        // The city in Russian where it's known (exit_ip.h CityNameRu); else the country alone and
        // the lookup's English name in the tip - "Германия, Frankfurt am Main" mixed two alphabets.
        // No comma: the city is lighter after the country (DrawItem, wf-spec 37) - "Германия Франкфурт-на-Майне".
        name = loc->countryName.empty() ? loc->country : loc->countryName;
        if (!loc->cityName.empty()) {
          name += L" " + loc->cityName;
        }
      } else if (mine && std::ranges::any_of(sections, [&](const Section& s) {
                   return s.profile == profile && s.servers.size() == 1;
                 })) {
        name = c.profiles[static_cast<std::size_t>(profile)].name;  // one's own: as it was named
      } else {
        name = ways.size() > 1 && loc != nullptr && !loc->ip.empty() ? loc->ip : WithoutFlagEmoji(OptionTitle(c, first));
      }
      // One way: nothing to fold - the way is said under the name, its row (games, speed) in "Подробно"
      // only (11.12.2026, his: "когда 1 протокол всего юзается как то не очень в свернутом виде его скрывать").
      const bool lone = ways.size() == 1;
      const bool expanded = lone ? detailed : opened(server.key, server.key == openKey);
      const std::wstring ip = loc != nullptr && !loc->ip.empty() && !c.hideExitIp && name.find(loc->ip) == std::wstring::npos
                                  ? loc->ip
                                  : std::wstring();
      // The hoster said once: "hetzner.com" over "Hetzner Online" is the same company twice.
      const bool hosterShown = loc != nullptr && !loc->hoster.empty() && !SameCompany(loc->hoster, loc->isp);
      // The way of a lone one by its protocol ("VLESS + REALITY"), where its name isn't that already.
      const std::wstring title = WithoutFlagEmoji(OptionTitle(c, first));
      const bool inUse = holds(server);
      const std::size_t shown = inUse && now >= 0 ? static_cast<std::size_t>(now) : first;
      const UiDelay headDelay = shown < c.delays.size() ? c.delays[shown] : UiDelay{};
      const bool dead = std::ranges::all_of(ways, [&](std::size_t i) {
        return i < c.delays.size() && c.delays[i].state == UiDelay::State::Failed;
      });
      // Picked by hand - the way, or the server with its way left to Auto: said under the traffic's way
      // (Way), folded - in the head's facts, with the way back to Auto (wf-spec 47).
      const bool pinned = inUse && !onAuto && c.autoOption >= 0;
      const bool pinHere = pinned && (!expanded || now < 0);
      // The figure at the right: folded, how fast sites open - by the way in use on the server in use
      // ("закреплён AnyTLS" with Hysteria's 265 beside it was another way's), by the fastest on the rest;
      // the ways' own column stands there once it's open (wf-spec 41); open, none: its rows have theirs.
      const int best = expanded ? -1 : FastestWay(c, inUse && now >= 0 ? std::vector<std::size_t>{shown} : ways);
      const UiDelay bestDelay = best >= 0 ? c.delays[static_cast<std::size_t>(best)] : UiDelay{};
      const bool trouble = best >= 0 && WayToneOf(bestDelay) == WayTone::Warn;
      // Its facts, a line under the name (wf-spec 38, 39): one's own server said so; open - where it is
      // (in "Подробно"; the tip has it always) and the latency Auto picks by; folded - how its ways do, a
      // lone one's way and port. Each whole on its line where it fits, the line broken after a "·": at
      // 342 "PFWeb Solutions" broke in two (05.12.2026).
      UiRuns facts;
      const auto add = [&](const UiRuns& fact) { AddFact(facts, Unbroken(fact, detailWidth)); };
      const auto addLatency = [&] {
        if (headDelay.state == UiDelay::State::Ok) {
          add({{.text = L"отклик "}, {.text = DelayLabel(headDelay, detailed), .ink = UiInk::Value}});
        }
      };
      if (mine && !(pinned && !expanded)) {
        add({{.text = L"свой сервер"}});
      }
      if (expanded) {
        for (const std::wstring& fact : {ip, hosterShown ? loc->hoster : std::wstring(),
                                         loc != nullptr ? loc->isp : std::wstring()}) {
          if (detailed && !fact.empty()) {
            add({{.text = fact}});
          }
        }
        if (dead) {
          add(CardSummary(c, ways));
        } else {
          addLatency();
        }
      } else {
        if (lone && title != name) {
          add({{.text = title}});
        }
        if (pinned) {  // the pin's words take the count's place; that nothing answers stays said
          if (dead || headDelay.state == UiDelay::State::Failed) {
            add({{.text = L"не отвечает", .ink = UiInk::Bad}});
          }
        } else {
          if (lone && first < c.protocolAddresses.size() && !c.protocolAddresses[first].port.empty()) {
            add({{.text = WayPortText(c.protocolAddresses[first])}});
          }
          if (!lone || !trouble) {  // a lone way's trouble is its yellow figure's label
            add(CardSummary(c, ways));
          }
          if (best < 0) {  // it answers, its opening isn't known
            addLatency();
          }
        }
      }
      if (!dead && shown < c.sites.size()) {
        add(SitesText(c.sites[shown]));
      }
      // The server in use: its head's latency and sites are its way's - "50 мс" on it was the first
      // way's, not the one the traffic took - and it takes no click. A click took the first way and
      // left Auto quietly, on a head already lit (20.11.2026, his screenshot): a way is pinned below.
      // A lone way's head is its way's row: Auto's pick there pins it by a click.
      // Auto on one server (17.12.2026): a server of more ways than one has its own auto (AddHostAuto) - a
      // click on its head takes the server and leaves its way to Auto, a way that fails giving way to the
      // next of the same server, never to another; from Auto over all, from a pinned way, from another
      // server alike. Its ways may reach more than one host (a name and an address): the one of most.
      int own = -1;
      if (!lone) {
        std::ptrdiff_t most = 0;
        for (const std::size_t w : ways) {
          const int group = HostAutoOf(c, w);
          const auto count =
              group < 0 ? 0 : std::count_if(ways.begin(), ways.end(), [&](std::size_t o) { return HostAutoOf(c, o) == group; });
          if (count > most) {
            most = count;
            own = group;
          }
        }
      }
      // Taken by hand: by any of its hosts' autos, not only the one of most - a name's ways and an
      // address's are two autos of one server, the pick may be the other.
      const bool ownPicked = serverAuto && std::any_of(ways.begin(), ways.end(), [&](std::size_t w) {
                               return HostAutoOf(c, w) == c.protocol;
                             });
      if (ownPicked) {
        own = c.protocol;
      }
      Item head = CommandItem(Kind::Choice, {x0 + 4, top, x1 - 4, top + kLatencyRow}, name, nullptr,
                              UiCommand::SetProtocol, static_cast<int>(shown));
      head.flag = flag;
      head.text2 = placed ? loc->cityName : std::wstring();
      head.grouped = sections.size() > 1 && !mine;  // one's own has no group's head over it
      head.profile = mine ? profile : -1;
      // Taken but not where Auto's way stands (a way of it among the failing): a click keeps it so, it
      // never pins the first way.
      head.target = ownPicked && inUse ? -1 : own;
      head.checked = inUse;
      head.lone = lone;
      const bool pins = lone && !expanded && wayAuto;
      if (inUse && !pins && head.target < 0) {
        head.action = ItemAction::Hint;  // its tip and menu stay; its command too: DrawItem knows a server's head by it
      }
      head.logos = detailed && !dead;
      if (best >= 0) {
        head.figure = OpenText(bestDelay);
        const COLORREF verdict = ui::ConnectColor(bestDelay);
        head.figureInk = verdict == ui::kDanger ? UiInk::Bad : trouble || verdict == ui::kWarning ? UiInk::Warn : UiInk::Value;
        head.figureOld = bestDelay.stale || !c.canTestDelays;
      }
      // Under the figure, only when it's news (wf-spec 26, 41): what trouble the way has, or that Auto holds
      // on to it though another is a little faster. No room there, or no figure (open): one of the facts.
      std::wstring news = trouble ? WayNote(bestDelay, false) : std::wstring();
      if (news.empty() && !idle) {
        news = HoldNews(c, onAuto && inUse);
      }
      if (!news.empty()) {
        const float line = (x1 - 4) - (x0 + 4) - kHeadName - kWayRight;
        if (best >= 0 && !pinHere &&
            TextWidth(RunsText(facts), caption_.get()) + 16 + TextWidth(news, caption_.get()) + 2 <= line) {
          head.figureNote = news;
        } else {
          add({{.text = news}});
        }
      }
      Item toAuto;
      float backAt = 0;
      if (pinHere) {
        toAuto = BackToAuto(c, serverAuto);
        // The whole of it, else what's pinned alone: a narrow window has no room for the way's words too.
        const std::vector<std::wstring> forms =
            serverAuto || now < 0 ? std::vector<std::wstring>{L"закреплён · способ выбирает Авто", L"сервер закреплён"}
            : lone                ? std::vector<std::wstring>{L"закреплён"}
                   : std::vector<std::wstring>{L"закреплён " + WithoutFlagEmoji(OptionTitle(c, shown)), L"способ закреплён"};
        backAt = AddPin(facts, forms, toAuto.rect.right, detailWidth);
      }
      // A lone way that fails has no row under it folded: "где режут?" where its figure would be.
      const bool traced = lone && !expanded && dead && c.canTestDelays;
      Item trace;
      if (traced) {
        trace = TraceKey(c, first, L"где режут?");
        head.keyRoom = trace.rect.right;
      }
      Say(head, std::move(facts));
      grow(head);
      if (pinHere) {  // on the facts' last line, after them
        const float line = TextHeight(L"0", captionWrap_.get(), detailWidth);
        const float last = head.stacked ? head.rect.top + 29 + TextHeight(head.detail, captionWrap_.get(), detailWidth) - line
                                        : head.rect.top + 29;
        const float left = head.rect.left + kHeadName + backAt;
        toAuto.rect = {left, last - (head.stacked ? 2.0f : 0.0f), left + toAuto.rect.right,
                     head.stacked ? last + line + 2 : head.rect.bottom - 4};
      }
      const std::wstring autoKey = c.autoOption >= 0 ? L" Отдать выбор Авто — кнопка ⚡ вверху" : L"";
      if (lone && !expanded) {
        head.tip = !inUse           ? std::wstring(L"Взять этот сервер") + (wayAuto ? L" (Авто выключится)" : L"")
                   : onAuto && idle ? L"Авто взяло его в прошлый раз; при включении VPN выберет заново.\n"
                                      L"Щелчок закрепит его (Авто выключится)"
                   : onAuto         ? L"Сейчас трафик идёт через этот сервер, его выбрало Авто.\n"
                                      L"Щелчок закрепит его (Авто выключится)"
                   : ownPicked && idle
                       ? L"Сервер закреплён: при включении VPN трафик пойдёт через него, способ выберет Авто.\n"
                         L"Щелчок закрепит этот способ (Авто выключится)"
                   : ownPicked ? L"Сейчас трафик идёт через этот сервер: сервер закреплён, способ выбирает Авто.\n"
                                 L"Щелчок закрепит этот способ (Авто выключится)"
                   : idle           ? L"Закреплён: при включении VPN трафик пойдёт через него." + autoKey
                                    : L"Сейчас трафик идёт через этот сервер, он закреплён." + autoKey;
      } else if (own >= 0) {
        // Taking it keeps Auto on its ways: said what a failure does then, the way to Auto over all.
        const std::wstring stays = L"Щелчок — остаться на нём: способ по-прежнему выберет Авто";
        const std::wstring back = c.autoOption >= 0 ? L" Авто снова выберет и сервер — кнопка ⚡ вверху" : L"";
        head.tip = !inUse           ? std::wstring(L"Взять этот сервер: способ выберет Авто — если способ перестанет "
                                                   L"работать, возьмёт другой способ этого сервера, не другой сервер")
                   : onAuto && idle ? L"Авто взяло его в прошлый раз; при включении VPN выберет заново.\n" + stays
                   : onAuto         ? L"Сейчас трафик идёт через этот сервер, его выбрало Авто.\n" + stays +
                                  L". Закрепить способ — щелчок по нему ниже"
                   : ownPicked && idle
                       ? L"Сервер закреплён: при включении VPN трафик пойдёт через него, способ выберет Авто.\n"
                         L"Закрепить способ — щелчок по нему ниже." + back
                   : ownPicked ? L"Сейчас трафик идёт через этот сервер, он закреплён; способ выбирает Авто — при "
                                 L"сбое возьмёт другой способ этого сервера.\nЗакрепить способ — щелчок по нему ниже." +
                                     back
                   : idle ? L"Закреплён: при включении VPN трафик пойдёт через него.\nЩелчок — способ снова выберет Авто, "
                            L"сервер останется этот. Другой способ — щелчок по нему ниже." + autoKey
                          : L"Сейчас трафик идёт через этот сервер, способ закреплён.\nЩелчок — способ снова выберет "
                            L"Авто, сервер останется этот. Другой способ — щелчок по нему ниже." + autoKey;
      } else {
        head.tip = !inUse            ? std::wstring(L"Взять этот сервер: способ, который быстрее открывает сайты") +
                                           (wayAuto ? L" (Авто выключится)" : L"")
                   : onAuto && idle  ? L"Авто взяло его в прошлый раз; при включении VPN выберет заново.\n"
                                       L"Закрепить способ — щелчок по нему ниже"
                   : onAuto          ? L"Сейчас трафик идёт через этот сервер, способ выбирает Авто.\n"
                                       L"Закрепить способ — щелчок по нему ниже"
                   : idle            ? L"Закреплён: при включении VPN трафик пойдёт через него.\nДругой способ — щелчок "
                                       L"по нему ниже." + autoKey
                                     : L"Сейчас трафик идёт через этот сервер, способ закреплён.\nДругой способ — щелчок "
                                       L"по нему ниже." + autoKey;
      }
      if (lone) {
        const std::wstring note = WayRow(c, first, std::wstring()).text2;
        head.tip += L"\n\nСпособ: " + title + (note.empty() ? L"" : L", " + note);
        if (headDelay.state == UiDelay::State::Failed) {  // no row under it folded: why, and the core's words
          head.tip += L"\nНе отвечает: " + FailedReason(c, first);
          if (!headDelay.error.empty()) {
            head.tip += L"\n\nЯдро: ";
            head.tip += headDelay.error;
          }
        }
      }
      if (const std::wstring label = DelayLabel(headDelay, false); headDelay.state == UiDelay::State::Ok) {
        const std::wstring when = ClockAt(headDelay.measuredAt);
        head.tip += (lone ? L"\n" : L"\n\n") + (L"Отклик " + label) + L" — по нему выбирает Авто" +
                    (best >= 0 ? lone ? L"; справа — открытие: сколько новый сайт ждёт первого ответа"
                                      : L"; справа — открытие самого быстрого способа"
                               : L"") +
                    (when.empty() || (!headDelay.stale && c.canTestDelays) ? L""
                     : c.canTestDelays                                      ? L"\nЗамер в " + when + L", идёт новый"
                                                                            : L"\nЗамер в " + when + L", VPN выключен");
      }
      if (const std::wstring week = lone && first < c.weeks.size() ? WeekTip(c.weeks[first]) : std::wstring();
          !week.empty()) {
        head.tip += L"\n" + week;
      }
      if (placed) {
        head.tip += L"\n\nГде: " + (loc->countryName.empty() ? loc->country : loc->countryName) +
                    (loc->city.empty() ? L"" : L", " + (loc->cityName.empty() ? loc->city : loc->cityName));
      }
      if (!ip.empty()) {
        head.tip += (placed ? L"\n" : L"\n\n") + (L"IP: " + ip);
      }
      if (loc != nullptr && !loc->hoster.empty()) {
        head.tip += L"\nХостинг: " + loc->hoster;
      }
      if (loc != nullptr && !loc->isp.empty()) {
        head.tip += L"\nПровайдер: " + loc->isp;
      }
      if (mine) {
        head.tip += L"\n\nКонфигурация «" + c.profiles[static_cast<std::size_t>(profile)].name + L"»: правый клик — открыть";
      }
      if (shown < c.sites.size() && !c.sites[shown].empty()) {
        // By what they do, not one by one: "открываются: …", then the ones that don't.
        std::wstring sites;
        for (const auto& [state, said] : {std::pair{SiteCheck::State::Ok, L"Открываются: "},
                                          std::pair{SiteCheck::State::Blocked, L"Не пускают отсюда: "}}) {
          std::wstring names;
          for (const UiSite& site : c.sites[shown]) {
            if (site.state == state) {
              names += (names.empty() ? L"" : L", ") + (site.name.empty() ? site.label : site.name);
            }
          }
          if (!names.empty()) {
            sites += L"\n" + (said + names);
          }
        }
        std::wstring silent;
        for (const UiSite& site : c.sites[shown]) {
          if (site.state != SiteCheck::State::Ok && site.state != SiteCheck::State::Blocked) {
            silent += (silent.empty() ? L"" : L", ") + (site.name.empty() ? site.label : site.name);
          }
        }
        if (!silent.empty()) {
          sites += L"\nНе отвечают: " + silent;
        }
        head.tip += L"\n" + sites;
      }
      float headBottom = head.rect.bottom;
      const float chevronY = head.detail.empty() ? std::floor((head.rect.top + head.rect.bottom) / 2) : head.rect.top + 19;
      // A lone one has no chevron; its figure keeps their column (PlaceHead reserves it by `fold`).
      head.fold = !lone ? (expanded ? 1.0f : 0.0f) : room ? 0.0f : -1.0f;
      // The city where it fits: "Германия, Франкфурт-на-Майне" cut at 360 (04.12.2026) - the
      // country alone then, the city stays in the tip's "Где:".
      // Measured whole in the name's weight: the city's lighter one is narrower, a pixel or two to spare.
      const auto nameFits = [&] {
        return TextWidth(head.text, head.grouped ? body_.get() : heading_.get()) <=
               PlaceHead(head, c, head.rect).nameRight - (head.rect.left + kHeadName);
      };
      if (placed && !loc->cityName.empty() && !nameFits()) {
        head.text = loc->countryName.empty() ? loc->country : loc->countryName;
        head.text2.clear();
      }
      // Still no room: the sites' marks give way - "Ger…" by four of them (05.12.2026, 342 wide).
      if (!nameFits()) {
        head.logos = false;
      }
      const D2D1_RECT_F keyAt = PlaceHead(head, c, head.rect).delay;
      l.items.push_back(std::move(head));
      if (pinHere) {
        l.items.push_back(std::move(toAuto));
      }
      if (traced) {
        trace.rect = keyAt;
        l.items.push_back(std::move(trace));
        const float found = TraceBlock(l, c, first, {}, x0 + 44, x1 - 20, headBottom + 2);
        headBottom = found > headBottom + 2 ? found + 10 : headBottom;
      }
      if (!lone) {
        chevron(server.key, expanded, chevronY, L"Показать способы до этого сервера, не переключаясь на него");
      }
      // The ways that fail together on a port are its diagnosis's, not rows of their own - but the one the
      // traffic is pinned to keeps its row for the rail: that port's ways stay rows then.
      std::vector<UiPortDiagnosis> diagnoses = expanded && !lone ? PortDiagnoses(c, ways, mine) : std::vector<UiPortDiagnosis>{};
      std::erase_if(diagnoses, [&](const UiPortDiagnosis& d) {
        return now >= 0 && std::ranges::find(d.ways, static_cast<std::size_t>(now)) != d.ways.end();
      });
      std::vector<std::size_t> listed;
      for (const std::size_t i : ways) {
        if (std::ranges::none_of(diagnoses, [i](const UiPortDiagnosis& d) { return std::ranges::find(d.ways, i) != d.ways.end(); })) {
          listed.push_back(i);
        }
      }
      float bottom = expanded ? waysUnder(listed, ways, columns, headBottom) : headBottom;
      for (const UiPortDiagnosis& d : diagnoses) {
        bottom = diagnosis(server.key, d, bottom);
      }
      if (inUse) {
        rail(top, headBottom, expanded);
      }
      return bottom;
    };
    for (std::size_t s = 0; s < sections.size(); ++s) {
      const Section& section = sections[s];
      const std::size_t card = l.items.size();
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + kLatencyRow}));
      float top = y;
      bool shown = true;
      const UiProfile* profile = section.profile >= 0 ? &c.profiles[static_cast<std::size_t>(section.profile)] : nullptr;
      // One's own server has no configuration's head over it (wf-spec 20): it is the card - its facts say
      // "свой сервер", its chevron folds it, its menu opens the configuration.
      const bool headed = sections.size() > 1 && (profile == nullptr || profile->ownHost.empty());
      if (headed) {
        // The configuration's head: its name, what it is, how many servers and how long it's paid for
        // (GroupFacts); a click folds it, its menu opens the configuration (and refreshes a subscription).
        shown = opened(L"config:" + section.source, true);
        std::size_t servers = 0;
        for (const Server& server : section.servers) {
          servers += server.dead ? server.ways.size() : 1;  // the ones that don't connect are servers too, a row of them
        }
        Item group = Make(Kind::ServerGroup, {x0 + 4, y, x1 - 4, y + kLatencyRow},
                          profile != nullptr ? profile->name : std::wstring(L"Другие"));
        const float textWidth = (x1 - 4) - (x0 + 4) - kGroupText - kGroupFold;
        if (profile != nullptr && profile->subscription) {
          Say(group, GroupFacts(servers, profile->daysLeft));
        } else {
          Say(group, {{.text = (profile == nullptr ? std::wstring() : std::wstring(L"конфигурация · ")) +
                               std::format(L"{} {}", servers, ServersWord(static_cast<std::int64_t>(servers)))}});
        }
        if (const float lines = TextHeight(group.detail, captionWrap_.get(), textWidth);
            lines > TextHeight(L"0", captionWrap_.get(), textWidth) + 1) {
          group.rect.bottom = std::ceil(group.rect.top + 29 + lines + 9);  // as a server's head (grow)
        }
        group.action = ItemAction::ToggleServer;
        group.text2 = L"config:" + section.source;
        group.index = shown ? 1 : 0;
        group.fold = shown ? 1.0f : 0.0f;
        group.sub = section.profile;
        group.tip = std::wstring(shown ? L"Свернуть" : L"Показать её серверы") +
                    (profile == nullptr     ? L""
                     : profile->subscription ? L"\nПравый клик — открыть конфигурацию, обновить подписку"
                                             : L"\nПравый клик — открыть конфигурацию");
        top = group.rect.bottom;
        l.items.push_back(std::move(group));
      }
      const bool room = std::any_of(section.servers.begin(), section.servers.end(),
                                    [](const Server& server) { return !server.dead && server.ways.size() > 1; });
      for (std::size_t v = 0; shown && v < section.servers.size(); ++v) {
        if (headed || v > 0) {  // the servers apart by the seam, the head from them too
          l.items.push_back(Make(Kind::Divider, {x0 + 20, top, x1 - 20, top + 2}));
          top += 2;
        }
        const Server& server = section.servers[v];
        top = server.dead ? deadRow(server, top) : serverRow(server, room, section.profile, top);
      }
      l.items[card].rect.bottom = top;
      y = top + (s + 1 < sections.size() ? kGap : 0.0f);
    }
    if (!detailed) {
      return y;
    }
    const float under = y + 2 * kGap;
    const float direct = WeekBestLine(l, c, x0, x1, under);
    const float bottom = DirectWay(l, c, x0, x1, direct);
    // With nothing to say of the line without the VPN the week's words are the last there.
    return direct > under ? (std::max)(bottom, direct - kGap) : bottom;
  }

  // The way that did best over the week (way_history.h), under the servers: the figures above are of this
  // minute. Where the next line goes.
  float WeekBestLine(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    const std::wstring said = WithoutFlagEmoji(WeekLine(c));
    if (said.empty()) {
      return y;
    }
    const float bottom = Paragraph(l, Kind::Caption, said, x0, x1, y);
    l.items.back().action = ItemAction::Hint;
    l.items.back().tip = L"По проверкам раз в два часа, пока VPN включён: сколько в среднем ждать первого ответа нового "
                         L"сайта, сколько запросов потерялось и сколько раз способ не ответил. По каждому способу — в "
                         L"его подсказке";
    return bottom + kGap;
  }

  // The line itself, without the VPN, under the servers: its figures beside theirs tell a slow server
  // from a slow line (the checks' page measured only the tray's own way, which in "only what's
  // chosen" is this one - "—" beside a VPN that worked, 11.11.2026). A line of words, not a row among
  // the servers' ways: there it read as a mode to pick (03.12.2026) - "Без VPN, для сравнения:
  // открытие 90 мс · 94 Мбит/с", what isn't known left out (the games went with their column, S3a). Its speed key needs no
  // round's answer: where sites don't open directly (a white list) a run still says what the line
  // carries.
  float DirectWay(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    const UiDelay& delay = c.directSpeed;
    // Each figure whole, the line broken only after a "·": "±5 мс" stood alone under "игры" (05.12.2026, 342).
    std::wstring figures;
    const auto add = [&figures](std::wstring part) {
      std::replace(part.begin(), part.end(), L' ', kNbsp);
      figures += (figures.empty() ? std::wstring() : std::wstring{kNbsp} + L"· ") + part;
    };
    if (const std::wstring open = OpenText(delay); !open.empty()) {
      add(L"открытие " + open);
    }
    const bool canMeasure = c.canTestDelays && !delay.measuring;
    if (const std::wstring speed = SpeedText(delay); !speed.empty() && !canMeasure) {
      add(speed);  // else the key carries it
    }
    std::wstring note;
    if (delay.state == UiDelay::State::Failed) {
      note = L"напрямую не открывается";
    }
    if (!delay.speedError.empty()) {
      note += (note.empty() ? L"" : L" · ") + (L"замер не вышел: " + delay.speedError);
    }
    if (figures.empty() && !canMeasure && note.empty()) {
      return y - 2 * kGap;  // nothing to compare with: no line
    }
    const std::wstring lead = L"Без VPN, для сравнения";
    const std::wstring tip = L"Твоя линия без VPN — для сравнения скорости; это не режим";
    // A line of words its own width, the tip on it.
    const auto words = [&](const std::wstring& said, float top) {
      Item line = Make(Kind::Muted, {x0, top, x0 + std::ceil(TextWidth(said, caption_.get())) + 2, top + 22}, said);
      line.action = ItemAction::Hint;
      line.tip = tip;
      l.items.push_back(std::move(line));
    };
    // The figures from `top`, then `keyWidth` of key after them where it fits: on their line, wrapped
    // where they fill it, the key under them. Where the key goes.
    const auto figuresAt = [&](const std::wstring& said, float keyWidth, float top) {
      const float saidWidth = std::ceil(TextWidth(said, caption_.get()));
      if (saidWidth + 2 + keyWidth <= x1 - x0) {
        words(said, top);
        return D2D1_POINT_2F{x0 + saidWidth + 2, top};  // the words' own rectangle's edge: no overlap
      }
      std::wstring wrapped = said;
      wrapped.erase(wrapped.find_last_not_of(std::wstring{L" ·:"} + kNbsp) + 1);
      const float under = Paragraph(l, Kind::Caption, wrapped, x0, x1, top);
      l.items.back().action = ItemAction::Hint;
      l.items.back().tip = tip;
      return D2D1_POINT_2F{x0, under};
    };
    // On one line where it all fits; else the lead on a line of its own, what it found under it.
    Item key = MeasureKey(c, delay, {}, kDirectWay, L"без VPN");
    const float keyWidth = canMeasure ? std::ceil(TextWidthNumbers(key.text, trailing_.get())) + 2 : 0.0f;  // drawn so (Kind::Link)
    const std::wstring rest = canMeasure && !figures.empty() ? figures + std::wstring{kNbsp} + L"· " : figures;
    const std::wstring one = lead + (rest.empty() && !canMeasure ? L"" : L": " + rest);
    D2D1_POINT_2F at{};
    if (std::ceil(TextWidth(one, caption_.get())) + 2 + keyWidth <= x1 - x0 || rest.empty()) {
      at = figuresAt(one, keyWidth, y);
    } else {
      words(lead + L":", y);
      at = figuresAt(rest, keyWidth, y + 22);
    }
    float bottom = at.y + (canMeasure || at.x > x0 ? 22.0f : 0.0f);
    if (canMeasure) {
      key.rect = {at.x, at.y, at.x + keyWidth, at.y + 22};
      l.items.push_back(std::move(key));
    }
    if (!note.empty()) {
      bottom = Paragraph(l, Kind::Caption, note, x0, x1, bottom);
      l.items.back().warn = true;
    }
    return bottom;
  }

  // The columns of a way, right to left from its row's `right`: what a new site waits (ОТКРЫТИЕ),
  // the speed (СКОРОСТЬ) - their right edges and widths. The figures end 28 short of the card's
  // line 20 (the row is 4 in): kWayRight. Games went from a column of their own to the line under
  // the way, when they're news (servers redesign S3a, wf-spec 23).
  static constexpr float kWayOpen = 46;
  static constexpr float kWaySpeed = 84;  // "250 Мбит/с…" with digits of one width
  static constexpr float kWaySplit = 6;
  static constexpr float kWayRight = 44;
  static constexpr float kWayText = 16;  // a line of words across the row ends on the card's line 20
  static constexpr float kWayLeft = 40;  // the name's left, after the dot: the card's 44, as the heads' names
  static constexpr float kWayRow = 34;   // a way's row of one line; with a second, 44 and up
  static constexpr float kWayLine = 20;  // a line of a way: its name, its figures
  static constexpr float kWayNote = 18;  // a line of words under it: its note, what's wrong
  // Off "Подробно" (`all` false) the opening alone, at the edge; the speed's cell empty there.
  static std::array<D2D1_RECT_F, 2> WayCells(float right, float top, float bottom, bool all) {
    const float speed = right - kWayRight;
    if (!all) {
      return {D2D1_RECT_F{speed - kWayOpen, top, speed, bottom}, D2D1_RECT_F{speed, top, speed, bottom}};
    }
    const float open = speed - kWaySpeed - kWaySplit;
    return {D2D1_RECT_F{open - kWayOpen, top, open, bottom}, D2D1_RECT_F{speed - kWaySpeed, top, speed, bottom}};
  }
  static float WayColumnsWidth(bool all) {
    return all ? kWayOpen + kWaySplit + kWaySpeed + kWayRight : kWayOpen + kWayRight;
  }

  // Where a way's words go - Way lays the row out by it, DrawWay draws by it, Describe checks by it.
  // The name and its note left of the figures where they fit; else the name there with the note on a
  // line of its own under it; else the name on a line of its own over the figures (stacked), the note
  // after it, or left of the figures, or on a line of its own under the name. Nothing is cut. Which way
  // the traffic takes is the rail's to say (Kind::Rail): the badges "сейчас" and "закреплён" went with
  // the redesign (wf-spec 34).
  struct WayWords {
    bool stacked = false;
    int noteLine = 0;  // 0: after the name, 1: left of the figures, 2: a line of its own
    float nameWidth = 0;
    float noteWidth = 0;
  };
  WayWords PlaceWay(const Item& it, float width, bool all) const {
    WayWords p;
    p.nameWidth = std::ceil(TextWidth(it.text, body_.get())) + 2;
    p.noteWidth = it.text2.empty() ? 0.0f : std::ceil(TextWidth(it.text2, caption_.get())) + 2;
    const float head = p.nameWidth;
    const float tail = p.noteWidth > 0 ? 8 + p.noteWidth : 0.0f;
    const float beside = width - kWayLeft - WayColumnsWidth(all) - 8;  // left of the figures
    if (!it.noteBelow && head + tail <= beside) {
      return p;
    }
    // The name by the figures, the note on a line of its own under it: "185 мс"
    // alone on a second line read as a row of its own (05.12.2026, off "Подробно").
    if (tail > 0 && head <= beside && p.noteWidth <= width - kWayLeft - kWayText) {
      p.noteLine = 2;
      return p;
    }
    p.stacked = true;
    if (!it.noteBelow && head + tail <= width - kWayLeft - kWayText) {
      return p;
    }
    p.noteLine = p.noteWidth <= beside ? 1 : 2;
    return p;
  }
  // A way's lines laid out by `p` from its row's top, each line's top: the name's; the note's on a
  // line of its own (noteLine 2); the figures' (the name's unless stacked); what's wrong (`detail`)
  // last. The row is kWayRow high for one line, the lines and 3 over and under them for more - the
  // mockup's 34 and 44 - with the lines in its middle.
  struct WayLines {
    float first = 0;
    float note = 0;
    float figures = 0;
    float detail = 0;
    float bottom = 0;
  };
  // The lines of what's said under a way's name: a "\n" where the pin's words had no room (AddPin).
  static int DetailLines(const Item& it) {
    return it.detail.empty() ? 0 : 1 + static_cast<int>(std::ranges::count(it.detail, L'\n'));
  }
  static WayLines WayLinesOf(const WayWords& p, int details, float top) {
    const float content = kWayLine + (p.noteLine == 2 ? kWayNote : 0.0f) + (p.stacked ? kWayLine : 0.0f) +
                          static_cast<float>(details) * kWayNote;
    const float height = std::max(kWayRow, content + 6);
    WayLines lines;
    float y = top + std::floor((height - content) / 2);
    lines.first = y;
    y += kWayLine;
    if (p.noteLine == 2) {
      lines.note = y;
      y += kWayNote;
    }
    lines.figures = p.stacked ? y : lines.first;
    y += p.stacked ? kWayLine : 0.0f;
    lines.detail = y;
    lines.bottom = top + height;
    return lines;
  }

  // A server's head (Choice) laid out - DrawItem draws by it, Describe checks by it: the line of its
  // name, its flag before it, the figure's cell at the right (empty: none) and its label's under it, the
  // sites' marks left to right from sitesLeft, the name up to nameRight.
  struct ServerHead {
    D2D1_RECT_F line{};
    D2D1_RECT_F flag{};
    D2D1_RECT_F delay{};
    D2D1_RECT_F note{};
    float sitesLeft = 0;
    float nameRight = 0;
  };
  ServerHead PlaceHead(const Item& it, const UiContent& c, D2D1_RECT_F r) const {
    ServerHead h;
    // The mockup's head, 56 high: with a detail the name's line 20 9 under its top, the detail's lines
    // of 18 under it (a detail that wrapped makes the head taller, the first line stays); without one
    // the name's line in the middle.
    const bool two = !it.detail.empty() || !it.figureNote.empty();
    const float mid = std::floor((r.top + r.bottom) / 2);
    h.line = two ? D2D1_RECT_F{r.left, r.top + 9, r.right, r.top + 29} : D2D1_RECT_F{r.left, mid - 10, r.right, mid + 10};
    // The flag on the card's line 20, 16 x 12 on the name's capitals (the mockup's 13 and 21 from the top).
    const float flagTop = h.line.top + (two ? 4.0f : 3.0f);
    h.flag = {r.left + kHeadFlag, flagTop, r.left + kHeadFlag + 16, flagTop + 12};
    // The figure ends where the ways' figures end, a chevron or not (its place is kept). Its own width,
    // right-aligned at one edge: a column of 80 for "310 мс" cut the names of the 360-wide window
    // ("AnyTLS · Финлянд…", 04.12.2026).
    const float right = r.right - kWayRight;
    const float figure = it.figure.empty() ? it.keyRoom : std::ceil(TextWidthNumbers(it.figure, delay_.get())) + 2;
    h.delay = {right - figure, h.line.top, right, h.line.bottom};
    const float note = it.figureNote.empty() ? 0.0f : std::ceil(TextWidth(it.figureNote, caption_.get())) + 2;
    h.note = {right - note, h.line.bottom, right, r.bottom - 4};
    // The sites' marks 12 after the name, left to right (wf-spec 40); 16 before the figure.
    const auto sites = static_cast<float>(HeadSites(it, c).size());
    h.nameRight = (figure > 0 ? right - figure - 16 : right) - (sites > 0 ? sites * (kSiteIcon + 6) - 6 + 12 : 0.0f);
    h.sitesLeft = std::min(r.left + kHeadName + std::ceil(HeadNameWidth(it)), h.nameRight) + 12;
    return h;
  }
  // A server's name as it's drawn: its city lighter after the country.
  float HeadNameWidth(const Item& it) const {
    if (it.grouped || it.text2.empty() || !it.text.ends_with(it.text2)) {
      return TextWidth(it.text, it.grouped ? body_.get() : heading_.get());
    }
    return TextWidth(std::wstring_view(it.text).substr(0, it.text.size() - it.text2.size()), heading_.get()) +
           TextWidth(it.text2, body_.get()) * (15.75f / 14);
  }
  // The sites a server's head marks ("Подробно"): every one checked, in its own colours; which of them
  // don't open the facts say in words (SitesText, wf-spec 18).
  static std::vector<const UiSite*> HeadSites(const Item& it, const UiContent& c) {
    std::vector<const UiSite*> shown;
    if (it.logos && it.index >= 0 && static_cast<std::size_t>(it.index) < c.sites.size()) {
      for (const UiSite& site : c.sites[static_cast<std::size_t>(it.index)]) {
        shown.push_back(&site);
      }
    }
    return shown;
  }

  // An item's words under its name in their inks (its `runs`), and as one text (`detail`).
  static void Say(Item& it, UiRuns runs) {
    it.detail = RunsText(runs);
    it.runs = std::move(runs);
  }
  // A fact that fits a line of `width` with its " ·" doesn't break within.
  UiRuns Unbroken(UiRuns fact, float width) const {
    if (TextWidth(RunsText(fact) + kNbsp + L"·", caption_.get()) <= width) {
      for (UiRun& run : fact) {
        std::replace(run.text.begin(), run.text.end(), L' ', kNbsp);
      }
    }
    return fact;
  }
  // "вернуть Авто" after a pin's words (wf-spec 47): the only white there, and the only click. Its rect is
  // its width until it's placed.
  Item BackToAuto(const UiContent& c, bool server) const {
    Item back = CommandItem(Kind::Link, {}, L"вернуть Авто", nullptr, UiCommand::SetProtocol, c.autoOption);
    back.tip = server ? L"Авто снова выберет и сервер: возьмёт лучший и сменит его, если тот перестанет работать"
                      : L"Отдать выбор Авто: возьмёт лучший сервер и сменит его, если тот перестанет работать";
    back.rect.right = std::ceil(TextWidthNumbers(back.text, trailing_.get())) + 2;
    return back;
  }
  // A pin's words after what's `said` already, the first of its `forms` that fits a line of `width` with
  // "вернуть Авто" (`link` wide) after it; none does - on a line of their own. Where that starts, from
  // the line's left.
  float AddPin(UiRuns& said, const std::vector<std::wstring>& forms, float link, float width) const {
    const std::wstring dot = std::wstring{kNbsp} + L"· ";
    const std::wstring before = said.empty() ? std::wstring() : RunsText(said) + dot;
    const auto fits = [&](const std::wstring& line) { return TextWidth(line + dot, caption_.get()) + link <= width; };
    std::wstring lead = before;
    auto form = std::ranges::find_if(forms, [&](const std::wstring& f) { return fits(before + f); });
    if (form == forms.end()) {
      lead.clear();
      form = std::ranges::find_if(forms, fits);
      if (form == forms.end()) {
        form = std::prev(forms.end());
      }
    }
    if (!before.empty()) {
      said.push_back({.text = lead.empty() ? std::wstring(L"\n") : dot});
    }
    said.push_back({.text = *form + dot});
    return TextWidth(lead + *form + dot, caption_.get());
  }
  // "где режут?" for a way that fails: the road to its server walked a step at a time (way_trace.h). Its
  // rect is its width until it's placed. `also`: another way walked after it, 0 - none.
  Item TraceKey(const UiContent& c, std::size_t i, const wchar_t* words, std::size_t also = 0) const {
    const auto known = [&](std::size_t way) { return ShownTrace(c, way); };
    const WayTrace* trace = known(i);
    const WayTrace* second = also > 0 ? known(also) : nullptr;
    const bool going = (trace != nullptr && trace->pending) || (second != nullptr && second->pending);
    Item key = CommandItem(Kind::Link, {}, going ? L"проверяю…" : trace != nullptr ? L"проверить ещё раз" : words, nullptr,
                           UiCommand::TraceWay, static_cast<int>(i));
    key.sub = static_cast<int>(also);
    key.tip = L"Пройти дорогу до сервера по шагам — интернет без VPN, порт, TLS или QUIC, сам VPN — и сказать, на каком "
              L"она обрывается. До 40 секунд, трафик не прерывается";
    if (going || TraceGoing(c)) {
      key.action = ItemAction::Hint;  // its tip stays
      key.quiet = true;
      key.sub = 0;
      key.tip = going ? L"Иду по дороге до сервера шаг за шагом: до 40 секунд" : L"Идёт другая проверка — подожди";
    }
    key.rect.right = std::ceil(TextWidthNumbers(key.text, trailing_.get())) + 2;
    return key;
  }
  // What it found, under the way: the verdict white, what was tried grey, what failed red, when. From
  // `top`; its bottom, or `top` when there's nothing. `whose`: over it, where two are shown.
  float TraceBlock(Layout& l, const UiContent& c, std::size_t i, const std::wstring& whose, float left, float right,
                   float top) const {
    const WayTrace* trace = ShownTrace(c, i);
    if (trace == nullptr) {
      return top;
    }
    float y = top;
    const auto say = [&](const UiRuns& runs, bool loud) {
      const std::wstring text = RunsText(runs);
      if (text.empty()) {
        return;
      }
      y += y > top ? 4.0f : 0.0f;
      const float h = std::ceil(TextHeight(text, captionWrap_.get(), right - left));
      Item line = Make(Kind::Caption, {left, y, right, y + h}, text);
      line.runs = runs;
      line.loud = loud;
      line.found = true;
      l.items.push_back(std::move(line));
      y += h;
    };
    say({{.text = whose}}, false);
    say({{.text = TraceVerdict(*trace)}}, !trace->pending);
    UiRuns facts;
    for (const TraceFact& fact : TraceFacts(*trace)) {
      AddFact(facts, Unbroken({{.text = fact.text, .ink = fact.bad ? UiInk::Bad : UiInk::Plain}}, right - left));
    }
    say(facts, false);
    if (const std::wstring at = ClockText(trace->at); !trace->pending && !at.empty()) {
      say({{.text = L"проверено в " + at}}, false);
    }
    return y;
  }
  // The runs as the canvas draws them over the line's grey: a trouble yellow, a failure red, a figure's
  // digits in `value` and heavy, its unit the grey.
  static std::vector<Canvas::InkRun> InkRuns(const UiRuns& runs, D2D1_COLOR_F value) {
    std::vector<Canvas::InkRun> inks;
    UINT32 from = 0;
    for (const UiRun& run : runs) {
      const auto count = static_cast<UINT32>(run.text.size());
      if (run.ink == UiInk::Value) {
        const std::size_t unit = run.text.find_first_of(std::wstring{L' ', kNbsp});
        inks.push_back({.from = from, .count = unit == std::wstring::npos ? count : static_cast<UINT32>(unit), .ink = value,
                        .weight = DWRITE_FONT_WEIGHT_SEMI_BOLD});
      } else if (run.ink != UiInk::Plain) {
        inks.push_back({.from = from, .count = count,
                        .ink = FromColorRef(run.ink == UiInk::Bad ? ui::kDanger : ui::kWarning), .weight = {}});
      }
      from += count;
    }
    return inks;
  }

  // A way's name, and beside it its port and its note's own words (WayFacts), its host when not the
  // card's - that one not while the addresses are hidden.
  Item WayRow(const UiContent& c, std::size_t i, const std::wstring& cardHost) const {
    Item way = CommandItem(Kind::Way, {}, WithoutFlagEmoji(OptionTitle(c, i)), nullptr, UiCommand::SetProtocol,
                           static_cast<int>(i));
    const bool known = i < c.protocolAddresses.size();
    way.text2 = WithoutFlagEmoji(WayFacts(c, i, c.hideExitIp && known ? c.protocolAddresses[i].host : cardHost));
    way.text2.erase(0, std::min(way.text2.find_first_not_of(L' '), way.text2.size()));
    return way;
  }

  // A way to the open server: its row (a click pins it), and "замерить" where its speed is unknown. `below`:
  // a way of its card has no room for its port by its name - every port of the card goes under (wf-spec 45).
  float Way(Layout& l, const UiContent& c, std::size_t i, int now, bool onAuto, const std::wstring& cardHost, bool below,
            float left, float right, float top) const {
    const UiDelay none{};
    const UiDelay& delay = i < c.delays.size() ? c.delays[i] : none;
    Item way = WayRow(c, i, cardHost);
    way.rect = {left, top, right, top + kWayLine};
    way.noteBelow = below;
    way.checked = static_cast<int>(i) == now;
    way.sub = way.checked && !onAuto ? 1 : 0;  // picked by hand: pinned
    const WayWords words = PlaceWay(way, right - left, c.delaysDetailed);
    way.stacked = words.stacked;
    // What's wrong in its tone - a way that fails red, one with trouble yellow; the games' column went
    // (S3a): what it warned of is said here, as and when it's news, its verdict yellow, its figure grey.
    UiRuns said;
    const WayTone tone = WayToneOf(delay);
    const std::wstring note = tone == WayTone::Bad ? FailedReason(c, i) : WayNote(delay, c.delaysDetailed);
    if (!note.empty()) {
      said.push_back({.text = note, .ink = tone == WayTone::Bad    ? UiInk::Bad
                                           : tone == WayTone::Warn ? UiInk::Warn
                                                                   : UiInk::Plain});
    }
    if (!delay.udpWay || !c.delaysDetailed) {  // its note is of the games already (WayNote)
      AddFact(said, GamesNews(delay));
    }
    // Pinned to a way with no UDP, its games all go nowhere (05.12.2026, review).
    const bool noUdp = GamesText(delay) == L"нет UDP";
    if (way.sub == 1 && noUdp && said.empty()) {
      said.push_back({.text = L"не возит UDP: игры и звонки не идут"});
    }
    // Picked by hand, said where the traffic's way ends, trouble first (wf-spec 47, 48): Auto is off and
    // won't step in, or it is the server that is pinned and its way is Auto's. Left of the figures where
    // it can be: under ОТКРЫТИЕ "вернуть Авто" read as the figure's label.
    const bool serverPinned = way.checked && c.protocol >= 0 && IsHostAutoOption(c, static_cast<std::size_t>(c.protocol));
    const bool pin = c.autoOption >= 0 && (way.sub == 1 || serverPinned);
    Item back;
    float backAt = 0;
    // "где режут?" after what's wrong, on its line where it fits; the pin's words on the next one then.
    const bool traced = c.canTestDelays && delay.state == UiDelay::State::Failed && !said.empty();
    Item trace;
    float traceAt = 0;
    int traceLine = 0;
    if (traced) {
      trace = TraceKey(c, i, L"где режут?");
      const std::wstring dot = std::wstring{kNbsp} + L"· ";
      traceAt = std::ceil(TextWidth(RunsText(said) + dot, caption_.get()));
      if (traceAt + trace.rect.right > right - left - kWayLeft - kWayText) {
        traceAt = 0;
        traceLine = 1;
      }
      said.push_back({.text = traceLine == 0 ? dot : std::wstring(L"\n")});
    }
    if (pin && traced) {
      back = BackToAuto(c, serverPinned);
      UiRuns pinned;
      backAt = AddPin(pinned, {serverPinned ? L"способ выбирает Авто" : L"закреплён"}, back.rect.right,
                      right - left - kWayLeft - kWayText);
      said.push_back({.text = L"\n"});
      std::ranges::move(pinned, std::back_inserter(said));
    } else if (pin) {
      back = BackToAuto(c, serverPinned);
      const std::vector<std::wstring> forms =
          serverPinned ? std::vector<std::wstring>{L"сервер закреплён · способ выбирает Авто", L"способ выбирает Авто"}
                       : std::vector<std::wstring>{L"закреплён · при сбое не переключится", L"закреплён"};
      const float whole = right - left - kWayLeft - kWayText;
      const float column = WayCells(right, 0, 0, c.delaysDetailed)[0].left - 8 - left - kWayLeft;
      const float shortest = TextWidth(forms.back() + L" · ", caption_.get()) + back.rect.right;
      backAt = !said.empty()        ? AddPin(said, forms, back.rect.right, whole)
               : shortest <= column ? AddPin(said, forms, back.rect.right, column)
                                    : AddPin(said, {forms.back()}, back.rect.right, whole);
    }
    Say(way, std::move(said));
    const WayLines lines = WayLinesOf(words, DetailLines(way), top);
    way.rect.bottom = lines.bottom;
    if (pin) {
      const float line = lines.detail + (static_cast<float>(DetailLines(way)) - 1) * kWayNote;
      back.rect = {left + kWayLeft + backAt, line, left + kWayLeft + backAt + back.rect.right, line + kWayNote};
    }
    way.tip = way.sub == 1 ? std::wstring(L"Закреплён: Авто выключено — если способ перестанет работать, клиент сам "
                                          L"не переключится") +
                                 (HostAutoOf(c, i) >= 0 ? L"; только способ — щелчок по строке сервера" : L"")
              : onAuto     ? L"Закрепить этот способ (Авто выключится)"
                           : L"Закрепить этот способ";
    if (noUdp) {
      way.tip += L". Он не возит UDP: игры и звонки через него не пойдут";
    }
    if (const std::wstring week = i < c.weeks.size() ? WeekTip(c.weeks[i]) : std::wstring(); !week.empty()) {
      way.tip += L"\n\n" + week;
    }
    // A failing way's short note ("не прошёл TLS") can't tell whose fault it is; the core's own
    // words can, and the log has none of them (11.12.2026: he hovered for them and found only
    // "Закрепить этот способ").
    if (delay.state == UiDelay::State::Failed && !delay.error.empty()) {
      way.tip += L"\n\nЯдро: ";
      way.tip += delay.error;
    }
    l.items.push_back(std::move(way));
    if (pin) {
      l.items.push_back(std::move(back));
    }
    if (traced) {
      const float line = lines.detail + static_cast<float>(traceLine) * kWayNote;
      trace.rect = {left + kWayLeft + traceAt, line, left + kWayLeft + traceAt + trace.rect.right, line + kWayNote};
      l.items.push_back(std::move(trace));
    }
    if (c.delaysDetailed && CanMeasure(c, delay)) {
      // The key a row's height round the figures' line (MeasureKey takes 4 off it top and bottom):
      // 26 to click on, not the line's 20.
      const float mid = lines.figures + kWayLine / 2;
      const D2D1_RECT_F cell = WayCells(right, mid - kWayRow / 2, mid + kWayRow / 2, true)[1];
      l.items.push_back(MeasureKey(c, delay, cell, static_cast<int>(i), L"через этот способ"));
    }
    const float found = TraceBlock(l, c, i, {}, left + kWayLeft, right - kWayText, lines.bottom + 2);
    return found > lines.bottom + 2 ? found + 10 : lines.bottom;
  }

  // The speed cell takes a click whenever a run can start: "замерить" where nothing is known, the
  // figure itself where something is - "замерить" stood on one way of five, the others showing
  // what they had carried, with no way to measure them (11.11.2026). The last round's figures, while
  // a new one runs, count (stale).
  static bool CanMeasure(const UiContent& c, const UiDelay& delay) {
    return c.canTestDelays && delay.state == UiDelay::State::Ok && !delay.measuring;
  }
  // A run of any way (or the line's own) going: the core takes one at a time - the others' keys only
  // say so (a click answered "идёт другой замер" in red under the row).
  static bool SpeedRunGoing(const UiContent& c) {
    return c.directSpeed.measuring ||
           std::any_of(c.delays.begin(), c.delays.end(), [](const UiDelay& d) { return d.measuring; });
  }
  Item MeasureKey(const UiContent& c, const UiDelay& delay, const D2D1_RECT_F& cell, int index,
                  const std::wstring& through) const {
    const std::wstring figure = SpeedText(delay);
    Item measure = CommandItem(Kind::Link, {cell.left, cell.top + 4, cell.right, cell.bottom - 4},
                               figure.empty() ? std::wstring(L"замерить") : figure, nullptr, UiCommand::MeasureSpeed,
                               index);
    // A figure: white, as the text it stands in; one of a round before grey as the other stale figures
    // (wf-spec 31), lit under the mouse as "замерить".
    measure.sub = figure.empty() || delay.stale ? 0 : 1;
    measure.quiet = true;                  // "замерить" grey at rest, lit under the mouse: five of them shouted
    // Not "до 100 МБ": the run takes what the line gives in 8 seconds (03.12.2026).
    const std::wstring run = std::format(L"8{}секунд загрузки {} — около 100{}МБ на каждые 100{}Мбит/с", kNbsp, through,
                                         kNbsp, kNbsp);
    // What it carried over the hour isn't its speed - as much as the programs asked for; "1,2 Мбит/с"
    // in the column read as a slow way (20.11.2026): it's only said here.
    measure.tip = figure.empty() ? L"Замерить: " + run : L"Замерено. Нажми — ещё раз: " + run;
    if (SpeedRunGoing(c)) {
      measure.action = ItemAction::Hint;  // its tip stays: a disabled item shows none
      measure.tip = L"Идёт другой замер — подожди";
    }
    if (delay.seenDownKbps > 0) {
      measure.tip += L"\nЗа последний час через него шло до " + MbitText(delay.seenDownKbps) +
                     L" — это не замер: столько просили программы";
    }
    return measure;
  }

  // A way's row (Servers' Way): the dot of whether it works here (none while it isn't known), its name -
  // its note dimmer after it - and its two figures, their units grey; what's wrong with it under them.
  // Grey means one thing on the page (wf-spec 31, 62): a figure of a round before (stale) or with the
  // VPN off (nothing to check it by); the dot keeps its tone. The traffic's way has no plate or badge of
  // its own: the rail on the card's edge (Kind::Rail) says it.
  void DrawWay(const Canvas& k, const Item& it, const UiContent& c, float hoverAlpha) const {
    const D2D1_RECT_F r = Seen(it);
    if (hoverAlpha > 0) {
      k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
    }
    const UiDelay none{};
    const UiDelay& delay = it.index >= 0 && static_cast<std::size_t>(it.index) < c.delays.size()
                               ? c.delays[static_cast<std::size_t>(it.index)]
                               : none;
    const bool pale = delay.stale || !c.canTestDelays;
    const D2D1_COLOR_F primary = FromColorRef(ui::kPrimaryText);
    const D2D1_COLOR_F secondary = FromColorRef(ui::kSecondaryText);
    const WayTone tone = WayToneOf(delay);
    const bool all = c.delaysDetailed;
    const WayWords words = PlaceWay(it, r.right - r.left, all);
    const WayLines lines = WayLinesOf(words, DetailLines(it), r.top);
    const D2D1_RECT_F first{r.left, lines.first, r.right, lines.first + kWayLine};
    const float cy = (first.top + first.bottom) / 2;
    if (tone != WayTone::Idle) {
      const COLORREF dot = tone == WayTone::Ok ? ui::kUpload : tone == WayTone::Warn ? ui::kWarning : ui::kDanger;
      k.t->FillEllipse(D2D1::Ellipse({r.left + 20, cy}, 4, 4), k.Color(FromColorRef(dot)));
    }
    const auto cells = WayCells(r.right, lines.figures, lines.figures + kWayLine, all);
    const float lineRight = words.stacked ? r.right - kWayText : cells[0].left - 8;
    float x = r.left + kWayLeft;
    k.Text(it.text, body_.get(), {x, first.top, std::min(x + words.nameWidth, lineRight), first.bottom}, primary);
    x += words.nameWidth + 8;
    const auto drawNote = [&](D2D1_RECT_F at) { k.Text(it.text2, caption_.get(), at, secondary); };
    if (!it.text2.empty() && words.noteLine == 0) {  // the note by the name
      drawNote({x, first.top, x + words.noteWidth, first.bottom});
    }
    if (!it.text2.empty() && words.noteLine == 1) {
      drawNote({r.left + kWayLeft, lines.figures, cells[0].left - 8, lines.figures + kWayLine});
    } else if (!it.text2.empty() && words.noteLine == 2) {
      drawNote({r.left + kWayLeft, lines.note, r.right - kWayText, lines.note + kWayNote});
    }
    // A figure's digits in `digits`, its unit after the last space grey; a word ("ждёт") all `digits`.
    // No "—": a way that failed has its cells empty, its line says why (wf-spec 49).
    const auto figure = [&](const std::wstring& s, D2D1_RECT_F cell, D2D1_COLOR_F digits) {
      const std::size_t space = s.find_last_of(std::wstring{L' ', kNbsp});
      if (space == std::wstring::npos) {
        k.TextNumbers(s, trailing_.get(), cell, digits);
        return;
      }
      const auto from = static_cast<UINT32>(space + 1);
      k.TextNumbers(s, trailing_.get(), cell, digits, from, static_cast<UINT32>(s.size()) - from, secondary);
    };
    const std::wstring open = OpenText(delay);
    // Not measured yet: "ждёт" while a round can come - with the VPN off none will.
    figure(open.empty() && c.canTestDelays ? OpenCellText(delay) : open, cells[0],
           open.empty() || pale ? secondary : FromColorRef(ui::ConnectColor(delay)));
    if (all && !CanMeasure(c, delay)) {  // off "Подробно" the opening alone; else its key (MeasureKey) says it
      figure(SpeedText(delay), cells[1], delay.measuring || pale ? secondary : primary);
    }
    // Each line in the middle of its 18; a second one only where the pin's words had no room by the trouble.
    if (!it.detail.empty()) {
      const std::vector<Canvas::InkRun> inks = InkRuns(it.runs, primary);
      std::size_t from = 0;
      for (int n = 0; n < DetailLines(it); ++n) {
        const std::size_t end = std::min(it.detail.find(L'\n', from), it.detail.size());
        std::vector<Canvas::InkRun> runs;
        for (Canvas::InkRun run : inks) {
          const std::size_t a = std::max<std::size_t>(run.from, from);
          const std::size_t b = std::min<std::size_t>(static_cast<std::size_t>(run.from) + run.count, end);
          if (a < b) {
            run.from = static_cast<UINT32>(a - from);
            run.count = static_cast<UINT32>(b - a);
            runs.push_back(run);
          }
        }
        const float y = lines.detail + static_cast<float>(n) * kWayNote;
        k.TextRuns(std::wstring_view(it.detail).substr(from, end - from), caption_.get(),
                   {r.left + kWayLeft, y, r.right - kWayText, y + kWayNote}, secondary, runs);
        from = end + 1;
      }
    }
  }

  float Subscription(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    // Two lists on one page (12.11.2026, asked: "разделить вообще на разные экраны свои впс с
    // подписками"): subscriptions and configs, and servers of one's own - a tab each, each with
    // its own ways to add. One's own: marked so (UiProfile::ownHost), a subscription too.
    const bool mine = c.profileTab == 1;
    std::vector<std::size_t> listed;  // indices into c.profiles: what the tab holds
    std::size_t owned = 0;
    for (std::size_t i = 0; i < c.profiles.size(); ++i) {
      const bool own = !c.profiles[i].ownHost.empty();
      owned += own ? 1 : 0;
      if (own == mine) {
        listed.push_back(i);
      }
    }
    {
      const float mid = (x0 + x1) / 2;
      const std::size_t subscribed = c.profiles.size() - owned;
      Item subs = Make(Kind::Segment, {x0, y, mid - 4, y + 36},
                       subscribed > 0 ? std::format(L"Подписки · {}", subscribed) : std::wstring(L"Подписки"));
      subs.action = ItemAction::ProfileTab;
      subs.index = 0;
      subs.checked = !mine;
      subs.tip = L"Подписки от сервисов и конфиги, добавленные ссылкой, QR-кодом или файлом";
      l.items.push_back(std::move(subs));
      Item own = Make(Kind::Segment, {mid + 4, y, x1, y + 36},
                      owned > 0 ? std::format(L"Мои серверы · {}", owned) : std::wstring(L"Мои серверы"));
      own.action = ItemAction::ProfileTab;
      own.index = 1;
      own.checked = mine;
      own.tip = L"Твои VPS: клиент заходит на них по ssh, проверяет и ставит VPN";
      l.items.push_back(std::move(own));
      y += 36 + kGap;
    }
    // The tab's list: the switch turns one on and off, a click opens it.
    if (listed.empty()) {
      const std::wstring none = mine ? L"Своих серверов пока нет."
                                     : L"Подписок пока нет. Добавь кнопками ниже: ссылка из буфера, QR-код с экрана "
                                       L"или файл.";
      const float h = std::max(56.0f, TextHeight(none, captionWrap_.get(), x1 - x0 - 40) + 32);
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
      l.items.push_back(Make(Kind::Caption, {x0 + 20, y + (h - TextHeight(none, captionWrap_.get(), x1 - x0 - 40)) / 2,
                                             x1 - 20, y + h - 16},
                             none));
      y += h;
    } else {
      const float h = static_cast<float>(listed.size()) * kProfileRow;
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
      for (std::size_t n = 0; n < listed.size(); ++n) {
        const std::size_t i = listed[n];
        const UiProfile& p = c.profiles[i];
        const float top = y + static_cast<float>(n) * kProfileRow;
        if (n > 0) {
          l.items.push_back(Make(Kind::Divider, {x0 + 20, top, x1 - 20, top + 1}));
        }
        Item row = Make(Kind::ProfileRow, {x0 + 4, top + 3, x1 - 76, top + kProfileRow - 3}, p.name, kGlyphChevron);
        row.action = ItemAction::OpenProfile;
        row.index = static_cast<int>(i);
        row.detail = p.detail;
        row.checked = p.enabled;
        row.warn = p.failed;
        row.tip = L"Открыть: имя, обновление, серверы. Правый клик — меню";
        l.items.push_back(std::move(row));
        Item toggle = CommandItem(Kind::Toggle, {x1 - 72, top + 3, x1 - 8, top + kProfileRow - 3},
                                  p.enabled ? L"Выключить" : L"Включить", nullptr, UiCommand::ToggleProfile,
                                  static_cast<int>(i));
        toggle.checked = p.enabled;
        l.items.push_back(std::move(toggle));
      }
      y += h;
    }
    y += kGap;
    if (!c.profiles.empty() && !c.hasConfig && !c.combineError.empty() && !FirstDownloads(c)) {
      y = Paragraph(l, Kind::ErrorText, L"Нечего запускать: " + c.combineError, x0, x1, y) + kGap;
    }
    for (const std::wstring& note : c.combineNotes) {
      y = Paragraph(l, Kind::Caption, L"Не вошло: " + note, x0, x1, y) + 6;
    }
    if (mine) {
      // A server of the user's own: its address typed over this button (06.11.2026: 'поставил
      // нету кнопок и профиль я удалил').
      Item own = CommandItem(Kind::Button, {x0, y, x1, y + kButton}, L"Добавить свой VPS", kGlyphServer,
                             UiCommand::AddOwnServer);
      own.tip = L"Адрес VPS (root@1.2.3.4): клиент зайдёт на него по ssh — ключом или паролем root — и поставит VPN";
      l.items.push_back(std::move(own));
      y += kButton + 8;
      return Paragraph(l, Kind::Caption,
                       L"Нужен VPS с чистым Debian (12 или новее) и вход root по ssh — ключом или паролем. VPN на него "
                       L"клиент поставит сам. "
                       L"Подписка уже с твоего сервера? Открой её: «Ещё» → «Это мой сервер» — она переедет сюда.",
                       x0 + 4, x1, y);
    }
    // The ways to add a subscription, each with its word (12.11.2026: bare icons said nothing):
    // the clipboard, a QR code on the screen, a file.
    {
      constexpr std::array<std::pair<const wchar_t*, UiCommand>, 3> kWays = {{
          {L"Из буфера", UiCommand::PasteSubscription},
          {L"QR-код", UiCommand::ScanScreen},
          {L"Из файла", UiCommand::ImportFile},
      }};
      const float w = (x1 - x0 - 16) / 3;
      for (std::size_t i = 0; i < kWays.size(); ++i) {
        const float left = x0 + static_cast<float>(i) * (w + 8);
        const auto way = std::find_if(kAddWays.begin(), kAddWays.end(),
                                      [&](const AddWay& it) { return it.command == kWays[i].second; });
        Item add = CommandItem(Kind::Button, {left, y, i + 1 == kWays.size() ? x1 : left + w, y + kButton},
                               kWays[i].first, way != kAddWays.end() ? way->glyph : nullptr, kWays[i].second);
        add.tip = way != kAddWays.end() ? std::wstring(way->tip) : std::wstring();
        l.items.push_back(std::move(add));
      }
      y += kButton + kGap;
    }

    // Subscriptions with the VPN off, through Sovereign's relay (relay.h): one switch (22.12.2026, his:
    // "свой адрес свой ключ не понятно для чего" - they stood here for everybody, "не задан"). A relay of
    // one's own comes in by its relay.json, pasted or opened like any config (main.cpp's ImportText); only
    // then it's here instead of the switch, its address and key each typed over its row. The key is never shown.
    {
      const auto row = [&](float top) { return D2D1_RECT_F{x0 + 4, top + 2, x1 - 4, top + kRow - 2}; };
      constexpr const wchar_t* kTitle = L"Обновлять без VPN";
      const bool own = !c.relayHost.empty();
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + (own ? 2.0F : 1.0F) * kRow}));
      Item relay = CommandItem(own ? Kind::ValueRow : Kind::Switch, row(y), kTitle, nullptr,
                               own ? UiCommand::EditRelayUrl : UiCommand::ToggleSharedRelay);
      if (own) {
        relay.detail = L"через свой сервер";
        relay.hinted = true;
        relay.tip = c.relayHost + L"\nНажми, чтобы поменять адрес; пустой — снова через сервер Sovereign";
      } else {
        relay.checked = c.sharedRelay;
      }
      l.items.push_back(std::move(relay));
      HintAfter(l, kTitle, body_.get(), x0 + 20, x1 - 80, y + kRow / 2,
                own ? L"Когда VPN выключен, подписки скачиваются через твой сервер-посредник: сервер подписки не видит "
                      L"твой IP, а ссылку на подписку видишь только ты."
                    : L"Когда VPN выключен, подписки скачиваются через сервер Sovereign: сервер подписки не видит твой IP. "
                      L"Но ссылку на подписку может увидеть автор Sovereign.\n\n"
                      L"Выключено — подписки ждут, пока включишь VPN.");
      y += kRow;
      if (own) {
        l.items.push_back(Make(Kind::Divider, {x0 + 20, y, x1 - 20, y + 1}));
        Item key = CommandItem(Kind::ValueRow, row(y), L"Ключ этого сервера", nullptr, UiCommand::EditRelayKey);
        key.detail = c.relaySet ? L"задан" : L"не задан";
        l.items.push_back(std::move(key));
        y += kRow;
      }
    }
    // Adding one is the main screen's: its "+" (the clipboard, a file, a QR code).
    return y;
  }

  // One configuration: what's known of it in a line, "Обновить" and the rest under "Ещё", its settings,
  // and its servers - each can be switched off. A screen and a half of switches, fields and keys stood
  // over the servers till 22.12.2026 (his: "слишком много места ... глаза разбегаются").
  // `nameWhole`: the title bar has its name (Caption); else the page starts with it, wrapped.
  float ProfilePage(Layout& l, const UiContent& c, const std::string& id, float x0, float x1, float y,
                    bool nameWhole) const {
    const auto found = std::find_if(c.profiles.begin(), c.profiles.end(), [&](const UiProfile& p) { return p.id == id; });
    if (found == c.profiles.end()) {
      l.items.push_back(Make(Kind::Muted, {x0, y, x1, y + 24}, L"Её больше нет."));
      return y + 24;
    }
    const UiProfile& p = *found;
    const int index = static_cast<int>(found - c.profiles.begin());
    if (!nameWhole) {
      y = Paragraph(l, Kind::Wrap, p.name, x0, x1, y) + kGap;
    }
    // Its own server: getting in and putting the VPN on it has the page to itself while it's on, and what
    // it asks for next while there's nothing on the server. With the VPN on it and nothing going on, the page
    // is its settings and servers like any other's; the way in is a row of them. Till 22.12.2026 the steps, two
    // tall rows and «Войти» stood over all that (his: "тут тоже порядок надо навести").
    const bool own = !p.ownHost.empty();
    const bool toSetUp = own && !p.subscription && p.servers.empty();
    if (own) {
      const bool idle = static_cast<sovereign::tray::OwnStage>(p.own.stage) == sovereign::tray::OwnStage::Idle;
      if (!idle) {
        return OwnSection(l, p, index, x0, x1, y);
      }
      if (toSetUp) {
        y = OwnSection(l, p, index, x0, x1, y);
      } else if (!p.subscription) {
        y = Paragraph(l, Kind::Caption, p.own.login, x0 + 4, x1, y) + kGap;
      }
    }

    // How fresh, where from, what its panel said: a line of facts, each whole.
    if (p.subscription) {
      UiRuns facts;
      const auto add = [&](std::wstring_view fact) {
        if (!fact.empty()) {
          AddFact(facts, Unbroken({{.text = std::wstring(fact)}}, x1 - x0 - 4));
        }
      };
      add(p.refreshing                       ? std::wstring(L"Скачивается…")
          : p.failed                         ? std::wstring(L"Обновить не удалось")
          : p.updated.starts_with(L"ещё") ? std::wstring(L"Ещё не загружена")
                                          : L"Обновлена " + p.updated);
      add(own ? p.own.login : p.host);
      constexpr std::wstring_view kDot = L" · ";
      for (std::wstring_view rest = p.usage; !rest.empty();) {
        const std::size_t end = rest.find(kDot);
        add(rest.substr(0, end));
        rest = end == std::wstring_view::npos ? std::wstring_view() : rest.substr(end + kDot.size());
      }
      y = Paragraph(l, Kind::Caption, RunsText(facts), x0 + 4, x1, y) + kGap;
      if (!p.error.empty()) {
        y = Paragraph(l, Kind::ErrorText, p.error, x0, x1, y) + kGap;
      }
    }

    // What's done often, and by it "Ещё": the link, support, the name, whose server it is, removing it
    // (ProfileMoreMenu).
    {
      constexpr float kMoreWidth = 104;
      D2D1_RECT_F first{x0, y, x1 - kMoreWidth - 8, y + kButton};
      const bool share = own && !p.servers.empty();  // the VPN is on it: its links and QR codes for others' devices
      if (share) {
        D2D1_RECT_F at = first;
        if (p.subscription) {  // beside "Обновить", half the room each
          first.right = (first.left + first.right) / 2 - 4;
          at.left = first.right + 8;
        }
        const wchar_t* glyph = at.right - at.left >= 120 ? kGlyphQrCode : nullptr;  // the narrow window: the word alone
        Item links = CommandItem(Kind::Button, at, L"Поделиться", glyph, UiCommand::OwnShare, index);
        links.tip = L"Ссылки и QR-коды сервера: подписка и ключи протоколов для других устройств";
        l.items.push_back(std::move(links));
      }
      if (p.subscription) {
        Item refresh = CommandItem(Kind::Button, first, L"Обновить", kGlyphRefresh, UiCommand::RefreshProfile, index);
        refresh.tip = L"Скачать подписку заново сейчас";
        l.items.push_back(std::move(refresh));
      } else if (toSetUp) {
        Item login = CommandItem(Kind::AccentButton, first, L"Войти", nullptr, UiCommand::OwnLogin, index);
        login.tip = L"Зайти по ssh и посмотреть, что на сервере. Ничего не меняет";
        l.items.push_back(std::move(login));
      } else if (!own) {
        Item rename = Make(Kind::Button, first, L"Переименовать", kGlyphRename);
        rename.action = ItemAction::EditName;
        rename.index = index;
        l.items.push_back(std::move(rename));
      }
      Item more = Make(Kind::Button, {x1 - kMoreWidth, y, x1, y + kButton}, L"Ещё", kGlyphMore);
      more.action = ItemAction::ProfileMore;
      more.index = index;
      more.tip = p.subscription ? L"Ссылка, поддержка, имя, удаление"
                 : own          ? L"Имя, чей это сервер, удаление"
                                : L"Чей это сервер, удаление";
      l.items.push_back(std::move(more));
      y += kButton + kGap;
      if (p.subscription && c.reportPending) {  // the report asked for in "Ещё" waits for its test of the servers
        y = Paragraph(l, Kind::Caption, L"Проверяю серверы для отчёта…", x0 + 4, x1, y) + kGap;
      }
    }

    if (p.subscription && p.waiting) {
      y = Waiting(l, p, index, x0, x1, y) + kGap;
    }
    if (p.subscription && !p.mergeNotes.empty()) {
      std::wstring where;
      for (std::size_t i = 0; i < p.mergeNotes.size() && i < 5; ++i) {
        where += (i > 0 ? L", " : L"") + p.mergeNotes[i];
      }
      if (p.mergeNotes.size() > 5) {
        where += std::format(L" и ещё {}", p.mergeNotes.size() - 5);
      }
      y = Paragraph(l, Kind::Wrap,
                    L"Правки перенесены. Там, где вы с подпиской изменили одно и то же, осталось твоё — проверь: " + where,
                    x0, x1, y) + kGap;
    }

    // Its settings, rows of the settings' height: whether VPN takes its servers, how often it refreshes, a
    // chain (combine.h: its servers connect through another configuration's), the config's text (the Config page).
    // An own server with nothing on it yet has nothing to set or list: it comes on by itself with the install.
    if (toSetUp && !p.enabled) {
      return y;
    }
    {
      const bool look = own && !toSetUp;  // the row that goes in and looks
      const float h = static_cast<float>(3 + (p.subscription ? 1 : 0) + (look ? 1 : 0)) * kSettingsRow;
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
      const auto put = [&](Item row) {
        if (row.command != UiCommand::ToggleProfile) {
          l.items.push_back(Make(Kind::Divider, {x0 + 20, y, x1 - 20, y + 1}));
        }
        row.rect = {x0 + 4, y + 2, x1 - 4, y + kSettingsRow - 2};
        l.items.push_back(std::move(row));
        y += kSettingsRow;
      };
      Item on = CommandItem(Kind::Switch, {}, L"Использовать в VPN", nullptr, UiCommand::ToggleProfile, index);
      on.tip = p.enabled ? L"VPN выбирает и из этих серверов" : L"VPN эти серверы не берёт";
      on.checked = p.enabled;
      put(std::move(on));
      if (look) {
        Item server = CommandItem(Kind::ValueRow, {}, L"VPN на сервере", nullptr, UiCommand::OwnLogin, index);
        server.detail = p.subscription ? L"посмотреть" : L"посмотреть, изменить";
        server.tip = p.subscription
                         ? L"Зайти по ssh и посмотреть, что стоит на сервере. Ничего не меняет"
                         : L"Зайти по ssh и посмотреть, что стоит; дальше можно сменить протоколы или поставить "
                           L"заново. До «Поставить» на сервере ничего не меняется";
        put(std::move(server));
      }
      if (p.subscription) {
        Item period = CommandItem(Kind::ValueRow, {}, L"Автообновление", nullptr, UiCommand::ChooseRefreshPeriod, index);
        period.detail = p.autoUpdate ? p.period : L"выключено";
        put(std::move(period));
      }
      Item via = CommandItem(Kind::ValueRow, {}, L"Подключаться через", nullptr, UiCommand::ChooseVia, index);
      via.detail = p.via.empty() ? std::wstring(L"напрямую") : p.via;
      via.hinted = true;
      put(std::move(via));
      HintAfter(l, L"Подключаться через", body_.get(), x0 + 20, x1 - 120, y - kSettingsRow / 2,
                L"Напрямую — серверы этой конфигурации видят твой настоящий IP. Через другую твою конфигурацию — "
                L"они видят адрес её сервера, а не твой: для сервисов, которым не хочется показывать себя.\n\n"
                L"Если та конфигурация выключена или удалена, серверы этой не подключаются вовсе — не напрямую.");
      Item text = CommandItem(Kind::ValueRow, {}, L"Конфиг", nullptr, UiCommand::OpenConfig, index);
      text.detail = !p.subscription ? std::wstring(L"JSON") : p.edited ? L"с твоими правками" : L"как в подписке";
      text.tip = L"Текст конфига: поправить, вернуть прошлую версию, сохранить копию";
      put(std::move(text));
      y += kGap;
      if (p.viaBroken) {
        y = Paragraph(l, Kind::ErrorText, L"«" + p.via + L"» выключена или удалена — серверы этой конфигурации не работают.",
                      x0, x1, y) + kGap;
      }
    }

    // Its servers: a switch each. The port or the protocol (ServerLines) by the name where that fits for
    // every one of them, else under each name: one height down the card.
    const auto off = std::count_if(p.servers.begin(), p.servers.end(), [](const UiServer& s) { return !s.enabled; });
    y = Heading(l,
                off > 0 ? std::format(L"Серверы: {}, выключено {}", p.servers.size(), off)
                        : std::format(L"Серверы: {}", p.servers.size()),
                x0, x1, y,
                L"Выключенный сервер не попадает в общий список и в авто. Правый клик — копировать его имя.");
    if (p.servers.empty()) {
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + kRow}));
      l.items.push_back(Make(Kind::Muted, {x0 + 20, y, x1 - 20, y + kRow},
                             p.refreshing ? L"Появятся, когда подписка скачается." : L"В конфиге нет серверов."));
      return y + kRow;
    }
    const bool inLine = std::ranges::all_of(p.servers, [&](const UiServer& s) {
      return TextWidth(s.name, body_.get()) + 12 + TextWidth(s.label, trailing_.get()) <= x1 - x0 - 8 - kSwitchSides;
    });
    const float rowHeight = inLine ? kSettingsRow : kRow;
    l.items.push_back(Make(Kind::Card, {x0, y, x1, y + static_cast<float>(p.servers.size()) * rowHeight}));
    for (std::size_t i = 0; i < p.servers.size(); ++i) {
      if (i > 0) {
        l.items.push_back(Make(Kind::Divider, {x0 + 20, y, x1 - 20, y + 1}));
      }
      Item server = CommandItem(Kind::Switch, {x0 + 4, y + 2, x1 - 4, y + rowHeight - 2}, p.servers[i].name, nullptr,
                                UiCommand::ToggleServer, index);
      server.sub = static_cast<int>(i);
      server.detail = p.servers[i].label;
      server.checked = p.servers[i].enabled;
      if (!p.servers[i].tag.empty() && p.servers[i].tag != p.servers[i].name) {
        server.tip = L"В конфиге: " + p.servers[i].tag;
      }
      l.items.push_back(std::move(server));
      y += rowHeight;
    }
    return y;
  }

  // A newer subscription met the user's edits: the three ways on.
  float Waiting(Layout& l, const UiProfile& p, int index, float x0, float x1, float y) const {
    const float left = x0 + 16;
    const float right = x1 - 16;
    const wchar_t* explain = L"В конфиге есть твои правки, поэтому он не заменён сам — пока работает прежний. "
                             L"Перенести: твои правки лягут поверх новой версии. Что бы ты ни выбрал, "
                             L"прежний конфиг останется в «Прошлых версиях» конфига.";
    const float textHeight = TextHeight(explain, wrap_.get(), right - left);
    const bool inRow = right - left >= 3 * 150 + 2 * 12;
    const float buttons = inRow ? kButton : 3 * kButton + 2 * 8;
    const std::wstring& error = p.choiceError;
    const float errorHeight = error.empty() ? 0 : TextHeight(error, wrap_.get(), right - left - 28) + 12;
    const float h = 16 + 28 + 6 + textHeight + 16 + errorHeight + buttons + 20;
    l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
    float top = y + 16;
    l.items.push_back(Make(Kind::Heading, {left, top, right, top + 28}, L"Пришла новая версия подписки"));
    top += 28 + 6;
    l.items.push_back(Make(Kind::Wrap, {left, top, right, top + textHeight}, explain));
    top += textHeight + 16;
    if (!error.empty()) {
      top = Paragraph(l, Kind::ErrorText, error, left, right, top) + 12;
    }
    const std::array<std::tuple<Kind, const wchar_t*, const wchar_t*, UiCommand>, 3> choices = {{
        {Kind::AccentButton, L"Перенести правки", kGlyphSync, UiCommand::CarryOverEdits},
        {Kind::Button, L"Взять новую", kGlyphDownload, UiCommand::TakeSubscription},
        {Kind::Button, L"Оставить мою", kGlyphCheck, UiCommand::KeepConfig},
    }};
    const float width = inRow ? (right - left - 2 * 12) / 3 : right - left;
    for (std::size_t i = 0; i < choices.size(); ++i) {
      const auto& [kind, label, glyph, command] = choices[i];
      const float bx = inRow ? left + static_cast<float>(i) * (width + 12) : left;
      const float by = inRow ? top : top + static_cast<float>(i) * (kButton + 8);
      l.items.push_back(CommandItem(kind, {bx, by, bx + width, by + kButton}, label, glyph, command, index));
    }
    return y + h;
  }

  // Where traffic goes, on the settings' last stop (a page of its own till 22.12.2026): its name with the
  // "?", "Подробно" on the right, then the scheme - on the page itself, not on a card: the road above goes on
  // as its branches.
  float Routes(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    // The scheme alone, or with what goes each way just now and the blocked counts (15.11.2026, his:
    // "может 2 режима сделать тут подробный и обычный"): a title bar's key in its look, lit while the detail
    // is on. Its glyph the scheme in small (20.11.2026, his "1").
    constexpr float kKey = 36;
    const float bottom = Heading(
        l, L"Маршруты", x0, x1 - kKey, y,
        L"Куда идёт трафик. Решает Sovereign: из подписок берутся только серверы, их правила и DNS не "
        L"используются.\n\nРежим наверху — куда идёт всё, о чём списки молчат. Списки ниже — то, что идёт "
        L"иначе: через VPN, напрямую, через WARP или никуда. У каждого режима свои списки: при смене они "
        L"не теряются.\n\nЕсли сайт есть в двух списках, срабатывает более точный: сначала сайты, вписанные тобой, "
        L"потом фильтры (реклама, трекеры и прочее — они на остановке «Фильтры»), потом сервисы (Яндекс, YouTube…), "
        L"потом «Российские сайты», последними — программы. Программа в «Блоке» закрыта целиком.\n\nСайт или "
        L"программу можно перетащить на другой путь, а новую программу — бросить на него прямо из Проводника. "
        L"Нажми — перенести, изменить или убрать.");
    // Its pill (32 of the 36) ends on the scheme's right edge.
    Item details = CommandItem(Kind::IconButton, {x1 + 2 - kKey, y, x1 + 2, y + 28}, L"Подробно", kGlyphScheme,
                               UiCommand::ToggleRouteDetails);
    details.chrome = true;
    details.checked = c.routeDetailed;
    details.tip = c.routeDetailed ? L"Скрыть, что идёт сейчас"
                                  : L"Показать, что идёт сейчас: сайты по каждому пути и счётчики блока";
    l.items.push_back(std::move(details));
    return Routing(l, c, x0, x1, bottom);
  }

  // Routes' body: the metro scheme (Board), the lists' state under it, the listed
  // programs' mode. The route check is a line under the
  // lists again since the checks' page went (11.11.2026): one compact row, its "Проверить" the
  // only key (03.11.2026, his: "ни разу не пригодилась кнопка" - the tiles' one went).
  float Routing(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    const UiRouting& r = c.routing;
    y = Board(l, c, x0, x1, y);
    if (!r.lists.empty()) {  // only while the lists are downloading, or failed
      y = Paragraph(l, r.listsFailed ? Kind::ErrorText : Kind::Caption, r.lists, x0 + kSchemeIndent, x1, y + 12) + 4;
    }
    return c.appsInclude ? Apps(l, c, x0, x1, y + 20) : y;
  }

  // "Куда пойдёт сайт или программа?" over the settings' road (23.12.2026, his "заебись так да" of the mockup where a site
  // rides along it): the log's search well, and with a site asked about what became of it, under the well - so
  // that the line of its way, down to the scheme, crosses no words. First what, then the ways as keys, the one
  // it went lit and any other a click away, then why. (A line under the scheme with a button of its own,
  // "Проверить", from 11.11.2026 till then.)
  float SiteQuestion(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    if (c.checks.size() <= kCheckRoute) {
      return y;
    }
    constexpr float kWell = 36;
    constexpr float kKey = 32;
    constexpr float kKeyWide = 116;  // a way's key at most
    const UiCheck* asked = AskedSite(c);
    Item well = CommandItem(Kind::Find, {x0, y, asked != nullptr ? x1 - kWell - 4 : x1, y + kWell},
                            asked != nullptr ? asked->site : std::wstring(), nullptr, UiCommand::CheckRoute, 0);
    well.text2 = c.checks[kCheckRoute].title;
    well.tip = L"Введи сайт или программу, хоть youtube.com, хоть telegram.exe, и нажми Enter: по дороге станет видно, "
               L"каким путём идёт или где застревает";
    well.icon = asked != nullptr ? asked->icon : std::wstring();
    l.items.push_back(std::move(well));
    if (asked == nullptr) {
      return y + kWell + 12;
    }
    l.items.push_back(CommandItem(Kind::IconButton, {x1 - kWell, y, x1, y + kWell}, L"Убрать ответ", kGlyphClose,
                                  UiCommand::ForgetSite));
    y += kWell + 12;

    const bool there = c.siteThere && asked->status != UiCheck::Status::Running;
    const bool program = asked->program;
    const std::wstring said = there     ? asked->summary
                              : program ? L"Смотрю, куда идёт " + asked->site + L"…"
                                        : L"Открываю " + asked->site + L"…";
    if (std::ceil(TextWidth(said, heading_.get())) + 2 <= x1 - x0) {
      l.items.push_back(Make(Kind::Heading, {x0, y, x1, y + 28}, said));
      y += 28;
    } else {
      y = Paragraph(l, Kind::Wrap, said, x0, x1, y);
      l.items.back().loud = true;  // the answer all the same: in its ink
    }
    y += 6;
    if (!there || asked->canPass) {
      struct WayKey {
        int bucket;
        const wchar_t* word;
        const wchar_t* tip;
      };
      std::vector<WayKey> ways = {
          {kBucketDirect, L"Напрямую",
           program ? L"Пустить эту программу напрямую, мимо VPN" : L"Пустить этот сайт напрямую, мимо VPN"},
          {kBucketProxy, L"VPN", program ? L"Пустить эту программу через VPN" : L"Пустить этот сайт через VPN"}};
      if (c.routing.warp) {
        ways.push_back(
            {kBucketWarp, L"WARP", program ? L"Пустить эту программу через WARP" : L"Пустить этот сайт через WARP"});
      }
      ways.push_back({kBucketBlock, L"Блок",
                      program ? L"Не выпускать эту программу в сеть, даже в домашнюю"
                              : L"Не открывать этот сайт никому на этом компьютере"});
      const auto count = static_cast<float>(ways.size());
      const float gap = x1 - x0 < 340 ? 4.0f : 8.0f;  // four of them at the narrowest: "Напрямую" whole
      const float wide = std::min(kKeyWide, std::floor((x1 - x0 - gap * (count - 1)) / count));
      const bool went = there && (asked->end == UiCheck::End::Went || asked->end == UiCheck::End::Blocked);
      float x = x0;
      for (const WayKey& way : ways) {
        Item key = CommandItem(Kind::Segment, {x, y, x + wide, y + kKey}, way.word, nullptr, UiCommand::RouteSite,
                               way.bucket);
        key.checked = went && asked->siteWay == way.bucket;
        key.enabled = there;
        key.tip = way.tip;
        if (key.checked) {  // it goes so already
          key.action = ItemAction::Hint;
          key.tip = program ? L"Сейчас она идёт так. Другой путь — нажми на него"
                            : L"Сейчас он идёт так. Другой путь — нажми на него";
        }
        l.items.push_back(std::move(key));
        x += wide + gap;
      }
      y += kKey + 8;
    }
    // Room for two lines whatever is said: the road under it stays where it is as the answer comes.
    const std::wstring why = there     ? asked->detail
                             : program ? std::wstring(L"Смотрю правила и что у неё открыто сейчас.")
                                       : std::wstring(L"Смотрю, как его ведёт ядро.");
    const float foot = Paragraph(l, Kind::Caption, why, x0, x1, y);
    return std::max(foot, y + TextHeight(L"А\nА", captionWrap_.get(), x1 - x0)) + 12;
  }

  // A board chip wider than the page: the room for its text (as DrawItem gives it: 32 in past its
  // icon, 12 off the right) and the height it then takes - the text wrapped, the detail on a line
  // under it, 6 above and below. kTag at least.
  static float ChipTextRoom(float width) { return width - 32 - 12; }
  float ChipWrappedHeight(const UiChip& chip, float width) const {
    const float room = ChipTextRoom(width);
    const float detail = chip.detail.empty() ? 0.0f : TextHeight(chip.detail, captionWrap_.get(), room);
    return std::max(kTag, TextHeight(chip.text, wrap_.get(), room) + detail + 12);
  }

  // Where a FlowRow's words go in its zone: from past the dot (34 in; a switch's row 16, the line 20 of the card)
  // to the value's or the switch's left, and how tall the title and the detail are wrapped there.
  struct FlowRowRoom {
    float left = 0;
    float right = 0;
    float title = 0;
    float detail = 0;
  };
  FlowRowRoom FlowRowPlace(const Item& it) const {
    FlowRowRoom room;
    const bool toggle = it.action == ItemAction::Command;
    room.left = it.rect.left + (toggle ? 16.0f : 34.0f);
    room.right = it.rect.right - 16 - (toggle ? 40.0f + 12 : 0.0f) -
                 (it.text2.empty() ? 0.0f : TextWidthNumbers(it.text2, trailing_.get()) + 8);
    room.title = TextHeight(it.text, wrap_.get(), room.right - room.left);
    room.detail = it.detail.empty() ? 0.0f : TextHeight(it.detail, captionWrap_.get(), room.right - room.left);
    return room;
  }
  // Its height: 11 over and under the words, 44 at least (a list row's).
  float FlowRowHeight(const Item& it) const {
    const FlowRowRoom room = FlowRowPlace(it);
    return std::max(44.0f, 11 + room.title + (it.detail.empty() ? 0.0f : 2 + room.detail) + 11);
  }

  // Rows on a card of their own, a divider between; the bottom of the card.
  float FlowRows(Layout& l, const std::vector<UiOwnRow>& rows, float x0, float x1, float y) const {
    if (rows.empty()) {
      return y;
    }
    std::vector<Item> items;
    float h = 0;
    for (const UiOwnRow& row : rows) {
      Item item = Make(Kind::FlowRow, {x0 + 4, 0, x1 - 4, 0}, row.title);
      item.detail = row.detail;
      item.text2 = row.value;
      item.index = row.mark;
      const float rowHeight = FlowRowHeight(item);
      item.rect.top = y + h;
      item.rect.bottom = y + h + rowHeight;
      h += rowHeight;
      items.push_back(std::move(item));
    }
    l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
    for (std::size_t i = 0; i < items.size(); ++i) {
      if (i > 0) {
        l.items.push_back(Make(Kind::Divider, {x0 + 20, items[i].rect.top, x1 - 20, items[i].rect.top + 1}));
      }
      l.items.push_back(std::move(items[i]));
    }
    return y + h;
  }

  // Keys side by side on one line (each at least 96 wide), else one under the other; the bottom.
  struct FlowKey {
    Kind kind = Kind::Button;
    std::wstring text;
    UiCommand command = UiCommand::OwnLogin;
    bool enabled = true;
    std::wstring tip;
  };
  float FlowKeys(Layout& l, const std::vector<FlowKey>& keys, int index, float x0, float x1, float y) const {
    if (keys.empty()) {
      return y;
    }
    const auto n = static_cast<float>(keys.size());
    const float each = (x1 - x0 - 8 * (n - 1)) / n;
    float widest = 0;
    for (const FlowKey& key : keys) {
      widest = std::max(widest, TextWidth(key.text, body_.get()) + 24);
    }
    const bool inRow = each >= std::max(96.0f, widest);
    for (std::size_t i = 0; i < keys.size(); ++i) {
      const float at = static_cast<float>(i);
      const D2D1_RECT_F rect = inRow ? D2D1_RECT_F{x0 + at * (each + 8), y, x0 + at * (each + 8) + each, y + kButton}
                                     : D2D1_RECT_F{x0, y + at * (kButton + 8), x1, y + at * (kButton + 8) + kButton};
      Item key = CommandItem(keys[i].kind, rect, keys[i].text, nullptr, keys[i].command, index);
      key.enabled = keys[i].enabled;
      key.tip = keys[i].tip;
      l.items.push_back(std::move(key));
    }
    return inRow ? y + kButton : y + n * kButton + (n - 1) * 8;
  }

  // "Свой сервер" step by step (own_flow.h, docs/design/self-hosted-concept.html): the strip says where it is,
  // the rows what it found or does, the keys what's next. Before "Поставить" nothing on the server changes.
  // His, 06.12.2026: "не понятно как законектилось ... какие шаги ... выбора не дано, сразу установка".
  float OwnSection(Layout& l, const UiProfile& p, int index, float x0, float x1, float y) const {
    using sovereign::tray::OwnStage;
    const UiOwnFlow& f = p.own;
    const auto stage = static_cast<OwnStage>(f.stage);

    static constexpr std::array<const wchar_t*, 5> kSteps = {L"Вход", L"Осмотр", L"Выбор", L"Установка", L"Итог"};
    const float cell = (x1 - x0 - 4 * 4) / 5;
    for (std::size_t i = 0; i < kSteps.size(); ++i) {
      const float left = x0 + static_cast<float>(i) * (cell + 4);
      Item step = Make(Kind::FlowStep, {left, y, left + cell, y + 24}, kSteps[i]);
      const int at = static_cast<int>(i);
      step.sub = at < f.strip ? 0 : at > f.strip ? 2 : f.stripFailed ? 3 : 1;
      l.items.push_back(std::move(step));
    }
    y += 24 + kGap;

    const auto paragraph = [&](const std::wstring& text, Kind kind) {
      if (!text.empty()) {
        y = Paragraph(l, kind, text, x0 + 4, x1 - 4, y) + kGap;
      }
    };
    const auto log = [&] {
      if (f.logHead.empty()) {
        return;
      }
      const bool live = stage == OwnStage::Installing;
      const float logHeight = f.log.empty() ? 0.0f : TextHeight(f.log, mono_.get(), x1 - x0 - 16 - 20) + 16;
      const float h = 36 + (f.log.empty() ? 0.0f : logHeight + 8);
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
      Item head = Make(Kind::Muted, {x0 + 20, y + 8, x1 - 20, y + 28}, f.logHead);
      head.lamp = live ? 1 : 0;
      l.items.push_back(std::move(head));
      if (!f.log.empty()) {
        l.items.push_back(Make(Kind::FlowLog, {x0 + 8, y + 36, x1 - 8, y + 36 + logHeight}, f.log));
      }
      y += h + kGap;
    };
    const auto rows = [&](const std::vector<UiOwnRow>& list) {
      if (!list.empty()) {
        y = FlowRows(l, list, x0, x1, y) + kGap;
      }
    };
    const auto keys = [&](const std::vector<FlowKey>& list) { y = FlowKeys(l, list, index, x0, x1, y) + kGap; };

    switch (stage) {
      case OwnStage::Idle:
        rows(f.rows);  // «Войти» is the page's own key, by its "Ещё" (ProfilePage)
        break;
      case OwnStage::Entering:
        rows(f.rows);
        keys({{Kind::Button, L"Отмена", UiCommand::OwnCancel, true, {}}});
        break;
      case OwnStage::Trust:
        rows(f.rows);
        paragraph(f.message, f.hostChanged ? Kind::ErrorText : Kind::Caption);
        keys({{Kind::Button, L"Отмена", UiCommand::OwnCancel, true, {}},
              {f.hostChanged ? Kind::Button : Kind::AccentButton,
               f.hostChanged ? L"Доверяю новому" : L"Доверяю, войти", UiCommand::OwnTrust, !f.busy,
               L"Запомнить ключ сервера в known_hosts Sovereign и войти"}});
        break;
      case OwnStage::Password:
        rows(f.rows);
        paragraph(f.message, Kind::Caption);
        keys({{Kind::Button, L"Отмена", UiCommand::OwnCancel, true, {}},
              {Kind::AccentButton, L"Ввести пароль root", UiCommand::OwnPassword, !f.busy,
               L"Пароль вводится один раз и нигде не сохраняется. Enter — войти, Esc — передумать"}});
        break;
      case OwnStage::Look:
        rows(f.rows);
        paragraph(f.message, Kind::Caption);
        if (f.subscription) {
          keys({{Kind::Button, L"Готово", UiCommand::OwnDone, true, {}}});
        } else {
          keys({{Kind::Button, L"Отмена", UiCommand::OwnCancel, true, {}},
                {Kind::AccentButton, L"Дальше: выбрать", UiCommand::OwnNext, f.canNext,
                 L"Выбрать, что ставить. На сервере пока ничего не меняется"}});
        }
        break;
      case OwnStage::Choose:
        for (const bool server : {false, true}) {
          std::vector<Item> items;
          float h = 0;
          for (std::size_t i = 0; i < f.choices.size(); ++i) {
            const UiOwnSwitch& choice = f.choices[i];
            if (choice.server != server) {
              continue;
            }
            Item item = CommandItem(Kind::FlowRow, {x0 + 4, 0, x1 - 4, 0}, choice.title, nullptr,
                                    UiCommand::OwnPlanToggle, index);
            item.sub = static_cast<int>(i);
            item.detail = choice.detail;
            item.checked = choice.on;
            item.enabled = choice.enabled;
            const float rowHeight = FlowRowHeight(item);
            item.rect.top = h;
            item.rect.bottom = h + rowHeight;
            h += rowHeight;
            items.push_back(std::move(item));
          }
          if (items.empty()) {
            continue;
          }
          y = Heading(l, server ? L"Сервер" : L"Протоколы", x0, x1, y);
          l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
          for (std::size_t i = 0; i < items.size(); ++i) {
            items[i].rect.top += y;
            items[i].rect.bottom += y;
            if (i > 0) {
              l.items.push_back(Make(Kind::Divider, {x0 + 20, items[i].rect.top, x1 - 20, items[i].rect.top + 1}));
            }
            l.items.push_back(std::move(items[i]));
          }
          y += h + kGap;
        }
        paragraph(f.note, Kind::Caption);
        paragraph(f.message, Kind::ErrorText);
        keys({{Kind::Button, L"Назад", UiCommand::OwnBack, !f.busy, {}},
              {Kind::AccentButton, L"Поставить", UiCommand::OwnInstall, f.canInstall,
               L"Поставить выбранное на сервер. Журнал — по ходу и в install.log папки конфигурации"}});
        break;
      case OwnStage::Installing:
        rows(f.rows);
        log();
        paragraph(f.message, f.stopAsked ? Kind::Caption : Kind::ErrorText);
        keys({{Kind::Button, f.stopAsked ? L"Остановится после шага" : L"Остановить после шага", UiCommand::OwnStop,
               !f.stopAsked, L"Сервер закончит текущий шаг и остановится; «Повторить» продолжит"},
              {Kind::Button, L"Весь журнал", UiCommand::OwnLog, true, L"install.log в папке конфигурации"}});
        break;
      case OwnStage::Done: {
        rows({UiOwnRow{.mark = 3, .title = f.banner, .detail = {}, .value = {}}});
        if (!f.rows.empty()) {
          y = Heading(l, L"Протоколы", x0, x1, y);
          rows(f.rows);
        }
        if (!f.changes.empty()) {
          y = Heading(l, L"Что изменилось на сервере", x0, x1, y);
          rows(f.changes);
        }
        std::vector<FlowKey> done = {{Kind::Button, L"Журнал", UiCommand::OwnLog, true, L"install.log в папке конфигурации"}};
        // «Готово» opens the server's page, its links ("Поделиться") and settings on it.
        done.push_back({f.vpnOn ? Kind::AccentButton : Kind::Button, L"Готово", UiCommand::OwnDone, true,
                        L"К странице сервера: ссылки для других устройств, настройки"});
        if (!f.vpnOn) {
          done.push_back({Kind::AccentButton, L"Включить VPN", UiCommand::Toggle, true, L"Его серверы уже в общем списке"});
        }
        keys(done);
        break;
      }
      case OwnStage::Failed:
        rows(f.rows);
        if (!f.entering) {
          log();
        }
        paragraph(f.message, Kind::ErrorText);
        if (f.entering) {
          keys({{Kind::Button, L"Отмена", UiCommand::OwnCancel, true, {}},
                {Kind::AccentButton, L"Повторить", UiCommand::OwnRetry, !f.busy, L"Войти заново"}});
        } else {
          std::vector<FlowKey> failed = {{Kind::Button, L"Журнал", UiCommand::OwnLog, true, {}}};
          if (!f.without.empty()) {
            failed.push_back({Kind::Button, f.without, UiCommand::OwnWithout, !f.busy,
                              L"Поставить заново, без протокола, который не встал"});
          }
          failed.push_back({Kind::AccentButton, L"Повторить", UiCommand::OwnRetry, !f.busy,
                            L"Поставить то же ещё раз: готовые шаги пройдут быстро"});
          keys(failed);
          keys({{Kind::Button, L"Отмена", UiCommand::OwnCancel, !f.busy, L"Назад, на страницу сервера"}});
        }
        break;
    }
    return y;
  }

  // What a row grows by (0 or kStackLine) when its value doesn't fit beside its title in the room the
  // row's rectangle gives: the value then stands under the title (Item::stacked), whole. The same
  // measure as Describe's, so what the layout test calls cut is what grows.
  float StackExtra(const Item& it) const {
    if (it.detail.empty()) {
      return 0;
    }
    const float w = it.rect.right - it.rect.left;
    if (it.kind == Kind::ValueRow) {
      const float need = TextWidth(it.text, body_.get()) + 12 + TextWidth(it.detail, trailing_.get()) +
                         (it.logo.empty() ? 0.0f : 22.0f) + (it.hinted ? kHint + 6 : 0.0f);
      return need > w - 16 - 30 - it.indent ? kStackLine : 0;
    }
    if (it.kind == Kind::CheckRow) {
      const float need = TextWidth(it.text, body_.get()) + 6 + kHint + 8 + TextWidth(it.detail, trailing_.get());
      return need > w - 34 - CheckButtonRoom(it) ? kStackLine : 0;
    }
    return 0;
  }

  // A check's line (c.checks[i]) at `top`: its status dot, its title and
  // "?" (what it does, and the last result in full), the result on the
  // right; an address and the exposure with a button of their own (the routing
  // page's line and the settings' - the rest is said on the overview).
  // Returns what the line grew by (0, or kStackLine: the result under the title).
  float CheckLine(Layout& l, const UiContent& c, std::size_t i, float x0, float x1, float top) const {
    const UiCheck& check = c.checks[i];
    const bool hasButton = i == kCheckExposure;
    Item row = Make(Kind::CheckRow, {x0 + 4, top + 1, x1 - 4, top + kCheckRow - 1}, check.title);
    // Not run, a dash - unless the row's own button says what to do (a "—" there
    // read as a "minus" to fold, 30.10.2026).
    row.detail = check.status != UiCheck::Status::NotRun ? check.summary
                 : hasButton                             ? std::wstring()
                                                         : std::wstring(L"—");
    row.index = static_cast<int>(check.status);
    row.sub = static_cast<int>(i);
    row.text2 = check.detail;
    row.checked = hasButton;  // the result stops short of the button
    const float grown = StackExtra(row);
    if (grown > 0) {
      row.rect.bottom += grown;
      row.stacked = true;
    }
    l.items.push_back(std::move(row));

    std::wstring hint = check.hint;
    if (check.status != UiCheck::Status::NotRun && check.status != UiCheck::Status::Running) {
      hint += L"\n\nСейчас: " + check.summary;
      if (!check.detail.empty()) {
        hint += L"\n" + check.detail;
      }
    }
    // With a result, its room (120) is the "?"'s limit; with the word "Проверить" and no result - the
    // button's edge: at 350 wide the "?" sat on "сайт?" (31.10.2026).
    const bool word = hasButton && check.status == UiCheck::Status::NotRun;
    const float hintRight = word ? x1 - 20 - kCheckWord - 6 : x1 - 120;
    HintAfter(l, check.title, body_.get(), x0 + 4 + 34, hintRight, top + kCheckRow / 2, std::move(hint));

    if (hasButton) {
      // A word, not an arrow: an arrow there read as "unfold" (30.10.2026); with a result in the
      // room, "again" - the icons' refresh. The word's button ends on the line 20, the key (28) in
      // the zone that ends on 14: its glyph ends on 20.
      const int index = static_cast<int>(i);
      Item run = word ? CommandItem(Kind::Button, {x1 - 20 - kCheckWord, top + 4, x1 - 20, top + kCheckRow - 4},
                                    L"Проверить", nullptr, UiCommand::RunChecks, index)
                      : CommandItem(Kind::IconButton, {x1 - 14 - 28, top + 7, x1 - 14, top + kCheckRow - 7},
                                    L"Проверить снова", kGlyphRefresh, UiCommand::RunChecks, index);
      run.enabled = !c.checksRunning;
      run.tip = L"Проверить ещё раз, что видно этот компьютер в локальной сети";
      l.items.push_back(std::move(run));
    }
    return grown;
  }

  // A failed check's way out on the page: what the banner says, and what a
  // click does - a command, or a page opened; `titles`: the checks it helps.
  struct FixAction {
    std::wstring label;
    ItemAction action = ItemAction::Command;
    UiCommand command{};
    int index = 0;
    std::wstring titles;
  };

  // What the page offers for a failed check (UiCheck::Fix). The kill switch
  // already on, a leak is the connection's: it's restarted.
  static FixAction FixWay(UiCheck::Fix fix, const UiContent& c) {
    const auto stop = [](const wchar_t* label, UiStop to) {
      return FixAction{
          .label = label, .action = ItemAction::OpenStop, .command = {}, .index = static_cast<int>(to), .titles = {}};
    };
    const auto reconnect = [] {
      return FixAction{
          .label = L"переподключить", .action = ItemAction::Command, .command = UiCommand::Reconnect, .index = 0, .titles = {}};
    };
    switch (fix) {
      case UiCheck::Fix::KillSwitch:
        if (!c.killSwitch) {
          return FixAction{.label = L"включить Kill switch",
                     .action = ItemAction::Command,
                     .command = UiCommand::ToggleKillSwitch,
                     .index = kFromChecks,
                     .titles = {}};
        }
        return reconnect();
      case UiCheck::Fix::Routing: return stop(L"открыть маршруты", UiStop::Internet);
      case UiCheck::Fix::Dns: return stop(L"сменить DNS", UiStop::Dns);
      case UiCheck::Fix::Reconnect:
      case UiCheck::Fix::None: break;
    }
    return reconnect();
  }

  // What leaks, off the leak check's words: "есть: DNS, IPv6" - "DNS, IPv6".
  static std::wstring LeakNames(const UiCheck& check) {
    constexpr std::wstring_view kHas = L"есть: ";
    return check.summary.starts_with(kHas) ? check.summary.substr(kHas.size()) : check.summary;
  }

  // The protection on the overview (11.11.2026, the checks' page gone, his: "надо думать не как
  // обертка"): the quiet check's failures (main.cpp ScheduleProtectionCheck) a banner each way out,
  // what it helps named in it; and the kill switch off while on - nothing holds the traffic when the
  // VPN drops. Nothing at all while it's fine.
  float ProtectionBanners(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    std::vector<FixAction> ways;
    std::vector<std::wstring> tips;
    for (const std::size_t i : {kCheckExit, kCheckLeaks}) {
      if (c.display != Display::On || i >= c.checks.size() || c.checks[i].status != UiCheck::Status::Fail) {
        continue;
      }
      const UiCheck& check = c.checks[i];
      std::wstring what;
      if (i == kCheckExit) {
        what = check.fix == UiCheck::Fix::KillSwitch ? L"Сайты видят не адрес VPN" : L"Через VPN сайты не открываются";
      } else {
        what = L"Утечка мимо VPN: " + LeakNames(check);
      }
      FixAction way = FixWay(check.fix, c);
      const auto same =
          std::find_if(ways.begin(), ways.end(), [&](const FixAction& w) { return w.label == way.label; });
      if (same != ways.end()) {
        same->titles += L"; " + what;
        tips[static_cast<std::size_t>(same - ways.begin())] += L"\n\n" + check.detail;
        continue;
      }
      way.titles = std::move(what);
      ways.push_back(std::move(way));
      tips.push_back(check.detail);
    }
    bool offered = false;  // a banner above already turns the kill switch on
    for (std::size_t k = 0; k < ways.size(); ++k) {
      const FixAction& way = ways[k];
      offered = offered || (way.action == ItemAction::Command && way.command == UiCommand::ToggleKillSwitch);
      Item banner = Make(Kind::Banner, {x0, y, x1, y + 40}, way.titles + L" — " + way.label, kGlyphWarning);
      banner.action = way.action;
      banner.command = way.command;
      banner.index = way.index;
      banner.tip = tips[k];
      y = PushBanner(l, std::move(banner)) + 8;
    }
    if (c.on && !c.killSwitch && !offered) {
      Item off = CommandItem(Kind::Banner, {x0, y, x1, y + 40}, L"Защита от утечек выключена — включить", kGlyphShield,
                             UiCommand::ToggleKillSwitch, kFromChecks);
      off.tip = L"Kill switch выключен: если VPN оборвётся, программы пойдут напрямую, с твоим адресом. Включить — "
                L"интернет закроется до восстановления подключения. Он же в «Настройках».";
      y = PushBanner(l, std::move(off)) + 8;
    }
    return y;
  }

  // The per-app list - a section of Routing: which programs go through the proxy.
  float Apps(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    y = Heading(l, L"Приложения", x0, x1, y,
                L"Какие программы идут через VPN. Имена — как у exe-файла, без пути: правило ловит программу, "
                L"где бы она ни лежала.");
    const float mid = (x0 + x1) / 2;
    Item except = CommandItem(Kind::Segment, {x0, y, mid - 4, y + 36}, L"Все, кроме списка", nullptr,
                              UiCommand::SetAppsMode, 0);
    except.checked = !c.appsInclude;
    Item only = CommandItem(Kind::Segment, {mid + 4, y, x1, y + 36}, L"Только список", nullptr, UiCommand::SetAppsMode, 1);
    only.checked = c.appsInclude;
    l.items.push_back(std::move(except));
    l.items.push_back(std::move(only));
    y += 36 + 6;
    y = Paragraph(l, Kind::Caption,
                  c.appsInclude ? L"Через VPN идут только программы из списка, остальной трафик — напрямую."
                                : L"Весь трафик идёт через VPN, кроме программ из списка — они ходят напрямую.",
                  x0 + 4, x1, y) +
        8;

    if (c.apps.empty()) {
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + 64}));
      l.items.push_back(Make(Kind::Muted, {x0 + 16, y, x1 - 16, y + 64},
                             c.appsInclude ? L"Список пуст — через VPN не идёт ничего." : L"Список пуст — всё идёт через VPN."));
      y += 64;
    } else {
      const float h = static_cast<float>(c.apps.size()) * kRow;
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
      for (std::size_t i = 0; i < c.apps.size(); ++i) {
        const float top = y + static_cast<float>(i) * kRow;
        if (i > 0) {
          l.items.push_back(Make(Kind::Divider, {x0 + 20, top, x1 - 20, top + 1}));
        }
        Item app = Make(Kind::AppRow, {x0 + 8, top, x1 - 56, top + kRow}, c.apps[i], kGlyphProgram);
        app.detail = i < c.appPaths.size() ? c.appPaths[i] : std::wstring();  // the icon's exe
        app.index = static_cast<int>(i);  // for its right-click menu
        l.items.push_back(std::move(app));
        const float bt = top + (kRow - kButton) / 2;
        Item remove = CommandItem(Kind::IconButton, {x1 - 12 - kButton, bt, x1 - 12, bt + kButton}, L"Убрать",
                                  kGlyphRemove, UiCommand::RemoveApp, static_cast<int>(i));
        l.items.push_back(std::move(remove));
      }
      y += h;
    }
    y += kGap;
    const float half = (x0 + x1) / 2;
    l.items.push_back(CommandItem(Kind::Button, {x0, y, half - 4, y + kButton}, L"Из запущенных", kGlyphAdd,
                                  UiCommand::AddRunning));
    l.items.push_back(
        CommandItem(Kind::Button, {half + 4, y, x1, y + kButton}, L"Файл exe…", kGlyphFile, UiCommand::AddExe));
    return y + kButton;
  }

  // "Поделиться" (10.12.2026: "не могу поделиться подпиской своего сервера ... надо куар сделать и ссылку"):
  // the own server's links read from it over ssh (main.cpp OwnShareThread) - the one picked as a QR code
  // in a card on top, under a cover till clicked (a screenshot, a stream), its copy and show keys under the
  // card; then all of them, a radio row each with its own copy key. No link is ever an item's text or
  // detail: tests/ui dumps those into files - the code is drawn from the profile's links by index.
  float SharePage(Layout& l, const UiContent& c, const std::string& id, float x0, float x1, float y) const {
    const auto found = std::find_if(c.profiles.begin(), c.profiles.end(), [&](const UiProfile& p) { return p.id == id; });
    if (found == c.profiles.end()) {
      l.items.push_back(Make(Kind::Muted, {x0, y, x1, y + 24}, L"Её больше нет."));
      return y + 24;
    }
    const UiProfile& p = *found;
    const UiShare& s = p.share;
    const int index = static_cast<int>(found - c.profiles.begin());
    const float mid = (x0 + x1) / 2;
    const auto again = [&](float left, float right, float top) {
      Item read = CommandItem(Kind::Button, {left, top, right, top + kButton}, s.busy ? L"Читаю…" : L"Прочитать заново",
                              kGlyphRefresh, UiCommand::OwnShare, index);
      read.enabled = !s.busy;
      read.tip = L"Зайти на сервер по ssh и взять ссылки ещё раз";
      l.items.push_back(std::move(read));
    };
    if (s.links.empty()) {
      if (!s.error.empty() && !s.busy) {
        y = Paragraph(l, Kind::ErrorText, s.error, x0, x1, y) + kGap;
        again(x0, x1, y);
        return y + kButton;
      }
      l.items.push_back(Make(Kind::Card, {x0, y, x1, y + 56}));
      Item wait = Make(Kind::Muted, {x0 + 20, y, x1 - 20, y + 56}, L"Беру ссылки с сервера по ssh…");
      wait.lamp = 1;
      l.items.push_back(std::move(wait));
      return y + 56;
    }
    const int n = static_cast<int>(s.links.size());
    const int pick = std::clamp(c.sharePick, 0, n - 1);
    const UiShareLink& link = s.links[static_cast<std::size_t>(pick)];
    const auto whereOf = [](const UiShareLink& one) {
      return one.name.empty() || one.name == one.label ? one.where : one.where + L" · " + one.name;
    };

    // The picked one's card: its name, where it leads, the code, what it is for.
    const std::size_t cardAt = l.items.size();
    l.items.push_back(Make(Kind::Card, {x0, y, x1, y}));
    l.items.push_back(Make(Kind::Heading, {x0 + 20, y + 12, x1 - 20, y + 40}, link.label));
    float top = Paragraph(l, Kind::Caption, whereOf(link), x0 + 20, x1 - 20, y + 40) + 12;
    const float side = std::min(kQrSide, x1 - x0 - 40);
    Item code = Make(Kind::QrCode, {std::round(mid - side / 2), top, std::round(mid - side / 2) + side, top + side});
    code.action = ItemAction::ShareReveal;
    code.index = index;
    code.sub = pick;
    code.checked = c.shareShown;
    code.tip = c.shareShown ? L"Щёлкни, чтобы спрятать код" : L"Щёлкни, чтобы показать код";
    l.items.push_back(std::move(code));
    top += side + 12;
    std::wstring about;
    switch (link.kind) {
      case 0:
        about = L"Все протоколы сервера одной ссылкой; приложение само подтянет изменения. Hiddify, Karing, Sovereign: "
                L"«добавить подписку» — вставь ссылку или отсканируй код.";
        break;
      case 1:
        about = L"Та же подписка для приложения sing-box: наведи камеру телефона — оно откроется и добавит профиль.";
        break;
      case 3:
        about = L"Прокси только для Telegram: открой ссылку на телефоне или наведи камеру — Telegram предложит подключить. "
                L"Остальной трафик идёт мимо.";
        break;
      default: {
        // The sing-box app takes no keys at all, only its own import of a subscription
        // (11.12: neither a key nor its code went in on the phone): say so, and where to go.
        const bool singBox = std::ranges::any_of(s.links, [](const UiShareLink& one) { return one.kind == 1; });
        about = L"Один протокол — " + link.label + L", без обновлений: для v2rayNG, Hiddify, Happ, Streisand. " +
                (singBox ? L"Приложение sing-box ключи не принимает — ему код «sing-box». "
                         : L"Приложение sing-box ключи не принимает, а ему нужна подписка — у сервера нет для неё адреса. ") +
                L"Поменяешь протоколы на сервере — ключ придётся отдать заново.";
        break;
      }
    }
    top = Paragraph(l, Kind::Caption, about, x0 + 20, x1 - 20, top) + 16;
    l.items[cardAt].rect.bottom = top;
    y = top + 8;

    Item copy = CommandItem(Kind::Button, {x0, y, mid - 4, y + kButton}, L"Скопировать", kGlyphCopy,
                            UiCommand::OwnShareCopy, index);
    copy.sub = pick;
    copy.tip = L"Ссылку — в буфер обмена";
    l.items.push_back(std::move(copy));
    Item reveal = Make(Kind::Button, {mid + 4, y, x1, y + kButton}, c.shareShown ? L"Спрятать код" : L"Показать код");
    reveal.action = ItemAction::ShareReveal;
    l.items.push_back(std::move(reveal));
    y += kButton + kGap + 4;

    // All of them: which one the code is of, and a copy key each.
    y = Heading(l, std::format(L"Все ссылки: {}", n), x0, x1, y);
    const float h = static_cast<float>(n) * kLinkRow;
    l.items.push_back(Make(Kind::Card, {x0, y, x1, y + h}));
    for (int i = 0; i < n; ++i) {
      const UiShareLink& one = s.links[static_cast<std::size_t>(i)];
      const float rowTop = y + static_cast<float>(i) * kLinkRow;
      if (i > 0) {
        l.items.push_back(Make(Kind::Divider, {x0 + 20, rowTop, x1 - 20, rowTop + 1}));
      }
      Item row = Make(Kind::LinkRow, {x0 + 4, rowTop + 2, x1 - 12 - kButton - 4, rowTop + kLinkRow - 2}, one.label);
      row.detail = whereOf(one);
      row.action = ItemAction::SharePick;
      row.index = i;
      row.checked = i == pick;
      l.items.push_back(std::move(row));
      const float bt = rowTop + (kLinkRow - kButton) / 2;
      Item rowCopy = CommandItem(Kind::IconButton, {x1 - 12 - kButton, bt, x1 - 12, bt + kButton}, L"Скопировать ссылку",
                                 kGlyphCopy, UiCommand::OwnShareCopy, index);
      rowCopy.sub = i;
      l.items.push_back(std::move(rowCopy));
    }
    y += h + kGap;
    if (!s.error.empty()) {
      y = Paragraph(l, Kind::ErrorText, s.error, x0, x1, y) + kGap;
    }
    const auto keys = std::count_if(s.links.begin(), s.links.end(), [](const UiShareLink& one) { return one.kind == 2; });
    if (keys > 1) {
      Item all = CommandItem(Kind::Button, {x0, y, mid - 4, y + kButton}, L"Все ключи", kGlyphCopy,
                             UiCommand::OwnShareCopy, index);
      all.sub = -1;
      all.tip = L"Ключи всех протоколов в буфер обмена, по строке на ключ";
      l.items.push_back(std::move(all));
      again(mid + 4, x1, y);
    } else {
      again(x0, x1, y);
    }
    y += kButton + kGap;
    return Paragraph(l, Kind::Caption,
                     L"Ссылка — это ключ от сервера: у кого она есть, тот ходит через него. Отдавай только своим.", x0 + 4,
                     x1, y);
  }

  // A configuration's text (08.12.2026): "Прошлые версии" and "Сохранить копию…" on the left of the keys' row,
  // "Сохранить" on its right; the text in a card filling the window - an editor's window lies over it
  // (Layout::codeBox, Impl's Code); under it, what's wrong with the text, or what's going on with it.
  float ConfigPage(Layout& l, const UiContent& c, const std::string& id, const ConfigState& s, float x0, float x1,
                   float y, float height) const {
    const auto found = std::find_if(c.profiles.begin(), c.profiles.end(), [&](const UiProfile& p) { return p.id == id; });
    if (found == c.profiles.end()) {
      l.items.push_back(Make(Kind::Muted, {x0, y, x1, y + 24}, L"Её больше нет."));
      return y + 24;
    }
    const int index = static_cast<int>(found - c.profiles.begin());
    const float titleTop = y - 1;  // the keys of 36 on the row of kButton's line, as the log's
    y += kButton + kGap;

    const std::wstring saveText = L"Сохранить";
    const float saveWidth = std::ceil(TextWidth(saveText, body_.get())) + 26 + 32;
    Item save = CommandItem(Kind::AccentButton, {x1 - saveWidth, titleTop, x1, titleTop + 36}, saveText, kGlyphCheck,
                            UiCommand::SaveConfigText, index);
    save.enabled = s.dirty;
    save.tip = L"Проверить и записать (Ctrl+S)";
    l.items.push_back(std::move(save));
    const std::wstring pastText = L"Прошлые версии";
    const float pastWidth = std::ceil(TextWidth(pastText, body_.get())) + 26 + 32;
    const bool pastWhole = pastWidth + 8 + 36 + 8 + saveWidth <= x1 - x0;  // else its icon, as the copy's
    Item past = CommandItem(pastWhole ? Kind::Button : Kind::IconButton,
                            {x0, titleTop, x0 + (pastWhole ? pastWidth : 36.0f), titleTop + 36}, pastText, kGlyphClock,
                            UiCommand::PastConfigs, index);
    // The tips here one line each: over their keys then, not under them on the editor's window, which hides them.
    past.tip = pastWhole ? L"Каким конфиг был до сохранений и обновлений" : L"Прошлые версии конфига";
    const float copyLeft = past.rect.right + 8;
    l.items.push_back(std::move(past));
    Item copy = CommandItem(Kind::IconButton, {copyLeft, titleTop, copyLeft + 36, titleTop + 36}, L"Сохранить копию…",
                            kGlyphDownload, UiCommand::ExportConfig, index);
    copy.tip = L"Сохранить копию в файл";
    l.items.push_back(std::move(copy));

    // Under the text, one line of what's up with it: what's wrong first, then what was done to it.
    Kind kind = Kind::Caption;
    std::wstring status;
    if (!s.error.empty()) {  // the text's, or why it wasn't written (CodeHeard): till it's typed in again
      kind = Kind::ErrorText;
      status = s.error;
    } else if (!s.note.empty() && s.dirty) {
      status = s.note + L" · «Сохранить» — оставить её, Ctrl+Z — вернуть свой текст";
    } else if (s.dirty) {
      status = L"Правки не сохранены · Ctrl+S — сохранить, Esc — назад";
    } else if (s.saved) {
      status = L"Сохранено · прежний текст — в «Прошлых версиях»";
    } else {
      status = L"Из конфига берутся серверы (outbounds); маршруты и DNS задаёт Sovereign · Ctrl+S — сохранить";
    }
    const float indent = kind == Kind::ErrorText ? 28.0f : 0.0f;
    const float statusHeight = std::max(
        20.0f, TextHeight(status, kind == Kind::Caption ? captionWrap_.get() : wrap_.get(), x1 - x0 - 4 - indent));
    const float bottom = std::max(y + 160, height - kPad - statusHeight - 8);
    Item card = Make(Kind::Card, {x0, y, x1, bottom});
    card.verdict = kind == Kind::ErrorText ? 3 : 0;
    l.items.push_back(std::move(card));
    l.items.push_back(Make(Kind::CodeBox, {x0, y, x1, bottom}, s.preview));
    l.codeBox = D2D1_RECT_F{x0 + 8, y + 8, x1 - 8, bottom - 8};
    return Paragraph(l, kind, status, x0 + 4, x1, bottom + 8);
  }

  // The log (logs-concept.html, variant A): the search on top with pause, copy and "⋯" (save, how much the
  // core writes, clear) on its right; what's wrong right now; the filter; the events, a row each, filling
  // the window; the selected one's card under them - its line as the core wrote it, and what can be done.
  // Right-click for copy, select all, save, clear.
  float Logs(Layout& l, const UiContent& c, const LogState& s, float x0, float x1, float y, float height) const {
    const float titleTop = y - 1;  // the keys of 36 on the row of kButton's line
    y += kButton + kGap;
    float right = x1;
    Item more = Make(Kind::IconButton, {right - 36, titleTop, right, titleTop + 36}, L"Ещё", kGlyphMore);
    more.action = ItemAction::LogMore;
    more.tip = c.logLevel.empty() ? std::wstring(L"Сохранить в файл, подробность записи (авто), очистить")
                                  : L"Сохранить в файл, подробность записи (" + c.logLevel + L"), очистить";
    l.items.push_back(std::move(more));
    right -= 40;
    Item copy = Make(Kind::IconButton, {right - 36, titleTop, right, titleTop + 36}, L"Копировать всё", kGlyphCopy);
    copy.action = ItemAction::CopyLogs;
    copy.index = 1;
    copy.tip = s.only || s.filter > 0 || !s.search.empty() || !s.route.empty()
                   ? L"Скопировать показанное, как есть, с датой"
                   : L"Скопировать журнал, как есть, с датой: для поддержки";
    l.items.push_back(std::move(copy));
    right -= 40;
    const bool waiting = s.paused && s.held > 0;
    const float pauseWidth = waiting ? 84.0f : 36.0f;
    Item pause = Make(waiting ? Kind::Button : Kind::IconButton, {right - pauseWidth, titleTop, right, titleTop + 36},
                      waiting ? std::format(L"+{}", s.held) : std::wstring(s.paused ? L"Продолжить" : L"Пауза"),
                      s.paused ? kGlyphPlay : kGlyphPause);
    pause.action = ItemAction::PauseLogs;
    pause.checked = s.paused;
    pause.tip = waiting    ? std::format(L"Новых строк: {}. Показать их и продолжить", s.held)
                : s.paused ? L"Продолжить: новые строки снова пойдут"
                           : L"Пауза: новые строки подождут, пока читаешь";
    l.items.push_back(std::move(pause));
    right -= pauseWidth + 8;
    Item find = Make(Kind::Find, {x0, titleTop, right, titleTop + 36}, s.search);
    find.action = ItemAction::FindLog;
    l.items.push_back(std::move(find));

    // What's wrong right now, in full and in red, over the lines (the main
    // screen has one line of it); the subscription's report under its trouble.
    for (const Issue& issue : Issues(c)) {
      y = Paragraph(l, Kind::ErrorText, issue.full, x0, x1, y) + 8;
    }
    if (!c.trouble.empty() && c.troubleProfile >= 0) {
      l.items.push_back(ReportButton(c, c.troubleSupport, {x0, y, x1, y + kButton}, c.troubleProfile));
      y += kButton + kGap;
    }

    // Which events are shown, with how many kinds of each; one kind one by one: the way back, and which.
    if (s.only || !s.route.empty()) {
      constexpr float kBack = 120;
      Item back = Make(Kind::Chip, {x0, y, x0 + kBack, y + 30}, L"← Все записи");
      back.action = ItemAction::LogOnly;
      back.index = 1;
      back.checked = true;
      back.tip = L"Снова все записи";
      l.items.push_back(std::move(back));
      l.items.push_back(
          Make(Kind::Caption, {x0 + kBack + 10, y, x1, y + 30}, L"только: " + (s.only ? s.onlyTitle : s.route)));
    } else {
      std::array<std::wstring, kLogFilters> labels;
      float used = 0;
      for (std::size_t i = 0; i < labels.size(); ++i) {
        labels[i] = std::format(L"{} {}", kLogFilterNames[i], s.counts[i]);
        used += TextWidth(labels[i], chip_.get()) + 20;
      }
      // As wide as each says, what's left shared out: no word cut.
      const float gaps = 6.0f * static_cast<float>(kLogFilters - 1);
      const float spare = std::max(0.0f, (x1 - x0 - gaps - used) / static_cast<float>(kLogFilters));
      float left = x0;
      for (std::size_t i = 0; i < labels.size(); ++i) {
        const float w = TextWidth(labels[i], chip_.get()) + 20 + spare;
        Item filter = Make(Kind::Chip, {left, y, left + w, y + 30}, labels[i]);
        filter.action = ItemAction::LogFilter;
        filter.index = static_cast<int>(i);
        filter.checked = s.filter == static_cast<int>(i);
        l.items.push_back(std::move(filter));
        left += w + 6;
      }
    }
    y += 30 + 10;

    // Fills the window: the rows scroll inside, the page doesn't. The card's height is the same for
    // every row (its line's length doesn't move the list), taller only with "Подробнее" open.
    constexpr float kActions = 30;
    constexpr float kRaw = 64;  // three lines of the core's words on their plate
    const float detailHeight = s.selected ? 12 + 22 + 2 + 20 + (s.rawOpen ? 8 + kRaw : 0.0f) + 10 + kActions + 12 : 0.0f;
    const float bottom = std::max(y + 120, height - kPad - (detailHeight > 0 ? detailHeight + 8 : 0.0f));
    l.items.push_back(Make(Kind::Card, {x0, y, x1, bottom}));
    l.items.push_back(Make(Kind::LogBox, {x0, y, x1, bottom}));
    l.logBox = D2D1_RECT_F{x0 + 1, y + 8, x1 - 1, bottom - 8};
    if (detailHeight > 0) {
      // The selected row: what happened in words, with what and how often; the core's line itself
      // under "Подробнее"; what can be done with it.
      const float top = bottom + 8;
      l.items.push_back(Make(Kind::Card, {x0, top, x1, top + detailHeight}));
      l.items.push_back(Make(Kind::Text, {x0 + 14, top + 12, x1 - 14, top + 34}, s.title));
      const std::wstring fold = s.rawOpen ? L"Скрыть" : L"Подробнее";
      const float foldWidth = std::ceil(TextWidthNumbers(fold, trailing_.get())) + 2;
      const float aboutTop = top + 12 + 22 + 2;
      Item raw = Make(Kind::Link, {x1 - 14 - foldWidth, aboutTop - 1, x1 - 14, aboutTop + 21}, fold);
      raw.action = ItemAction::LogRaw;
      raw.tip = s.rawOpen ? L"Спрятать строку журнала" : L"Строка, как её записало ядро";
      l.items.push_back(std::move(raw));
      l.items.push_back(Make(Kind::Muted, {x0 + 14, aboutTop, x1 - 14 - foldWidth - 12, aboutTop + 20}, s.about));
      float keys = aboutTop + 20 + 10;
      if (s.rawOpen) {
        Item line = Make(Kind::FlowLog, {x0 + 14, aboutTop + 28, x1 - 14, aboutTop + 28 + kRaw}, s.detail);
        line.sub = 1;  // wrapped
        l.items.push_back(std::move(line));
        keys += 8 + kRaw;
      }
      float left = x0 + 14;
      // A glyph: a key of it alone (its words in the tip); words: as wide as they are. One that doesn't
      // fit whole isn't there at all - not «Показа…» (a site's card at 400 px, 10.12.2026): the row's
      // menu (a right click) has every one of them.
      const auto action = [&](std::wstring text, const wchar_t* glyph, ItemAction what, std::wstring tip) {
        const float w = glyph != nullptr ? 36.0f : TextWidth(text, button_.get()) + 28;
        if (left + w > x1 - 14) {
          return;
        }
        Item key = Make(glyph != nullptr ? Kind::IconButton : Kind::Button, {left, keys, left + w, keys + kActions},
                        std::move(text), glyph);
        key.action = what;
        key.tip = std::move(tip);
        l.items.push_back(std::move(key));
        left += w + 8;
      };
      action(L"Скопировать", kGlyphCopy, ItemAction::CopyLogs, L"Скопировать выбранное: все его строки, как есть (Ctrl+C)");
      action(s.only ? std::wstring(L"Все записи") : std::wstring(L"Только такие"), nullptr, ItemAction::LogOnly,
             s.only ? L"Снова все записи" : L"Только такие записи, каждая отдельно: когда и с чем");
      if (s.site) {
        action(L"Направить…", nullptr, ItemAction::LogSite, L"Этот сайт напрямую, через VPN или в блок: правило ляжет в «Настройки» → «Интернет»");
      }
      if (s.server) {
        action(L"Показать сервер", nullptr, ItemAction::LogServer, L"Открыть страницу серверов");
      }
      return top + detailHeight - kPad + 1;
    }
    return bottom - kPad + 1;  // exactly the view: nothing to scroll
  }

  // The first letter made a capital: a label said in the middle of a banner, as a button's or a line's own.
  static std::wstring Capital(std::wstring text) {
    if (!text.empty()) {
      CharUpperBuffW(text.data(), 1);
    }
    return text;
  }

  // The name of the DNS through the VPN: "авто · Cloudflare", "Google (DoH)", "свой · …" - the server's alone.
  static std::wstring DnsName(const UiRouting& r) {
    std::wstring dns = r.remoteDns;
    constexpr std::wstring_view kAuto = L"авто · ";
    if (dns.starts_with(kAuto)) {
      dns.erase(0, kAuto.size());
    } else if (dns.starts_with(L"свой")) {
      return L"свой";
    }
    if (const std::size_t paren = dns.find(L" ("); paren != std::wstring::npos) {
      dns.erase(paren);
    }
    return dns.empty() ? std::wstring(L"авто") : dns;
  }

  // Whether anything is cut on the way: the Russian sites' block too, its sites come in "Сайт сломался
  // только что?".
  static bool FiltersOn(const UiRouting& r) {
    return r.blockAds || r.trackers || r.cookieWindows || r.malware || r.russia == kBucketBlock;
  }

  // The check of what the local network sees of this computer; null before the checks are there.
  static const UiCheck* SeenOnNetwork(const UiContent& c) {
    return c.checks.size() > kCheckExposure ? &c.checks[kCheckExposure] : nullptr;
  }
  // ...and whether it found something to fix: the firewall off or letting in, or a service open to a
  // network that isn't closed here.
  static bool NetworkTrouble(const UiContent& c) {
    const UiCheck* seen = SeenOnNetwork(c);
    return seen != nullptr && (seen->status == UiCheck::Status::Fail ||
                               (seen->status == UiCheck::Status::Warn && !c.lanClosed));
  }
  // The local network shut now: with the VPN on - from the moment it's turned on, if it was shut before it - or
  // held so without it.
  static bool LanShut(const UiContent& c) {
    return c.lanClosed && (c.display == Display::On || c.lanGuard ||
                           (c.lanClosedAlways && c.on && c.killSwitchError.empty()));
  }
  // "работает: общий доступ к файлам" as what is open to the network: "Из сети открыт общий доступ к файлам".
  static std::wstring OpenToNetwork(const UiCheck& seen) {
    std::wstring what = seen.summary;
    constexpr std::wstring_view kRuns = L"работает: ";
    if (what.starts_with(kRuns)) {
      what.erase(0, kRuns.size());
    }
    return (what.find(L',') != std::wstring::npos ? L"Из сети открыты: " : L"Из сети открыт ") + what;
  }
  // The shut network's plate: what doesn't open, by what's let in. The router named among it while it was let in
  // told an untruth (his, 25.12.2026).
  static std::wstring ShutOut(const UiContent& c) {
    bool router = false;
    bool others = false;
    for (const UiLanHost& h : c.lanHosts) {
      if (h.allowed || h.covered) {
        (h.router ? router : others) = true;
      }
    }
    if (router) {
      return others ? L"Открыты только разрешённые устройства" : L"Открыт только роутер";
    }
    return others ? L"Роутер и вход в чужой Wi-Fi не откроются" : L"Роутер, принтер и вход в чужой Wi-Fi не откроются";
  }

  // The settings' first words: how it all is, and the one thing to do about it, if there's any.
  struct Verdict {
    int lamp = 0;  // 0 grey, 1 green, 2 amber, 3 red, kLampNews
    std::wstring title;
    std::wstring detail;
    std::wstring verb = {};  // its button; empty: none
    const wchar_t* glyph = nullptr;
    ItemAction action = ItemAction::Command;
    UiCommand command{};
    int index = 0;
    UiStop stop = UiStop::None;  // where the same is on that stop's card: open, it needs no button here
  };

  // The DNS server in use silent or slow while another isn't; only with the VPN on: they're timed then.
  static bool DnsTrouble(const UiContent& c) { return c.display == Display::On && c.routing.dnsAdvice.has_value(); }
  // "Cloudflare молчит, а Google отвечает за 31 мс."
  static std::wstring DnsTroubleText(const UiDnsAdvice& a) {
    return a.nowMs == 0 ? std::format(L"{} молчит, а {} отвечает за {}\u00A0мс.", a.now, a.take, a.takeMs)
                        : std::format(L"{} отвечает за {}\u00A0мс, а {} — за {}\u00A0мс.", a.now, a.nowMs, a.take, a.takeMs);
  }
  // The same on the stop's card, where nothing over it says which of its two rows it's of.
  static std::wstring DnsTroubleRow(const UiDnsAdvice& a) {
    return (a.direct ? L"Напрямую " : L"Через VPN ") + DnsTroubleText(a);
  }

  // The worst first: nothing getting through, a protection that failed, a leak, a hole to the network, a VPN
  // that won't connect, then the news of a version, the VPN's state, a DNS server that fails, what's off by
  // the user's own hand - and that all is well.
  static Verdict SettingsVerdict(const UiContent& c) {
    if (c.lockedOut) {
      return {.lamp = 3,
              .title = L"Интернет закрыт",
              .detail = L"Подключиться не удаётся: " +
                        (c.lockoutReason.empty() ? std::wstring(L"VPN не отвечает") : c.lockoutReason) +
                        L". Kill switch держит интернет закрытым, чтобы ничего не ушло мимо VPN.",
              .stop = UiStop::Drop};
    }
    if (c.killSwitch && !c.killSwitchError.empty()) {
      return {.lamp = 2,
              .title = L"Kill switch не включился",
              .detail = L"Если VPN оборвётся, трафик пойдёт мимо него. Причина: " + c.killSwitchError,
              .stop = UiStop::Drop};
    }
    if (!c.lanGuardError.empty()) {
      return {.lamp = 2,
              .title = L"Локальная сеть не закрылась",
              .detail = L"Без VPN компьютер сейчас открыт для неё. Причина: " + c.lanGuardError,
              .stop = UiStop::Network};
    }
    for (const std::size_t i : {kCheckExit, kCheckLeaks}) {
      if (c.display != Display::On || i >= c.checks.size() || c.checks[i].status != UiCheck::Status::Fail) {
        continue;
      }
      const UiCheck& check = c.checks[i];
      const FixAction way = FixWay(check.fix, c);
      return {.lamp = 2,
              .title = i == kCheckLeaks                         ? L"Есть утечка мимо VPN"
                       : check.fix == UiCheck::Fix::KillSwitch ? L"Сайты видят не адрес VPN"
                                                               : L"VPN не открывает сайты",
              .detail = i == kCheckLeaks ? L"Мимо VPN уходит: " + LeakNames(check) + L"."
                                         : Capital(check.summary) + L".",
              .verb = Capital(way.label),
              .action = way.action,
              .command = way.command,
              .index = way.index,
              .stop = way.action == ItemAction::OpenStop ? static_cast<UiStop>(way.index) : UiStop::None};
    }
    if (NetworkTrouble(c)) {
      const UiCheck& seen = *SeenOnNetwork(c);
      if (seen.status == UiCheck::Status::Fail) {
        return {.lamp = 2,
                .title = Capital(seen.summary),  // "Брандмауэр выключен", "Входящие не блокируются"
                .detail = !LanShut(c)         ? L"К компьютеру подключится кто угодно в сети."
                          : c.lanClosedAlways ? L"Без Sovereign к компьютеру подключится кто угодно."
                                              : L"Без VPN к компьютеру подключится кто угодно.",
                .verb = L"Открыть брандмауэр",
                .command = UiCommand::OpenFirewall,
                .stop = UiStop::Network};
      }
      return {.lamp = 2,
              .title = L"Компьютер открыт для сети",
              .detail = OpenToNetwork(seen) + L".",
              .verb = L"Закрыть доступ",
              .command = UiCommand::ToggleLanClosed,
              .stop = UiStop::Network};
    }
    if (c.display == Display::ServiceDown) {
      return {.lamp = 2, .title = L"Служба не отвечает", .detail = L"Без неё VPN не включить. Настройки можно менять."};
    }
    if (c.display == Display::Error) {
      return {.lamp = 2,
              .title = L"VPN не подключился",
              .detail = c.error.empty() ? std::wstring(L"Попробую ещё раз сам.") : Capital(c.error)};
    }
    if (c.update == UiUpdate::Downloading) {
      return {.lamp = kLampNews, .title = L"Обновляюсь", .detail = DownloadingText(c), .stop = UiStop::Computer};
    }
    if (c.update == UiUpdate::Available || c.update == UiUpdate::Waiting) {
      const bool failed = c.update == UiUpdate::Available && !c.updateError.empty();
      return {.lamp = failed ? 2 : kLampNews,
              .title = failed ? L"Обновить не вышло" : L"Вышла версия " + c.updateVersion,
              .detail = failed ? Capital(c.updateError) : std::wstring(L"Пока ставится, VPN пропадёт примерно на полминуты."),
              .verb = failed ? L"Повторить" : L"Обновить",
              .glyph = kGlyphDownload,
              .command = UiCommand::InstallUpdate,
              .stop = UiStop::Computer};
    }
    if (c.display != Display::On) {
      return {.title = c.display == Display::Starting ? L"VPN подключается" : L"VPN выключен",
              .detail = c.lanGuard ? L"Локальная сеть уже закрыта, остальное включится вместе с ним."
                                   : L"Защита ниже включится вместе с ним."};
    }
    if (DnsTrouble(c)) {
      // No stop of its own for the button: the card has the menus, not this one key.
      const UiDnsAdvice& a = *c.routing.dnsAdvice;
      return {.lamp = 2,
              .title = std::wstring(a.direct ? L"DNS напрямую " : L"DNS через VPN ") + (a.nowMs == 0 ? L"не отвечает" : L"тормозит"),
              .detail = DnsTroubleText(a),
              .verb = L"Взять " + a.take,
              .command = a.direct ? UiCommand::TakeLocalDns : UiCommand::TakeRemoteDns,
              .index = a.pick};
    }
    if (!c.killSwitch) {
      return {.lamp = 2,
              .title = L"Kill switch выключен",
              .detail = L"Если VPN оборвётся, трафик пойдёт мимо него.",
              .verb = L"Включить",
              .command = UiCommand::ToggleKillSwitch,
              .stop = UiStop::Drop};
    }
    if (LocationSeen(c)) {
      return {.lamp = 2,
              .title = L"Геолокация включена",
              .detail = c.location == LocationAccess::StoreApps
                            ? L"Приложения из Microsoft Store могут узнать, где ты на самом деле."
                            : L"Сайты и программы могут узнать, где ты на самом деле.",
              .verb = L"Настройки Windows",
              .command = UiCommand::OpenLocationSettings,
              .stop = UiStop::Computer};
    }
    return {.lamp = 1,
            .title = L"Всё в порядке",
            .detail = FiltersOn(c.routing) ? L"Менять ничего не нужно."
                                           : L"Менять ничего не нужно. Фильтры выключены: реклама проходит."};
  }

  // Windows' location on: the VPN hides the address, not the place. Told while the VPN is on - without it the address
  // tells enough by itself.
  static bool LocationSeen(const UiContent& c) {
    return c.display == Display::On && c.location != LocationAccess::Off;
  }

  // Whether the first words are the DNS server's.
  static bool DnsOffered(const UiContent& c) {
    const UiCommand command = SettingsVerdict(c).command;
    return command == UiCommand::TakeRemoteDns || command == UiCommand::TakeLocalDns;
  }

  // The settings' road (22.12.2026, his: "сразу все разбигаются глаза и хочеться ... скипнуть" of the page of
  // five open cards; of the three mockups, "давай дорогу она интуитивнее понятнее и действительно хочеться
  // прокликать ее"): how it all is in one line, then the way the traffic goes, six stops on it from this
  // computer to the internet, each saying its own state; a click opens its card under the road.
  float Road(Layout& l, const UiContent& c, UiStop shown, float x0, float x1, float y) const {
    // The verdict, its button on the right - under the words where the title needs the room.
    const Verdict v = SettingsVerdict(c);
    Item said = Make(Kind::Verdict, {x0, y, x1, y}, v.title);
    said.lamp = v.lamp;
    said.detail = v.detail;
    const bool offered = !v.verb.empty() && (v.stop == UiStop::None || v.stop != shown);
    const float width = offered ? std::ceil(TextWidth(v.verb, body_.get())) + (v.glyph != nullptr ? 26.0f : 0.0f) + 32 : 0;
    const bool beside = offered && x0 + kVerdictText + TextWidth(v.title, state_.get()) + 16 + width <= x1;
    said.rect.right = beside ? x1 - width - 16 : x1;
    const float lines = TextHeight(v.detail, captionWrap_.get(), said.rect.right - x0 - kVerdictText);
    said.rect.bottom = y + 30 + lines;
    float foot = said.rect.bottom;
    l.items.push_back(std::move(said));
    if (offered) {
      const float left = beside ? x1 - width : x0 + kVerdictText;
      const float top = beside ? y + 4 : foot + 10;
      Item button = Make(Kind::AccentButton, {left, top, left + width, top + 32}, v.verb, v.glyph);
      button.action = v.action;
      button.command = v.command;
      button.index = v.index;
      foot = std::max(foot, top + 32);
      l.items.push_back(std::move(button));
    }
    y = SiteQuestion(l, c, x0, x1, foot + 16);

    // The stops. Each state in full, or in the shorter words that fit.
    struct Station {
      UiStop stop;
      std::wstring name;
      std::vector<std::wstring> states;
      int lamp;
      const wchar_t* tip;
    };
    const UiRouting& r = c.routing;
    const bool connected = c.display == Display::On;
    const bool leaking = connected && ((c.checks.size() > kCheckExit && c.checks[kCheckExit].status == UiCheck::Status::Fail) ||
                                       (c.checks.size() > kCheckLeaks && c.checks[kCheckLeaks].status == UiCheck::Status::Fail));
    using Words = std::vector<std::wstring>;
    const std::wstring dns = DnsName(r);
    const std::array<Station, kUiStops> stations{{
        {UiStop::Computer, L"Компьютер",
         c.update == UiUpdate::Downloading
             ? (c.updateInstalling || c.updateProgress < 0 ? Words{L"обновляюсь", L"ставлю"}
                                                           : Words{std::to_wstring(c.updateProgress) + L"%"})
         : c.update == UiUpdate::Available || c.update == UiUpdate::Waiting
             ? Words{L"вышла " + c.updateVersion, L"новая " + c.updateVersion, L"новая"}
         : LocationSeen(c) ? Words{L"геолокация", L"гео"}
             : Words{L"версия " + c.version, c.version},
         c.update == UiUpdate::Available && !c.updateError.empty()                ? 2
         : c.update == UiUpdate::Available || c.update == UiUpdate::Waiting ? kLampNews
         : c.update != UiUpdate::Downloading && LocationSeen(c)                   ? 2
                                                                                  : 0,
         L"Sovereign на этом компьютере: версия и обновления, автозапуск, папка данных"},
        {UiStop::Network, L"Сеть",
         LanShut(c)                            ? Words{L"закрыта"}
         : !c.lanClosed || c.lanClosedAlways ? Words{L"открыта"}
                                               : Words{L"ждёт VPN", L"ждёт"},
         NetworkTrouble(c) || !c.lanGuardError.empty() ? 2 : 0,
         L"Локальная сеть: кто рядом может подключиться к этому компьютеру"},
        {UiStop::Filters, L"Фильтры",
         !FiltersOn(r)         ? Words{L"выключены", L"выкл."}
         : !connected          ? Words{L"ждут VPN", L"ждут"}
         : c.blockedTotal == 0 ? Words{L"включены", L"вкл."}
                               : Words{L"закрыто " + Grouped(c.blockedTotal), Grouped(c.blockedTotal)},
         0, L"Реклама, трекеры, окна cookie, опасные сайты: что отсеивается по пути"},
        {UiStop::Dns, L"DNS", Words{dns, r.remoteDns.starts_with(L"авто") ? L"авто" : L"выбран"}, DnsTrouble(c) ? 2 : 0,
         L"У кого спрашиваются адреса сайтов; QUIC и IPv6"},
        {UiStop::Drop, L"Обрыв",
         c.lockedOut                                   ? Words{L"закрыл"}
         : !c.killSwitch                               ? Words{L"пропустит", L"выкл."}
         : !c.killSwitchError.empty()                  ? Words{L"не включился", L"сбой"}
         : connected || c.killSwitchActive             ? Words{L"закроет"}
                                                       : Words{L"ждёт VPN", L"ждёт"},
         c.lockedOut ? 3 : (c.killSwitch && !c.killSwitchError.empty()) || (connected && !c.killSwitch) ? 2 : 0,
         L"Kill switch: что будет с интернетом, если VPN оборвётся"},
        {UiStop::Internet, L"Интернет",
         c.lockedOut                ? Words{L"закрыт"}
         : !connected               ? Words{L"напрямую", L"мимо"}
         : r.smart                  ? Words{L"VPN и напрямую", L"по-разному", L"VPN"}
                                    : Words{L"через VPN", L"VPN"},
         leaking ? 2 : 0, L"Маршруты: какие сайты и программы идут через VPN, а какие напрямую"},
    }};
    // Where the site asked about ended: that stop says so instead of its own state, in the end's colour.
    struct Ended {
      UiStop stop = UiStop::None;
      Words states;
      COLORREF tone = 0;
    };
    Ended ended;
    if (const UiCheck* asked = AskedSite(c);
        asked != nullptr && c.siteThere && asked->status != UiCheck::Status::Running) {
      switch (asked->end) {
        case UiCheck::End::None: break;
        case UiCheck::End::Went:
          ended = {UiStop::Internet,
                   asked->siteWay == kBucketDirect ? Words{L"напрямую", L"мимо"}
                   : asked->siteWay == kBucketWarp ? Words{L"через WARP", L"WARP"}
                                                   : Words{L"через VPN", L"VPN"},
                   BucketColor(asked->siteWay)};
          break;
        case UiCheck::End::Blocked: ended = {UiStop::Internet, {L"в блок", L"блок"}, ui::kDanger}; break;
        case UiCheck::End::Filter: ended = {UiStop::Filters, {L"закрыли", L"стоп"}, ui::kDanger}; break;
        case UiCheck::End::NoName: ended = {UiStop::Dns, {L"нет адреса", L"нет"}, ui::kWarning}; break;
        case UiCheck::End::Held: ended = {UiStop::Drop, {L"не пустил", L"стоп"}, ui::kDanger}; break;
        case UiCheck::End::Silent: ended = {UiStop::Internet, {L"не ответил", L"молчит"}, ui::kWarning}; break;
      }
    }
    // The six across it: the first and the last keep a tab's room inside the page's edges, the rest stand evenly
    // between them. Their places go by the names alone, so a state that changes moves nothing.
    y = std::ceil(y);
    const float cell = (x1 - x0) / static_cast<float>(kUiStops);
    const float side = x1 - x0 < 340 ? 36.0f : 40.0f;
    const float pad = cell < kStopWide ? 5.0f : 12.0f;
    const auto even = [](float v) { return 2 * std::ceil(v / 2); };
    struct Places {
      std::array<float, kUiStops> name{};
      std::array<float, kUiStops> mid{};
      bool fit = true;
    };
    const auto place = [&](int step, bool shorter) {
      Places at;
      for (std::size_t i = 0; i < stations.size(); ++i) {
        at.name.at(i) = TextWidth(shorter && i == 0 ? std::wstring(L"ПК") : stations.at(i).name, StopName(step));
      }
      const float first = x0 + even(std::max(side, at.name.front()) + 2 * pad) / 2;
      const float last = x1 - even(std::max(side, at.name.back()) + 2 * pad) / 2;
      for (std::size_t i = 0; i < stations.size(); ++i) {
        at.mid.at(i) = std::round(first + (last - first) * static_cast<float>(i) / static_cast<float>(kUiStops - 1));
        at.fit = at.fit && (i == 0 || (at.name.at(i - 1) + at.name.at(i)) / 2 + kStopApart <= at.mid.at(i) - at.mid.at(i - 1));
      }
      return at;
    };
    int step = 0;
    bool shorter = false;
    Places at = place(step, shorter);
    while (!at.fit && step < 2) {
      at = place(++step, shorter);
    }
    if (!at.fit) {
      shorter = true;
      at = place(step, shorter);
    }
    // Each state in the longest of its words with room for it: inside its own tab at the road's ends, a gap from
    // its neighbour's everywhere.
    std::array<const Words*, kUiStops> states{};
    std::array<std::size_t, kUiStops> pick{};
    for (std::size_t i = 0; i < stations.size(); ++i) {
      states.at(i) = ended.stop == stations.at(i).stop ? &ended.states : &stations.at(i).states;
    }
    const auto wideAt = [&](std::size_t i) { return TextWidth(states.at(i)->at(pick.at(i)), microCenter_.get()); };
    const auto shorten = [&](std::size_t i) {  // false: no shorter word
      if (pick.at(i) + 1 >= states.at(i)->size()) {
        return false;
      }
      ++pick.at(i);
      return true;
    };
    for (std::size_t i = 0; i < stations.size(); ++i) {
      const float edge = 2 * std::min(at.mid.at(i) - x0, x1 - at.mid.at(i));
      while (wideAt(i) > std::min(edge, i == 0 || i + 1 == stations.size() ? edge : cell) - 8 && shorten(i)) {
      }
    }
    for (std::size_t i = 1; i < stations.size(); ++i) {
      const auto tight = [&] {
        return (wideAt(i - 1) + wideAt(i)) / 2 + kStopApart > at.mid.at(i) - at.mid.at(i - 1);
      };
      while (tight() && (wideAt(i - 1) > wideAt(i) ? shorten(i - 1) || shorten(i) : shorten(i) || shorten(i - 1))) {
      }
    }
    const float height = kStopTop + side + 8 + kStopName + kStopState + kStopFoot;
    RoadFigure road;
    road.stops = l.items.size();
    road.left = x0;
    road.right = x1;
    road.top = y;
    road.base = y + height;
    road.bottom = road.base;
    // What goes along the line past each stop: as it is till it's put in the VPN past the DNS; what a drop holds
    // shut is the last stretch.
    const int out = !connected ? kBucketDirect : r.smart ? kRoadBoth : kBucketProxy;
    const std::array<int, kUiStops> stretch = {kBucketDirect,
                                               kBucketDirect,
                                               kBucketDirect,
                                               c.lockedOut ? kBucketDirect : out,
                                               c.lockedOut ? kRoadShut : out,
                                               kRoadNone};
    const auto words = [&](std::size_t i) { return std::max({side, at.name.at(i), wideAt(i)}); };
    for (std::size_t i = 0; i < stations.size(); ++i) {
      const Station& s = stations.at(i);
      const float mid = at.mid.at(i);
      const float left = i == 0 ? x0 : std::floor((at.mid.at(i - 1) + mid) / 2);
      const float right = i + 1 == stations.size() ? x1 : std::floor((mid + at.mid.at(i + 1)) / 2);
      Item stop = Make(Kind::Stop, {left, y, right, y + height}, shorter && i == 0 ? std::wstring(L"ПК") : s.name);
      stop.detail = states.at(i)->at(pick.at(i));
      if (ended.stop == s.stop) {
        stop.tone = ended.tone;
      }
      stop.action = ItemAction::PickStop;
      stop.index = static_cast<int>(s.stop);
      stop.step = step;
      stop.lamp = s.lamp;
      stop.sub = stretch.at(i);
      stop.checked = c.settingsStop == s.stop;
      stop.lid = s.stop == UiStop::Drop && c.killSwitch && c.killSwitchError.empty();
      stop.tip = s.tip;
      // Its tab: room round its words, but not onto its neighbours'.
      float room = pad;
      if (i > 0) {
        room = std::min(room, mid - at.mid.at(i - 1) - (words(i - 1) + words(i)) / 2 - 3);
      }
      if (i + 1 < stations.size()) {
        room = std::min(room, at.mid.at(i + 1) - mid - (words(i) + words(i + 1)) / 2 - 3);
      }
      stop.mid = mid;
      stop.side = side;
      stop.wide = std::min(even(words(i) + 2 * std::max(room, 0.0f)), 2 * std::min(mid - x0, x1 - mid));
      if (s.stop == shown) {
        road.mid = stop.mid;
        road.wide = stop.wide;
        road.stop = stop.index;
      }
      l.items.push_back(std::move(stop));
    }
    l.road = road;
    return road.base;
  }

  // The DNS stop's rows under its instrument's head: who answers for the names of each kind, QUIC and
  // IPv4. `top` is where the head ends; returns where the last row does. (Folded away as «Тонкая
  // настройка» from 11.11.2026 till the road, 22.12.2026. Hysteria 2's speed is its servers' menu's
  // since 17.10.2026.)
  float DnsRows(Layout& l, const UiContent& c, float x0, float x1, float top) const {
    const UiRouting& r = c.routing;
    const float in = x0 + 20 + kInstrumentIndent;
    const auto line = [&](float at) {
      Item d = Make(Kind::Divider, {in, at, x1 - 20, at + 1});
      d.indent = kInstrumentIndent;
      l.items.push_back(std::move(d));
    };
    const auto row = [&](Kind kind, float at, const wchar_t* title, UiCommand command) {
      Item it = CommandItem(kind, {x0 + 4, at + 2, x1 - 4, at + kSettingsRow - 2}, title, nullptr, command);
      it.indent = kInstrumentIndent;
      return it;
    };
    top = DnsServerRows(l, r, x0, x1, top);
    line(top);
    Item quic = row(Kind::ValueRow, top, L"QUIC", UiCommand::ChooseQuic);
    quic.detail = r.quic == 1     ? L"выкл."
                  : r.quic == 2   ? L"вкл."
                  : r.quicBlocked ? L"авто (сейчас выкл.)"
                                  : L"авто (сейчас вкл.)";
    quic.hinted = true;
    l.items.push_back(std::move(quic));
    HintAfter(l, L"QUIC", body_.get(), in, x1 - 8, top + kSettingsRow / 2,
              L"QUIC — HTTP/3 по UDP. Через серверы на TCP (VLESS, Trojan, AnyTLS) он идёт хуже обычного TCP, "
              L"поэтому выключенный QUIC не мешает: браузеры сразу берут TCP.\n\n«Авто» включает QUIC, только "
              L"если все твои серверы — Hysteria2 или TUIC. Есть хоть один на TCP — выключен.");
    top += kSettingsRow;
    line(top);
    Item v4 = row(Kind::Switch, top, L"Только IPv4", UiCommand::ToggleIpv4Only);
    v4.checked = r.ipv4Only;
    l.items.push_back(std::move(v4));
    HintAfter(l, L"Только IPv4", body_.get(), in, x1 - 80, top + kSettingsRow / 2,
              L"Сайты получают только IPv4-адреса. У многих серверов VPN нет IPv6: без этого браузер сначала "
              L"пробует IPv6, ждёт и лишь потом идёт по IPv4 — сайт открывается с задержкой или не открывается.");
    return top + kSettingsRow;
  }

  // Who answers for the names of each kind - auto, a pick, or a server of the user's own (typed over its row).
  float DnsServerRows(Layout& l, const UiRouting& r, float x0, float x1, float top) const {
    const float in = x0 + 20 + kInstrumentIndent;
    // A server's address with no room beside the name goes under it; what the row grew by.
    const auto stacked = [&](Item& it) {
      const float grown = StackExtra(it);
      it.stacked = grown > 0;
      it.rect.bottom += grown;
      return grown;
    };
    const auto line = [&](float at) {
      Item d = Make(Kind::Divider, {in, at, x1 - 20, at + 1});
      d.indent = kInstrumentIndent;
      l.items.push_back(std::move(d));
    };
    const auto row = [&](Kind kind, float at, const wchar_t* title, UiCommand command) {
      Item it = CommandItem(kind, {x0 + 4, at + 2, x1 - 4, at + kSettingsRow - 2}, title, nullptr, command);
      it.indent = kInstrumentIndent;
      return it;
    };
    line(top);
    Item remote = row(Kind::ValueRow, top, L"DNS через VPN", UiCommand::ChooseRemoteDns);
    remote.detail = r.remoteDns;
    remote.hinted = true;
    remote.tick = kBucketProxy;
    remote.tickAlways = true;
    const float first = stacked(remote);
    l.items.push_back(std::move(remote));
    HintAfter(l, L"DNS через VPN", body_.get(), in, x1 - 8, top + kSettingsRow / 2,
              L"Имена всех сайтов, кроме прямых: запрос идёт через VPN, провайдер его не видит.\n\n«Авто» "
              L"подходит почти всем: это Cloudflare. В списке у каждого — за сколько он отвечает через твой "
              L"VPN; разницу в десяток миллисекунд не заметить.\n\nСвой адрес пишется так: 1.2.3.4, "
              L"tls://dns.example, https://dns.example/dns-query, quic://dns.example.");
    top += kSettingsRow + first;
    line(top);
    Item local = row(Kind::ValueRow, top, L"DNS напрямую", UiCommand::ChooseLocalDns);
    local.detail = r.localDns;
    local.hinted = true;
    local.tick = kBucketDirect;
    local.tickAlways = true;
    const float second = stacked(local);
    l.items.push_back(std::move(local));
    HintAfter(l, L"DNS напрямую", body_.get(), in, x1 - 8, top + kSettingsRow / 2,
              L"Российские сайты, твои прямые и адреса самих серверов.\n\nЕсли этот DNS перестанет отвечать, "
              L"Sovereign возьмёт первый, который отвечает: Cloudflare, Google, Quad9, Яндекс, в конце DNS "
              L"Windows. Когда выбранный снова заработает, вернётся на него сам.\n\nЯндекс — только здесь: в "
              L"России его не блокируют.");
    return top + kSettingsRow + second;
  }

  // 12345 as "12 345": a no-break space between the thousands.
  static std::wstring Grouped(std::uint64_t n) {
    const std::wstring digits = std::to_wstring(n);
    std::wstring out;
    for (std::size_t i = 0; i < digits.size(); ++i) {
      if (i > 0 && (digits.size() - i) % 3 == 0) {
        out += L' ';
      }
      out += digits[i];
    }
    return out;
  }

  // The word for `n` of a thing in Russian: 1, 21 - `one`; 2-4, 22-24 - `few`; 5-20, 25-30 - `many`.
  static const wchar_t* Plural(std::size_t n, const wchar_t* one, const wchar_t* few, const wchar_t* many) {
    const std::size_t tens = n % 100;
    const std::size_t units = n % 10;
    if (tens >= 11 && tens <= 14) {
      return many;
    }
    return units == 1 ? one : (units >= 2 && units <= 4) ? few : many;
  }

  float Settings(Layout& l, const UiContent& c, float x0, float x1, float y) const {
    // The road and the card of the stop picked on it, one plate with it (RoadFigure) - one at a time; till
    // 22.12.2026 all the cards stood open one under another.
    const float fold = FoldOf(c.settingsStop != UiStop::None, c.settingsFold);
    const UiStop picked = fold <= 0                         ? UiStop::None
                       : c.settingsStop != UiStop::None ? c.settingsStop
                                                        : c.settingsLast;
    y = Road(l, c, picked, x0, x1, y);
    if (picked == UiStop::None) {
      return Paragraph(l, Kind::Caption, L"Это дорога твоего трафика. Нажми на место, которое хочешь настроить.", x0, x1,
                       y + 10);
    }
    const std::size_t opened = l.items.size();
    const float from = y;
    std::size_t last = 0;  // past what's on the card; 0: all of it is

    // Instruments (docs/design/settings-instruments.html, 11.11.2026, his: "приборы больше понравились"):
    // a card each - its head a lamp, the name and what it does right now, its switch on the right; its rows
    // in under the name. No headings: the head is the card's name. A card that went off or is worth fixing
    // says so in its edge and its head's words, white. The head's "?" and a ↻ show while it's pointed at.
    // (Till 11.11.2026: headings over cards of switches - "Подключение", "Блокировка", "О Sovereign".)
    const auto open = [&](float top) {
      l.items.push_back(Make(Kind::Card, {x0, top, x1, top}));
      return l.items.size() - 1;
    };
    const auto close = [&](std::size_t card, float bottom) {
      l.items[card].rect.bottom = bottom;
      return bottom + kSettingsGap;
    };
    const float in = x0 + 20 + kInstrumentIndent;  // the rows' text, under the heads' names
    const auto line = [&](float top) {
      Item d = Make(Kind::Divider, {in, top, x1 - 20, top + 1});
      d.indent = kInstrumentIndent;
      l.items.push_back(std::move(d));
    };
    const auto row = [&](float top) { return D2D1_RECT_F{x0 + 4, top + 2, x1 - 4, top + kSettingsRow - 2}; };
    // A row put in place, in under the name; with no room beside its title it grows and the value
    // stands under it. Returns what it grew by - the next row starts that much lower.
    const auto put = [&](Item it) {
      it.indent = kInstrumentIndent;
      const float grown = StackExtra(it);
      if (grown > 0) {
        it.rect.bottom += grown;
        it.stacked = true;
      }
      l.items.push_back(std::move(it));
      return grown;
    };
    // A card's head at `top`: taller when what it says wraps. Its index - the fields are set through it.
    const auto head = [&](float top, std::wstring name, std::wstring detail, int lamp, int sub) {
      Item h = Make(Kind::Instrument, {x0 + 4, top + 2, x1 - 4, top + kInstrumentHead - 2}, std::move(name));
      h.sub = sub;
      h.lamp = lamp;
      const float width = (x1 - 4) - (x0 + 4) - kInstrumentText - InstrumentControl(h);
      const float lines = detail.empty() ? 0.0f : TextHeight(detail, captionWrap_.get(), width);
      h.rect.bottom = std::max(h.rect.bottom, h.rect.top + 30 + lines + 6);
      h.detail = std::move(detail);
      l.items.push_back(std::move(h));
      return l.items.size() - 1;
    };
    const auto foot = [&](std::size_t at) { return l.items[at].rect.bottom + 2; };
    // The head's "?" after its name, shy; returns where it ends (a ↻ may follow).
    const auto headHint = [&](std::size_t at, std::wstring hint) {
      const std::wstring name = l.items[at].text;
      const float left = l.items[at].rect.left + kInstrumentText;
      const float right = l.items[at].rect.right - InstrumentControl(l.items[at]);
      HintAfter(l, name, heading_.get(), left, right, l.items[at].rect.top + 18, std::move(hint));
      l.items.back().shy = true;
      return l.items.back().rect.right;
    };
    // A ↻ after the head's "?", shy too: it's seldom needed (the checks run again by themselves).
    const auto headRefresh = [&](std::size_t at, float after, std::wstring name, UiCommand command, int index,
                                 bool enabled, std::wstring tip) {
      const float cy = l.items[at].rect.top + 18;
      const float right = l.items[at].rect.right - InstrumentControl(l.items[at]);
      const float x = std::min(after + 2, right - 28);
      Item run = CommandItem(Kind::IconButton, {x, cy - 14, x + 28, cy + 14}, std::move(name), kGlyphRefresh, command,
                             index);
      run.enabled = enabled;
      run.tip = std::move(tip);
      run.shy = true;
      l.items.push_back(std::move(run));
    };
    const bool connected = c.display == Display::On;

    // The kill switch: under a lid while on - a click lifts it, the next one (in 5 s) turns it off.
    if (picked == UiStop::Drop) {
      const std::size_t card = open(y);
      int lamp = 0;
      bool loud = false;
      std::wstring said;
      if (c.lockedOut) {
        lamp = 3;
        loud = true;
        said = L"Интернет закрыт: " + (c.lockoutReason.empty() ? std::wstring(L"VPN не отвечает") : c.lockoutReason);
      } else if (!c.killSwitch) {
        said = L"Если VPN оборвётся, трафик пойдёт мимо него";
      } else if (!c.killSwitchError.empty()) {
        lamp = 2;
        loud = true;
        said = L"Не включился: " + c.killSwitchError;
      } else if (c.killSwitchActive) {
        lamp = 1;
        said = L"Если VPN оборвётся, интернет закроется, и мимо VPN ничего не уйдёт";
      } else {
        said = L"Включится вместе с VPN и закроет интернет, если тот оборвётся";
      }
      const std::size_t at = head(y, L"Kill switch", std::move(said), lamp, 1);
      {
        Item& h = l.items[at];
        h.checked = c.killSwitch;
        h.loud = loud;
        h.lid = c.killSwitch && !c.lidUp;
        h.lifted = c.killSwitch && c.lidUp;
        if (h.lid) {
          h.action = ItemAction::LiftLid;
          h.tip = L"Поднять крышку: выключить можно в следующие 5 секунд";
        } else {
          h.action = ItemAction::Command;
          h.command = UiCommand::ToggleKillSwitch;
        }
      }
      l.items[card].verdict = lamp >= 2 ? lamp : 0;
      const float bottom = foot(at);
      headHint(at, L"Если подключение оборвётся, трафик не пойдёт мимо VPN: интернет закрыт, пока оно не "
                   L"восстановится. Выключишь VPN сам — интернет работает как обычно.\n\nПока он держит, из "
                   L"интернета не подключиться и к самому компьютеру по твоему настоящему адресу: ни к удалённому "
                   L"рабочему столу, ни к игровому серверу.\n\nВключённый он под "
                   L"крышкой, чтобы не выключить его случайно: первое нажатие поднимает её, второе в следующие "
                   L"5 секунд выключает.");
      y = close(card, bottom);
    }

    // The local network: open, or closed both ways but for what the user lets in - the router, a device
    // around, an address typed in. Closed, a row per device let in (a click: shut again, LanChipMenu)
    // and one for the rest around (LanAdd: let one in). What the network sees of this computer (the
    // checks' page's till 11.11.2026, then a line of the card) is said by the head; its ↻ looks again.
    const UiCheck* seen = SeenOnNetwork(c);
    if (picked == UiStop::Network) {
      const std::size_t card = open(y);
      std::size_t allowed = 0;
      std::size_t others = 0;
      for (const UiLanHost& h : c.lanHosts) {
        if (h.allowed) {
          ++allowed;
        } else if (h.seen && !h.covered) {
          ++others;
        }
      }
      const bool shut = LanShut(c);
      int lamp = 0;
      bool loud = false;
      std::wstring said;
      if (seen != nullptr && seen->status == UiCheck::Status::Fail) {
        lamp = 2;
        loud = true;
        // The firewall off, or letting in: closed by this switch alone then, and only with the VPN on or
        // Sovereign running. Its way out is under the card.
        const std::wstring while_ = c.lanClosedAlways ? L"Пока запущен Sovereign, " : L"Пока включён VPN, ";
        said = !shut         ? std::wstring(L"Сейчас сюда подключится кто угодно в сети")
               : allowed > 0 ? while_ + L"подключатся только разрешённые ниже"
                             : while_ + L"сюда никто не подключится";
      } else if (!c.lanGuardError.empty()) {
        lamp = 2;
        loud = true;
        said = L"Без VPN закрыть не вышло: " + c.lanGuardError;
      } else if (NetworkTrouble(c)) {
        lamp = 2;
        loud = true;
        said = OpenToNetwork(*seen);
      } else if (c.lanClosed) {
        lamp = shut ? 1 : 0;
        said = shut && allowed > 0 ? L"Из локальной сети сюда подключатся только разрешённые ниже"
               : shut              ? L"Из локальной сети сюда никто не подключится"
               : c.lanClosedAlways ? L"Закроется, когда ответит служба Sovereign"
                                   : L"Закроется вместе с VPN";
      } else {
        said = L"Из локальной сети можно подключиться к этому компьютеру";
      }
      const std::size_t at = head(y, L"Закрыть от локальной сети", std::move(said), lamp, 1);
      // The narrow window cut it to "Закрыть от локальной с…" (20.11.2026): the short name there.
      if (TextWidth(l.items[at].text, heading_.get()) >
          l.items[at].rect.right - l.items[at].rect.left - kInstrumentText - InstrumentControl(l.items[at])) {
        l.items[at].text = L"Закрыть от локалки";
      }
      l.items[at].checked = c.lanClosed;
      l.items[at].loud = loud;
      l.items[at].action = ItemAction::Command;
      l.items[at].command = UiCommand::ToggleLanClosed;
      l.items[card].verdict = lamp >= 2 ? lamp : 0;
      float top = foot(at);
      std::wstring hint =
          L"Фильтр только на этом компьютере. Роутер, телефоны и другие устройства работают как обычно и "
          L"пользуются интернетом — они просто не могут связаться с этим компьютером, а он с ними: общие "
          L"папки, принтер, трансляция на телевизор, передача файлов с телефона.\n\nИнтернет этого "
          L"компьютера тоже идёт через роутер, но зашифрованным: роутер не видит, какие сайты открыты, "
          L"кроме прямых. "
          L"Закрытый роутер — это только его настройки и его DNS.\n\nСовсем спрятаться нельзя: роутер "
          L"видит, что компьютер подключён, а сканер сети на телефоне — что по его адресу есть устройство. "
          L"Связаться с ним никто не сможет.\n\nРазрешённое устройство проходит только этот фильтр: "
          L"соединения, о которых компьютер не просил, по-прежнему не пускает брандмауэр Windows. "
          L"Разрешаются адреса IPv4, по IPv6 локальная сеть закрыта целиком. DNS роутера закрыт и для "
          L"клиента: вместо системного DNS — зашифрованный.\n\nДействует, пока включён VPN. «Держать и без VPN» — "
          L"и пока он выключен.";
      if (seen != nullptr) {
        hint += L"\n\n" + seen->title + L": проверяется после каждого подключения, ↻ — ещё раз.";
        if (seen->status != UiCheck::Status::NotRun && seen->status != UiCheck::Status::Running) {
          hint += L"\nСейчас: " + seen->summary;
          if (!seen->detail.empty()) {
            hint += L"\n" + seen->detail;
          }
        }
      }
      const float after = headHint(at, std::move(hint));
      if (seen != nullptr) {
        headRefresh(at, after, L"Проверить снова", UiCommand::RunChecks, static_cast<int>(kCheckExposure),
                    !c.checksRunning, L"Проверить ещё раз, что видно этот компьютер в локальной сети");
      }
      if (c.lanClosed) {
        // When it holds, before who it lets in.
        line(top);
        constexpr const wchar_t* kAlways = L"Держать и без VPN";
        Item always = CommandItem(Kind::Switch, row(top), kAlways, nullptr, UiCommand::ToggleLanClosedAlways);
        always.checked = c.lanClosedAlways;
        const float alwaysMid = top + kSettingsRow / 2;
        top += kSettingsRow + put(std::move(always));
        HintAfter(l, kAlways, body_.get(), in, x1 - 80, alwaysMid,
                  L"Обычно сеть закрыта, только пока включён VPN. Так она закрыта и без него: сайты открываются как "
                  L"всегда, а соседние устройства и настройки роутера недоступны.\n\nСтраница входа в чужой Wi-Fi "
                  L"(отель, кафе) тоже может не появиться. Открыть сеть можно одним нажатием на главном экране или в "
                  L"меню значка у\u00A0часов.\n\nЗастрять закрытым нельзя: замок держится, пока запущен Sovereign. "
                  L"Закроешь его или он упадёт — сеть откроется сама.");
        for (std::size_t i = 0; i < c.lanHosts.size(); ++i) {
          const UiLanHost& h = c.lanHosts[i];
          if (!h.allowed) {
            continue;
          }
          line(top);
          const std::wstring title = h.router ? L"Роутер" : h.name.empty() ? h.address : h.name;
          Item host = CommandItem(Kind::ValueRow, row(top), title, nullptr, UiCommand::LanChipMenu,
                                  static_cast<int>(i));
          host.detail = !h.seen ? L"не в сети" : title != h.address ? h.address : L"";
          host.logo = "lan";
          top += kSettingsRow + put(std::move(host));
        }
        // The rest around, counted: "Ещё" only under the ones let in, one said as a word.
        // The narrow window's words are shorter: the long ones went under the "+" (20.11.2026).
        const float restRoom = (x1 - 4) - (x0 + 4) - 16 - 30 - kInstrumentIndent;
        const auto restSaid = [&](bool brief) {
          const std::wstring where = brief ? L"" : L" в сети";
          if (others == 0) {
            return brief ? std::wstring(L"Других устройств не видно") : std::wstring(L"Других устройств в сети пока не видно");
          }
          if (others == 1) {
            return (allowed > 0 ? std::wstring(L"Ещё одно") : std::wstring(L"Одно")) + L" устройство" + where;
          }
          return (allowed > 0 ? std::wstring(L"Ещё ") : std::wstring()) + std::to_wstring(others) + L" " +
                 Plural(others, L"устройство", L"устройства", L"устройств") + where;
        };
        std::wstring rest = restSaid(false);
        if (TextWidth(rest, body_.get()) > restRoom) {
          rest = restSaid(true);
        }
        line(top);
        Item add = CommandItem(Kind::ValueRow, row(top), std::move(rest), kGlyphAdd, UiCommand::LanAdd);
        add.detail = others == 0 ? L"по адресу" : L"разрешить";
        add.tip = L"Разрешить устройство: из тех, что в сети, или по адресу";
        top += kSettingsRow + put(std::move(add));
      }
      y = close(card, top);
      last = l.items.size();
    }
    if (picked == UiStop::Network && fold >= 1 && seen != nullptr && seen->status == UiCheck::Status::Fail) {
      y = PushBanner(l, CommandItem(Kind::Banner, {x0, y, x1, y + 40}, L"Открыть брандмауэр Windows", kGlyphWarning,
                                    UiCommand::OpenFirewall)) + kSettingsGap;
    }

    // What's cut on the way: ads, trackers, cookie windows, the dangerous - dots in things, a click turns
    // one; how many were cut since the start and the last hour of it by minutes; what was cut lately
    // (a click lets one through), all of the last two minutes at once, what's let through, and who asks
    // for it. "Блокировка" till 05.12.2026, the filters' chips in the routing's block too: one place now,
    // this card "Фильтры" (his: "давай A сделаем"), the block the user's own sites and programs.
    if (picked == UiStop::Filters) {
      const std::size_t card = open(y);
      const UiRouting& r = c.routing;
      const bool any = FiltersOn(r);
      const bool counting = any && connected;
      // Only the minutes counted: the first hour, less of them - the trace starts where they do.
      const std::size_t known = std::clamp<std::size_t>(c.blockedKnown, 1, c.blockedMinutes.size());
      const std::size_t skipped = c.blockedMinutes.size() - known;
      std::uint64_t hour = 0;
      std::uint32_t busiest = 0;
      for (std::size_t i = skipped; i < c.blockedMinutes.size(); ++i) {
        hour += c.blockedMinutes[i];
        busiest = std::max(busiest, c.blockedMinutes[i]);
      }
      const bool wholeHour = skipped == 0;
      // Counted from 0 within the hour: the readout's number is the same - the subtitle says how
      // long, not "7" twice (11.11.2026, review).
      const bool sameNumber = !wholeHour && !c.blockedSince.empty();
      const std::wstring minutes = std::to_wstring(known) + L" " + Plural(known, L"минуту", L"минуты", L"минут");
      std::wstring said = !any         ? L"Включи нужное ниже"
                          : !connected ? L"Когда включится VPN"
                          : wholeHour  ? Grouped(hour) + L" за последний час"
                          : sameNumber ? L"Счёт идёт " + minutes
                          : known == 1 ? Grouped(hour) + L" за последнюю минуту"
                                       : Grouped(hour) + L" за последние " + minutes;
      // The stop over it has the name, "Фильтры": the head goes on from it.
      const std::size_t at =
          head(y, !any ? L"Ничего не отсеивают" : connected ? L"Лишнее отсеяно" : L"Отсеют лишнее", std::move(said), 0,
               counting ? 3 : 0);
      const float headTop = l.items[at].rect.top;
      float top = foot(at);
      headHint(at, L"Что закрывается по пути, по спискам. Точка в названии — закрывается; нажми, чтобы "
                   L"переключить, наведи — расскажет, что это.\n\nСломалось что-то нужное — «Недавно» ниже: "
                   L"нажми имя, и оно пойдёт дальше, или «Пропустить последние» — покажет, что закрыто за "
                   L"последние 2 минуты: пропусти одно или всё сразу. Закрыты «Российские сайты» — их имена "
                   L"там же, отдельной строкой: пойдут напрямую.\n\nЧто пропущено — в «Не закрывать»: нажми "
                   L"имя, и оно снова закроется.\n\nСвои сайты и программы закрывают на остановке «Интернет», в «Блоке».");
      if (counting) {
        Item count = CommandItem(Kind::Readout, {x1 - 20 - kReadoutWidth, headTop + 6, x1 - 20, headTop + 48},
                                 Grouped(c.blockedTotal), nullptr, UiCommand::BlockedMenu);
        count.detail = c.blockedSince.empty() ? L"закрыто с запуска"
                       : sameNumber           ? L"закрыто"  // since when: under the trace
                                              : L"закрыто с " + c.blockedSince;
        count.tip = c.blockedSince.empty() ? L"Столько адресов закрыто с запуска Sovereign"
                                           : L"Столько адресов закрыто с запуска Sovereign в " + c.blockedSince;
        l.items.push_back(std::move(count));
        // The hour, a bar a minute: its share of the busiest, in thousandths.
        Item trace = Make(Kind::Trace, {in, top, x1 - 20, top + kTraceHeight});
        trace.text = wholeHour ? std::wstring() : c.blockedFrom;  // under where it starts
        for (std::size_t i = skipped; i < c.blockedMinutes.size(); ++i) {
          const std::uint32_t minute = c.blockedMinutes[i];
          const std::uint64_t share =
              minute == 0 || busiest == 0 ? 0 : std::max<std::uint64_t>(1, std::uint64_t{minute} * 1000 / busiest);
          trace.text2 += static_cast<wchar_t>(share);
        }
        l.items.push_back(std::move(trace));
        top += kTraceHeight + 8;
      }
      struct Category {
        const wchar_t* name;
        bool on;
        UiCommand command;
        const wchar_t* tip;
      };
      std::vector<Category> categories = {
          {L"Реклама", r.blockAds, UiCommand::ToggleBlockAds,
           L"Запросы к рекламным серверам по спискам никуда не уходят: страницы грузятся без рекламы. "
           L"Сломалось что-то нужное — «Недавно» ниже: нажми имя, и оно пойдёт дальше, или «Пропустить "
           L"последние» — выбери из закрытого за последние 2 минуты."},
          {L"Трекеры", r.trackers, UiCommand::ToggleTrackers,
           L"Серверы аналитики и слежки (счётчики, пиксели, профилирование): сайт открывается, но не узнаёт, "
           L"куда ты ходил до него. Обычно ничего не ломает."},
          {L"Окна cookie", r.cookieWindows, UiCommand::ToggleCookieWindows,
           L"Убирает окна «принять cookie» OneTrust, Cookiebot и подобные. Сами cookie не трогает: входы на "
           L"сайты работают. Своё окно сайта (TikTok, DeepSeek) — нет: это не скрипт со стороны."},
          {L"Опасные", r.malware, UiCommand::ToggleMalware,
           L"Адреса с вирусами, фишингом и мошенничеством по спискам: поддельный банк или «выигрыш» не "
           L"откроется."}};
      if (any) {
        categories.push_back(
            {L"Обход DoH", r.closeDoh, UiCommand::ToggleCloseDoh,
             L"Браузер со своим «безопасным DNS» (DoH, DoT) спрашивает адреса мимо клиента, и списки выше "
             L"для него не работают. Включено: известные DNS-сервисы закрыты, браузер спрашивает через "
             L"клиент. Если в браузере выбран конкретный сервис безопасного DNS и сайты перестали "
             L"открываться — выключи его там или здесь."});
      }
      // They flow from the rows' line and wrap at the card's.
      float x = in;
      for (const Category& category : categories) {
        const float w = kDotInk + std::ceil(TextWidth(category.name, caption_.get()));
        if (x > in && x + w > x1 - 20) {
          x = in;
          top += kDotHeight + 6;
        }
        Item dot = CommandItem(Kind::Dot, {x, top, x + w, top + kDotHeight}, category.name, nullptr, category.command);
        dot.checked = category.on;
        dot.tip = category.tip;
        l.items.push_back(std::move(dot));
        x += w + 6;
      }
      top += kDotHeight + 10;
      if (any) {
        // What was cut lately, as many names as fit beside the title.
        line(top);
        Item recent = CommandItem(Kind::ValueRow, row(top), L"Недавно", nullptr, UiCommand::BlockedMenu);
        const float room = (x1 - 4) - (x0 + 4) - 16 - 30 - kInstrumentIndent - TextWidth(recent.text, body_.get()) - 12;
        std::wstring names;
        for (const std::wstring& name : c.blockedLately) {
          std::wstring longer = names;
          if (!longer.empty()) {
            longer += L", ";
          }
          longer += name;
          if (!names.empty() && TextWidth(longer, trailing_.get()) > room) {
            break;
          }
          names = std::move(longer);
        }
        recent.detail = names.empty() ? std::wstring(L"пока пусто") : names;
        recent.tip = L"Что закрыто недавно: нажми имя, и оно пойдёт дальше";
        top += kSettingsRow + put(std::move(recent));
        // A site broke just now: what was cut in the last two minutes, in a menu - one of them let
        // through or all (main.cpp's PassJustNow). A click passed them all at once, by chance too.
        line(top);
        Item broke = Make(Kind::ValueRow, row(top), L"Сайт сломался только что?");
        broke.indent = kInstrumentIndent;
        const std::size_t n = c.blockedJustNow;
        if (n == 0) {  // nothing to press: the question's answer, not a grey key
          broke.detail = L"пропускать нечего";
          broke.tip = L"За последние 2 минуты фильтры ничего не закрыли: дело не в них";
          top += kSettingsRow + put(std::move(broke));
        } else {
          // The button beside the question, shorter if that's what fits, else on a line of its own under it:
          // on a narrow window "Пропустить последние 3…" lay over the question (20.11.2026).
          const float asked = broke.rect.left + 16 + kInstrumentIndent + std::ceil(TextWidth(broke.text, body_.get())) + 12;
          const auto label = [&](bool brief) {
            return (brief ? std::wstring(L"Пропустить ") : std::wstring(L"Пропустить последние ")) + std::to_wstring(n) + L"…";
          };
          std::wstring pass = label(false);
          float bw = std::ceil(TextWidth(pass, body_.get())) + 28;
          if (x1 - 20 - bw < asked) {
            pass = label(true);
            bw = std::ceil(TextWidth(pass, body_.get())) + 28;
          }
          const bool under = x1 - 20 - bw < asked;
          l.items.push_back(std::move(broke));
          if (under) {
            top += kSettingsRow - 8;
          }
          Item button = CommandItem(Kind::Button, {x1 - 20 - bw, top + 4, x1 - 20, top + kSettingsRow - 4}, pass, nullptr,
                                    UiCommand::PassJustNow);
          button.quiet = true;
          button.tip = L"Покажет " + std::to_wstring(n) + L" " + Plural(n, L"адрес", L"адреса", L"адресов") + L", " +
                       Plural(n, L"закрытый", L"закрытых", L"закрытых") +
                       L" за последние 2 минуты: пропусти нужный или все сразу";
          l.items.push_back(std::move(button));
          top += kSettingsRow;
        }
        // What's let through the filters, the newest first, as many names as fit: a click opens them all,
        // one picked closes again, and what was let through in the last minutes goes back in one go
        // (main.cpp's PassedMenu). The routing's block had them as chips, "Не закрывать:", and this card
        // a row of its own, "Пропущено в 9:40: … Вернуть", for a few minutes after (till 05.12.2026).
        std::vector<const UiChip*> passes;
        for (const UiChip& chip : r.board) {
          if (chip.kind == UiChip::Kind::Pass) {
            passes.push_back(&chip);
          }
        }
        std::ranges::reverse(passes);
        if (!passes.empty()) {
          line(top);
          Item passed = CommandItem(Kind::ValueRow, row(top), L"Не закрывать", nullptr, UiCommand::PassedMenu);
          const float passRoom =
              (x1 - 4) - (x0 + 4) - 16 - 30 - kInstrumentIndent - TextWidth(passed.text, body_.get()) - 12;
          std::wstring shown;
          bool full = false;
          std::wstring all;
          for (const UiChip* chip : passes) {
            all += L"\n" + chip->text + (chip->sites == chip->text ? L"" : L" — " + chip->sites);
            std::wstring longer = shown.empty() ? chip->text : shown + L", " + chip->text;
            if (!full && (shown.empty() || TextWidth(longer, trailing_.get()) <= passRoom)) {
              shown = std::move(longer);
            } else {
              full = true;  // as «Недавно»: the first that doesn't fit ends the line
            }
          }
          passed.detail = shown;
          passed.tip = L"Пропускается мимо фильтров — нажми, чтобы снова закрывать:" + all;
          if (!c.passedNames.empty()) {
            passed.tip += L"\n\nПропущенное в " + c.passedAt + L" можно вернуть одним нажатием — в этом же меню.";
          }
          top += kSettingsRow + put(std::move(passed));
        }
        line(top);
        Item who = CommandItem(Kind::ValueRow, row(top), L"Кто обращается к закрытому", nullptr, UiCommand::BlockedApps);
        who.detail = L"по программам";
        who.tip = L"Какие программы обращались к закрытым адресам и через какие CNAME";
        top += kSettingsRow + put(std::move(who));
      }
      y = close(card, top);
    }

    // The DNS, QUIC and IPv4: auto by default, seldom touched - and said so (the routing page's till
    // 17.10.2026).
    if (picked == UiStop::Dns) {
      const std::size_t card = open(y);
      const std::size_t at = head(y, L"Кто отвечает на имена",
                                  DnsTrouble(c) && !DnsOffered(c)
                                      ? DnsTroubleRow(*c.routing.dnsAdvice)  // the first words are of something worse
                                      : L"У кого спрашивать адреса сайтов и чем с ними говорить. Обычно менять не нужно",
                                  0, 0);
      y = close(card, DnsRows(l, c, x0, x1, foot(at)));
    }

    // Where the road ends: which way each site and program gets out.
    if (picked == UiStop::Internet) {
      const std::size_t card = open(y);
      y = close(card, Routes(l, c, x0 + kSchemeInset, x1 - kSchemeInset, y + 16) + 16);
    }

    // The app: its version and the sing-box inside, whether there's newer; how it starts and updates,
    // the data folder. A version out, its button in the head.
    // (A card of rows - the versions, "Проверить сейчас" - from 30.10.2026 till 11.11.2026: the check is
    // the head's ↻ now.)
    if (picked == UiStop::Computer) {
      const std::size_t card = open(y);
      const bool checking = c.update == UiUpdate::Checking || c.update == UiUpdate::Downloading;
      const bool boxLatest = !c.boxIsLatest || *c.boxIsLatest;
      std::wstring state;
      switch (c.update) {
        case UiUpdate::Checking: state = L"проверяю…"; break;
        case UiUpdate::Downloading:
          state = c.updateInstalling        ? L"ставлю " + c.updateVersion + L"…"
                  : c.updateProgress >= 0 ? L"скачиваю " + std::to_wstring(c.updateProgress) + L"%"
                                          : L"скачиваю " + c.updateVersion + L"…";
          break;
        case UiUpdate::Available: state = L"вышла " + c.updateVersion; break;
        case UiUpdate::Waiting: state = L"вышла " + c.updateVersion + L", скачана"; break;
        case UiUpdate::Failed: state = L"проверить не вышло"; break;
        case UiUpdate::Off: state = L"обновления не в этой сборке"; break;
        case UiUpdate::UpToDate:
          // When: "обновлений нет" alone read as now, said hours before a release (11.11.2026).
          state = !boxLatest                   ? L"вышел sing-box " + c.boxLatest
                  : c.updateCheckedAt.empty() ? std::wstring(L"обновлений нет")
                                              : L"обновлений нет, проверено в " + c.updateCheckedAt;
          break;
        case UiUpdate::Idle: break;
      }
      std::wstring said = L"sing-box " + c.boxVersion + (state.empty() ? std::wstring() : L" · " + state);
      const int lamp = c.update == UiUpdate::UpToDate && boxLatest ? 1 : 0;
      const std::size_t at = head(y, L"Sovereign " + c.version, std::move(said), lamp, 4);
      float top = foot(at);
      headHint(at, L"Версия клиента и sing-box внутри него. Новые версии ищутся сами, раз в 12 часов, если в "
                   L"«Обновлениях» не выбрано «не проверять»; «Проверить» — поискать сейчас, «Обновить» — "
                   L"поставить вышедшую.");
      // Seen always, a button with its word: the shy ↻ of the other heads, nobody found (11.11.2026).
      // A version out, the same place is the update's own button, white: the wide bar under the card
      // and the title's arrow said it twice (11.11.2026).
      {
        const D2D1_RECT_F h = l.items[at].rect;
        const float cy = (h.top + h.bottom) / 2;
        const D2D1_RECT_F box{h.right - 16 - kHeadButtonWidth, cy - 14, h.right - 16, cy + 14};
        if (c.update == UiUpdate::Available || c.update == UiUpdate::Waiting) {
          Item install = CommandItem(Kind::AccentButton, box, L"Обновить", kGlyphDownload, UiCommand::InstallUpdate);
          install.tip = c.update == UiUpdate::Waiting
                            ? L"Поставить " + c.updateVersion + L" сейчас. VPN пропадёт примерно на полминуты"
                            : L"Скачать и поставить " + c.updateVersion + L". VPN пропадёт примерно на полминуты";
          l.items.push_back(std::move(install));
        } else {
          const bool downloading = c.update == UiUpdate::Downloading;
          Item check = CommandItem(Kind::Button, box,
                                   downloading ? L"Обновляю…" : checking ? L"Проверяю…" : L"Проверить", nullptr,
                                   UiCommand::CheckUpdate);
          check.quiet = true;
          check.enabled = !checking && c.update != UiUpdate::Off;
          check.tip = L"Поискать новую версию сейчас";
          l.items.push_back(std::move(check));
        }
      }

      if (LocationSeen(c)) {  // only while there's something to switch off
        line(top);
        Item place = CommandItem(Kind::ValueRow, row(top), L"Геолокация Windows", nullptr, UiCommand::OpenLocationSettings);
        place.detail = c.location == LocationAccess::StoreApps ? L"для приложений Store" : L"включена";
        place.hinted = true;
        const float placeGrown = put(std::move(place));
        HintAfter(l, L"Геолокация Windows", body_.get(), in, x1 - 8, top + kSettingsRow / 2,
                  L"VPN меняет адрес, но не место: Windows находит компьютер по сетям Wi-Fi вокруг. Сайт сначала "
                  L"спросит разрешения в браузере, программа может и не спросить.\n\nНажми на строку — откроются "
                  L"настройки Windows. Выключи там верхний переключатель, и строка исчезнет.");
        top += kSettingsRow + placeGrown;
      }

      line(top);
      Item startup = CommandItem(Kind::ValueRow, row(top), L"Автозапуск", nullptr, UiCommand::ChooseStartup);
      startup.detail = !c.autostart ? L"выключен" : c.connectAtStartup ? L"с подключением" : L"без подключения";
      startup.hinted = true;
      const float startupGrown = put(std::move(startup));
      HintAfter(l, L"Автозапуск", body_.get(), in, x1 - 8, top + kSettingsRow / 2,
                L"При входе в Windows клиент запускается в области уведомлений, без окна. «С подключением» — "
                L"подключается сам, если был включён; «без подключения» — ждёт, пока включишь.");
      top += kSettingsRow + startupGrown;

      line(top);
      Item updates = CommandItem(Kind::ValueRow, row(top), L"Обновления", nullptr, UiCommand::ChooseUpdates);
      updates.detail = c.updateMode == UpdateMode::Off       ? L"не проверять"
                       : c.updateMode == UpdateMode::Install ? L"ставить сами"
                                                             : L"только проверять";
      updates.hinted = true;
      const float updatesGrown = put(std::move(updates));
      HintAfter(l, L"Обновления", body_.get(), in, x1 - 8, top + kSettingsRow / 2,
                L"«Только проверять» — раз в 12 часов; новая версия появится значком в заголовке окна, "
                L"обновляешь нажатием на него. «Ставить сами» — новая версия скачивается сама и "
                L"ставится без вопросов, когда компьютер свободен: никто не трогал мышь и клавиатуру столько минут, сколько выбрано строкой ниже, "
                L"ничего не открыто на весь экран, ничего не качается. VPN пропадает примерно на полминуты. «Не "
                L"проверять» — только ↻ у названия Sovereign выше.");
      top += kSettingsRow + updatesGrown;

      if (c.updateMode == UpdateMode::Install) {  // how long the computer must be left alone before it installs
        line(top);
        Item quiet = CommandItem(Kind::ValueRow, row(top), L"Ставить после тишины", nullptr, UiCommand::ChooseUpdateQuiet);
        quiet.detail = std::to_wstring(c.updateQuietMinutes) + L" мин";
        top += kSettingsRow + put(std::move(quiet));
      }

      line(top);
      Item folder = CommandItem(Kind::ValueRow, row(top), L"Папка данных", kGlyphFolder, UiCommand::OpenFolder);
      folder.detail = L"настройки и конфиги";
      folder.tip = L"Открыть папку данных: настройки, конфиги, их история";
      top += kSettingsRow + put(std::move(folder));

      line(top);
      Item keep = CommandItem(Kind::ValueRow, row(top), L"Сохранить в файл", kGlyphSaveAll, UiCommand::SaveAllSettings);
      keep.detail = L"все настройки";
      keep.hinted = true;
      const float keepGrown = put(std::move(keep));
      HintAfter(l, L"Сохранить в файл", body_.get(), in, x1 - 8, top + kSettingsRow / 2,
                L"Подписки, конфигурации, маршруты, приложения и защита — одним файлом под паролем: для переустановки "
                L"Windows или второго компьютера. Копия папки данных для этого не годится: ключи в ней зашифрованы "
                L"для этой Windows. Журнал и замеры в файл не попадают, ключ управления своим сервером — тоже: он не "
                L"покидает этот компьютер.");
      top += kSettingsRow + keepGrown;

      line(top);
      Item restore =
          CommandItem(Kind::ValueRow, row(top), L"Восстановить из файла", kGlyphRestoreAll, UiCommand::RestoreAllSettings);
      restore.tip = L"Сначала покажет, что в файле, — и спросит, заменить всё или добавить";
      top += kSettingsRow + put(std::move(restore));
      y = close(card, top);
      last = l.items.size();
    }
    if (picked == UiStop::Computer && fold >= 1 &&
        (c.update == UiUpdate::Failed || (c.update == UiUpdate::Available && !c.updateError.empty()))) {
      y = Paragraph(l, Kind::ErrorText, UpdateStatus(c), x0, x1, y) + kSettingsGap;
    }
    if (fold < 1) {  // unfolding, or folding away: cut at the foot, the cards ending there
      const float cut = FoldBody(l, opened, from, y - kSettingsGap, fold);
      for (std::size_t i = opened; i < l.items.size(); ++i) {
        if (l.items[i].kind == Kind::Card) {
          l.items[i].rect.bottom = std::min(l.items[i].rect.bottom, cut);
          l.items[i].clip = -1;
        }
      }
      y = cut + kSettingsGap;
    }
    if (l.road) {
      RoadFigure& figure = *l.road;
      figure.open = fold;
      figure.first = opened;
      figure.last = last > 0 ? last : l.items.size();
      figure.bottom = l.items[opened].rect.bottom;
      figure.verdict = l.items[opened].verdict;
    }
    return y;
  }

  /* ---- drawing ---- */

  void DrawItem(const Canvas& k, const Item& it, const UiContent& c, const Hand& hand) const {
    const D2D1_RECT_F r = it.rect;
    const D2D1_COLOR_F primary = FromColorRef(ui::kPrimaryText);
    const D2D1_COLOR_F secondary = FromColorRef(ui::kSecondaryText);
    const D2D1_COLOR_F lit = FromColorRef(ui::kLit);
    const float hoverAlpha = hand.At(0.0f, 0.08f, 0.04f);
    switch (it.kind) {
      case Kind::Card:
        // Glass: a breath of white over what's behind, a brighter edge; else the card's own colour.
        if (!it.quiet) {
          k.Round(r, kRadius, it.glass ? Rgb(255, 255, 255, 0.035f) : FromColorRef(ui::kCardColor));
          if (hoverAlpha > 0 && it.action != ItemAction::None) {  // a card that is a link
            // Its head's own keys (linkTop) are not lit with it: the plate starts below the head.
            if (it.linkTop >= 0) {
              k.t->PushAxisAlignedClip({r.left, it.linkTop, r.right, r.bottom}, D2D1_ANTIALIAS_MODE_ALIASED);
            }
            k.Round(r, kRadius, Rgb(255, 255, 255, hoverAlpha));
            if (it.linkTop >= 0) {
              k.t->PopAxisAlignedClip();
            }
          }
          k.Outline(r, kRadius, Rgb(255, 255, 255, it.glass ? 0.10f : 0.08f));
          // An instrument's verdict: its card's edge in the colour of its fate - red, it went off; amber, worth fixing.
          if (it.verdict >= 2) {
            k.Outline(r, kRadius, it.verdict >= 3 ? FromColorRef(ui::kDanger, 0.6f) : FromColorRef(ui::kWarning, 0.5f), 1.25f);
          }
        }
        if (it.rail >= 0) {  // a way's card: the settings' card, and the rail down its edge - no tint, no other geometry
          // An empty way: the same rail, short and at full tone (a pale one fails 3:1), at the head's middle.
          const float mid = (r.top + r.bottom) / 2;
          const float top = it.quiet ? mid - kRailQuiet / 2 : r.top + 8;
          const float bottom = it.quiet ? mid + kRailQuiet / 2 : r.bottom - 8;
          k.Round({r.left, top, r.left + 3, bottom}, 1.5f, FromColorRef(BucketColor(it.rail), kRailAlpha));
        }
        break;
      case Kind::Divider:  // a groove cut in the panel: dark, and the lit lip under it
        k.Line({r.left, r.top + 0.5f}, {r.right, r.top + 0.5f}, Rgb(0, 0, 0, 0.35f));
        k.Line({r.left, r.top + 1.5f}, {r.right, r.top + 1.5f}, Rgb(255, 255, 255, 0.05f));
        break;
      case Kind::Title:  // the page's name in the title bar; a configuration's renames on a click
        k.Text(it.text, heading_.get(), r, it.action != ItemAction::None ? hand.Over(primary, lit) : primary);
        break;
      case Kind::Heading: k.Text(it.text, heading_.get(), r, primary); break;
      case Kind::ModeTrack:  // the mode's groove: the card's plate sunk in a hairline (his "A", 20.11.2026)
        k.Round(r, 10, FromColorRef(ui::kCardColor));
        k.Outline(r, 10, Rgb(255, 255, 255, 0.08f));
        break;
      case Kind::ModePlate: {
        // Under the mode on: a raised plate - a soft shadow, a lit top edge - and its way's colour at its foot,
        // the VPN's; «в обход блокировок» direct, then the VPN's. Between the two the direct part grows or goes.
        k.Round({r.left, r.top + 1, r.right, r.bottom + 1.5f}, 7, Rgb(0, 0, 0, 0.30f));
        k.Round(r, 7, FromColorRef(ui::kRaisedColor));
        k.Line({r.left + 7, r.top + 0.5f}, {r.right - 7, r.top + 0.5f}, Rgb(255, 255, 255, 0.06f));
        const float bar0 = r.left + 14;
        const float bar1 = r.right - 14;
        const float w = bar1 - bar0;
        if (const float direct = w * 0.48f * it.mid; direct >= 1) {
          k.Round({bar0, r.bottom - 2, bar0 + direct, r.bottom}, 1, FromColorRef(ui::kDirect));
        }
        k.Round({bar0 + w * 0.54f * it.mid, r.bottom - 2, bar1, r.bottom}, 1, FromColorRef(ui::kVpn));
        break;
      }
      case Kind::ModeKey: {
        // Its word: white with the plate under it; without, lit pointed at.
        if (!it.checked && hand.press > 0) {
          k.Round(r, 7, Rgb(255, 255, 255, 0.04f * hand.press));
        }
        const float on = it.lit >= 0 ? it.lit : it.checked ? 1.0f : 0.0f;
        k.Text(it.text, mode_.get(), r, Lerp(hand.Over(secondary, lit), primary, on));
        break;
      }
      case Kind::Route: DrawRoute(k, it); break;
      case Kind::GhostAdd: {
        // A dashed place for one more: its way's colour round it under the pointer.
        const COLORREF tone = BucketColor(it.rail);
        const D2D1_RECT_F in{r.left + 0.5f, r.top + 0.5f, r.right - 0.5f, r.bottom - 0.5f};
        if (hand.On()) {
          k.Round(r, kRadius, FromColorRef(tone, hand.At(0.0f, 0.08f, 0.05f)));
        }
        k.t->DrawRoundedRectangle(D2D1::RoundedRect(in, kRadius - 0.5f, kRadius - 0.5f),
                                  k.Color(hand.Over(Rgb(255, 255, 255, 0.2f), FromColorRef(tone, 0.9f))), 1,
                                  dashed_.get());
        // A "+" of two strokes on its middle.
        const D2D1_COLOR_F ink = hand.Over(secondary, primary);
        const float cx = (r.left + r.right) / 2;
        const float cy = (r.top + r.bottom) / 2;
        Polyline(k, {{cx - 5, cy}, {cx + 5, cy}}, ink, 1.5f);
        Polyline(k, {{cx, cy - 5}, {cx, cy + 5}}, ink, 1.5f);
        break;
      }
      case Kind::Text: k.Text(it.text, body_.get(), r, it.warn ? FromColorRef(ui::kDanger) : primary); break;
      case Kind::Muted: {  // one that picks something (a Command): brighter under the mouse
        D2D1_RECT_F at = r;
        // `fold` on a label: how far it's faded out (the add keys rolling out over it).
        const float fade = it.fold >= 0 ? 1.0f - std::clamp(it.fold, 0.0f, 1.0f) : 1.0f;
        if (it.lamp > 0) {  // a dot before it (WARP: works, or doesn't answer)
          const COLORREF tone = it.lamp >= 3 ? ui::kDanger : it.lamp == 2 ? ui::kWarning : ui::kUpload;
          k.t->FillEllipse(D2D1::Ellipse({r.left + 3.5f, (r.top + r.bottom) / 2}, 3.5f, 3.5f),
                           k.Color(FromColorRef(tone, fade)));
          at.left += kMutedLamp;
        }
        D2D1_COLOR_F ink = it.warn ? FromColorRef(ui::kDanger)
                                   : it.action == ItemAction::Command ? hand.Over(secondary, primary) : secondary;
        ink.a *= fade;
        k.Text(it.engraved ? Spaced(it.text) : it.text, it.engraved ? engraved_.get() : caption_.get(), at, ink);
        break;
      }
      case Kind::Meter: {
        // A thin track and how much of it is used: amber from three
        // quarters, red from nine tenths.
        const float share = std::clamp(static_cast<float>(it.index) / 1000, 0.0f, 1.0f);
        k.Round(r, 1.5f, Rgb(255, 255, 255, 0.08f));
        const COLORREF used = share >= 0.9f ? ui::kDanger : share >= 0.75f ? ui::kWarning : ui::kPrimaryText;
        k.Round({r.left, r.top, r.left + (r.right - r.left) * share, r.bottom}, 1.5f,
                FromColorRef(used, used == ui::kPrimaryText ? 0.75f : 1.0f));
        break;
      }
      case Kind::Wrap: k.Text(it.text, wrap_.get(), r, it.loud ? primary : secondary); break;
      case Kind::Caption:  // `warn`: a caution, amber (the routing's "nothing goes through the VPN yet")
        // `loud`: what a check found, white; `runs`: its red ones (TraceBlock)
        if (it.runs.empty() || it.loud) {
          k.Text(it.text, captionWrap_.get(), r, it.warn ? FromColorRef(ui::kWarning) : it.loud ? primary : secondary);
        } else {
          k.TextRuns(it.text, captionWrap_.get(), r, secondary, InkRuns(it.runs, primary));
        }
        break;
      case Kind::ErrorText: {
        const D2D1_COLOR_F danger = FromColorRef(ui::kDanger);
        k.Text(it.glyph, glyph_.get(), {r.left, r.top, r.left + 20, r.top + 20}, danger);
        k.Text(it.text, wrap_.get(), {r.left + 28, r.top, r.right, r.bottom}, danger);
        break;
      }
      case Kind::Field:
        k.Text(it.text, body_.get(), {r.left, r.top, r.left + 110, r.bottom}, secondary);
        k.Text(it.detail, body_.get(), {r.left + 110, r.top, r.right, r.bottom}, primary);
        break;
      case Kind::ServerColumns:  // a column's head, its own words' width: pointed at, it lights for its tip
        k.Text(Spaced(it.text), columnHead_.get(), r, hand.Over(secondary, primary));
        break;
      case Kind::Way: DrawWay(k, it, c, hoverAlpha); break;
      case Kind::Rail: k.Round(r, 1.5f, FromColorRef(ui::kVpn, 0.7f)); break;
      case Kind::Link: {
        // A word-button (wf-spec 49): the text's own white, no blue, no underline - blue keys down a
        // column shouted. quiet (a speed cell's "замерить"): grey at rest, white under the mouse. A
        // figure (sub 1) white. Hint: another run goes - only its tip, nothing lights.
        const D2D1_COLOR_F still = it.sub == 1 || !it.quiet ? primary : secondary;
        const D2D1_COLOR_F ink =
            it.action == ItemAction::Hint ? still : hand.At(still, primary, FromColorRef(ui::kPrimaryText, 0.7f));
        k.TextNumbers(it.text, trailing_.get(), r, ink);
        break;
      }
      case Kind::Power: DrawPower(k, it, c, hand); break;
      case Kind::Question: DrawQuestion(k, c); break;
      case Kind::Day: DrawDay(k, it, hand); break;
      case Kind::ServerCard: {
        if (hoverAlpha > 0 && it.enabled) {
          k.Round(r, kRadius - 1, Rgb(255, 255, 255, hoverAlpha));
        }
        const float mid = (r.top + r.bottom) / 2;
        k.Text(it.text, heading_.get(), {r.left + 16, r.top + 6, r.right - 34, mid + 2},
               it.enabled && !it.quiet ? primary : secondary);  // quiet: off, the server not in use
        k.Text(it.detail, caption_.get(), {r.left + 16, mid + 2, r.right - 34, r.bottom - 6}, secondary);
        if (it.enabled) {
          k.Text(it.glyph, glyph_.get(), {r.right - 30, r.top, r.right - 6, r.bottom}, secondary);
        }
        break;
      }
      case Kind::ValueRow: {
        if (hoverAlpha > 0 && it.enabled) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float cy = (r.top + r.bottom) / 2;
        DrawTick(k, it, cy);
        float textLeft = r.left + kRowPad + it.indent;
        if (ID2D1Bitmap* logo = it.logo.empty() ? nullptr : Logo(k.t, it.logo); logo != nullptr) {
          k.t->DrawBitmap(logo, {textLeft, cy - 8, textLeft + 16, cy + 8}, k.fade);
          textLeft += kRowSign;
        }
        // The value starts after the title and the "?" that follows it.
        const float valueLeft = textLeft + TextWidth(it.text, body_.get()) + 12 + (it.hinted ? kHint + 6 : 0.0f);
        // `warn`: a row that ends something (quit) - in red, its glyph too.
        const D2D1_COLOR_F ink = it.warn ? FromColorRef(ui::kDanger) : it.enabled ? primary : secondary;
        // A row that only tells (a version): its value runs to the edge, no arrow.
        const bool tells = it.action == ItemAction::None && it.glyph.empty();
        if (it.stacked) {  // no room beside the title: the value under it, from the title's left
          const float line = r.bottom - kStackLine;  // the title's line is the row's own height, kStackLine above the foot
          // Clear of the glyph on the right: a title too long went under the "+" (20.11.2026).
          k.Text(it.text, body_.get(), {textLeft, r.top, std::min(valueLeft, r.right - (tells ? 16.0f : 30.0f)), line}, ink);
          k.Text(it.detail, trailing_.get(), {textLeft, line - 6, r.right - (tells ? 16.0f : 30.0f), r.bottom}, secondary);
        } else {
          k.Text(it.text, body_.get(), {textLeft, r.top, valueLeft, r.bottom}, ink);
          k.Text(it.detail, trailing_.get(),
                 {valueLeft, r.top, r.right - (tells ? 16.0f : 30.0f), r.bottom}, secondary);
        }
        // Its own glyph if it has one (a fold's), else "goes on to a choice".
        if (!tells) {
          DrawIcon(k, it.glyph.empty() ? std::wstring_view(kGlyphChevron) : std::wstring_view(it.glyph),
                   {r.right - 28, r.top, r.right - 8, r.bottom}, it.warn ? ink : secondary, std::max(it.fold, 0.0f));
        }
        break;
      }
      case Kind::Banner: {
        if (it.glyph.empty()) {
          // A banner of the law (wf-spec 52): no glyph, no dot - the title 14/400 in the padding, its verb at
          // the right of the title's line, 12.5 white, where a banner's chevron leads on; what it knows under
          // them, grey, wrapped; all of it in the middle of the plate. Lit by the hand only where it acts.
          const bool acts = it.action == ItemAction::Command && it.enabled;
          k.Round(r, 6, FromColorRef(ui::kLit, acts ? hand.At(0.08f, 0.12f, 0.05f) : 0.08f));
          const float facts = BannerFactsHeight(it, r.right - r.left);
          const float top = r.top + std::floor((r.bottom - r.top - 20 - facts) / 2);
          const float verb = BannerVerbWidth(it);
          if (verb > 0) {
            k.Text(it.text2, caption_.get(), {r.right - kBannerPad - (verb - 8), top, r.right - kBannerPad, top + 20},
                   primary);
          }
          k.Text(it.text, body_.get(), {r.left + kBannerPad, top, r.right - kBannerPad - verb, top + 20}, primary);
          if (facts > 0) {
            k.Text(it.detail, captionWrap_.get(), {r.left + kBannerPad, top + 20, r.right - kBannerPad, top + 20 + facts},
                   secondary);
          }
          break;
        }
        // The hand's plate, lit .08, for every banner. Checked: what's wrong (Overview's Issues) - the
        // warning's dot stands where the glyph would, the plate stays; the verdict is never a fill or a glyph.
        k.Round(r, kRadius, FromColorRef(ui::kLit, hand.At(0.08f, 0.12f, 0.05f)));
        const D2D1_COLOR_F ink = it.enabled ? primary : secondary;
        if (it.checked) {
          k.t->FillEllipse(D2D1::Ellipse({r.left + 24, (r.top + r.bottom) / 2}, 4.5f, 4.5f),
                           k.Color(FromColorRef(ui::kWarning)));
        } else {
          k.Text(it.glyph, glyph_.get(), {r.left + 10, r.top, r.left + 38, r.bottom}, ink);
        }
        if (r.bottom - r.top <= 40.5f) {
          k.Text(it.text, body_.get(), {r.left + kBannerWords, r.top, r.right - kBannerChevron, r.bottom}, ink);
        } else {  // more than a line (PushBanner)
          k.Text(it.text, wrap_.get(), {r.left + kBannerWords, r.top + 10, r.right - kBannerChevron, r.bottom - 10}, ink);
        }
        if (it.enabled) {
          k.Text(kGlyphChevron, glyph_.get(), {r.right - 34, r.top, r.right - 8, r.bottom}, ink);
        }
        break;
      }
      case Kind::Button:
      case Kind::AccentButton:
      case Kind::DangerButton: DrawButton(k, it, hand); break;
      case Kind::IconButton:
        if (it.key) {
          DrawKey(k, it, it.enabled ? hand : Hand{});
          break;
        }
        if (it.chrome) {
          DrawChrome(k, it, it.enabled ? hand : Hand{});
          break;
        }
        if (hoverAlpha > 0 && it.enabled) {
          k.Round(Plate(it), 6, Rgb(255, 255, 255, hoverAlpha));
        }
        // The head's "+" rests in the bright ink: it is the one key of the card.
        DrawIcon(k, it.glyph, r,
                 !it.enabled ? FromColorRef(ui::kSecondaryText, 0.4f)
                             : (it.glyph == kGlyphPlus ? primary : hand.Over(secondary, primary)),
                 std::max(it.fold, 0.0f));  // a "+" that opens something turns into a cross by it
        if (it.checked) {
          k.t->FillEllipse(D2D1::Ellipse({r.right - 9, r.top + 9}, 4, 4), k.Color(lit));
        }
        break;
      case Kind::Switch: {
        if (hoverAlpha > 0) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float right = r.right - 16;
        const D2D1_COLOR_F ink = it.enabled ? primary : secondary;
        DrawTick(k, it, (r.top + r.bottom) / 2);
        const float textLeft = r.left + 16 + it.indent;
        if (it.detail.empty()) {
          k.Text(it.text, body_.get(), {textLeft, r.top, right - 60, r.bottom}, ink);
        } else if (r.bottom - r.top < kSettingsRow) {  // a compact row: what it is on the title's line, by the switch
          const float detailLeft = right - 60 - std::ceil(TextWidth(it.detail, trailing_.get())) - 2;
          k.Text(it.text, body_.get(), {textLeft, r.top, detailLeft - 8, r.bottom}, ink);
          k.Text(it.detail, trailing_.get(), {detailLeft, r.top, right - 60, r.bottom}, secondary);
        } else if (r.bottom - r.top < kRow) {  // a list row: two lines close together
          k.Text(it.text, body_.get(), {textLeft, r.top + 1, right - 60, r.top + 21}, ink);
          k.Text(it.detail, caption_.get(), {textLeft, r.top + 20, right - 60, r.top + 38}, secondary);
        } else {
          k.Text(it.text, body_.get(), {textLeft, r.top + 10, right - 60, r.top + 34}, ink);
          k.Text(it.detail, caption_.get(), {textLeft, r.top + 34, right - 60, r.top + 56}, secondary);
        }
        DrawSwitch(k, {right - 40, (r.top + r.bottom) / 2 - 10, right, (r.top + r.bottom) / 2 + 10}, it.checked);
        break;
      }
      case Kind::Choice: {
        if (hoverAlpha > 0 && it.action != ItemAction::Hint) {  // the server in use: a tip, no click to light
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const ServerHead head = PlaceHead(it, c, r);
        const float lineMid = std::floor((head.line.top + head.line.bottom) / 2);
        // Which one carries the traffic says the card (S3b's rail), not a mark here: where the pick's
        // dot was stands the flag. The ways that don't connect (`lamp`): a red dot on the flags' line.
        if (it.lamp > 0) {
          k.t->FillEllipse(D2D1::Ellipse({r.left + 20, lineMid}, 4, 4), k.Color(FromColorRef(ui::kDanger)));
        } else if (it.flag >= 0 && k.sprite != nullptr) {
          DrawFlagSprite(k.t, k.sprite, static_cast<std::size_t>(it.flag), head.flag);
        }
        // The services' logos after the name ("Подробно"): what doesn't open is said in the facts.
        {
          float siteLeft = head.sitesLeft;
          for (const UiSite* site : HeadSites(it, c)) {
            DrawSiteIcon(k, *site, std::floor(siteLeft + kSiteIcon / 2), lineMid + 0.5f);
            siteLeft += kSiteIcon + 6;
          }
        }
        // The server's name a step over its ways' (heading_ over body_): the card's head, not a row; in a
        // configuration's group a step down, the group's name over it (wf-spec 37). Its city (text2) lighter
        // after the country, no comma.
        {
          IDWriteTextFormat* format = it.grouped ? body_.get() : heading_.get();
          const D2D1_RECT_F at{r.left + kHeadName, head.line.top, head.nameRight, head.line.bottom};
          if (!it.text2.empty() && it.text.size() > it.text2.size() && it.text.ends_with(it.text2)) {
            const auto city = static_cast<UINT32>(it.text2.size());
            k.TextRuns(it.text, format, at, primary,
                       {{.from = static_cast<UINT32>(it.text.size()) - city, .count = city, .ink = secondary,
                         .weight = DWRITE_FONT_WEIGHT_NORMAL}});
          } else {
            k.Text(it.text, format, at, primary);
          }
        }
        // The facts, up to the figure's label where there's one. A latency's digits white - yellow or red
        // where slow, never green (wf-spec 31, 38); a round before's or with the VPN off grey, the one
        // meaning of grey.
        const D2D1_RECT_F under{r.left + kHeadName, head.line.bottom,
                                it.figureNote.empty() ? r.right - 16 : head.note.left - 16, r.bottom - 4};
        const UiDelay delay =
            it.index >= 0 && static_cast<std::size_t>(it.index) < c.delays.size() ? c.delays[static_cast<std::size_t>(it.index)] : UiDelay{};
        const COLORREF slow = ui::DelayColor(delay);
        const D2D1_COLOR_F value = delay.stale || !c.canTestDelays ? secondary
                                   : slow == ui::kUpload            ? primary
                                                                    : FromColorRef(slow);
        k.TextRuns(it.detail, it.stacked ? captionWrap_.get() : caption_.get(), under, secondary, InkRuns(it.runs, value));
        // Folded, its fastest way's opening at the right (wf-spec 41), "мс" grey and light; what's news of it under it.
        if (!it.figure.empty()) {
          const D2D1_COLOR_F ink = it.figureOld                    ? secondary
                                   : it.figureInk == UiInk::Bad  ? FromColorRef(ui::kDanger)
                                   : it.figureInk == UiInk::Warn ? FromColorRef(ui::kWarning)
                                                                 : primary;
          std::vector<Canvas::InkRun> runs;
          if (const std::size_t unit = it.figure.find_last_of(std::wstring{L' ', kNbsp}); unit != std::wstring::npos) {
            runs.push_back({.from = static_cast<UINT32>(unit), .count = static_cast<UINT32>(it.figure.size() - unit),
                            .ink = secondary, .weight = DWRITE_FONT_WEIGHT_NORMAL});
          }
          k.TextRuns(it.figure, delay_.get(), head.delay, ink, runs, true);
          k.Text(it.figureNote, caption_.get(), head.note, secondary);
        }
        break;
      }
      case Kind::ServerGroup: {
        // A configuration over its servers: its name on the content's line, left of their marks - the
        // card's head, not one of them; what it is and how many under it; its chevron in their chevrons' column.
        if (hoverAlpha > 0) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float textRight = r.right - kGroupFold;
        // As a server's head (PlaceHead): the name's line 9 under its top, what it is from 29.
        k.Text(it.text, heading_.get(), {r.left + kGroupText, r.top + 9, textRight, r.top + 29}, primary);
        if (!it.detail.empty()) {
          k.TextRuns(it.detail, captionWrap_.get(), {r.left + kGroupText, r.top + 29, textRight, r.bottom - 4}, secondary,
                     InkRuns(it.runs, primary));
        }
        const float cy = r.top + 19;
        DrawIcon(k, kGlyphChevronDown, {r.right - 38, cy - 10, r.right - 10, cy + 10}, hand.Over(secondary, primary),
                 std::max(it.fold, 0.0f));
        break;
      }
      case Kind::Diagnosis: {
        // Ways that fail together on a port (wf-spec 50): a red dot on the title's line, at the ways' dots; the
        // title on the names' line 44 as a way's name (14/400), only its verdict red; what the rest of the
        // server does under it; the chevron in the heads' column. Open or folded, the row says the same.
        if (hoverAlpha > 0) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float cy = r.top + 19;  // the title's line, 9 to 29, as a head's name (PlaceHead)
        k.t->FillEllipse(D2D1::Ellipse({r.left + 20, cy}, 4, 4), k.Color(FromColorRef(ui::kDanger)));
        const float textRight = r.right - kGroupFold;
        const auto red = static_cast<UINT32>(std::clamp(it.sub, 0, static_cast<int>(it.text.size())));
        k.TextRuns(it.text, body_.get(), {r.left + kWayLeft, r.top + 9, textRight, r.top + 29}, primary,
                   {{.from = red, .count = static_cast<UINT32>(it.text.size()) - red, .ink = FromColorRef(ui::kDanger),
                     .weight = {}}});
        if (!it.detail.empty()) {
          k.Text(it.detail, captionWrap_.get(), {r.left + kWayLeft, r.top + 29, textRight, r.bottom - 4}, secondary);
        }
        DrawIcon(k, kGlyphChevronDown, {r.right - 38, cy - 10, r.right - 10, cy + 10}, hand.Over(secondary, primary),
                 std::max(it.fold, 0.0f));
        break;
      }
      case Kind::ProfileRow: {
        if (hoverAlpha > 0) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float mid = (r.top + r.bottom) / 2;
        k.Text(it.text, body_.get(), {r.left + 14, r.top + 2, r.right - 28, mid + 1}, it.checked ? primary : secondary);
        k.Text(it.detail, caption_.get(), {r.left + 14, mid + 1, r.right - 28, r.bottom - 2},
               it.warn ? FromColorRef(ui::kDanger) : secondary);
        k.Text(it.glyph, glyph_.get(), {r.right - 26, r.top, r.right - 4, r.bottom}, secondary);
        break;
      }
      case Kind::CheckRow: {
        const std::array<D2D1_COLOR_F, 5> colors = {secondary, lit, FromColorRef(ui::kUpload),
                                                    FromColorRef(ui::kWarning), FromColorRef(ui::kDanger)};
        const D2D1_COLOR_F status = colors[static_cast<std::size_t>(std::clamp(it.index, 0, 4))];
        // The title's line: the whole row, or - the result stands under it - the row less kStackLine.
        const float lineBottom = it.stacked ? r.bottom - kStackLine : r.bottom;
        const float cy = (r.top + lineBottom) / 2;
        if (it.text.empty()) {  // the route probe's answer: a dot and the verdict, under its well
          k.t->FillEllipse(D2D1::Ellipse({r.left + 12.5f, cy}, 4.0f, 4.0f), k.Color(status));
          k.Text(it.detail, body_.get(), {r.left + 26, r.top, r.right - 8, r.bottom}, it.index >= 3 ? status : primary);
          break;
        }
        k.t->FillEllipse(D2D1::Ellipse({r.left + 20.5f, cy}, 4.5f, 4.5f), k.Color(status));  // its ink from the line 20
        // The title and its "?" (a Hint item after it), the result in what's
        // left on the right, or under the title when that's too little.
        const float titleRight = r.left + 34 + TextWidth(it.text, body_.get());
        k.Text(it.text, body_.get(), {r.left + 34, r.top, titleRight + 2, lineBottom}, primary);
        const bool quiet = it.index <= 1;  // not run, running
        const D2D1_COLOR_F ink = quiet ? secondary : (it.index >= 3 ? status : primary);
        if (it.stacked) {
          k.Text(it.detail, trailing_.get(), {r.left + 34, lineBottom - 6, r.right - 16, r.bottom}, ink);
        } else {
          const float resultLeft = titleRight + 6 + kHint + 8;
          const float resultRight = r.right - CheckButtonRoom(it);
          k.Text(it.detail, trailing_.get(), {resultLeft, r.top, resultRight, r.bottom}, ink);
        }
        break;
      }
      case Kind::FlowStep: {
        // A bar over the word: done in the green, the one it's on lit, ahead a hairline, a stop red.
        const std::array<D2D1_COLOR_F, 4> bars = {FromColorRef(ui::kUpload, 0.8f), lit, Rgb(255, 255, 255, 0.12f),
                                                  FromColorRef(ui::kDanger)};
        const auto state = static_cast<std::size_t>(std::clamp(it.sub, 0, 3));
        k.t->FillRectangle({r.left, r.top, r.right, r.top + 2}, k.Color(bars[state]));
        const D2D1_COLOR_F ink = state == 1 ? primary : state == 3 ? FromColorRef(ui::kDanger) : secondary;
        k.Text(it.text, micro_.get(), {r.left, r.top + 6, r.right, r.bottom}, ink);
        break;
      }
      case Kind::FlowRow: {
        const FlowRowRoom room = FlowRowPlace(it);
        if (it.action == ItemAction::Command) {
          if (hoverAlpha > 0) {
            k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
          }
          const float cy = (r.top + r.bottom) / 2;
          DrawSwitch(k, {r.right - 16 - 40, cy - 10, r.right - 16, cy + 10}, it.checked);
        } else {
          // own_flow.h OwnMark: waits (a faint ring), says (a lit ring), runs (lit, a halo, the row lifted),
          // ok, worth a look, failed.
          const D2D1_POINT_2F dot{r.left + 20.5f, r.top + 21};
          switch (std::clamp(it.index, 0, 5)) {
            case 0: k.t->DrawEllipse(D2D1::Ellipse(dot, 3.75f, 3.75f), k.Color(Rgb(255, 255, 255, 0.3f)), 1.5f); break;
            case 1: k.t->DrawEllipse(D2D1::Ellipse(dot, 3.75f, 3.75f), k.Color(FromColorRef(ui::kLit, 0.6f)), 1.5f); break;
            case 2:
              k.Round(r, 6, Rgb(255, 255, 255, 0.035f));
              k.t->DrawEllipse(D2D1::Ellipse(dot, 7.0f, 7.0f), k.Color(FromColorRef(ui::kLit, 0.25f)), 1.5f);
              k.t->FillEllipse(D2D1::Ellipse(dot, 4.0f, 4.0f), k.Color(lit));
              break;
            case 3: k.t->FillEllipse(D2D1::Ellipse(dot, 4.0f, 4.0f), k.Color(FromColorRef(ui::kUpload))); break;
            case 4: k.t->FillEllipse(D2D1::Ellipse(dot, 4.0f, 4.0f), k.Color(FromColorRef(ui::kWarning))); break;
            default: k.t->FillEllipse(D2D1::Ellipse(dot, 4.0f, 4.0f), k.Color(FromColorRef(ui::kDanger))); break;
          }
        }
        const bool waits = it.action != ItemAction::Command && it.index == 0;
        const bool off = it.action == ItemAction::Command && !it.enabled;
        k.Text(it.text, wrap_.get(), {room.left, r.top + 11, room.right, r.top + 11 + room.title},
               waits || off ? secondary : primary);
        if (!it.detail.empty()) {
          k.Text(it.detail, captionWrap_.get(),
                 {room.left, r.top + 11 + room.title + 2, room.right, r.top + 11 + room.title + 2 + room.detail},
                 it.index == 5 && it.action != ItemAction::Command ? FromColorRef(ui::kDanger) : secondary);
        }
        if (!it.text2.empty()) {
          k.TextNumbers(it.text2, trailing_.get(), {room.right, r.top + 11, r.right - 16, r.top + 31}, secondary);
        }
        break;
      }
      case Kind::LinkRow: {  // a radio mark as a server's (Choice): lit, the link whose code is shown
        if (hoverAlpha > 0) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const D2D1_POINT_2F dot{r.left + 25, (r.top + r.bottom) / 2};
        if (it.checked) {
          k.t->FillEllipse(D2D1::Ellipse(dot, 9, 9), k.Color(lit));
          k.t->FillEllipse(D2D1::Ellipse(dot, 4, 4), k.Color(FromColorRef(ui::kLitInk)));
        } else {
          k.t->DrawEllipse(D2D1::Ellipse(dot, 8.5f, 8.5f), k.Color(hand.Over(secondary, primary)), kIconStroke);
        }
        const float mid = (r.top + r.bottom) / 2;
        k.Text(it.text, body_.get(), {r.left + kLinkText, mid - 19, r.right - 8, mid + 1}, primary);
        k.Text(it.detail, caption_.get(), {r.left + kLinkText, mid + 1, r.right - 8, mid + 19}, secondary);
        break;
      }
      case Kind::QrCode: DrawQrCode(k, it, c, hand); break;
      case Kind::FlowLog:  // sub 1: wrapped (the log card's line)
        k.Round(r, 6, Rgb(0, 0, 0, 0.28f));
        k.Text(it.text, it.sub == 1 ? monoWrap_.get() : mono_.get(), {r.left + 10, r.top + 8, r.right - 10, r.bottom - 8},
               secondary);
        break;
      case Kind::Hint: {
        const D2D1_POINT_2F center{(r.left + r.right) / 2, (r.top + r.bottom) / 2};
        const D2D1_COLOR_F ink = hand.Over(FromColorRef(ui::kSecondaryText, 0.85f), primary);
        k.t->DrawEllipse(D2D1::Ellipse(center, 7.5f, 7.5f), k.Color(ink), kIconStroke);
        k.Text(L"?", hint_.get(), {center.x - 8, center.y - 8.5f, center.x + 8, center.y + 7.5f}, ink);
        break;
      }
      case Kind::Toggle: {
        if (hoverAlpha > 0) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float cx = (r.left + r.right) / 2;
        const float cy = (r.top + r.bottom) / 2;
        DrawSwitch(k, {cx - 20, cy - 10, cx + 20, cy + 10}, it.checked);
        break;
      }
      case Kind::Segment: {
        // Picked: a key pressed in and lit - the light's white, not the VPN's
        // blue (ui_style.h); the other a groove, its word dimmer.
        if (it.checked) {
          k.Round(r, 6, FromColorRef(ui::kLit, hand.At(0.12f, 0.16f, 0.08f)));
          k.Outline(r, 6, FromColorRef(ui::kLit, 0.40f));
        } else {
          k.Round(r, 6, Rgb(0, 0, 0, 0.18f));
          k.Round(r, 6, Rgb(255, 255, 255, it.enabled ? hoverAlpha : 0.0f));
          k.Outline(r, 6, Rgb(255, 255, 255, 0.08f));
        }
        k.Text(it.text, button_.get(), r,
               !it.enabled                ? FromColorRef(ui::kSecondaryText, 0.5f)
               : it.checked            ? primary
                                       : hand.Over(secondary, primary));
        break;
      }
      case Kind::Chip:
        if (!it.glyph.empty()) {
          // A small key: an icon and a word, a hairline round it (the card's add keys, rolling out of the
          // "+": `fold` fades them in; `sub` 1: the icon alone).
          const float fade = it.fold >= 0 ? std::clamp(it.fold, 0.0f, 1.0f) : 1.0f;
          const float rad = (r.bottom - r.top) / 2;
          k.Round(r, rad, Rgb(255, 255, 255, hand.At(0.03f, 0.08f, 0.10f) * fade));
          k.Outline(r, rad, Rgb(255, 255, 255, hand.Over(0.12f, 0.24f) * fade));
          D2D1_COLOR_F ink = hand.Over(secondary, primary);
          ink.a *= fade;
          const bool rolling = it.fold >= 0 && it.fold < 1;  // the key is still unrolling: its inside is cut to it
          if (rolling) {
            k.t->PushAxisAlignedClip(r, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
          }
          if (it.sub == 1) {
            DrawIcon(k, it.glyph, {r.left, r.top, r.left + 30, r.bottom}, ink);
          } else {
            DrawIcon(k, it.glyph, {r.left + 4, r.top, r.left + 20, r.bottom}, ink);
            k.Text(it.text, micro_.get(), {r.left + 22, r.top, r.left + 22 + 200, r.bottom}, ink);
          }
          if (rolling) {
            k.t->PopAxisAlignedClip();
          }
          break;
        }
        if (it.checked) {
          k.Round(r, 15, FromColorRef(ui::kLit, hand.At(0.12f, 0.16f, 0.08f)));
          k.Outline(r, 15, FromColorRef(ui::kLit, 0.40f));
        } else {
          k.Round(r, 15, Rgb(255, 255, 255, hoverAlpha));
          k.Outline(r, 15, Rgb(255, 255, 255, 0.10f));
        }
        k.Text(it.text, chip_.get(), r, it.checked ? primary : secondary);
        break;
      case Kind::Instrument: {
        // A card's head (settings-instruments.html): the lamp, the name, what it does now under it; its
        // switch or fold on the right. The lamp says how it is (green works, amber worth fixing, red it went
        // off), none where there's nothing to check.
        if (hoverAlpha > 0 && it.action != ItemAction::None && it.enabled) {
          k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float nameMid = r.top + 18;
        if (it.lamp > 0) {
          const COLORREF tone = it.lamp >= 3 ? ui::kDanger : it.lamp == 2 ? ui::kWarning : ui::kUpload;
          k.t->FillEllipse(D2D1::Ellipse({r.left + kInstrumentLamp, nameMid}, 4, 4), k.Color(FromColorRef(tone)));
        }
        const float textLeft = r.left + kInstrumentText;
        const float textRight = r.right - InstrumentControl(it);
        k.Text(it.text, heading_.get(), {textLeft, r.top + 6, textRight, r.top + 30}, primary);
        if (!it.detail.empty()) {
          k.Text(it.detail, captionWrap_.get(), {textLeft, r.top + 30, textRight, r.bottom}, it.loud ? primary : secondary);
        }
        const float cy = (r.top + r.bottom) / 2;
        if (it.sub == 1) {
          const float right = r.right - 16;
          const D2D1_RECT_F track{right - 40, cy - 10, right, cy + 10};
          DrawSwitch(k, track, it.checked);
          if (it.lid) {
            DrawLid(k, track);
          } else if (it.lifted) {  // the lid up: only its hinge, over the switch
            k.Round({track.left - 2, track.top - 9, track.right + 2, track.top - 6}, 1.5f, secondary);
          }
        }
        break;
      }
      case Kind::Verdict: {
        const COLORREF tone = it.lamp == kLampNews ? ui::kLit
                              : it.lamp >= 3       ? ui::kDanger
                              : it.lamp == 2       ? ui::kWarning
                              : it.lamp == 1       ? ui::kUpload
                                                   : ui::kSecondaryText;
        k.t->FillEllipse(D2D1::Ellipse({r.left + 5, r.top + 14}, 5, 5), k.Color(FromColorRef(tone)));
        k.Text(it.text, state_.get(), {r.left + kVerdictText, r.top, r.right, r.top + 28}, primary);
        k.Text(it.detail, captionWrap_.get(), {r.left + kVerdictText, r.top + 30, r.right, r.bottom}, secondary);
        break;
      }
      case Kind::Stop: break;  // the six at once, with their card (DrawStops)
      case Kind::Dot: {
        // A category as a thing with its state in it: a hairline rectangle, a dot - filled white when on.
        k.Round(r, 6, Rgb(255, 255, 255, hoverAlpha));
        k.Outline(r, 6, Rgb(255, 255, 255, it.checked ? 0.16f : 0.08f));
        const D2D1_POINT_2F dot{r.left + 12, (r.top + r.bottom) / 2};
        if (it.checked) {
          k.t->FillEllipse(D2D1::Ellipse(dot, 3, 3), k.Color(lit));
        } else {
          k.t->DrawEllipse(D2D1::Ellipse(dot, 2.375f, 2.375f), k.Color(secondary), 1.25f);
        }
        k.Text(it.text, caption_.get(), {r.left + 21, r.top, r.right - 6, r.bottom}, it.checked ? primary : secondary);
        break;
      }
      case Kind::Trace: DrawTrace(k, it); break;
      case Kind::Readout: {
        // A count read off: the number large and right-aligned, its unit under it.
        if (hoverAlpha > 0 && it.action != ItemAction::None) {
          k.Round(Inflate(r, 4), 6, Rgb(255, 255, 255, hoverAlpha));
        }
        const float numberWidth = std::ceil(TextWidth(it.text, state_.get())) + 2;
        k.Text(it.text, state_.get(), {r.right - numberWidth, r.top, r.right, r.top + 26}, primary);
        k.Text(it.detail, trailing_.get(), {r.left, r.top + 26, r.right, r.bottom}, secondary);
        break;
      }
      case Kind::Pill: {
        // A window cut into the panel: dark, a hairline, a shadow along its top edge.
        if (it.rail >= 0) {  // a way's label: tinted in its colour, a dot before the name
          const COLORREF tone = BucketColor(it.rail);
          const float cy = (r.top + r.bottom) / 2;
          k.Round(r, (r.bottom - r.top) / 2, FromColorRef(tone, 0.12f));
          k.Outline(r, (r.bottom - r.top) / 2, FromColorRef(tone, 0.40f));
          k.t->FillEllipse(D2D1::Ellipse({r.left + 11, cy}, 3, 3), k.Color(FromColorRef(tone)));
          k.Text(it.text, caption_.get(), {r.left + 22, r.top, r.right, r.bottom}, primary);
          break;
        }
        // `warn`: the verdict's lamp - glow and rim in the warning's hue, the word stays white.
        const D2D1_COLOR_F ink = it.warn ? primary : secondary;
        k.Round(r, 5, Rgb(0, 0, 0, 0.30f));
        if (it.warn) {
          k.Round(r, 5, FromColorRef(ui::kWarning, 0.12f));
        }
        k.Outline(r, 5, it.warn ? FromColorRef(ui::kWarning, 0.40f) : Rgb(255, 255, 255, 0.08f));
        k.Text(it.text, caption_.get(), {r.left + kPillPad, r.top, r.right, r.bottom}, ink);
        break;
      }
      case Kind::Days: {
        // The days left as a capsule: a lit dot, the days in words, the capsule filled by how much of a
        // month is left - blue while there's plenty, amber from a week, red from three days; dashed with a
        // calendar where nobody says. Where a click says the date, its rim lights under the pointer.
        const float rad = (r.bottom - r.top) / 2;
        const float cy = (r.top + r.bottom) / 2;
        const bool clickable = it.action == ItemAction::Command && it.enabled;
        if (it.sub == 3) {
          k.Round(r, rad, Rgb(255, 255, 255, hand.At(0.02f, 0.06f, 0.09f)));
          const D2D1_RECT_F inner{r.left + 0.5f, r.top + 0.5f, r.right - 0.5f, r.bottom - 0.5f};
          k.t->DrawRoundedRectangle(D2D1::RoundedRect(inner, rad - 0.5f, rad - 0.5f),
                                    k.Color(Rgb(255, 255, 255, hand.Over(0.22f, 0.45f))), 1, dashed_.get());
          DrawIcon(k, it.glyph, {r.left + 4, r.top, r.left + 20, r.bottom}, hand.Over(secondary, primary));
          k.Text(it.text, caption_.get(), {r.left + 22, r.top, r.right, r.bottom}, hand.Over(secondary, primary));
          break;
        }
        const COLORREF tone = it.sub >= 2 ? ui::kDanger : it.sub == 1 ? ui::kWarning : ui::kVpn;
        const float bright = clickable ? std::max(hand.hover, hand.press) : 0.0f;
        k.Round(r, rad, FromColorRef(tone, 0.07f));
        k.t->PushAxisAlignedClip({r.left, r.top, r.left + (r.right - r.left) * std::clamp(it.fold, 0.0f, 1.0f), r.bottom},
                                 D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        k.Round(r, rad, FromColorRef(tone, Lerp(0.20f, 0.28f, bright)));
        k.t->PopAxisAlignedClip();
        k.Outline(r, rad, FromColorRef(tone, Lerp(0.45f, 0.80f, bright)));
        const D2D1_POINT_2F dot{r.left + 11, cy};
        k.t->FillEllipse(D2D1::Ellipse(dot, 6.5f, 6.5f), k.Color(FromColorRef(tone, 0.16f)));  // its glow
        k.t->FillEllipse(D2D1::Ellipse(dot, 3.5f, 3.5f), k.Color(FromColorRef(tone)));
        k.Text(it.text, caption_.get(), {r.left + 22, r.top, r.right, r.bottom}, primary);
        break;
      }
      case Kind::AppTitle: {
        const float cy = (r.top + r.bottom) / 2;
        float left = r.left;
        if (ID2D1Bitmap* icon = ProgramIcon(k.t, it.text2); icon != nullptr) {
          k.t->DrawBitmap(icon, {left, cy - 8, left + 16, cy + 8}, k.fade);
          left += 24;
        }
        k.Text(it.text, caption_.get(), {left, r.top, r.right, r.bottom}, secondary);
        break;
      }
      case Kind::AppRow: {
        const float cy = (r.top + r.bottom) / 2;
        if (ID2D1Bitmap* icon = ProgramIcon(k.t, it.detail); icon != nullptr) {
          k.t->DrawBitmap(icon, {r.left + 12, cy - kAppIcon / 2, r.left + 12 + kAppIcon, cy + kAppIcon / 2}, k.fade);
        } else {
          k.Text(it.glyph, glyph_.get(), {r.left + 8, r.top, r.left + 36, r.bottom}, secondary);
        }
        k.Text(it.text, body_.get(), {r.left + 48, r.top, r.right, r.bottom}, primary);
        break;
      }
      case Kind::Tag: {
        // A thing on a way: a plate a breath lighter than the page, a hairline, its icon 8 in
        // (a program's, a service's logo, else a globe: a site) and its name 8 after it.
        // On its way (under) nothing shows through it; in the hand or going to another way (aloft) it's raised
        // too: a lighter plate, a shadow under it.
        if (it.aloft > 0) {
          k.Round({r.left - 2, r.top + 3, r.right + 2, r.bottom + 6}, kRadius + 2, Rgb(0, 0, 0, 0.16f * it.aloft));
          k.Round({r.left - 1, r.top + 1, r.right + 1, r.bottom + 3}, kRadius + 1, Rgb(0, 0, 0, 0.28f * it.aloft));
        }
        if (it.under || it.aloft > 0) {
          k.Round(r, kRadius, Lerp(FromColorRef(ui::kCardColor), FromColorRef(ui::kRaisedColor), it.aloft));
        }
        k.Round(r, kRadius, Rgb(255, 255, 255, 0.045f + hand.At(0.0f, 0.035f, 0.02f)));
        k.Outline(r, kRadius,
                  it.aloft > 0 ? Lerp(Rgb(255, 255, 255, 0.13f), FromColorRef(BucketColor(it.rail), 0.9f), it.aloft)
                               : Rgb(255, 255, 255, hand.Over(0.13f, 0.2f)));
        const float iconY = it.stacked ? r.top + kTag / 2 : (r.top + r.bottom) / 2;
        const float iconLeft = r.left + 8;
        if (it.action == ItemAction::ToggleSmart) {
          // What the client sends itself: folded its first one's logo and names, open a title; a chevron at the
          // right. On its way from one to the other the first half has the old words go, the second the new ones come.
          const float open = std::clamp(it.mid, 0.0f, 1.0f);
          const float end = r.right - kFoldKey + 2;  // 2 of slack: see Board
          k.t->PushAxisAlignedClip({r.left, r.top, end, r.bottom}, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
          Canvas half = k;
          half.fade *= std::abs(1 - 2 * open);
          const std::wstring& says = (open >= 0.5f) == it.checked ? it.text : it.text2;
          const bool whole = open <= 0 || open >= 1;  // cut to "…" at rest only
          if (open < 0.5f) {
            if (ID2D1Bitmap* icon = Logo(k.t, it.logo); icon != nullptr) {
              k.t->DrawBitmap(icon, {iconLeft, iconY - 8, iconLeft + 16, iconY + 8}, half.fade);
            }
          }
          const float from = r.left + (open < 0.5f ? 32.0f : 12.0f);
          const float to = whole ? end : std::max(end, from + std::ceil(TextWidth(says, body_.get())) + 2);
          half.Text(says, body_.get(), {from, r.top, to, r.bottom}, hand.Over(secondary, primary));
          k.t->PopAxisAlignedClip();
          DrawIcon(k, kGlyphChevronDown, {r.right - 24, iconY - 8, r.right - 8, iconY + 8}, hand.Over(secondary, primary),
                   open);
          break;
        }
        if (ID2D1Bitmap* icon = it.logo.empty() ? ProgramIcon(k.t, it.text2) : Logo(k.t, it.logo); icon != nullptr) {
          k.t->DrawBitmap(icon, {iconLeft, iconY - 8, iconLeft + 16, iconY + 8}, k.fade);
        } else {  // a globe of lines: its rim, a meridian, the equator
          const D2D1_POINT_2F mid{iconLeft + 8, iconY};
          const D2D1_COLOR_F ink = FromColorRef(ui::kSecondaryText);
          k.t->DrawEllipse(D2D1::Ellipse(mid, 6.4f, 6.4f), k.Color(ink), 1.2f);
          k.t->DrawEllipse(D2D1::Ellipse(mid, 2.8f, 6.4f), k.Color(ink), 1.2f);
          k.t->DrawLine({mid.x - 6.4f, mid.y}, {mid.x + 6.4f, mid.y}, k.Color(ink), 1.2f);
        }
        const float left = r.left + 32;
        const float right = r.right - 12;
        // A thing that goes here anyway (the rest's way, UiChip::idle) is set quieter: named, no exception.
        const D2D1_COLOR_F ink = it.quiet ? secondary : primary;
        if (it.stacked) {  // wider than the page: the text wraps, the detail stands under it (ChipWrappedHeight)
          const float room = right - left;
          const float detailHeight = it.detail.empty() ? 0.0f : TextHeight(it.detail, captionWrap_.get(), room);
          k.Text(it.text, wrap_.get(), {left, r.top + 6, right, r.bottom - 6 - detailHeight}, ink);
          if (!it.detail.empty()) {
            k.Text(it.detail, captionWrap_.get(), {left, r.bottom - 6 - detailHeight, right, r.bottom - 6}, secondary);
          }
          break;
        }
        k.Text(it.text, body_.get(), {left, r.top, right + 2, r.bottom}, ink);  // 2 of slack: see Board
        if (!it.detail.empty()) {
          const float after = left + std::ceil(TextWidth(it.text, body_.get())) + 8;
          k.Text(it.detail, caption_.get(), {after, r.top, right + 2, r.bottom}, secondary);
        }
        break;
      }
      case Kind::Find: {
        // The log's search: a dark well, a magnifier, what's sought or what to seek in it.
        k.Round(r, kWellRound, Rgb(0, 0, 0, 0.18f));
        k.Round(r, kWellRound, Rgb(255, 255, 255, hoverAlpha));
        k.Outline(r, kWellRound, Rgb(255, 255, 255, it.text.empty() ? 0.08f : 0.22f));
        const float cy = (r.top + r.bottom) / 2;
        if (ID2D1Bitmap* icon = it.icon.empty() ? nullptr : ProgramIcon(k.t, it.icon); icon != nullptr) {
          k.t->DrawBitmap(icon, {r.left + 10, cy - 8, r.left + 26, cy + 8}, k.fade);
        } else {
          k.Text(kGlyphSearch, glyph_.get(), {r.left + 6, cy - 10, r.left + 30, cy + 10}, secondary);
        }
        // (text2: what to seek in, where it isn't the log - the routing page's address)
        const std::wstring_view placeholder = it.text2.empty() ? std::wstring_view(L"Поиск: сайт, сервер, ошибка") : std::wstring_view(it.text2);
        k.Text(it.text.empty() ? placeholder : std::wstring_view(it.text),
               body_.get(), {r.left + kFindText, cy - 10, r.right - 8, cy + 10}, it.text.empty() ? secondary : primary);
        break;
      }
      case Kind::LogBox: break;  // DrawLog
      case Kind::CodeBox:  // live, the editor's window covers it; a snapshot draws the lines it would show
        k.Text(it.text, code_.get(), {r.left + 8 + 4, r.top + 8 + 1, r.right - 8 - 4, r.bottom - 8}, primary);
        break;
    }
  }

  // A tip over everything, as AIControls has it (24.10.2026, he: "аккуратненько,
  // как в айконтролс"): a dark box hugging its words, a nose pointing at the
  // middle of what it's about - over it, under it where the window ends
  // above or where over it stands what a check found (22.12.2026: he went for
  // the next way's "где режут?", and its tip lay over the answer), beside a
  // title bar key, inside the window. A "?"'s paragraphs wrap and get more
  // room round them.
  // Never on a line being typed (`typed`): its box is a window of its own, and the tip went under it.
  void DrawTip(const Canvas& k, const Layout& l, const Item& it, D2D1_SIZE_F size,
               const std::optional<D2D1_RECT_F>& typed) const {
    const std::wstring_view text = TipText(it);
    if (text.empty()) {
      return;
    }
    constexpr float kNose = 6;     // the triangle's height, and half its base
    constexpr float kTipGap = 6;   // between its point and the item
    constexpr float kTipRound = 6;
    constexpr float kEdge = 6;     // the window's edge it keeps off
    // A "?"'s paragraphs narrow enough to read; a key's line rather unbroken.
    const float maxWidth = std::min(it.kind == Kind::Hint ? 300.0f : 360.0f, size.width - 2 * kEdge - 20);
    const auto m = Metrics(text, tip_.get(), maxWidth, 10000);
    if (!m) {
      return;
    }
    const bool wrapped = m->lineCount > 1;
    const float padX = wrapped ? 10.0f : 8.0f;
    const float padY = wrapped ? 8.0f : 4.0f;
    const float textWidth = std::min(maxWidth, std::ceil(m->widthIncludingTrailingWhitespace) + 1);
    const float w = textWidth + 2 * padX;
    const float h = std::ceil(m->height) + 2 * padY;

    // What it points at: a key's pill, a title's words - not the cell, the row.
    D2D1_RECT_F at = it.chrome ? KeyPill(it) : it.rect;
    if (it.kind == Kind::Title) {
      at.right = std::min(at.right, at.left + TextWidth(it.text, heading_.get()));
    }
    const float middle = (at.left + at.right) / 2;
    float left = std::clamp(middle - w / 2, kEdge, std::max(kEdge, size.width - kEdge - w));
    const float above = at.top - kTipGap - kNose - kEdge;
    const float under = size.height - kEdge - (at.bottom + kTipGap + kNose);
    // How much of the found lines the box would lie over, its top there: where it's less, it goes.
    const auto covers = [&](float y) {
      float sum = 0;
      for (const Item& other : l.items) {
        if (other.found) {
          sum += std::max(0.0f, std::min(other.rect.bottom, y + h) - std::max(other.rect.top, y));
        }
      }
      return sum;
    };
    const float overTop = std::max(kEdge, at.top - kTipGap - kNose - h);
    const float underTop = std::min(at.bottom + kTipGap + kNose, std::max(kEdge, size.height - kEdge - h));
    const auto onTyped = [&](float y) {
      return typed && y < typed->bottom && y + h > typed->top && left < typed->right && left + w > typed->left;
    };
    const bool wantsBelow = (h > above && (h <= under || under > above)) ||
                            (h <= under && covers(at.top - kTipGap - kNose - h) > covers(at.bottom + kTipGap + kNose));
    const bool below = onTyped(overTop) != onTyped(underTop) ? onTyped(overTop) : wantsBelow;
    float top = below ? underTop : overTop;
    // A title bar key's line beside it, towards the window's middle, where it fits: under it, it would
    // lie over the page's first row (08.12.2026: "Назад (Esc)" over the Config page's "Прошлые версии").
    enum class Side : std::uint8_t { None, Right, Left };
    Side side = Side::None;
    if (it.chrome && below && !wrapped) {
      const float middleY = (at.top + at.bottom) / 2;
      const float rightOf = at.right + kTipGap + kNose;
      const float leftOf = at.left - kTipGap - kNose - w;
      if (middle < size.width / 2 && rightOf + w <= size.width - kEdge) {
        side = Side::Right;
        left = rightOf;
      } else if (middle >= size.width / 2 && leftOf >= kEdge) {
        side = Side::Left;
        left = leftOf;
      }
      if (side != Side::None) {
        top = std::max(kEdge, std::round(middleY - h / 2));
      }
    }
    if (onTyped(top)) {
      return;
    }

    const D2D1_COLOR_F fill = FromColorRef(ui::kRaisedColor);
    if (side != Side::None) {  // the strip up to the key as bare as the bar: no title's letter peeking out by the nose
      const D2D1_RECT_F strip = side == Side::Right ? D2D1_RECT_F{at.right + 1, top, left + kTipRound, top + h}
                                                    : D2D1_RECT_F{left + w - kTipRound, top, at.left - 1, top + h};
      k.t->FillRectangle(strip, k.Color(FromColorRef(ui::kWindowColor)));
    }
    k.Round({left, top, left + w, top + h}, kTipRound, fill);
    // The nose: its base a hair into the box (no seam), its point at the item.
    D2D1_POINT_2F nose1{};
    D2D1_POINT_2F point{};
    D2D1_POINT_2F nose2{};
    if (side != Side::None) {
      const float noseY = std::clamp((at.top + at.bottom) / 2, top + kNose, top + h - kNose);
      const float baseX = side == Side::Right ? left + 0.5f : left + w - 0.5f;
      const float pointX = side == Side::Right ? left - kNose : left + w + kNose;
      nose1 = {baseX, noseY - kNose};
      point = {pointX, noseY};
      nose2 = {baseX, noseY + kNose};
    } else {
      const float noseX = std::clamp(middle, left + kTipRound + kNose, left + w - kTipRound - kNose);
      const float baseY = below ? top + 0.5f : top + h - 0.5f;
      const float pointY = below ? top - kNose : top + h + kNose;
      nose1 = {noseX - kNose, baseY};
      point = {noseX, pointY};
      nose2 = {noseX + kNose, baseY};
    }
    wil::com_ptr<ID2D1PathGeometry> nose;
    wil::com_ptr<ID2D1GeometrySink> sink;
    if (SUCCEEDED(d2d_->CreatePathGeometry(nose.put())) && SUCCEEDED(nose->Open(sink.put()))) {
      sink->BeginFigure(nose1, D2D1_FIGURE_BEGIN_FILLED);
      sink->AddLine(point);
      sink->AddLine(nose2);
      sink->EndFigure(D2D1_FIGURE_END_CLOSED);
      if (SUCCEEDED(sink->Close())) {
        k.t->FillGeometry(nose.get(), k.Color(fill));
      }
    }
    k.Text(text, tip_.get(), {left + padX, top + padY, left + padX + textWidth, top + h - padY + 2},
           FromColorRef(ui::kPrimaryText));
  }

  static D2D1_COLOR_F ToneColor(UiQuestion::Tone tone, float alpha = 1) {
    switch (tone) {
      case UiQuestion::Tone::Warning: return FromColorRef(ui::kWarning, alpha);
      case UiQuestion::Tone::Danger: return FromColorRef(ui::kDanger, alpha);
      case UiQuestion::Tone::Accent: break;
    }
    return FromColorRef(ui::kLit, alpha);
  }

  // MainWindow::Ask's card (AskBox): a soft shadow under it, lighter than
  // the cards of the page, its edge catching the light at the top, the
  // buttons' band darker below a line.
  void DrawQuestion(const Canvas& k, const UiContent& c) const {
    if (!c.question) {
      return;
    }
    const UiQuestion& q = *c.question;
    const D2D1_SIZE_F size = k.t->GetSize();
    const AskBoxes b = AskBox(q, size.width, size.height);
    const D2D1_RECT_F r = b.card;
    constexpr float kAskRadius = 12;
    for (int i = 6; i >= 1; --i) {
      const auto f = static_cast<float>(i);
      k.Round({r.left - f * 2.5f, r.top - f * 1.5f, r.right + f * 2.5f, r.bottom + f * 4}, kAskRadius + f * 2.5f,
              Rgb(0, 0, 0, 0.07f));
    }
    k.Round(r, kAskRadius, FromColorRef(ui::kCardColor));  // the band's
    k.Round({r.left, r.top, r.right, b.band}, kAskRadius, FromColorRef(ui::kDialogColor));
    k.Fill({r.left, b.band - kAskRadius, r.right, b.band}, FromColorRef(ui::kDialogColor));
    k.Line({r.left, b.band + 0.5f}, {r.right, b.band + 0.5f}, Rgb(255, 255, 255, 0.06f));
    k.Outline(r, kAskRadius, Rgb(255, 255, 255, 0.09f));
    k.Line({r.left + kAskRadius, r.top + 1.5f}, {r.right - kAskRadius, r.top + 1.5f}, Rgb(255, 255, 255, 0.07f));

    const D2D1_POINT_2F mid{(b.circle.left + b.circle.right) / 2, (b.circle.top + b.circle.bottom) / 2};
    const float radius = (b.circle.right - b.circle.left) / 2;
    k.t->FillEllipse(D2D1::Ellipse(mid, radius, radius), k.Color(ToneColor(q.tone, 0.15f)));
    k.t->DrawEllipse(D2D1::Ellipse(mid, radius - 0.5f, radius - 0.5f), k.Color(ToneColor(q.tone, 0.28f)), 1);
    k.Text(q.glyph.empty() ? std::wstring_view(kGlyphWarning) : std::wstring_view(q.glyph), glyph_.get(),
           b.circle, ToneColor(q.tone));
    k.Text(q.title, ask_.get(), b.title, FromColorRef(ui::kPrimaryText));
    k.Text(q.text, wrap_.get(), b.text, FromColorRef(ui::kSecondaryText));
    if (q.secret) {
      // The plates; the letters are in boxes of the system's over them (Impl::PlaceSecrets).
      const UiSecret& s = *q.secret;
      for (int i = 0; i < (s.repeat ? 2 : 1); ++i) {
        const D2D1_RECT_F& plate = b.fields.at(static_cast<std::size_t>(i));
        const float cy = (plate.top + plate.bottom) / 2;
        k.Round(plate, kRadius, FromColorRef(ui::kCardColor));
        k.Outline(plate, kRadius, Rgb(255, 255, 255, s.focused == i ? 0.3f : 0.09f));
        k.Text(kGlyphLock, glyph_.get(), {plate.left + 12, cy - 10, plate.left + 36, cy + 10},
               FromColorRef(ui::kSecondaryText));
        k.Text(kSecretNames.at(static_cast<std::size_t>(i)), body_.get(),
               {plate.left + 40, cy - 10, plate.right - 8, cy + 10}, FromColorRef(ui::kSecondaryText));
      }
      k.Text(s.error.empty() ? s.hint : s.error, caption_.get(), b.note,
             FromColorRef(s.error.empty() ? ui::kSecondaryText : ui::kDanger));
    }
    if (q.calendar) {
      // The month and the year between their steps (the keys are items, DrawDay);
      // the weekdays over the grid, a hairline under them.
      const UiCalendar& cal = *q.calendar;
      const CalendarKeys keys = CalendarHead(b.calHead);
      k.Text(kMonthNames.at(static_cast<std::size_t>(std::clamp(cal.month, 1, 12) - 1)), center_.get(), keys.monthName,
             FromColorRef(ui::kPrimaryText));
      k.Text(std::to_wstring(cal.year), center_.get(), keys.yearName, FromColorRef(ui::kPrimaryText));
      const float width = (b.calGrid.right - b.calGrid.left) / 7;
      for (std::size_t i = 0; i < kWeekdayNames.size(); ++i) {
        const float left = b.calGrid.left + width * static_cast<float>(i);
        k.Text(kWeekdayNames[i], hint_.get(), {left, b.calWeek.top, left + width, b.calWeek.bottom},
               FromColorRef(ui::kSecondaryText, i >= 5 ? 0.6f : 1.0f));
      }
      const float line = std::floor(b.calGrid.top) - 1.5f;
      k.Line({b.calGrid.left, line}, {b.calGrid.right, line}, Rgb(255, 255, 255, 0.07f));
    }
  }

  // A calendar key on a question's card: a step (a chevron) or a day.
  void DrawDay(const Canvas& k, const Item& it, const Hand& hand) const {
    const D2D1_RECT_F r = it.rect;
    if (!it.glyph.empty()) {
      if (hand.On()) {
        k.Round(r, 6, Rgb(255, 255, 255, hand.At(0.0f, 0.10f, 0.05f)));
      }
      const float cx = std::floor((r.left + r.right) / 2) + 0.5f;
      const float cy = std::floor((r.top + r.bottom) / 2) + 0.5f;
      const float direction = static_cast<float>(it.sub);
      const D2D1_COLOR_F ink = hand.Over(FromColorRef(ui::kSecondaryText), FromColorRef(ui::kPrimaryText));
      k.t->DrawLine({cx - direction * 2, cy - 4}, {cx + direction * 2, cy}, k.Color(ink), 1.3f, roundCaps_.get());
      k.t->DrawLine({cx + direction * 2, cy}, {cx - direction * 2, cy + 4}, k.Color(ink), 1.3f, roundCaps_.get());
      return;
    }
    D2D1_COLOR_F ink = FromColorRef(ui::kPrimaryText);
    if (it.checked) {
      k.Round(r, 6, FromColorRef(ui::kLit, hand.At(1.0f, 1.0f, 0.8f)));
      ink = FromColorRef(ui::kLitInk);
    } else {
      if (hand.On()) {
        k.Round(r, 6, Rgb(255, 255, 255, hand.At(0.0f, 0.10f, 0.05f)));
      }
      if (it.sub == 1) {  // today
        k.Outline(r, 6, FromColorRef(ui::kLit, 0.45f));
      }
    }
    k.Text(it.text, button_.get(), r, ink);
  }

  // The log's visible rows in `box`: the time, a dot of how it went, what
  // happened and with what under it, how many times on the right; selected
  // rows highlighted, a thumb when there is more to scroll.
  void DrawLog(const Canvas& k, D2D1_RECT_F box, const LogView& log) const {
    const D2D1_COLOR_F primary = Rgb(222, 226, 234);
    const D2D1_COLOR_F secondary = FromColorRef(ui::kSecondaryText);
    if (log.shown.empty()) {
      const wchar_t* empty = log.lines.empty()    ? L"Пока пусто: служба ещё ничего не написала."
                             : !log.search.empty() ? L"Ничего не нашлось."
                             : log.filter == 1     ? L"Проблем нет."
                                                   : L"Здесь пока ничего.";
      k.Text(empty, button_.get(), box, secondary);
      return;
    }
    k.t->PushAxisAlignedClip(box, D2D1_ANTIALIAS_MODE_ALIASED);
    const auto first = static_cast<std::size_t>(std::max(0.0f, std::floor(log.scroll / kLogRow)));
    const float textEnd = box.right - kLogBar;  // the scrollbar's strip on the right
    for (auto i = static_cast<int>(first); i < log.Count(); ++i) {
      const float top = box.top + static_cast<float>(i) * kLogRow - log.scroll;
      if (top > box.bottom) {
        break;
      }
      const D2D1_RECT_F row{box.left, top, box.right, top + kLogRow};
      if (log.Selected(i)) {
        k.Fill(row, FromColorRef(ui::kLit, 0.12f));
      } else if (i > 0 && !log.Selected(i - 1)) {
        k.t->DrawLine({box.left + 12, top}, {textEnd, top}, k.Color(Rgb(255, 255, 255, 0.05f)), 1.0f);
      }
      const LogEvent& event = log.Event(i);
      const bool two = !event.detail.empty();
      const float mid = two ? top + 15 : top + kLogRow / 2;
      const float x = box.left + 12;
      k.Text(event.time.empty() ? std::wstring_view(L"--:--") : std::wstring_view(event.time), caption_.get(),
             {x, mid - 10, x + 40, mid + 10}, secondary);
      const COLORREF tone = event.tone == LogTone::Bad    ? ui::kDanger
                            : event.tone == LogTone::Warn ? ui::kWarning
                            : event.tone == LogTone::Ok   ? ui::kUpload
                                                          : ui::kSecondaryText;
      k.t->FillEllipse(D2D1::Ellipse({x + 48, mid}, 4, 4),
                       k.Color(FromColorRef(tone, event.tone == LogTone::Neutral ? 0.6f : 1.0f)));
      const float left = x + 60;
      float end = textEnd;
      if (const int times = log.Repeats(i); times > 1) {
        const std::wstring count = std::format(L"×{}", times);
        const float w = TextWidth(count, chip_.get()) + 14;
        const D2D1_RECT_F badge{end - w, mid - 9, end, mid + 9};
        k.Round(badge, 9, Rgb(255, 255, 255, 0.08f));
        k.Text(count, chip_.get(), badge, secondary);
        end = badge.left - 8;
      }
      const std::wstring& title = log.Title(i);
      k.Text(title.empty() ? std::wstring_view(log.Line(i)) : std::wstring_view(title), body_.get(),
             {left, mid - 10, end, mid + 10}, primary);
      if (two) {
        k.Text(event.detail, caption_.get(), {left, top + 25, textEnd, top + 41}, secondary);
      }
    }
    if (const auto thumb = LogThumb(box, log)) {
      // Thin at rest; wider and brighter under the pointer, to be taken.
      const float width = log.barHot ? 8.0f : 3.0f;
      k.Round({box.right - 4 - width, thumb->top + 2, box.right - 4, thumb->bottom - 2}, width / 2,
              Rgb(255, 255, 255, log.barHot ? 0.45f : 0.22f));
    }
    if (log.pan) {
      // Where the middle button went down: the farther from it, the faster.
      const D2D1_POINT_2F at = *log.pan;
      k.t->FillEllipse(D2D1::Ellipse(at, 12, 12), k.Color(Rgb(20, 24, 32, 0.85f)));
      k.t->DrawEllipse(D2D1::Ellipse(at, 12, 12), k.Color(Rgb(255, 255, 255, 0.6f)), 1.2f);
      k.t->FillEllipse(D2D1::Ellipse(at, 2.5f, 2.5f), k.Color(Rgb(255, 255, 255, 0.85f)));
    }
    k.t->PopAxisAlignedClip();
  }

  void DrawSwitch(const Canvas& k, D2D1_RECT_F track, bool on) const {
    const float mid = (track.top + track.bottom) / 2;
    if (on) {
      k.Round(track, 10, FromColorRef(ui::kLit));
      k.t->FillEllipse(D2D1::Ellipse({track.right - 10, mid}, 6, 6), k.Color(FromColorRef(ui::kLitInk)));
    } else {
      k.Outline(track, 10, FromColorRef(ui::kSecondaryText), kIconStroke);
      k.t->FillEllipse(D2D1::Ellipse({track.left + 10, mid}, 5, 5), k.Color(FromColorRef(ui::kSecondaryText)));
    }
  }

  // A guard's lid over a switch (`track`): see-through, told by its rim, its hinge on top and a sparse
  // hatching - one click lifts it, the next turns the switch (an off kill switch has none).
  void DrawLid(const Canvas& k, D2D1_RECT_F track) const {
    const D2D1_RECT_F lid{track.left - 7, track.top - 5, track.right + 7, track.bottom + 5};
    const D2D1_COLOR_F ink = FromColorRef(ui::kSecondaryText);
    k.t->PushAxisAlignedClip(Inflate(lid, -1.25f), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    const float h = lid.bottom - lid.top;
    const int stripes = static_cast<int>(std::ceil((lid.right + h - lid.left) / 6));
    for (int i = 0; i < stripes; ++i) {  // CSS's 135°: stripes up to the right, every 6
      const float x = lid.left + 6.0f * static_cast<float>(i);
      k.Line({x, lid.top}, {x - h, lid.bottom}, FromColorRef(ui::kSecondaryText, 0.28f));
    }
    k.t->PopAxisAlignedClip();
    k.Outline(lid, 5, FromColorRef(ui::kSecondaryText, 0.85f), 1.25f);
    k.Round({lid.left + 5, lid.top - 1.5f, lid.right - 5, lid.top + 1.5f}, 1.5f, ink);
  }

  // The last hour of blocks (Kind::Trace): a bar a minute, its height the minute's share of the
  // busiest, the older ones paler; a baseline under them; "час назад" and "сейчас" under it.
  // text2 holds the minutes known, the last ones of the hour: less than 60 - the trace starts
  // where the counting did, under it its time (text), not an hour of nothing (11.11.2026, review).
  void DrawTrace(const Canvas& k, const Item& it) const {
    constexpr std::size_t kMinutes = 60;
    const D2D1_RECT_F r = it.rect;
    const std::size_t n = std::min(it.text2.size(), kMinutes);
    const std::size_t from = kMinutes - n;  // the first known minute's place in the hour
    const float base = r.top + kTraceBars;
    const float step = (r.right - r.left + 2) / static_cast<float>(kMinutes);
    const float start = n == kMinutes ? r.left : r.left + step * static_cast<float>(from);
    for (std::size_t i = 0; i < n; ++i) {
      const float share = static_cast<float>(it.text2[i]) / 1000.0f;
      if (share <= 0) {
        continue;
      }
      const std::size_t place = from + i;
      const float alpha = place < kMinutes / 2 ? 0.3f : (place < kMinutes * 11 / 12 ? 0.55f : 1.0f);
      const float x = r.left + step * static_cast<float>(place);
      const float top = base - std::max(1.0f, (kTraceBars - 1) * std::min(share, 1.0f));
      k.Round({x, top, x + step - 2, base}, 1, FromColorRef(ui::kDanger, 0.85f * alpha));
    }
    const D2D1_COLOR_F secondary = FromColorRef(ui::kSecondaryText);
    if (n < kMinutes) {  // the hour not counted yet: a faint dotted stretch, the line from where it began
      const int dots = static_cast<int>((start - r.left) / 6);
      for (int i = 0; i < dots; ++i) {
        const float x = r.left + 6.0f * static_cast<float>(i);
        k.Line({x, base + 0.5f}, {x + 2, base + 0.5f}, FromColorRef(ui::kSecondaryText, 0.15f));
      }
    }
    k.Line({start, base + 0.5f}, {r.right, base + 0.5f}, FromColorRef(ui::kSecondaryText, 0.3f));
    const D2D1_RECT_F under{r.left, base + 2, r.right, r.bottom};
    k.Text(L"сейчас", trailing_.get(), under, secondary);
    if (n == kMinutes || it.text.empty()) {
      k.Text(L"час назад", caption_.get(), under, secondary);
      return;
    }
    // The start's time under the start, as long as it keeps off "сейчас".
    const float room = r.right - TextWidth(L"сейчас", trailing_.get()) - 8 - TextWidth(it.text, caption_.get());
    const float left = std::max(r.left, std::min(start, room));
    k.Text(it.text, caption_.get(), {left, base + 2, r.right, r.bottom}, secondary);
  }

  // The fate's mark on the card's edge (3x12, the rail's tone): a row whose fate is known puts it
  // at its middle - while its switch is on, or always for a way (a DNS). The row sits 4 in from
  // the card's edge, so the mark stands on the edge itself. The switch stays white. A row in by
  // an instrument's name (indent) has it just before its text: on the edge it stood under no one
  // (11.11.2026, review).
  void DrawTick(const Canvas& k, const Item& it, float cy) const {
    if (it.tick < 0 || !(it.tickAlways || it.checked)) {
      return;
    }
    const float x = it.indent > 0 ? it.rect.left + it.indent + 6 : it.rect.left - 4;
    k.Round({x, cy - 6, x + 3, cy + 6}, 1.5f, FromColorRef(BucketColor(it.tick), kRailAlpha));
  }

  void DrawButton(const Canvas& k, const Item& it, const Hand& hand) const {
    const D2D1_RECT_F r = it.rect;
    D2D1_COLOR_F fill{};
    D2D1_COLOR_F ink = FromColorRef(ui::kPrimaryText);
    if (it.kind == Kind::AccentButton) {
      fill = FromColorRef(ui::kLit, hand.At(1.0f, 0.9f, 0.8f));
      ink = FromColorRef(ui::kLitInk);
    } else if (it.kind == Kind::DangerButton) {
      // The block's lamp: a glow and a rim, the word stays white - no red fill (law.md, Button).
      fill = FromColorRef(ui::kDanger, hand.At(0.12f, 0.18f, 0.08f));
    } else {
      fill = Rgb(255, 255, 255, hand.At(0.06f, 0.10f, 0.05f));
    }
    if (it.action == ItemAction::Answer && it.index == 1) {
      // A question's yes is always the hand's: white. The tone burns as the lamp in the question's head.
      fill = FromColorRef(ui::kLit, hand.At(1.0f, 0.9f, 0.8f));
      ink = FromColorRef(ui::kLitInk);
    }
    const bool lamp = it.kind == Kind::DangerButton && !(it.action == ItemAction::Answer && it.index == 1);
    // Quiet: a hairline, no plate - an action at hand that isn't the card's point ("Пропустить последние 7").
    const bool quiet = it.kind == Kind::Button && it.quiet;
    if (quiet) {
      fill = Rgb(255, 255, 255, hand.At(0.0f, 0.08f, 0.05f));
    }
    if (!it.enabled) {
      fill = Rgb(255, 255, 255, quiet ? 0.0f : 0.03f);
      ink = FromColorRef(ui::kSecondaryText, 0.5f);
    }
    k.Round(r, 6, fill);
    if (quiet) {
      k.Outline(r, 6, Rgb(255, 255, 255, it.enabled ? 0.16f : 0.08f));
    } else if (lamp && it.enabled) {
      k.Outline(r, 6, FromColorRef(ui::kDanger, 0.40f));
    } else if (it.kind == Kind::Button || lamp) {
      k.Outline(r, 6, Rgb(255, 255, 255, 0.08f));
    }
    // Glyph and text centered together.
    float textWidth = 0;
    if (const auto m = Metrics(it.text, button_.get(), r.right - r.left, r.bottom - r.top)) {
      textWidth = m->width;
    }
    const float glyphWidth = it.glyph.empty() ? 0.0f : 26.0f;
    const float left = (r.left + r.right - textWidth - glyphWidth) / 2;
    if (!it.glyph.empty()) {
      k.Text(it.glyph, glyph_.get(), {left, r.top, left + 18, r.bottom}, ink);
    }
    const D2D1_RECT_F textBox{left + glyphWidth, r.top, left + glyphWidth + textWidth + 2, r.bottom};
    k.Text(it.text, body_.get(), textBox, ink);
  }

  // The main screen's backdrop: the dark, and a light from behind the switch
  // (`at`, its rect) - while connected the warm of the box's own light, a
  // faint grey otherwise. It was the VPN's blue: next to the golden spiral it
  // read as a cold neon behind it (19.11.2026).
  void DrawBackdrop(ID2D1RenderTarget* t, D2D1_SIZE_F size, D2D1_RECT_F at, bool on) const {
    const D2D1_POINT_2F center{(at.left + at.right) / 2, (at.top + at.bottom) / 2};
    const float radius = std::max(size.width, at.bottom - at.top) * 0.75f;
    const D2D1_COLOR_F light = on ? vitrine::kRoomLight : Rgb(255, 255, 255, 0.05f);
    const std::array<D2D1_GRADIENT_STOP, 3> stops{
        {{0, light}, {0.45f, D2D1_COLOR_F{light.r, light.g, light.b, light.a * 0.35f}}, {1, D2D1_COLOR_F{light.r, light.g, light.b, 0}}}};
    wil::com_ptr<ID2D1GradientStopCollection> collection;
    wil::com_ptr<ID2D1RadialGradientBrush> brush;
    if (SUCCEEDED(t->CreateGradientStopCollection(stops.data(), static_cast<UINT32>(stops.size()), collection.put())) &&
        SUCCEEDED(t->CreateRadialGradientBrush(D2D1::RadialGradientBrushProperties(center, {0, 0}, radius, radius),
                                               collection.get(), brush.put()))) {
      t->FillRectangle(D2D1::RectF(0, 0, size.width, size.height), brush.get());
    }
  }
  // An icon button of the main screen's glass card: as flat as the title bar's
  // (a ring round the plus looked like a button sewn on - he, 22.10.2026) - the
  // glyph alone, a soft square under it with the pointer. Its text is
  // grayscale: ClearType on the translucent card fringes the glyph red and blue.
  void DrawKey(const Canvas& k, const Item& it, const Hand& hand) const {
    const D2D1_RECT_F r = it.rect;
    if (hand.On()) {
      k.Round(r, 8, Rgb(255, 255, 255, hand.At(0.0f, 0.09f, 0.14f)));
    }
    const D2D1_TEXT_ANTIALIAS_MODE mode = k.t->GetTextAntialiasMode();
    k.t->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    k.Text(it.glyph, glyph_.get(), r, Rgb(242, 244, 248, hand.Over(0.8f, 1.0f)));
    k.t->SetTextAntialiasMode(mode);
  }
  // A title bar key's pill: inset from the bar's top and the window's edge,
  // not the whole cell up to them.
  // A key's pill; a new version's is thinner (30.10.2026, his: the button was
  // big, its top edge flush with the window's), with its number on it as wide
  // as its cell.
  // A title bar key that switches something (the routing board's detail, the servers' full figures, auto): on, it
  // is lit in its own place; a version's key has its window and lamp.
  static bool IsToggleKey(const Item& it) {
    return it.command == UiCommand::ToggleRouteDetails || it.command == UiCommand::ToggleDelayDetails ||
           (it.command == UiCommand::SetProtocol && it.detail.empty() && !it.loud);
  }
  static D2D1_RECT_F KeyPill(const Item& it) {
    if (it.loud) {  // the report's key on a bad day: its words beside the bubble, a quiet button's outline
      const float cy = (it.rect.top + it.rect.bottom) / 2;
      return {it.rect.left + 2, cy - 13, it.rect.right - 2, cy + 13};
    }
    if (it.checked && !IsToggleKey(it)) {
      const float cy = (it.rect.top + it.rect.bottom) / 2;
      if (it.detail.empty()) {
        const float cx = (it.rect.left + it.rect.right) / 2;
        return {cx - 16, cy - 10, cx + 16, cy + 10};
      }
      return {it.rect.left + 2, cy - 10, it.rect.right - 2, cy + 10};
    }
    return ChromePill(it.rect);
  }
  // Capitals cut into a panel breathe: a hair space between the letters (a
  // text format has no letter spacing; only a layout has).
  static std::wstring Spaced(std::wstring_view s) {
    std::wstring out;
    for (const wchar_t ch : s) {
      if (!out.empty() && ch != L' ' && out.back() != L' ') {
        out += L'\x200A';
      }
      out += ch;
    }
    return out;
  }
  // A polyline through `points`, round at its ends (the routing page's chevron, check and "+").
  void Polyline(const Canvas& k, std::initializer_list<D2D1_POINT_2F> points, D2D1_COLOR_F ink, float width) const {
    wil::com_ptr<ID2D1PathGeometry> path;
    wil::com_ptr<ID2D1GeometrySink> sink;
    if (points.size() < 2 || FAILED(d2d_->CreatePathGeometry(path.put())) || FAILED(path->Open(sink.put()))) {
      return;
    }
    const auto* p = points.begin();
    sink->BeginFigure(*p, D2D1_FIGURE_BEGIN_HOLLOW);
    for (++p; p != points.end(); ++p) {
      sink->AddLine(*p);
    }
    sink->EndFigure(D2D1_FIGURE_END_OPEN);
    if (SUCCEEDED(sink->Close())) {
      k.t->DrawGeometry(path.get(), k.Color(ink), width, roundCaps_.get());
    }
  }

  // A site's mark on a server's head, 16 px round (cx, cy): the service's own logo in its own
  // colours (icons.h ServiceLogo) - green outlines were hard to tell apart (12.11.2026, his: "реальные
  // цвета а то слабо узнаются"). Always as it is (wf-spec 40): faded and struck out in red it had to be
  // learnt, the facts say what doesn't open in words. No logo: its label.
  void DrawSiteIcon(const Canvas& k, const UiSite& site, float cx, float cy) const {
    const float x = std::round(cx);
    const float y = std::round(cy);
    if (ID2D1Bitmap* logo = site.logo.empty() ? nullptr : Logo(k.t, site.logo); logo != nullptr) {
      k.t->DrawBitmap(logo, {x - 8, y - 8, x + 8, y + 8}, k.fade, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR);
    } else {
      k.Text(site.label, caption_.get(), {x - 12, y - 9, x + 12, y + 9}, FromColorRef(ui::kPrimaryText));
    }
  }

  // A line of the routing scheme (Kind::Route), his "3" (20.11.2026): the trunk - all the traffic, in grey -
  // from the mode's node down to the last branch's turn; or a way's branch off it in the way's colour, round
  // its turn to an arrow by the way's name - the block's into the metro's "no entry" sign, a ring with a bar
  // (his "в блок я бы взял из метро знак"). Steady: the pointer does not light it. The trunk goes first
  // (Board), the branches over it. Item::checked: the traffic, white dots running down the trunk, and along a
  // branch that carried some just now. Item::quiet: the VPN is off and none of it works - the lines faint, the
  // node an empty ring.
  void DrawRoute(const Canvas& k, const Item& it) const {
    const D2D1_RECT_F r = it.rect;
    const float x = r.left + kLineX;
    const float end = r.left + kBranchEnd;
    const bool trunk = it.sub == kRouteSpine;
    const bool block = it.sub == kRouteEnd;
    constexpr float kWidth = 2.5f;
    constexpr float kSign = 5.5f;      // the block's sign: its ring's radius
    const float sign = end - 5;        // its middle: as far from the way's name as the arrows, by the eye
    const float y = (r.top + r.bottom) / 2;  // a branch's way: the name's line
    const D2D1_COLOR_F hole = FromColorRef(ui::kWindowColor);
    // A site went one of the ways: the others step back.
    const float seen = trunk || k.only < 0 || k.only == it.rail ? 1.0f : 0.35f;
    const D2D1_COLOR_F ink = trunk ? FromColorRef(ui::kSecondaryText, it.quiet ? 0.22f : 0.42f)
                                   : FromColorRef(BucketColor(it.rail), (it.quiet ? 0.38f : 1.0f) * seen);
    wil::com_ptr<ID2D1PathGeometry> path;
    wil::com_ptr<ID2D1GeometrySink> sink;
    if (SUCCEEDED(d2d_->CreatePathGeometry(path.put())) && SUCCEEDED(path->Open(sink.put()))) {
      if (trunk) {
        sink->BeginFigure({x, r.top}, D2D1_FIGURE_BEGIN_HOLLOW);
        sink->AddLine({x, r.bottom});
      } else {
        sink->BeginFigure({x, y - kLineTurn}, D2D1_FIGURE_BEGIN_HOLLOW);
        sink->AddQuadraticBezier(D2D1::QuadraticBezierSegment({x, y}, {x + kLineTurn, y}));
        sink->AddLine({block ? std::max(sign - kSign, x + kLineTurn) : end, y});
      }
      sink->EndFigure(D2D1_FIGURE_END_OPEN);
      if (SUCCEEDED(sink->Close())) {
        k.t->DrawGeometry(path.get(), k.Color(ink), kWidth, roundCaps_.get());
        if (it.checked) {
          k.t->DrawGeometry(path.get(), k.Color(Rgb(255, 255, 255, trunk ? 0.45f : 0.7f)), kFlowWidth, FlowDots(k.flow));
        }
      }
    }
    if (trunk && it.quiet) {  // off: an empty ring, nothing in it
      const D2D1_POINT_2F node{x, r.top};
      k.t->FillEllipse(D2D1::Ellipse(node, 5.5f, 5.5f), k.Color(hole));
      k.t->DrawEllipse(D2D1::Ellipse(node, 5.0f, 5.0f), k.Color(FromColorRef(ui::kSecondaryText, 0.6f)), 1.5f);
    } else if (trunk) {
      DrawNode(k, {x, r.top});
    } else if (block) {
      k.t->FillEllipse(D2D1::Ellipse({sign, y}, kSign, kSign), k.Color(hole));
      k.t->DrawEllipse(D2D1::Ellipse({sign, y}, kSign, kSign), k.Color(ink), 2.0f);
      k.t->DrawLine({sign - 2.6f, y}, {sign + 2.6f, y}, k.Color(ink), 2.0f, roundCaps_.get());
    } else {
      Polyline(k, {{end - 4, y - 4}, {end, y}, {end - 4, y + 4}}, ink, 2.0f);
    }
  }

  // The ways a chip in the hand can be let go on: a hairline round each, the one it's over in its colour.
  static void DrawZones(const Canvas& k, const Layout& l, const Interaction::Zones& zones) {
    for (std::size_t i = 0; i < l.ways.size(); ++i) {
      const D2D1_RECT_F& r = l.ways.at(i);
      if (r.bottom <= r.top || static_cast<int>(i) == zones.home) {
        continue;
      }
      const float lit = zones.lit.at(i);
      const COLORREF tone = BucketColor(static_cast<int>(i));
      k.Round(r, kRadius, FromColorRef(tone, 0.12f * lit));
      k.Outline(r, kRadius, Lerp(Rgb(255, 255, 255, 0.08f * zones.shown), FromColorRef(tone, 0.40f), lit));
    }
  }

  // The mode's node at the trunk's top: a faint halo, a disc, a hole - the hand's white, not a way's.
  static void DrawNode(const Canvas& k, D2D1_POINT_2F node) {
    k.t->FillEllipse(D2D1::Ellipse(node, 9, 9), k.Color(FromColorRef(ui::kLit, 0.14f)));
    k.t->FillEllipse(D2D1::Ellipse(node, 5.5f, 5.5f), k.Color(FromColorRef(ui::kLit)));
    k.t->FillEllipse(D2D1::Ellipse(node, 2.2f, 2.2f), k.Color(FromColorRef(ui::kWindowColor)));
  }

  // The asked site's way from the road's last stop to its branch's end. It takes the plate's own edge - down the
  // tab's side, back along the card's top, down its left - so that no line runs beside another; then into the
  // scheme's node, the trunk and the branch. As points, close on the turns.
  static std::vector<D2D1_POINT_2F> TripTail(const RoadFigure& road, const Item& last, const Item& trunk,
                                             const Item& branch) {
    const D2D1_RECT_F tile = TileOf(last);
    const float cy = (tile.top + tile.bottom) / 2;
    const float out = road.right - 0.5f;
    const float under = road.base + 0.5f;
    const float beside = road.left + 0.5f;
    const float line = trunk.rect.left + kLineX;
    const float way = (branch.rect.top + branch.rect.bottom) / 2;
    const float end = branch.rect.left + kBranchEnd - (branch.sub == kRouteEnd ? 10.5f : 0.0f);  // the sign's ring
    struct Corner {
      D2D1_POINT_2F at;
      float turn;  // how round
    };
    const std::array<Corner, 8> corners = {{{{tile.right, cy}, 0},
                                            {{out, cy}, kRadius},
                                            {{out, under}, kRadius},
                                            {{beside, under}, kRadius},
                                            {{beside, trunk.rect.top}, kRadius},
                                            {{line, trunk.rect.top}, 0},
                                            {{line, way}, kLineTurn},
                                            {{end, way}, 0}}};
    const auto toward = [](D2D1_POINT_2F from, D2D1_POINT_2F to, float by) {
      const float length = std::hypot(to.x - from.x, to.y - from.y);
      const float share = length > 0 ? std::min(by / length, 1.0f) : 0.0f;
      return D2D1_POINT_2F{from.x + (to.x - from.x) * share, from.y + (to.y - from.y) * share};
    };
    std::vector<D2D1_POINT_2F> points;
    for (std::size_t i = 0; i < corners.size(); ++i) {
      const auto& [at, turn] = corners.at(i);
      if (turn <= 0) {
        points.push_back(at);
        continue;
      }
      const D2D1_POINT_2F a = toward(at, corners.at(i - 1).at, turn);
      const D2D1_POINT_2F z = toward(at, corners.at(i + 1).at, turn);
      constexpr int kSteps = 8;
      for (int step = 0; step <= kSteps; ++step) {
        const float s = static_cast<float>(step) / kSteps;
        const float r = 1 - s;
        points.push_back({r * r * a.x + 2 * r * s * at.x + s * s * z.x, r * r * a.y + 2 * r * s * at.y + s * s * z.y});
      }
    }
    return points;
  }

  // The first `share` (0..1) of a line's length.
  static std::vector<D2D1_POINT_2F> FirstOf(const std::vector<D2D1_POINT_2F>& points, float share) {
    float whole = 0;
    for (std::size_t i = 1; i < points.size(); ++i) {
      whole += std::hypot(points[i].x - points[i - 1].x, points[i].y - points[i - 1].y);
    }
    float left = whole * std::clamp(share, 0.0f, 1.0f);
    std::vector<D2D1_POINT_2F> first;
    for (std::size_t i = 0; i < points.size(); ++i) {
      if (i > 0) {
        const D2D1_POINT_2F a = points[i - 1];
        const float length = std::hypot(points[i].x - a.x, points[i].y - a.y);
        if (length > left) {
          first.push_back({a.x + (points[i].x - a.x) * left / length, a.y + (points[i].y - a.y) * left / length});
          break;
        }
        left -= length;
      }
      first.push_back(points[i]);
    }
    return first;
  }

  // Whether a thing on the scheme is the one that sent the asked site: the site or its parent among its names, or
  // the answer names it, «YouTube».
  static bool SentBy(std::wstring_view chip, const UiCheck& asked) {
    for (std::size_t at = 0; at <= chip.size();) {
      const std::size_t comma = std::min(chip.find(L", ", at), chip.size());
      const std::wstring name(chip.substr(at, comma - at));
      if (!name.empty() && (asked.site == name || asked.site.ends_with(L"." + name) ||
                            asked.detail.contains(L"«" + name + L"»"))) {
        return true;
      }
      at = comma + 2;
    }
    return false;
  }

  // The site asked about along the settings' road, over it (UiContent::siteTrip): the stretches it passed - the
  // names' and filters' part as it goes for all, its way's colour past the DNS - its dot while it moves, a ring
  // round the stop it waits at; past the road on to its way's end on the scheme, and there a ring round the thing
  // that sent it.
  void DrawTrip(const Canvas& k, const Layout& l, const UiContent& c, const UiCheck& asked, float pulse,
                bool sliding) const {
    std::array<const Item*, kUiStops> stops{};
    const Item* trunk = nullptr;
    const Item* branch = nullptr;
    for (const Item& it : l.items) {
      if (it.kind == Kind::Stop && it.index >= 1 && it.index <= kUiStops) {
        stops.at(static_cast<std::size_t>(it.index) - 1) = &it;
      } else if (it.kind == Kind::Route && it.sub == kRouteSpine) {
        trunk = &it;
      } else if (it.kind == Kind::Route && it.rail == asked.siteWay) {
        branch = &it;
      }
    }
    if (std::ranges::find(stops, nullptr) != stops.end()) {
      return;
    }
    const bool scheme = trunk != nullptr && branch != nullptr && l.road && c.settingsFold < 0 && !sliding;
    const auto goal = static_cast<float>(TripGoal(asked.end, scheme));
    const float at = c.siteTrip >= 0 ? std::min(c.siteTrip, goal) : goal;
    const bool known = asked.end == UiCheck::End::Went || asked.end == UiCheck::End::Blocked;
    const COLORREF way = known ? BucketColor(asked.siteWay) : ui::kDirect;
    const auto ink = [&](int stretch) { return stretch < static_cast<int>(UiStop::Dns) - 1 ? ui::kDirect : way; };
    const int passed = std::min(static_cast<int>(at), kTripStops);
    const float along = at - static_cast<float>(passed);
    // Round a stop's tile; round the light on the one picked, clear of it - on it a ring would be lost.
    const auto ring = [&](int stop, D2D1_COLOR_F tone) {
      const Item& it = *stops.at(static_cast<std::size_t>(stop));
      const float clear = it.checked ? 3.0f : 0.0f;
      k.Outline(Inflate(TileOf(it), clear), kRadius + clear, tone, 1.5f);
    };
    for (int i = 0; i <= passed; ++i) {
      const D2D1_RECT_F tile = TileOf(*stops.at(static_cast<std::size_t>(i)));
      const float cy = (tile.top + tile.bottom) / 2;
      if (!stops.at(static_cast<std::size_t>(i))->tone) {
        ring(i, FromColorRef(ink(i - 1), 0.55f));
      }
      if (i == kTripStops || (i == passed && along <= 0)) {
        continue;
      }
      const float next = TileOf(*stops.at(static_cast<std::size_t>(i) + 1)).left;
      const float to = i < passed ? next : tile.right + (next - tile.right) * along;
      k.Fill({tile.right, k.Pixel(cy - 1), to, k.Pixel(cy - 1) + k.Pixel(2)}, FromColorRef(ink(i)));
      if (i == passed) {
        k.Led({to, cy}, 4.5f, FromColorRef(ink(i)));
      }
    }
    if (asked.status == UiCheck::Status::Running && at >= goal) {  // the core is asked: this stop's ring breathes
      ring(passed, FromColorRef(ui::kLit, 0.25f + 0.6f * pulse));
    }
    if (!scheme || !known || passed < kTripStops || along <= 0) {
      return;
    }
    const std::vector<D2D1_POINT_2F> tail = FirstOf(TripTail(*l.road, *stops.back(), *trunk, *branch), along);
    wil::com_ptr<ID2D1PathGeometry> path;
    wil::com_ptr<ID2D1GeometrySink> sink;
    if (tail.size() < 2 || FAILED(d2d_->CreatePathGeometry(path.put())) || FAILED(path->Open(sink.put()))) {
      return;
    }
    sink->BeginFigure(tail.front(), D2D1_FIGURE_BEGIN_HOLLOW);
    sink->AddLines(tail.data() + 1, static_cast<UINT32>(tail.size() - 1));
    sink->EndFigure(D2D1_FIGURE_END_OPEN);
    if (SUCCEEDED(sink->Close())) {
      k.t->DrawGeometry(path.get(), k.Color(FromColorRef(way)), 2, roundCaps_.get());
    }
    if (!trunk->quiet) {
      DrawNode(k, {trunk->rect.left + kLineX, trunk->rect.top});
    }
    if (along < 1) {
      k.Led(tail.back(), 4.5f, FromColorRef(way));
      return;
    }
    for (const Item& it : l.items) {
      // (Folded together, what the client sends itself: one of them.)
      const bool sent = it.action == ItemAction::ToggleSmart
                            ? !it.checked && std::ranges::any_of(c.routing.smartVpn, [&](const auto& service) {
                                return SentBy(service.second, asked);
                              })
                            : SentBy(it.text, asked);
      if (it.kind == Kind::Tag && it.rail == asked.siteWay && sent) {
        k.Outline(it.rect, kRadius, FromColorRef(way), 1.5f);
      }
    }
  }

  // A stretch of the settings' road between two tiles, `y` their middle, in what goes along it: a way's colour,
  // both of them one over the other, or red dashes where nothing gets through. On whole pixels: two of its colour,
  // not three with pale edges.
  // Under a site's way of its own (Canvas::asked) all of it is one faint line.
  static void DrawRoad(const Canvas& k, int fate, float x0, float x1, float y) {
    if (fate == kRoadNone || x1 <= x0) {
      return;
    }
    const auto bar = [&](COLORREF tone, float left, float right, float top, float alpha = 1) {
      const float edge = k.Pixel(top);
      k.Fill({left, edge, right, edge + k.Pixel(2)}, FromColorRef(tone, alpha));
    };
    if (k.asked) {
      bar(ui::kDirect, x0, x1, y - 1, 0.22f);
    } else if (fate == kRoadBoth) {
      bar(ui::kVpn, x0, x1, y - 3);
      bar(ui::kDirect, x0, x1, y + 1);
    } else if (fate == kRoadShut) {  // dashes of 4 with 4 between them, as many on the left as on the right
      const int dashes = std::max(1, static_cast<int>(std::floor((x1 - x0 + 4) / 8)));
      const float first = std::round(x0 + (x1 - x0 - (8 * static_cast<float>(dashes) - 4)) / 2);
      for (int i = 0; i < dashes; ++i) {
        const float x = first + 8 * static_cast<float>(i);
        bar(ui::kDanger, x, x + 4, y - 1);
      }
    } else {
      bar(BucketColor(fate), x0, x1, y - 1);
    }
  }

  // The card of the stop picked and the tab it stands on, one plate with one edge: the tab's foot flows into the
  // card on either side, and at the road's end goes straight down its side. `tall`: the card under the road.
  void DrawTab(const Canvas& k, const RoadFigure& road, float mid, float wide, float tall, float share) const {
    const float left = road.left + 0.5f;
    const float right = road.right - 0.5f;
    const float x0 = std::max(left, std::round(mid - wide / 2) + 0.5f);
    const float x1 = std::min(right, std::round(mid + wide / 2) - 0.5f);
    const float top = road.top + 0.5f;
    const float base = road.base + 0.5f;
    const float bottom = std::max(base, road.base + tall - 0.5f);
    const float a = std::clamp((x0 - left) / 2, 0.0f, kRadius);
    const float b = std::clamp((right - x1) / 2, 0.0f, kRadius);
    const float low = std::min(kRadius, (bottom - base) / 2);
    wil::com_ptr<ID2D1PathGeometry> path;
    wil::com_ptr<ID2D1GeometrySink> sink;
    if (FAILED(d2d_->CreatePathGeometry(path.put())) || FAILED(path->Open(sink.put()))) {
      return;
    }
    const auto line = [&](float x, float y) { sink->AddLine({x, y}); };
    const auto turn = [&](float x, float y, float r, bool out = true) {
      if (r < 0.25f) {
        sink->AddLine({x, y});
        return;
      }
      sink->AddArc({{x, y}, {r, r}, 0, out ? D2D1_SWEEP_DIRECTION_CLOCKWISE : D2D1_SWEEP_DIRECTION_COUNTER_CLOCKWISE,
                    D2D1_ARC_SIZE_SMALL});
    };
    const float cornerA = std::min(a, low);
    const float cornerB = std::min(b, low);
    sink->BeginFigure({left, bottom - low}, D2D1_FIGURE_BEGIN_FILLED);
    line(left, base + cornerA);
    turn(left + cornerA, base, cornerA);
    line(x0 - a, base);
    turn(x0, base - a, a, false);
    line(x0, top + kRadius);
    turn(x0 + kRadius, top, kRadius);
    line(x1 - kRadius, top);
    turn(x1, top + kRadius, kRadius);
    line(x1, base - b);
    turn(x1 + b, base, b, false);
    line(right - cornerB, base);
    turn(right, base + cornerB, cornerB);
    line(right, bottom - low);
    turn(right - low, bottom, low);
    line(left + low, bottom);
    turn(left, bottom - low, low);
    sink->EndFigure(D2D1_FIGURE_END_CLOSED);
    if (FAILED(sink->Close())) {
      return;
    }
    k.t->FillGeometry(path.get(), k.Color(FromColorRef(ui::kCardColor, share)));
    k.t->DrawGeometry(path.get(), k.Color(Rgb(255, 255, 255, 0.12f * share)), 1);
    if (road.verdict >= 2) {  // a card that went off or is worth fixing says so in its edge
      k.t->DrawGeometry(path.get(),
                        k.Color(road.verdict >= 3 ? FromColorRef(ui::kDanger, 0.6f * share)
                                                  : FromColorRef(ui::kWarning, 0.5f * share)),
                        1.25f);
    }
  }

  // The settings' road (Kind::Stop, the six in a row) and the plate of the one picked: the plate, the line, the
  // tiles with their icons, the light on the one picked - a tile of solid light, its icon dark, the edge of the
  // light cutting it as it slides past, or grows from the tile's middle as the card opens - then the lamps and the
  // words.
  void DrawStops(const Canvas& k, const Layout& l, const Interaction& in) const {
    const RoadFigure& road = *l.road;
    if (road.stops + kUiStops > l.items.size()) {
      return;
    }
    const RoadMotion at = in.road.value_or(RestingRoad(road));
    if (road.open > 0) {
      DrawTab(k, road, at.mid, at.wide, at.tall, std::min(1.0f, road.open / 0.35f));
    }
    struct Stop {
      const Item* it = nullptr;
      Hand hand;
      D2D1_RECT_F tile{};
      float lit = 0;  // how much of the light is on it
    };
    std::array<Stop, kUiStops> stops;
    for (std::size_t i = 0; i < stops.size(); ++i) {
      Stop& stop = stops.at(i);
      stop.it = &l.items[road.stops + i];
      stop.hand = in.On(static_cast<int>(road.stops + i));
      stop.tile = Inflate(TileOf(*stop.it), -1.5f * stop.hand.press);
      stop.lit = road.open * std::max(0.0f, 1 - std::abs(stop.it->mid - at.mid) / stop.it->side);
    }
    for (std::size_t i = 0; i + 1 < stops.size(); ++i) {  // under the tiles' edges: a tile pressed in leaves no gap
      const D2D1_RECT_F tile = TileOf(*stops.at(i).it);
      DrawRoad(k, stops.at(i).it->sub, tile.right - 3, TileOf(*stops.at(i + 1).it).left + 3, (tile.top + tile.bottom) / 2);
    }
    const auto icon = [&](const Stop& stop, D2D1_COLOR_F ink) {
      const auto which = static_cast<UiStop>(stop.it->index);
      const float on = which == UiStop::Drop ? in.shield.value_or(stop.it->lid ? 1.0f : 0.0f) : 1.0f;
      DrawStopIcon(k, which, stop.it->mid, (stop.tile.top + stop.tile.bottom) / 2, ink, stop.hand.hover, on);
    };
    for (const Stop& stop : stops) {
      k.Round(stop.tile, kRadius, FromColorRef(ui::kCardColor));
      if (stop.it->tone) {
        k.Round(stop.tile, kRadius, FromColorRef(*stop.it->tone, 0.14f + 0.06f * stop.hand.hover));
        k.Outline(stop.tile, kRadius, FromColorRef(*stop.it->tone), 1.5f);
      } else {
        k.Round(stop.tile, kRadius, FromColorRef(ui::kLit, 0.10f * stop.hand.hover));
        k.Outline(stop.tile, kRadius, Rgb(255, 255, 255, 0.16f + 0.26f * stop.hand.hover));
      }
      icon(stop, stop.hand.Over(FromColorRef(ui::kLit), FromColorRef(ui::kPrimaryText)));
    }
    if (road.open > 0) {
      const Stop& closest = *std::ranges::min_element(
          stops, {}, [&](const Stop& stop) { return std::abs(stop.it->mid - at.mid); });
      const float half = (closest.it->side / 2 - 1.5f * closest.hand.press) * road.open;
      const float cy = (closest.tile.top + closest.tile.bottom) / 2;
      const D2D1_RECT_F light{at.mid - half, cy - half, at.mid + half, cy + half};
      k.Round(light, std::min(kRadius, half), Lerp(FromColorRef(ui::kLit), Rgb(255, 255, 255), 0.6f * closest.hand.hover));
      if (closest.it->tone && closest.it->checked) {
        k.Outline(light, kRadius, FromColorRef(*closest.it->tone, road.open), 2);
      }
      k.t->PushAxisAlignedClip(light, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
      for (const Stop& stop : stops) {
        if (std::abs(stop.it->mid - at.mid) < stop.it->side) {
          icon(stop, FromColorRef(ui::kLitInk));
        }
      }
      k.t->PopAxisAlignedClip();
    }
    for (const Stop& stop : stops) {
      const Item& it = *stop.it;
      if (it.lamp > 0) {  // on the tile's corner, a ring of what's under it round it
        const COLORREF tone = it.lamp == kLampNews ? ui::kLit : it.lamp >= 3 ? ui::kDanger : ui::kWarning;
        const D2D1_POINT_2F corner{stop.tile.right - 2, stop.tile.top + 2};
        k.t->FillEllipse(D2D1::Ellipse(corner, 6, 6),
                         k.Color(Lerp(FromColorRef(ui::kWindowColor), FromColorRef(ui::kCardColor), stop.lit)));
        k.t->FillEllipse(D2D1::Ellipse(corner, 4, 4), k.Color(FromColorRef(tone)));
      }
      const float name = it.rect.top + kStopTop + it.side + 8;
      const float left = it.mid - it.wide / 2 - 8;
      const float right = it.mid + it.wide / 2 + 8;
      k.Text(it.text, StopName(it.step), {left, name, right, name + kStopName}, FromColorRef(ui::kPrimaryText));
      k.Text(it.detail, microCenter_.get(), {left, name + kStopName, right, name + kStopName + kStopState},
             it.tone ? FromColorRef(*it.tone)
                     : Lerp(FromColorRef(ui::kSecondaryText), FromColorRef(ui::kPrimaryText),
                            std::max(stop.lit, stop.hand.hover)));
    }
  }

  // The stops' own icons, 18 across round a whole middle, their lines through the pixels' middles. Pointed at
  // (`hover`, 0..1) each does what its place does: lines come up on the screen, the router's wave goes further, the
  // sieve sinks in the funnel, the signs part, the shield fills, the globe turns to its next meridian. `on`: how
  // much of the shield's check is drawn - the kill switch will shut the internet.
  void DrawStopIcon(const Canvas& k, UiStop stop, float cx, float cy, D2D1_COLOR_F ink, float hover, float on) const {
    constexpr float kStroke = 1.4f;
    const auto p = [&](float x, float y) { return D2D1_POINT_2F{cx + x, cy + y}; };
    const auto line = [&](float x0, float y0, float x1, float y1) {
      k.t->DrawLine(p(x0, y0), p(x1, y1), k.Color(ink), kStroke, roundCaps_.get());
    };
    const auto box = [&](float x0, float y0, float x1, float y1) {
      k.t->DrawRoundedRectangle(D2D1::RoundedRect({cx + x0, cy + y0, cx + x1, cy + y1}, 2, 2), k.Color(ink), kStroke);
    };
    // A figure of its own: `lay` puts its lines in from the point it starts at.
    const auto shape = [&](D2D1_POINT_2F from, bool closed, const auto& lay) {
      wil::com_ptr<ID2D1PathGeometry> path;
      wil::com_ptr<ID2D1GeometrySink> sink;
      if (FAILED(d2d_->CreatePathGeometry(path.put())) || FAILED(path->Open(sink.put()))) {
        return wil::com_ptr<ID2D1PathGeometry>();
      }
      sink->BeginFigure(from, closed ? D2D1_FIGURE_BEGIN_FILLED : D2D1_FIGURE_BEGIN_HOLLOW);
      lay(sink.get());
      sink->EndFigure(closed ? D2D1_FIGURE_END_CLOSED : D2D1_FIGURE_END_OPEN);
      return SUCCEEDED(sink->Close()) ? path : wil::com_ptr<ID2D1PathGeometry>();
    };
    const auto stroke = [&](const wil::com_ptr<ID2D1PathGeometry>& path, float alpha = 1) {
      if (path) {
        k.t->DrawGeometry(path.get(), k.Color(WithAlpha(ink, alpha)), kStroke, roundCaps_.get());
      }
    };
    switch (stop) {
      case UiStop::None: break;
      case UiStop::Computer:
        box(-8.5f, -7.5f, 8.5f, 4.5f);
        line(-4.5f, 8.5f, 4.5f, 8.5f);
        if (hover > 0) {
          line(-4.5f, -3.5f, -4.5f + 9 * hover, -3.5f);
        }
        if (hover > 0.3f) {
          line(-4.5f, 0.5f, -4.5f + 5 * (hover - 0.3f) / 0.7f, 0.5f);
        }
        break;
      case UiStop::Network: {
        box(-8.5f, 2.5f, 8.5f, 8.5f);
        line(1.5f, 5.5f, 2, 5.5f);
        line(4.5f, 5.5f, 5, 5.5f);
        for (const float wave : {3.0f, 6.5f}) {
          const float r = wave + 1.5f * hover;
          const float x = r * 0.7705f;  // the cosine and sine of 0.22 of a half-turn: how far round it goes
          const float y = -0.5f - r * 0.6374f;
          stroke(shape(p(-x, y), false, [&](ID2D1GeometrySink* sink) {
            sink->AddArc({p(x, y), {r, r}, 0, D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_SMALL});
          }));
        }
        break;
      }
      case UiStop::Filters:
        stroke(shape(p(-8.5f, -7.5f), true, [&](ID2D1GeometrySink* sink) {
          for (const auto& [x, y] : {std::pair{8.5f, -7.5f}, {2.5f, -0.5f}, {2.5f, 5.5f}, {-2.5f, 8.5f}, {-2.5f, -0.5f}}) {
            sink->AddLine(p(x, y));
          }
        }));
        if (hover > 0) {
          const float x = 8.5f - 6 * (4 * hover) / 7;
          const float y = -7.5f + 4 * hover;
          line(-x, y, x, y);
        }
        break;
      case UiStop::Dns: {  // a signpost: the names' two ways, its post on a pixel's middle
        constexpr float kPost = 0.5f;
        const float apart = 1.5f * hover;
        line(kPost, -9.5f, kPost, -7.5f);
        line(kPost, -2.5f, kPost, 0.5f);
        line(kPost, 5.5f, kPost, 9);
        const auto sign = [&](float to, float shift, float top) {  // `to`: 1 points right, -1 left
          const auto at = [&](float x, float y) { return p(kPost + shift + to * x, top + y); };
          stroke(shape(at(-5, 0), true, [&](ID2D1GeometrySink* sink) {
            sink->AddLine(at(4, 0));
            sink->AddLine(at(7, 2.5f));
            sink->AddLine(at(4, 5));
            sink->AddLine(at(-5, 5));
          }));
        };
        sign(1, apart, -7.5f);
        sign(-1, -apart, 0.5f);
        break;
      }
      case UiStop::Drop: {
        const auto shield = shape(p(0, -8.8f), true, [&](ID2D1GeometrySink* sink) {
          sink->AddLine(p(7.5f, -6));
          sink->AddLine(p(7.5f, -0.5f));
          sink->AddBezier(D2D1::BezierSegment(p(7.5f, 4.2f), p(4, 7.2f), p(0, 8.8f)));
          sink->AddBezier(D2D1::BezierSegment(p(-4, 7.2f), p(-7.5f, 4.2f), p(-7.5f, -0.5f)));
          sink->AddLine(p(-7.5f, -6));
        });
        if (shield && hover > 0) {  // filling from below
          k.t->PushAxisAlignedClip({cx - 9, cy + 9 - 18 * hover, cx + 9, cy + 9}, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
          k.t->FillGeometry(shield.get(), k.Color(WithAlpha(ink, 0.22f)));
          k.t->PopAxisAlignedClip();
        }
        stroke(shield);
        if (on > 0) {
          const float down = std::min(1.0f, on / 0.4f);
          const float up = std::max(0.0f, (on - 0.4f) / 0.6f);
          stroke(shape(p(-3.2f, -0.4f), false, [&](ID2D1GeometrySink* sink) {
            sink->AddLine(p(-3.2f + 2.3f * down, -0.4f + 2.4f * down));
            if (up > 0) {
              sink->AddLine(p(-0.9f + 4.3f * up, 2 - 4.6f * up));
            }
          }));
        }
        break;
      }
      case UiStop::Internet:  // turned by one meridian of its four it looks the same: it stops where it started
        k.t->DrawEllipse(D2D1::Ellipse(p(0, 0), 8.5f, 8.5f), k.Color(ink), kStroke);
        line(-8.1f, -2.5f, 8.1f, -2.5f);
        line(-8.1f, 2.5f, 8.1f, 2.5f);
        for (const float from : {-72.0f, -24.0f, 24.0f, 72.0f}) {
          const float turned = (from + 48 * hover) * std::numbers::pi_v<float> / 180;
          const float seen = std::clamp((std::cos(turned) - 0.32f) / 0.4f, 0.0f, 1.0f);  // gone at the globe's edge
          if (seen <= 0) {
            continue;
          }
          const float x = 8.5f * std::sin(turned);
          stroke(shape(p(0, -8.5f), false,
                       [&](ID2D1GeometrySink* sink) {
                         if (std::abs(x) < 0.05f) {
                           sink->AddLine(p(0, 8.5f));
                           return;
                         }
                         sink->AddArc({p(0, 8.5f), {std::abs(x), 8.5f}, 0,
                                       x > 0 ? D2D1_SWEEP_DIRECTION_CLOCKWISE : D2D1_SWEEP_DIRECTION_COUNTER_CLOCKWISE,
                                       D2D1_ARC_SIZE_SMALL});
                       }),
                 seen);
        }
        break;
    }
  }

  // A stop's name in the size its page's six fit in (Item::step).
  IDWriteTextFormat* StopName(int step) const {
    return step == 0 ? button_.get() : step == 1 ? chip_.get() : microCenter_.get();
  }

  // The traffic's dots on the scheme's lines at `flow` seconds: round dots 10.5 apart, a period each 1.1 s
  // down the line (the mockup's .flow). One stroke a frame, kept for the frame's other lines.
  static constexpr float kFlowWidth = 1.6f;
  ID2D1StrokeStyle* FlowDots(float flow) const {
    if (!flowDots_ || flow != flowAt_) {
      constexpr float kPeriod = 10.5f;
      constexpr std::array<float, 2> kDots = {1.5f / kFlowWidth, 9.0f / kFlowWidth};
      const float ahead = std::fmod(flow / 1.1f, 1.0f) * kPeriod;  // how far they've gone, 0..a period
      flowDots_.reset();
      flowAt_ = flow;
      if (FAILED(d2d_->CreateStrokeStyle(
              D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND,
                                          D2D1_LINE_JOIN_ROUND, 10, D2D1_DASH_STYLE_CUSTOM,
                                          (kPeriod - ahead) / kFlowWidth),
              kDots.data(), static_cast<UINT32>(kDots.size()), flowDots_.put()))) {
        return roundCaps_.get();
      }
    }
    return flowDots_.get();
  }
  // The title bar's own icons, drawn as lines like the cross and the dash -
  // one stroke, round ends, 14 DIPs across, nothing filled - instead of
  // Segoe's glyphs, which differ in weight and detail from each other
  // (30.10.2026, his: "слишком пестро ... я хотел что ты сам рисунок кнопок
  // переделал"). False: not one of ours, the font's glyph is drawn.
  // A glyph in `box`: ours drawn in lines where there is one, else the font's.
  // `turn`: a fold's chevron, 0 pointing down (folded) .. 1 up (open), turned half a circle by it.
  void DrawIcon(const Canvas& k, std::wstring_view glyph, D2D1_RECT_F box, D2D1_COLOR_F ink, float turn = 0) const {
    // Through pixels' middles: at 100 % lines a pixel thick, not two halves.
    const float cx = std::floor((box.left + box.right) / 2) + 0.5f;
    const float cy = std::floor((box.top + box.bottom) / 2) + 0.5f;
    if (!DrawLineIcon(k, glyph, cx, cy, ink, turn)) {
      k.Text(glyph, glyph_.get(), box, ink);
    }
  }
  bool DrawLineIcon(const Canvas& k, std::wstring_view glyph, float cx, float cy, D2D1_COLOR_F ink,
                    float turn = 0) const {
    const auto line = [&](float x0, float y0, float x1, float y1) {
      k.t->DrawLine({cx + x0, cy + y0}, {cx + x1, cy + y1}, k.Color(ink), kIconStroke, roundCaps_.get());
    };
    const auto ring = [&](float x, float y, float rx, float ry) {
      k.t->DrawEllipse(D2D1::Ellipse({cx + x, cy + y}, rx, ry), k.Color(ink), kIconStroke);
    };
    if (glyph == kGlyphSettings) {
      // Three sliders: a line each, a ring on it where it's set.
      const std::array<std::pair<float, float>, 3> sliders{{{-4.5f, -2.5f}, {0.0f, 2.5f}, {4.5f, -0.5f}}};
      for (const auto& [y, x] : sliders) {
        line(-7, y, x - 2.9f, y);
        line(x + 2.9f, y, 7, y);
        ring(x, y, 1.9f, 1.9f);
      }
    } else if (glyph == kGlyphLog) {
      // A sheet with its lines.
      k.t->DrawRoundedRectangle(D2D1::RoundedRect({cx - 5.5f, cy - 7, cx + 5.5f, cy + 7}, 2, 2), k.Color(ink),
                                kIconStroke);
      line(-2.5f, -2.5f, 2.5f, -2.5f);
      line(-2.5f, 0.5f, 2.5f, 0.5f);
      line(-2.5f, 3.5f, 0.5f, 3.5f);
    } else if (glyph == kGlyphReport) {
      // A speech bubble with a "!" in it: to say what's wrong (11.11.2026 - the bug read as "debug", not as
      // "tell us"). Its body a rounded rectangle, the tail down left, one figure.
      wil::com_ptr<ID2D1PathGeometry> bubble;
      wil::com_ptr<ID2D1GeometrySink> sink;
      if (SUCCEEDED(d2d_->CreatePathGeometry(bubble.put())) && SUCCEEDED(bubble->Open(sink.put()))) {
        constexpr float kL = -6.25f;
        constexpr float kR = 6.25f;
        constexpr float kT = -6.0f;
        constexpr float kB = 3.5f;
        constexpr float kC = 1.5f;  // the corners
        const auto p = [&](float x, float y) { return D2D1_POINT_2F{cx + x, cy + y}; };
        const auto corner = [&](float x, float y) {
          sink->AddArc(D2D1::ArcSegment(p(x, y), {kC, kC}, 0, D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_SMALL));
        };
        sink->BeginFigure(p(kL + kC, kT), D2D1_FIGURE_BEGIN_HOLLOW);
        sink->AddLine(p(kR - kC, kT));
        corner(kR, kT + kC);
        sink->AddLine(p(kR, kB - kC));
        corner(kR - kC, kB);
        sink->AddLine(p(-0.25f, kB));
        sink->AddLine(p(-3.5f, 6.25f));
        sink->AddLine(p(-3.5f, kB));
        sink->AddLine(p(kL + kC, kB));
        corner(kL, kB - kC);
        sink->AddLine(p(kL, kT + kC));
        corner(kL + kC, kT);
        sink->EndFigure(D2D1_FIGURE_END_CLOSED);
        if (SUCCEEDED(sink->Close())) {
          k.t->DrawGeometry(bubble.get(), k.Color(ink), kIconStroke, roundCaps_.get());
        }
      }
      line(0, -3.5f, 0, -0.5f);
      k.t->FillEllipse(D2D1::Ellipse({cx, cy + 1.4f}, 0.85f, 0.85f), k.Color(ink));
    } else if (glyph == kGlyphScheme) {
      // The routing scheme in small (his "1", 20.11.2026): a trunk down the left, three branches off it to the right.
      wil::com_ptr<ID2D1PathGeometry> scheme;
      wil::com_ptr<ID2D1GeometrySink> sink;
      if (SUCCEEDED(d2d_->CreatePathGeometry(scheme.put())) && SUCCEEDED(scheme->Open(sink.put()))) {
        const auto p = [&](float x, float y) { return D2D1_POINT_2F{cx + x, cy + y}; };
        const auto branch = [&](float from, float y, float to) {  // off the trunk at `from`, round to `y`, on to `to`
          sink->BeginFigure(p(-5.5f, from), D2D1_FIGURE_BEGIN_HOLLOW);
          if (from < y - 2) {
            sink->AddLine(p(-5.5f, y - 2));
          }
          sink->AddQuadraticBezier(D2D1::QuadraticBezierSegment(p(-5.5f, y), p(-3.5f, y)));
          sink->AddLine(p(to, y));
          sink->EndFigure(D2D1_FIGURE_END_OPEN);
        };
        branch(-6.5f, 4.5f, 6);  // the trunk and the last
        branch(-6.5f, -4.5f, 3);
        branch(-2, 0, 4.5f);
        if (SUCCEEDED(sink->Close())) {
          k.t->DrawGeometry(scheme.get(), k.Color(ink), kIconStroke, roundCaps_.get());
        }
      }
    } else if (glyph == kGlyphBack) {  // back: an arrow to the left, the title bar's first key
      line(-6, 0, 6, 0);
      line(-6, 0, -1, -5);
      line(-6, 0, -1, 5);
    } else if (glyph == kGlyphChevron) {  // goes on to a choice
      line(-1.8f, -4, 2.2f, 0);
      line(2.2f, 0, -1.8f, 4);
    } else if (glyph == kGlyphChevronDown || glyph == kGlyphChevronUp) {  // a fold: opens, closes
      // Down (folded) turned half a circle round its middle to up (open) by `turn`.
      const float angle = (glyph == kGlyphChevronUp ? 1.0f : turn) * 3.14159265f;
      const float sine = std::sin(angle);
      const float cosine = std::cos(angle);
      const auto at = [&](float x, float y) { return D2D1_POINT_2F{x * cosine - y * sine, x * sine + y * cosine}; };
      const D2D1_POINT_2F a = at(-4, -2);
      const D2D1_POINT_2F b = at(0, 2);
      const D2D1_POINT_2F c = at(4, -2);
      line(a.x, a.y, b.x, b.y);
      line(b.x, b.y, c.x, c.y);
    } else if (glyph == kGlyphAdd) {
      // Turned by `turn` up to 45 degrees: a cross where it opens something.
      const float angle = turn * 0.78539816f;
      const float sine = std::sin(angle);
      const float cosine = std::cos(angle);
      line(-5.5f * cosine, -5.5f * sine, 5.5f * cosine, 5.5f * sine);
      line(5.5f * sine, -5.5f * cosine, -5.5f * sine, 5.5f * cosine);
    } else if (glyph == kGlyphPlus) {
      // The head's "+": shorter and thicker than the add key's, turned like it into a cross where it opens something.
      const float angle = turn * 0.78539816f;
      const float sine = std::sin(angle);
      const float cosine = std::cos(angle);
      constexpr float kHalf = 4.5f;
      constexpr float kStroke = 1.9f;
      k.t->DrawLine({cx - kHalf * cosine, cy - kHalf * sine}, {cx + kHalf * cosine, cy + kHalf * sine}, k.Color(ink),
                    kStroke, roundCaps_.get());
      k.t->DrawLine({cx + kHalf * sine, cy - kHalf * cosine}, {cx - kHalf * sine, cy + kHalf * cosine}, k.Color(ink),
                    kStroke, roundCaps_.get());
    } else if (glyph == kGlyphRefresh) {
      // Three quarters of a ring and its arrowhead at the open end, up right.
      wil::com_ptr<ID2D1PathGeometry> arc;
      wil::com_ptr<ID2D1GeometrySink> sink;
      constexpr float kR = 5.5f;
      if (SUCCEEDED(d2d_->CreatePathGeometry(arc.put())) && SUCCEEDED(arc->Open(sink.put()))) {
        sink->BeginFigure({cx + kR, cy}, D2D1_FIGURE_BEGIN_HOLLOW);
        sink->AddArc(D2D1::ArcSegment({cx, cy - kR}, {kR, kR}, 0, D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_LARGE));
        sink->EndFigure(D2D1_FIGURE_END_OPEN);
        if (SUCCEEDED(sink->Close())) {
          k.t->DrawGeometry(arc.get(), k.Color(ink), kIconStroke, roundCaps_.get());
        }
      }
      line(0, -kR, -2.6f, -kR - 2.4f);
      line(0, -kR, -2.6f, -kR + 2.4f);
    } else if (glyph == kGlyphFolder) {
      // Its outline: the tab up left, the body.
      const std::array<D2D1_POINT_2F, 7> outline{
          {{-7, -4.5f}, {-2.2f, -4.5f}, {-0.6f, -2.8f}, {7, -2.8f}, {7, 5}, {-7, 5}, {-7, -4.5f}}};
      for (std::size_t i = 1; i < outline.size(); ++i) {
        line(outline[i - 1].x, outline[i - 1].y, outline[i].x, outline[i].y);
      }
    } else {
      return false;
    }
    return true;
  }
  static D2D1_RECT_F ChromePill(D2D1_RECT_F r) {
    const float cx = (r.left + r.right) / 2;
    const float cy = (r.top + r.bottom) / 2;
    return {cx - 16, cy - 14, cx + 16, cy + 14};
  }
  // A key of the title bar (Caption): the pill under the pointer; the cross
  // and the dash drawn as lines of Windows' own size - ChromeClose at the
  // glyphs' 16 DIPs was the biggest thing in the bar, "it doesn't fit in"
  // (24.10.2026). The cross's pill is a soft red, the cross on it red.
  void DrawChrome(const Canvas& k, const Item& it, const Hand& hand) const {
    const D2D1_RECT_F r = it.rect;
    const bool cross = it.glyph == kGlyphClose;
    const bool litKey = it.checked && IsToggleKey(it);
    if (it.loud) {
      // A bad day (the kill switch closed the internet): "Сообщить о проблеме" said, not only drawn - a
      // quiet button, a hairline and no fill, the bubble before the words (settings-instruments.html, frame 5).
      const D2D1_RECT_F pill = KeyPill(it);
      if (hand.On()) {
        k.Round(pill, 6, Rgb(255, 255, 255, hand.At(0.0f, 0.08f, 0.05f)));
      }
      k.Outline(pill, 6, Rgb(255, 255, 255, 0.16f));
      const D2D1_COLOR_F ink = FromColorRef(ui::kPrimaryText);
      DrawLineIcon(k, kGlyphReport, std::floor(pill.left + 16) + 0.5f, std::floor((pill.top + pill.bottom) / 2) + 0.5f,
                   ink);
      k.Text(it.detail, caption_.get(), {pill.left + 30, r.top, pill.right - 8, r.bottom}, ink);
      return;
    }
    if (litKey) {  // a toggle that is on: its key pressed in and lit, the white of the hand (not a lamp)
      k.Round(ChromePill(r), 8, FromColorRef(ui::kLit, hand.At(0.18f, 0.24f, 0.12f)));
    }
    if (!it.checked && hand.On()) {
      k.Round(ChromePill(r), 8,
              cross ? FromColorRef(ui::kDanger, hand.At(0.0f, 0.22f, 0.14f))
                    : Rgb(255, 255, 255, hand.At(0.0f, 0.08f, 0.05f)));
    }
    // Checked (a new version's key, Caption): a solid accent pill with a
    // halo, its number on it where it fits - the one thing on the bar that's
    // news (30.10.2026, his: "ахуенный значок"; it was the arrow in the
    // accent alone, lost among the keys).
    if (it.checked && !litKey) {
      // An indicator window: a dark recess with a lit hairline and a pilot
      // lamp lit in it, the version in white (30.10.2026: the solid blue pill
      // was a button; this is a reading). White since: blue is the VPN's.
      // `warn` (the log's key while something is wrong): the lamp and the hairline in amber.
      const D2D1_RECT_F pill = KeyPill(it);
      const COLORREF tone = it.warn ? ui::kWarning : ui::kLit;
      const D2D1_COLOR_F lamp = FromColorRef(tone);
      k.Round(pill, 7, Rgb(0, 0, 0, 0.38f));
      k.Round(pill, 7, FromColorRef(tone, hand.At(0.05f, 0.10f, 0.03f)));
      k.Outline(pill, 7, FromColorRef(tone, hand.Over(0.35f, 0.60f)));
      if (it.detail.empty()) {
        k.Text(it.glyph, glyph_.get(), r, FromColorRef(ui::kPrimaryText));
        k.Led({pill.right - 5, pill.top + 5}, 2.0f, lamp);
      } else {
        k.Led({pill.left + 12, (pill.top + pill.bottom) / 2}, 2.5f, lamp);
        k.Text(it.detail, pill_.get(), {pill.left + 22, r.top, pill.right, r.bottom}, FromColorRef(ui::kPrimaryText));
      }
      return;
    }
    const D2D1_COLOR_F ink = !it.enabled ? FromColorRef(ui::kSecondaryText, 0.4f)
                             : litKey     ? FromColorRef(ui::kPrimaryText)
                                          : hand.Over(FromColorRef(ui::kSecondaryText),
                                                      FromColorRef(cross ? ui::kDanger : ui::kPrimaryText));
    // Through pixels' middles: at 100 % lines a pixel thick, not two halves.
    const float cx = std::floor((r.left + r.right) / 2) + 0.5f;
    const float cy = std::floor((r.top + r.bottom) / 2) + 0.5f;
    constexpr float kHalf = 4.5f;  // with the round ends 10 DIPs across
    if (cross) {
      k.t->DrawLine({cx - kHalf, cy - kHalf}, {cx + kHalf, cy + kHalf}, k.Color(ink), kIconStroke, roundCaps_.get());
      k.t->DrawLine({cx - kHalf, cy + kHalf}, {cx + kHalf, cy - kHalf}, k.Color(ink), kIconStroke, roundCaps_.get());
    } else if (it.glyph == kGlyphMinimize) {
      k.t->DrawLine({cx - kHalf, cy}, {cx + kHalf, cy}, k.Color(ink), kIconStroke, roundCaps_.get());
    } else if (!DrawLineIcon(k, it.glyph, cx, cy, ink)) {
      k.Text(it.glyph, glyph_.get(), r, ink);
    }
    if (it.glyph == kGlyphScheme && it.checked) {  // on: the ways' traffic runs along its branches
      SchemeDots(k, cx, cy);
    }
  }
  // Dots of the ways' colours, each down its branch of kGlyphScheme and fading in and out at its ends - their
  // own pace and start, so they never march together (the mockup's g1). At k.flow seconds.
  void SchemeDots(const Canvas& k, float cx, float cy) const {
    struct Run {
      float y;
      float to;
      COLORREF tone;
      float period;
      float start;
    };
    constexpr std::array<Run, 3> runs{{{-4.5f, 3, ui::kDirect, 1.5f, 0.2f},
                                       {0, 4.5f, ui::kWarp, 1.7f, 0.9f},
                                       {4.5f, 6, ui::kVpn, 1.3f, 0.5f}}};
    for (const Run& run : runs) {
      const float at = std::fmod(k.flow + run.start, run.period) / run.period;  // 0..1 along it
      const float shown = std::clamp(std::min(at, 1.0f - at) * 3.0f, 0.0f, 1.0f);
      const float x = -3 + (run.to + 3) * at;
      k.t->FillEllipse(D2D1::Ellipse({cx + x, cy + run.y}, 1.35f, 1.35f), k.Color(FromColorRef(run.tone, shown)));
    }
  }

  // The Share page's code (Kind::QrCode). Shown: black on a white plate, each module whole device pixels
  // (aliased, its corner on a pixel's) - a camera reads crisp squares, not ones smudged by antialiasing -
  // a run of dark modules one rectangle (no hairline seams between them), and at least the quiet zone of 4
  // modules round it. Covered: a dashed well with the code's mark and what a click does.
  void DrawQrCode(const Canvas& k, const Item& it, const UiContent& c, const Hand& hand) const {
    const D2D1_RECT_F r = it.rect;
    const UiShareLink* link = nullptr;
    if (it.index >= 0 && static_cast<std::size_t>(it.index) < c.profiles.size()) {
      const std::vector<UiShareLink>& links = c.profiles[static_cast<std::size_t>(it.index)].share.links;
      if (it.sub >= 0 && static_cast<std::size_t>(it.sub) < links.size()) {
        link = &links[static_cast<std::size_t>(it.sub)];
      }
    }
    const float cx = (r.left + r.right) / 2;
    const float cy = (r.top + r.bottom) / 2;
    if (!it.checked || link == nullptr) {
      k.Round(r, kRadius, Rgb(0, 0, 0, 0.22f));
      if (hand.On()) {
        k.Round(r, kRadius, Rgb(255, 255, 255, hand.At(0.0f, 0.06f, 0.03f)));
      }
      k.t->DrawRoundedRectangle(D2D1::RoundedRect(Inflate(r, -0.5f), kRadius - 0.5f, kRadius - 0.5f),
                                k.Color(hand.Over(Rgb(255, 255, 255, 0.16f), Rgb(255, 255, 255, 0.36f))), 1,
                                dashed_.get());
      // The code's mark: its three finder squares, a dot in each, and a scatter of modules.
      const D2D1_COLOR_F ink = hand.Over(FromColorRef(ui::kSecondaryText), FromColorRef(ui::kPrimaryText));
      const float left = std::floor(cx - 16) + 0.5f;
      const float top = std::floor(cy - 46) + 0.5f;
      for (const auto [dx, dy] : {std::pair{0.0f, 0.0f}, std::pair{20.0f, 0.0f}, std::pair{0.0f, 20.0f}}) {
        k.t->DrawRectangle({left + dx, top + dy, left + dx + 12, top + dy + 12}, k.Color(ink), kIconStroke);
        k.t->FillRectangle({left + dx + 4, top + dy + 4, left + dx + 8, top + dy + 8}, k.Color(ink));
      }
      for (const auto [dx, dy] : {std::pair{20.0f, 20.0f}, std::pair{26.0f, 24.0f}, std::pair{22.0f, 28.0f},
                                  std::pair{28.0f, 30.0f}}) {
        k.t->FillRectangle({left + dx - 0.5f, top + dy - 0.5f, left + dx + 2.5f, top + dy + 2.5f}, k.Color(ink));
      }
      k.Text(L"Показать QR-код", center_.get(), {r.left + 12, cy - 4, r.right - 12, cy + 18},
             FromColorRef(ui::kPrimaryText));
      k.Text(L"не для скриншотов и стримов", chip_.get(), {r.left + 12, cy + 20, r.right - 12, cy + 38},
             FromColorRef(ui::kSecondaryText));
      return;
    }
    if (qrText_ != link->link) {
      SecureZeroMemory(qrText_.data(), qrText_.size());
      qrText_ = link->link;
      qr_ = MakeQrCode(qrText_);
    }
    k.Round(r, kRadius, Rgb(255, 255, 255));
    if (qr_.size == 0) {
      k.Text(L"Ссылка не помещается в QR-код — скопируй её", center_.get(), {r.left + 16, cy - 11, r.right - 16, cy + 11},
             Rgb(0, 0, 0));
      return;
    }
    float dpi = 96;
    float dpiY = 96;
    k.t->GetDpi(&dpi, &dpiY);
    const float scale = dpi / 96.0f;
    const auto total = static_cast<float>(qr_.size + 8);
    const float platePixels = (r.right - r.left) * scale;
    const float modulePixels = std::floor(platePixels / total);
    const float module = (modulePixels >= 1 ? modulePixels : platePixels / total) / scale;
    const float side = module * static_cast<float>(qr_.size);
    const float x0 = std::round((cx - side / 2) * scale) / scale;
    const float y0 = std::round((cy - side / 2) * scale) / scale;
    const D2D1_ANTIALIAS_MODE was = k.t->GetAntialiasMode();
    k.t->SetAntialiasMode(D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1Brush* black = k.Color(Rgb(0, 0, 0));
    for (int y = 0; y < qr_.size; ++y) {
      for (int x = 0; x < qr_.size;) {
        if (!qr_.At(x, y)) {
          ++x;
          continue;
        }
        int end = x + 1;
        while (end < qr_.size && qr_.At(end, y)) {
          ++end;
        }
        k.t->FillRectangle({x0 + static_cast<float>(x) * module, y0 + static_cast<float>(y) * module,
                            x0 + static_cast<float>(end) * module, y0 + static_cast<float>(y + 1) * module},
                           black);
        x = end;
      }
    }
    k.t->SetAntialiasMode(was);
  }

  // The switch is the relic under glass (vitrine.h): in the frame the window
  // animates it through, or - a still picture, a snapshot - the state's own
  // at rest. Its button is the hood; the scene round it is placed from it.
  void DrawPower(const Canvas& k, const Item& it, const UiContent& c, const Hand& hand) const {
    if (!vitrine_) {
      vitrine_ =
          std::make_unique<VitrineArt>(wic_.get(), ResourceBytes(IDR_VITRINE_BOX), ResourceBytes(IDR_VITRINE_OPEN));
    }
    vitrine_->Draw(k.t, k.vitrine != nullptr ? *k.vitrine : VitrineRest(c.display), VitrinePlaceFor(it.rect),
                   hand.hover > 0.5f, hand.press > 0.5f);
  }

  mutable wil::com_ptr<ID2D1Factory> d2d_;  // D2d()'s, with the two strokes; GiveBack
  wil::com_ptr<IDWriteFactory> dwrite_;
  wil::com_ptr<IDWriteFontCollection> fonts_;  // Geist; null if missing
  wil::com_ptr<IWICImagingFactory> wic_;
  mutable wil::com_ptr<ID2D1StrokeStyle> roundCaps_;  // the title bar's cross and dash
  mutable wil::com_ptr<ID2D1StrokeStyle> dashed_;     // a ghost key's outline
  mutable wil::com_ptr<ID2D1StrokeStyle> flowDots_;  // the routing scheme's traffic at flowAt_ (FlowDots)
  mutable float flowAt_ = -1;
  wil::com_ptr<IDWriteInlineObject> ellipsis_;
  wil::com_ptr<IDWriteTextFormat> state_;
  wil::com_ptr<IDWriteTextFormat> delay_;
  wil::com_ptr<IDWriteTextFormat> heading_;
  wil::com_ptr<IDWriteTextFormat> body_;
  wil::com_ptr<IDWriteTextFormat> caption_;
  wil::com_ptr<IDWriteTextFormat> mode_;  // the routing mode's keys: 13.5 medium, centred
  wil::com_ptr<IDWriteTextFormat> button_;
  wil::com_ptr<IDWriteTextFormat> center_;
  wil::com_ptr<IDWriteTextFormat> chip_;
  wil::com_ptr<IDWriteTextFormat> micro_;     // a word beside an icon on a small key (the add keys)
  wil::com_ptr<IDWriteTextFormat> microCenter_;  // a stop's state on the settings' road
  wil::com_ptr<IDWriteTextFormat> wrap_;
  wil::com_ptr<IDWriteTextFormat> captionWrap_;
  wil::com_ptr<IDWriteTextFormat> mono_;
  wil::com_ptr<IDWriteTextFormat> code_;
  wil::com_ptr<IDWriteTextFormat> monoWrap_;
  wil::com_ptr<IDWriteTextFormat> trailing_;  // a result on a row's right, cut with "…"
  wil::com_ptr<IDWriteTextFormat> hint_;      // the "?" of a hint
  wil::com_ptr<IDWriteTextFormat> pill_;      // a new version's number on its pill in the title bar
  wil::com_ptr<IDWriteTextFormat> engraved_;  // a panel's label: small capitals, spaced
  wil::com_ptr<IDWriteTextFormat> columnHead_;  // engraved_ at its right edge: a servers' column's head
  wil::com_ptr<IDWriteTextFormat> tip_;       // a tip's text, wrapped
  wil::com_ptr<IDWriteTextFormat> ask_;       // a question's title, wrapped
  wil::com_ptr<IDWriteTextFormat> glyph_;
  // ProgramIcon's, by exe path; tied to one render target (ForgetIcons).
  mutable std::map<std::wstring, wil::com_ptr<ID2D1Bitmap>> icons_;
  mutable std::map<std::string, wil::com_ptr<ID2D1Bitmap>> logos_;  // Logo's, by service; ForgetIcons too
  mutable wil::com_ptr<ID2D1Bitmap> flags_;  // Flags'
  mutable bool flagsLoaded_ = false;
  mutable std::unique_ptr<VitrineArt> vitrine_;  // DrawPower's; ForgetIcons too
  // DrawQrCode's: the link its code is of - a secret, wiped when another takes its place - and the code.
  mutable std::string qrText_;
  mutable QrMatrix qr_;
};

int Scale(float dip, UINT dpi) { return static_cast<int>(std::lround(dip * static_cast<float>(dpi) / 96.0f)); }

// A repeat of a key held down (WM_KEYDOWN's), of those that answer, press or go back: done once, on its press.
bool HeldDown(WPARAM key, LPARAM state) {
  return (state & (1 << 30)) != 0 && (key == VK_RETURN || key == VK_SPACE || key == VK_ESCAPE);
}

// How badly the link stumbles, for the case's spiral (vitrine::LinkTrouble): the server in use's
// delay - the pick, or the one auto runs on - and the user's own network bad around it.
float LinkShaky(const UiContent& c) {
  int shown = c.protocol;
  if (PickIsAuto(c) && !c.autoServer.empty()) {
    const auto it = std::find(c.protocols.begin(), c.protocols.end(), c.autoServer);
    if (it != c.protocols.end()) {
      shown = static_cast<int>(it - c.protocols.begin());
    }
  }
  float trouble = 0;
  if (shown >= 0 && static_cast<std::size_t>(shown) < c.delays.size()) {
    const UiDelay& d = c.delays[static_cast<std::size_t>(shown)];
    trouble = d.state == UiDelay::State::Ok ? vitrine::LinkTrouble(d.loss, d.jitter, d.ms, d.failedRecently)
                                            : vitrine::LinkTrouble(0, 0, 1, d.failedRecently);
  }
  return c.localNetwork.empty() ? trouble : std::max(trouble, 0.7f);
}

// The case mid-motion, for a snapshot: "off@0,starting!@1,on@4;4.3" - the states at their seconds
// ("!": a click struck the glass; "hover", "press", "leave": the pointer on the case; "traffic=0.8":
// the VPN's traffic level; "up=0.2": the upload's share of it; "shaky=1": the link stumbling;
// "ad", "ads": one ad blocked, three), then the moment drawn.
VitrineFrame VitrineScript(std::wstring_view script) {
  const std::size_t semicolon = script.find(L';');
  THROW_HR_IF(E_INVALIDARG, semicolon == std::wstring_view::npos);
  const auto seconds = [](std::wstring_view words) {
    const std::wstring copy(words);
    wchar_t* end = nullptr;
    const double value = std::wcstod(copy.c_str(), &end);
    THROW_HR_IF(E_INVALIDARG, copy.empty() || end != copy.c_str() + copy.size());
    return value;
  };
  Vitrine v;
  std::wstring_view steps = script.substr(0, semicolon);
  while (!steps.empty()) {
    const std::size_t comma = steps.find(L',');
    std::wstring_view step = steps.substr(0, comma);
    steps = comma == std::wstring_view::npos ? std::wstring_view() : steps.substr(comma + 1);
    const std::size_t at = step.find(L'@');
    THROW_HR_IF(E_INVALIDARG, at == std::wstring_view::npos);
    std::wstring_view name = step.substr(0, at);
    if (name == L"hover" || name == L"press" || name == L"leave") {
      v.Touch(name != L"leave", name == L"press", seconds(step.substr(at + 1)), true);
      continue;
    }
    constexpr std::wstring_view kTraffic = L"traffic=";
    if (name.starts_with(kTraffic)) {
      v.Traffic(static_cast<float>(seconds(name.substr(kTraffic.size()))), seconds(step.substr(at + 1)));
      continue;
    }
    constexpr std::wstring_view kUp = L"up=";
    if (name.starts_with(kUp)) {
      v.Upload(static_cast<float>(seconds(name.substr(kUp.size()))), seconds(step.substr(at + 1)));
      continue;
    }
    constexpr std::wstring_view kShaky = L"shaky=";
    if (name.starts_with(kShaky)) {
      v.Shaky(static_cast<float>(seconds(name.substr(kShaky.size()))), seconds(step.substr(at + 1)));
      continue;
    }
    if (name == L"ad" || name == L"ads") {
      v.Blocked(name == L"ad" ? 1 : 3, seconds(step.substr(at + 1)));
      continue;
    }
    std::optional<vitrine::Point> hit;
    if (name.ends_with(L'!')) {
      name.remove_suffix(1);
      hit = vitrine::Point{215, 250};
    }
    static constexpr std::pair<std::wstring_view, Display> kNames[] = {
        {L"down", Display::ServiceDown}, {L"off", Display::Off},     {L"starting", Display::Starting},
        {L"on", Display::On},            {L"error", Display::Error},
    };
    const auto* named = std::find_if(std::begin(kNames), std::end(kNames),
                                     [&](const auto& pair) { return pair.first == name; });
    THROW_HR_IF(E_INVALIDARG, named == std::end(kNames));
    v.To(named->second, seconds(step.substr(at + 1)), hit, true);
  }
  return v.At(seconds(script.substr(semicolon + 1)));
}

}  // namespace

struct MainWindow::Impl {
  HINSTANCE instance;
  CommandHandler onCommand;
  Painter painter;
  wil::unique_hwnd window;
  HWND hwnd = nullptr;  // window's handle, known from WM_NCCREATE on (window is set when creation returns)
  wil::unique_hicon bigIcon;
  wil::unique_hicon smallIcon;

  UiContent content;
  UiPage page = UiPage::Overview;
  UiPage logFrom = UiPage::Overview;  // the page the board's "ещё N" opened the log from: its "Назад" leads there
  std::string openProfile;  // the id of the configuration UiPage::Profile shows
  float scroll = 0;
  Layout layout;
  Interaction in;
  LogView log;
  bool logRawOpen = false;     // the log card's "Подробнее", open or not (stays so from row to row)
  std::wstring logNote;        // what was just done with the card's site ("теперь напрямую"), while its line is pinned
  int logNoteLine = -1;
  bool selecting = false;      // dragging a selection over the log
  bool addOpen = false;        // the configurations' add keys rolled out (UiContent::addOpen)
  bool smartOpen = false;      // what the client sends itself, each on its own (UiContent::smartOpen); folded with the card
  int profileTab = 0;          // the configurations' tab (UiContent::profileTab)
  int sharePick = 0;           // the Share page's link its code is of (UiContent::sharePick)
  bool shareShown = false;     // ...and the code out from under its cover; both forgotten leaving the page
  bool lidUp = false;          // the kill switch's lid lifted, for kLidUpMs (UiContent::lidUp)
  UiStop stop = UiStop::None;  // the settings' stop whose card is open (UiContent::settingsStop); forgotten leaving them
  UiStop stopLast = UiStop::None;  // ...and the one opened last, its card folding away
  // The servers' order on their page (UiContent::serverOrder): kept through
  // a latency test - every figure "…" there, the list would fall back to the
  // subscription's order and jump again as the results came in.
  std::vector<std::size_t> serverOrder;
  bool serverOrderMeasured = false;  // serverOrder was laid by figures, not the subscription's order
  bool reorderAfterTest = false;     // he pressed the stopwatch: the round's end lays the order anew
  std::vector<std::pair<std::wstring, bool>> serverFolds;  // servers' cards opened or folded by hand (UiContent::serverFolds)
  // MainWindow::Ask's question while it's open (UiContent::question), what
  // its yes does, and when it came (Painter::questionShown).
  std::optional<UiQuestion> question;
  std::function<void()> onYes;
  std::function<void()> onOther;
  std::function<void(const UiCalendar&)> onDate;  // a calendar's yes (AskDate)
  std::function<void(const std::wstring&)> onSecret;  // a password's yes (AskPassword)
  std::chrono::steady_clock::time_point questionAt{};
  // When the pointer's wait for a tip is over. The timer alone isn't enough:
  // while frames keep a WM_PAINT waiting (a fold, a question), WM_TIMER is never
  // handed out (a paint outranks it) and no tip showed on the main screen
  // (30.10.2026, he: 'при наводке на таракана подсказку бы'). The paint
  // looks at the clock too.
  std::optional<std::chrono::steady_clock::time_point> tipDue;
  std::optional<float> barGrab;  // dragging the log's thumb: where in it it was taken, DIPs below its top
  ULONGLONG panSince = 0;        // the middle button went down (log.pan)
  bool panMoved = false;         // the pointer left the still zone since
  bool panEndedByRight = false;  // a right press ended it: no menu on its release
  std::optional<POINT> mouse;  // the cursor over the client area, in pixels
  bool placed = false;  // sized and put by the tray once, on the first show
  // The window by page (Fit): the sizes the user gave pages - kept here as sent, so an update made
  // before the worker heard of a drag doesn't undo it - and the content's as last heard (Update
  // takes what changed in it).
  UiPageSizes taught{};
  UiPageSizes taughtHeard{};
  std::optional<SIZE> sizing;  // the client area when a drag of the border or the window began, pixels
  UINT sizingDpi = 96;
  // The corner Fit grows the window from (Pin), in screen pixels, and which of the four it is.
  POINT pin{};
  bool pinned = false;
  bool anchorRight = true;
  bool anchorBottom = true;
  bool fitting = false;  // Fit's own move: not a place the window was put

  wil::com_ptr<ID2D1HwndRenderTarget> target;
  ULONGLONG deactivatedAt = 0;  // GetTickCount64 when the window last lost the focus

  // The connect case (vitrine.h): its motion from state to state, on the
  // clock of GetTickCount64 in seconds. A click on the glass leaves its spot
  // (pendingHit) for the state it asks for: the crack starts there. A timer
  // only while it moves or idles and the window shows.
  Vitrine showcase;
  std::optional<vitrine::Point> pendingHit;
  ULONGLONG pendingHitAt = 0;

  // Windows' "animation effects" (Accessibility > Visual effects): off, the
  // case takes each state at once.
  static bool Motion() {
    BOOL on = TRUE;
    return SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &on, 0) == FALSE || on != FALSE;
  }

  static double Clock(ULONGLONG now) { return static_cast<double>(now) / 1000.0; }

  // What's drawn: the motion, or with animations off the state at rest.
  VitrineFrame VitrineAt(ULONGLONG now) const {
    return Motion() ? showcase.At(Clock(now)) : VitrineRest(showcase.Shown());
  }

  bool VitrineMoving(ULONGLONG now) const { return Motion() && showcase.Moving(Clock(now)); }

  // Quick frames while the glass moves, and while the spiral flows - its
  // strand turns too fast for 30 a second.
  UINT VitrineFrameMs(ULONGLONG now) const {
    return VitrineMoving(now) || showcase.Shown() == Display::On ? kVitrineFrameMs : kVitrineIdleFrameMs;
  }

  // Alive at rest too (the gloss, the motes): while the overview shows the case, on screen.
  bool VitrineIdling() const {
    return Motion() && showcase.Known() && showcase.Shown() != Display::ServiceDown && page == UiPage::Overview &&
           hwnd != nullptr && IsWindowVisible(hwnd) != FALSE && IsIconic(hwnd) == FALSE && !Blocked();
  }

  // Shown, and yet nobody can see it: the window in front covers all of it (a game, a film over the whole screen),
  // or the screen is locked. Windows tells no window so, and the case's 60 frames a second went on under a game.
  bool Unseen() const {
    const HWND front = GetForegroundWindow();
    if (front == nullptr) {
      // Nothing is in front for a moment between two windows; and all the while the screen is locked - the
      // desktop with the input is then Windows' own, closed to programs.
      const wil::unique_hdesk input(OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS));
      return !input;
    }
    // A window that may be seen through covers nothing.
    if (front == hwnd || (GetWindowLongPtrW(front, GWL_EXSTYLE) & (WS_EX_LAYERED | WS_EX_NOREDIRECTIONBITMAP)) != 0) {
      return false;
    }
    RECT over{};
    RECT own{};
    RECT both{};
    if (FAILED(DwmGetWindowAttribute(front, DWMWA_EXTENDED_FRAME_BOUNDS, &over, sizeof over)) ||
        FAILED(DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &own, sizeof own)) ||
        IntersectRect(&both, &over, &own) == FALSE || EqualRect(&both, &own) == FALSE) {
      return false;
    }
    // In front isn't above: a window kept on top stays over the one being typed in.
    for (HWND above = GetWindow(hwnd, GW_HWNDPREV); above != nullptr; above = GetWindow(above, GW_HWNDPREV)) {
      if (above == front) {
        return true;
      }
    }
    return false;
  }

  // The window's edge in the colour of the main way (ui::WindowBorder). One
  // call when it changes. Windows 10 has no such attribute (22000+): the call
  // fails and the edge stays the system's - nothing to undo.
  std::optional<COLORREF> border;
  bool borderKnown = false;
  void ApplyBorder(const UiContent& c) {
    const std::optional<COLORREF> want = ui::WindowBorder(c);
    if (hwnd == nullptr || (borderKnown && want == border)) {
      return;
    }
    borderKnown = true;
    border = want;
    constexpr DWORD kBorderColor = 34;                  // DWMWA_BORDER_COLOR
    constexpr COLORREF kDefaultEdge = 0xFFFFFFFF;       // DWMWA_COLOR_DEFAULT
    const COLORREF value = want.value_or(kDefaultEdge);
    DwmSetWindowAttribute(hwnd, kBorderColor, &value, sizeof value);
  }

  // A new state: the case moves from wherever it is - the glass cracks
  // where it was clicked (a fresh click's spot, if the state is one it asks
  // for), shatters, mends.
  void VitrineTo(Display display) {
    const ULONGLONG now = GetTickCount64();
    if (showcase.Known() && display == showcase.Shown()) {
      return;
    }
    std::optional<vitrine::Point> hit;
    if ((display == Display::Starting || display == Display::On) && pendingHit && now - pendingHitAt < kVitrineHitMs) {
      hit = pendingHit;
    }
    pendingHit.reset();
    showcase.To(display, Clock(now), hit, Motion());
    KickVitrine();
  }

  // The routing scheme is on the page: the settings' last stop open.
  bool RoutesShown() const { return page == UiPage::Settings && stop == UiStop::Internet; }

  // The routing scheme's traffic runs while it's on screen, animations on, the VPN on - with "Подробно" or without
  // (his 23.12.2026: «че у нас линия анимированная только на подробно»).
  bool Flowing() const {
    return Motion() && RoutesShown() && content.on && hwnd != nullptr && IsWindowVisible(hwnd) != FALSE &&
           IsIconic(hwnd) == FALSE;
  }
  void KickFlow() {
    if (Flowing()) {
      SetTimer(hwnd, kFlowTimer, kFlowFrameMs, nullptr);
    }
  }

  void KickVitrine() {
    const ULONGLONG now = GetTickCount64();
    if (hwnd != nullptr && IsWindowVisible(hwnd) != FALSE && (VitrineMoving(now) || VitrineIdling())) {
      SetTimer(hwnd, kVitrineTimer, VitrineFrameMs(now), nullptr);
    }
  }

  // The VPN's traffic, the link and the ads blocked, for the case: the
  // spiral's height and pace, its shaking, a red packet it throws out for
  // each new one. The count so far; empty: not known yet (the first one
  // counts nothing).
  std::optional<std::uint64_t> blockedSeen;

  void VitrineTraffic(const UiContent& c) {
    const ULONGLONG now = GetTickCount64();
    const bool on = c.display == Display::On;
    showcase.Traffic(on ? vitrine::TrafficLevel(c.flowVpn + c.flowWarp) : 0.0f, Clock(now));
    // Which way it goes: the box's rates up and down (all of it, the direct
    // too - the streams don't split by way; the share is what counts).
    showcase.Upload(on ? vitrine::UpShare(c.down, c.up) : 0.5f, Clock(now));
    showcase.Shaky(on && Motion() ? LinkShaky(c) : 0.0f, Clock(now));
    if (on && blockedSeen && c.blockedCount > *blockedSeen && Motion()) {
      showcase.Blocked(c.blockedCount - *blockedSeen, Clock(now));
    }
    blockedSeen = c.blockedCount;
    KickVitrine();
  }

  // A fold opening or closing (the settings' stop's, the add keys'): how open it is, eased over
  // kFoldMs from where it was; its flag in the content says where it goes.
  struct FoldMove {
    bool known = false;
    float from = 0;
    float to = 0;
    std::chrono::steady_clock::time_point at{};
    float Progress() const {
      const float t = std::chrono::duration<float, std::milli>(std::chrono::steady_clock::now() - at).count() /
                      static_cast<float>(kFoldMs);
      return std::clamp(t, 0.0f, 1.0f);
    }
    float Now() const { return from + (to - from) * EaseOut(Progress()); }
    bool Moving() const { return known && from != to && Progress() < 1.0f; }
  };
  FoldMove stopMove;
  FoldMove addMove;
  FoldMove shieldMove;  // the check on the kill switch's shield, on the settings' road

  // From one stop of the settings' road to another: the page is laid out for the new one at once, and the light, its
  // tab and the card's foot go there from where they were (RoadMotion).
  struct Slide {
    RoadMotion from;
    float scroll = 0;
    std::chrono::steady_clock::time_point at{};
  };
  std::optional<Slide> slide;

  std::optional<RoadMotion> RoadNow() const {
    if (!slide || !layout.road || layout.road->open <= 0) {
      return std::nullopt;
    }
    const float t = std::chrono::duration<float, std::milli>(std::chrono::steady_clock::now() - slide->at).count() /
                    static_cast<float>(kFoldMs);
    if (t >= 1) {
      return std::nullopt;
    }
    RoadMotion from = slide->from;
    from.lift = std::max(0.0f, slide->scroll - scroll);
    return RoadBetween(from, *layout.road, EaseOut(std::max(t, 0.0f)));
  }

  // Off to another stop (SetStop): from where the light is now, halfway to a third one or not.
  void Slip(UiStop to) {
    const bool still = !Motion() || hwnd == nullptr || IsWindowVisible(hwnd) == FALSE || Blocked();
    if (still || page != UiPage::Settings || to == UiStop::None || !layout.road || layout.road->open <= 0 ||
        layout.road->stop == static_cast<int>(to)) {
      return;
    }
    const RoadFigure& road = *layout.road;
    RoadMotion from = RoadNow().value_or(RestingRoad(road));
    from.side = static_cast<int>(to) > road.stop ? 1.0f : -1.0f;
    slide = Slide{from, scroll + from.lift, std::chrono::steady_clock::now()};
  }

  // A frame of the road: the light on its way, the shield's check drawn or taken off. True while either goes on.
  bool StepRoad() {
    in.road = RoadNow();
    if (!in.road) {
      slide.reset();
    }
    in.shield = shieldMove.Moving() ? std::optional(shieldMove.Now()) : std::nullopt;
    return page == UiPage::Settings && (in.road || in.shield);
  }

  // The pointer coming to an item and leaving it, a press going in and let go, a shy key coming in and going
  // (Interaction::Warmth): each eased from where it was. A press let go at once goes in all the way first.
  struct Glide {
    float from = 0;
    float to = 0;
    std::chrono::steady_clock::time_point at{};
    UINT ms = kHandMs;
    float Progress(std::chrono::steady_clock::time_point now) const {
      return std::clamp(std::chrono::duration<float, std::milli>(now - at).count() / static_cast<float>(ms), 0.0f, 1.0f);
    }
    float Now(std::chrono::steady_clock::time_point now) const { return from + (to - from) * EaseOut(Progress(now)); }
    bool Moving(std::chrono::steady_clock::time_point now) const { return from != to && Progress(now) < 1; }
    void Aim(bool on, UINT over, std::chrono::steady_clock::time_point now) {
      if (const float next = on ? 1.0f : 0.0f; next != to) {
        *this = {Now(now), next, now, over};
      }
    }
  };
  struct Warm {
    int item = -1;
    Kind kind{};  // what it was: the page laid out anew may have it elsewhere (Follow)
    ItemAction action{};
    UiCommand command{};
    int index = 0;
    Glide hover;
    Glide press;
    Glide shown;
  };
  std::vector<Warm> warm;

  static bool Same(const Warm& w, const Item& it) {
    return w.kind == it.kind && w.action == it.action && w.command == it.command && w.index == it.index;
  }

  // The page is laid out anew: what was under the hand is found again, nearest to where it stood; what's gone is
  // let go of.
  void Follow() {
    const auto count = static_cast<int>(layout.items.size());
    for (Warm& w : warm) {
      const auto is = [&](int at) { return at >= 0 && at < count && Same(w, layout.items[static_cast<std::size_t>(at)]); };
      int found = -1;
      for (int away = 0; away < count + w.item && found < 0; ++away) {
        found = is(w.item - away) ? w.item - away : is(w.item + away) ? w.item + away : -1;
      }
      w.item = found;
    }
    std::erase_if(warm, [](const Warm& w) { return w.item < 0; });
  }

  // A frame of it; true while something still changes. With Windows' animations off all of it is at once
  // (Interaction::On).
  bool StepWarm() {
    in.warm.clear();
    if (!Motion() || IsWindowVisible(hwnd) == FALSE || Blocked()) {
      warm.clear();
      return false;
    }
    const auto now = std::chrono::steady_clock::now();
    const auto count = static_cast<int>(layout.items.size());
    const auto note = [&](int item) {
      if (item >= 0 && item < count && std::ranges::find(warm, item, &Warm::item) == warm.end()) {
        const Item& it = layout.items[static_cast<std::size_t>(item)];
        warm.push_back({item, it.kind, it.action, it.command, it.index, {}, {}, {}});
      }
    };
    note(in.hover);
    note(in.pressed);
    for (int i = 0; i < count; ++i) {
      if (layout.items[static_cast<std::size_t>(i)].shy && ShyShown(layout, i, in)) {
        note(i);
      }
    }
    bool more = false;
    for (Warm& w : warm) {
      const bool down = w.item == in.pressed || (w.press.to > 0 && w.press.Moving(now));
      w.hover.Aim(w.item == in.hover, kHandMs, now);
      w.press.Aim(down, down ? kPressMs : kHandMs, now);
      w.shown.Aim(layout.items[static_cast<std::size_t>(w.item)].shy && ShyShown(layout, w.item, in), kHandMs, now);
      in.warm.push_back({w.item, {w.hover.Now(now), w.press.Now(now)}, w.shown.Now(now)});
      more = more || w.hover.Moving(now) || w.press.Moving(now) || w.shown.Moving(now);
    }
    std::erase_if(warm, [&](const Warm& w) {
      return std::ranges::all_of(std::array{&w.hover, &w.press, &w.shown},
                                 [&](const Glide* g) { return g->to <= 0 && !g->Moving(now); });
    });
    return more;
  }

  // The settings' page on its way from the layout before to this one (Drift): begun by a Relayout that moved
  // something on the page as it stood - not by another page, stop or width, and not under a box typed in.
  Drift drift;
  struct Laid {
    UiPage page{};
    UiStop stop{};
    float width = 0;
    bool operator==(const Laid&) const = default;
  };
  Laid laid;
  std::optional<float> scrollWas;  // the page is brought to its top for a new question: how far down it was

  // A chip of the routing scheme pressed on, and dragged: let go over another way it goes there (UiCommand::ChipTo).
  // It stays where it was let go until the routing says it's there, a moment at most, else goes back home.
  struct Grab {
    std::uint64_t who = 0;
    int way = -1;        // its home, a bucket
    D2D1_POINT_2F at{};  // where it was pressed
    D2D1_POINT_2F in{};  // ...from its own corner
  };
  struct Carry {
    Grab grab{};
    D2D1_POINT_2F at{};  // the pointer
    int over = -1;       // the way it's over, not its own; -1: none
    bool dropped = false;
    std::chrono::steady_clock::time_point since{};  // let go then
    std::chrono::steady_clock::time_point frame{};  // the frame before, for the page's scroll at its edges
    Glide up{};
  };
  std::optional<Grab> chipGrab;
  std::optional<Carry> carry;
  // Programs brought from Explorer (program_drop.h): the ways show themselves as for a chip in the hand, and let go
  // over one each gets a rule there (UiCommand::DropProgram); over the search well it's asked where it goes. Let go,
  // the way stays lit until the routing has them.
  struct Brought {
    std::vector<BroughtProgram> programs;
    D2D1_POINT_2F at{};
    int over = -1;
    bool dropped = false;
    std::chrono::steady_clock::time_point since{};  // it came then, or was let go
    std::chrono::steady_clock::time_point frame{};
  };
  std::optional<Brought> brought;
  wil::com_ptr<IDropTarget> dropTarget;
  Glide zonesShown;
  std::array<Glide, 4> zonesLit;
  int zonesHome = -1;

  static int ChipAt(const Layout& l, const Grab& chip) {
    const auto at =
        std::ranges::find_if(l.items, [&](const Item& it) { return it.loose && it.who == chip.who && it.rail == chip.way; });
    return at != l.items.end() ? static_cast<int>(at - l.items.begin()) : -1;
  }
  // Where it is in the hand, as large as it is at home; `down`: the page's scroll, for a place on the page.
  static D2D1_RECT_F Carried(const Item& chip, const Carry& hand, float down = 0) {
    const float x = hand.at.x - hand.grab.in.x;
    const float y = hand.at.y - hand.grab.in.y + down;
    return {x, y, x + chip.rect.right - chip.rect.left, y + chip.rect.bottom - chip.rect.top};
  }

  // The way at `at`: the one it's `over` already holds on a little past its edge.
  int WayAt(D2D1_POINT_2F at, int over) const {
    const auto on = [&](int way, float by) {
      const D2D1_RECT_F& r = layout.ways.at(static_cast<std::size_t>(way));
      return r.bottom > r.top && Contains(Inflate(r, by), at.x, at.y);
    };
    int way = over >= 0 && on(over, 10) ? over : -1;
    for (int i = 0; i < static_cast<int>(layout.ways.size()) && way < 0; ++i) {
      way = on(i, 4) ? i : -1;
    }
    return way;
  }
  int WayUnder(const Carry& hand) const {
    const int way = WayAt(hand.at, hand.over);
    return way == hand.grab.way ? -1 : way;
  }

  // The way a program goes now: by a rule of its own, by its service, else as everything does.
  int WayOf(const std::wstring& exe) const {
    for (const UiChip::Kind kind : {UiChip::Kind::Rule, UiChip::Kind::Service}) {
      for (const UiChip& chip : content.routing.board) {
        if (chip.kind == kind && std::ranges::any_of(chip.programs, [&](const std::wstring& name) {
              return CompareStringOrdinal(name.c_str(), -1, exe.c_str(), -1, TRUE) == CSTR_EQUAL;
            })) {
          return chip.bucket;
        }
      }
    }
    return content.routing.finalDirect ? kBucketDirect : kBucketProxy;
  }
  // ...all of `programs`: -1 if they go different ways.
  int WayOf(const std::vector<BroughtProgram>& programs) const {
    const int way = programs.empty() ? -1 : WayOf(programs.front().name);
    return std::ranges::all_of(programs, [&](const BroughtProgram& it) { return WayOf(it.name) == way; }) ? way : -1;
  }

  // The settings' search well with a program over it.
  int BroughtWell() const {
    if (!brought || brought->dropped || page != UiPage::Settings || brought->at.y < layout.viewTop ||
        brought->at.y >= layout.viewBottom) {
      return -1;
    }
    const auto well = std::ranges::find_if(layout.items, [&](const Item& it) {
      return it.kind == Kind::Find && Contains(it.rect, brought->at.x, brought->at.y);
    });
    return well != layout.items.end() ? static_cast<int>(well - layout.items.begin()) : -1;
  }

  void SendAway() {
    if (brought && !brought->dropped) {
      brought.reset();
      Hover(-1);
      InvalidateRect(hwnd, nullptr, FALSE);
    }
  }

  // Files over the window: what letting go here does. Elsewhere than on the routes, a moment's wait opens them.
  DropAnswer Bring(POINT screen, const std::vector<BroughtProgram>& programs) {
    constexpr std::chrono::milliseconds kSpring{600};
    if (Blocked() || question || carry || (page != UiPage::Overview && page != UiPage::Settings)) {
      SendAway();
      return {};
    }
    if (programs.empty()) {
      SendAway();
      return {.takes = false, .words = L"Нужна программа или её ярлык", .where = {}};
    }
    const auto now = std::chrono::steady_clock::now();
    if (!brought || brought->dropped) {
      brought = Brought{.programs = programs, .since = now, .frame = now};
      mouse.reset();  // the hand is the source's now: nothing under the pointer is pressed
      in.head = -1;
    }
    Brought& hand = *brought;
    ScreenToClient(hwnd, &screen);
    hand.at = {ToDip(screen.x), ToDip(screen.y)};
    const int held = std::exchange(hand.over, -1);
    InvalidateRect(hwnd, nullptr, FALSE);
    const int well = BroughtWell();
    Hover(well);
    if (well >= 0) {
      hand.since = now;
      return programs.size() == 1 ? DropAnswer{.takes = true, .words = L"Узнать, %1", .where = L"куда пойдёт"}
                                  : DropAnswer{.takes = false, .words = L"Сюда — по одной программе", .where = {}};
    }
    if (!RoutesShown()) {
      if (edit.box) {
        return {};  // something's being typed: it isn't taken away
      }
      if (now - hand.since < kSpring) {
        return {.takes = false, .words = L"Задержись — откроются «Маршруты»", .where = {}};
      }
      GoStop(UiStop::Internet);
    }
    const bool inView = hand.at.y >= layout.viewTop && hand.at.y < layout.viewBottom;
    const int way = inView ? WayAt(hand.at, held) : -1;
    zonesHome = WayOf(programs);
    if (way >= 0 && way == zonesHome) {
      return {.takes = false, .words = L"Уже %1", .where = kWayWords.at(static_cast<std::size_t>(way))};
    }
    hand.over = way;
    if (way < 0) {
      return {.takes = false, .words = L"Брось на нужный путь", .where = {}};
    }
    return way == kBucketBlock ? DropAnswer{.takes = true, .words = L"Заблокировать", .where = {}}
                               : DropAnswer{.takes = true, .words = L"Пустить %1", .where = kWayWords.at(static_cast<std::size_t>(way))};
  }

  void DropBrought(const std::vector<BroughtProgram>& programs) {
    if (!brought || brought->dropped || programs.empty()) {
      return;
    }
    Brought& hand = *brought;
    UiArgs args;
    args.owner = hwnd;
    if (BroughtWell() >= 0) {
      SendAway();
      EndEdit(false);
      args.text = programs.front().path;
      onCommand(UiCommand::CheckRouteText, args);
      return;
    }
    if (hand.over < 0) {
      SendAway();
      return;
    }
    LeaveEdit();
    hand.dropped = true;
    hand.since = std::chrono::steady_clock::now();
    args.index = hand.over;
    InvalidateRect(hwnd, nullptr, FALSE);
    for (const BroughtProgram& program : programs) {
      args.text = program.path;
      onCommand(UiCommand::DropProgram, args);
    }
  }

  void TakeChip(const Grab& chip, D2D1_POINT_2F at) {
    PutBack();  // the one before waits for its answer still
    const auto now = std::chrono::steady_clock::now();
    carry = Carry{.grab = chip, .at = at, .frame = now, .up = {0, 1, now, Motion() ? kPressMs : 1}};
    zonesHome = chip.way;
    chipGrab.reset();
    in.pressed = -1;
    Hover(-1);
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  // Out of the hand and home: it glides there from where it is.
  void PutBack() {
    if (!carry) {
      return;
    }
    if (const int i = ChipAt(layout, carry->grab); i >= 0 && Motion() && RoutesShown()) {
      const auto now = std::chrono::steady_clock::now();
      const auto chip = static_cast<std::size_t>(i);
      drift.Hold(layout, chip, Carried(layout.items[chip], *carry, layout.scroll), now);
      drift.Note(layout, layout, 0, now);
    }
    carry.reset();
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  // Let go: on another way the host is asked to send it there.
  void DropChip() {
    if (!carry) {
      return;
    }
    const int i = ChipAt(layout, carry->grab);
    if (i < 0 || carry->over < 0) {
      PutBack();
      ReleaseCapture();
      return;
    }
    carry->dropped = true;
    carry->since = std::chrono::steady_clock::now();
    const Item& chip = layout.items[static_cast<std::size_t>(i)];
    const UiCommand to = chip.command == UiCommand::SmartMenu ? UiCommand::SmartTo : UiCommand::ChipTo;
    UiArgs args;
    args.owner = hwnd;
    args.index = chip.index;
    args.sub = carry->over;
    args.text = chip.text;
    ReleaseCapture();
    InvalidateRect(hwnd, nullptr, FALSE);
    onCommand(to, args);
  }

  // The page goes on by itself with the hand at its edges; `frame`: the frame before.
  void CreepAtEdge(float y, std::chrono::steady_clock::time_point& frame, std::chrono::steady_clock::time_point now) {
    constexpr float kEdge = 44;   // from the page's edge
    constexpr float kFast = 640;  // DIPs a second at the very edge
    const float dt = std::min(0.05f, std::chrono::duration<float>(now - std::exchange(frame, now)).count());
    const float up = std::clamp((layout.viewTop + kEdge - y) / kEdge, 0.0f, 1.0f);
    const float down = std::clamp((y - layout.viewBottom + kEdge) / kEdge, 0.0f, 1.0f);
    const float most = std::max(0.0f, layout.contentHeight - (layout.viewBottom - layout.viewTop));
    if (const float to = std::clamp(scroll + (down - up) * kFast * dt, 0.0f, most); std::abs(to - scroll) > 0.05f) {
      scroll = to;
      Relayout();
    }
  }

  // A frame of the drag, of a chip or of a program from Explorer: the way under the pointer lights. True while
  // there's a next one.
  bool StepCarry() {
    constexpr std::chrono::milliseconds kHeldMs{1500};  // no answer in it: home
    const auto now = std::chrono::steady_clock::now();
    if (carry && !carry->dropped && (!RoutesShown() || ChipAt(layout, carry->grab) < 0)) {
      carry.reset();
      ReleaseCapture();
    }
    if (carry && carry->dropped && (!RoutesShown() || now - carry->since > kHeldMs)) {
      PutBack();
    }
    if (carry && !carry->dropped) {
      CreepAtEdge(carry->at.y, carry->frame, now);
    }
    if (carry && !carry->dropped) {
      carry->over = WayUnder(*carry);
    }
    if (brought && brought->dropped && (!RoutesShown() || now - brought->since > kHeldMs)) {
      brought.reset();
    }
    Brought* const programs = brought && RoutesShown() ? &*brought : nullptr;
    const bool hovers = programs != nullptr && !programs->dropped;
    if (hovers) {
      CreepAtEdge(programs->at.y, programs->frame, now);
    }
    const UINT ms = Motion() ? kHandMs : 1;
    const bool held = carry && !carry->dropped;
    zonesShown.Aim(held || hovers, ms, now);
    Interaction::Zones zones{.shown = zonesShown.Now(now), .lit = {}, .home = zonesHome};
    bool more = carry.has_value() || programs != nullptr || zones.shown > 0;
    const int over = held ? carry->over : programs != nullptr ? programs->over : -1;
    for (std::size_t i = 0; i < zonesLit.size(); ++i) {
      zonesLit.at(i).Aim(over == static_cast<int>(i), ms, now);
      zones.lit.at(i) = zonesLit.at(i).Now(now);
      more = more || zones.lit.at(i) > 0;
    }
    in.zones = more ? std::optional(zones) : std::nullopt;
    return more;
  }

  // The layout is new, `before` it the page was as `before` has it, `wanted` the scroll it was asked for.
  void NoteDrift(const Layout& before, float wanted, float width) {
    const auto now = std::chrono::steady_clock::now();
    const std::optional<float> jumped = std::exchange(scrollWas, std::nullopt);
    const Laid next{page, stop, width};
    const bool on = page == UiPage::Settings && next == laid && Motion() && hwnd != nullptr && IsWindowVisible(hwnd) != FALSE &&
                    !Blocked() && !slide && !stopMove.Moving() && content.settingsFold < 0 && !in.edit;
    laid = next;
    if (carry && carry->dropped && ChipAt(layout, carry->grab) < 0) {  // it's on its new way: from the hand there
      if (const int i = ChipAt(before, carry->grab); i >= 0 && on) {
        const auto chip = static_cast<std::size_t>(i);
        drift.Hold(before, chip, Carried(before.items[chip], *carry, before.scroll), now);
      }
      carry.reset();
    }
    std::optional<Brought> landed;
    if (brought && brought->dropped && WayOf(brought->programs) == brought->over) {
      landed = std::exchange(brought, std::nullopt);
    }
    if (!on) {
      drift.Stop();
      return;
    }
    drift.Note(before, layout, jumped ? *jumped - scroll : std::max(0.0f, std::min(wanted, before.scroll) - scroll), now);
    if (landed) {
      LandChips(before, *landed, now);
    }
  }

  // The programs let go have their chips: each comes from where it was let go.
  void LandChips(const Layout& before, const Brought& hand, std::chrono::steady_clock::time_point now) {
    for (std::size_t i = 0; i < layout.items.size(); ++i) {
      const Item& chip = layout.items[i];
      if (!chip.loose || chip.rail != hand.over ||
          std::ranges::any_of(before.items, [&](const Item& it) { return it.loose && it.who == chip.who; })) {
        continue;
      }
      const float high = chip.rect.bottom - chip.rect.top;
      const float x = hand.at.x - high / 2;  // its icon under the pointer
      const float y = hand.at.y - high / 2 + layout.scroll;
      drift.Land(i, {x, y, x + chip.rect.right - chip.rect.left, y + high}, now);
    }
  }

  // What's painted while it's not the layout itself: that on its way, the chip in the hand over it.
  std::optional<Layout> Shown() const {
    const auto now = std::chrono::steady_clock::now();
    std::optional<Layout> shown;
    if (drift.Moving(now)) {
      shown = drift.At(layout, static_cast<float>(Dpi()) / 96.0f, now);
    }
    if (carry) {
      if (const int i = ChipAt(layout, carry->grab); i >= 0) {
        if (!shown) {
          shown = layout;
        }
        const float up = carry->up.Now(now);
        Item chip = layout.items[static_cast<std::size_t>(i)];
        chip.rect = Carried(chip, *carry);
        chip.aloft = up;
        chip.rail = carry->over >= 0 ? carry->over : chip.rail;
        shown->items[static_cast<std::size_t>(i)].seen = Lerp(1.0f, 0.3f, up);  // its place, kept for it
        shown->items.push_back(std::move(chip));
      }
    }
    return shown;
  }

  // The flag says where the fold goes; if that's new, it moves from where it is - at once with the
  // window away, a modal box up or Windows' animations off.
  void Aim(FoldMove& move, bool open) {
    const float to = open ? 1.0f : 0.0f;
    const bool still = !Motion() || hwnd == nullptr || IsWindowVisible(hwnd) == FALSE || Blocked();
    if (!move.known || still) {
      move = {true, to, to, std::chrono::steady_clock::now()};
    } else if (move.to != to) {
      move = {true, move.Now(), to, std::chrono::steady_clock::now()};
    }
  }

  // The content's folds as they stand now: at rest -1, the flag says all.
  void SetFolds() {
    content.settingsFold = stopMove.Moving() ? stopMove.Now() : -1.0f;
    content.addFold = addMove.Moving() ? addMove.Now() : -1.0f;
  }

  // New flags (from the host, or the window's own): the folds aimed anew.
  void NoteFolds() {
    Aim(stopMove, stop != UiStop::None);
    Aim(addMove, addOpen);
    Aim(shieldMove, content.killSwitch && content.killSwitchError.empty());
    SetFolds();
  }

  // A frame of a fold moving: the page laid out again at its height of now; true while one still does.
  bool StepFold() {
    if (!stopMove.Moving() && !addMove.Moving()) {
      if (content.settingsFold >= 0 || content.addFold >= 0) {  // the last frame: at rest
        SetFolds();
        Relayout();
      }
      return false;
    }
    SetFolds();
    Relayout();
    return true;
  }

  // "Куда пойдёт сайт или программа?" (23.12.2026): the asked one's dot along the settings' road, a stop at a time from
  // `since` on, then along its way's branch while the scheme is in sight. `there` stays once it reached where the
  // road's part of it ends: the answer said isn't taken back when it goes on to the scheme, or to another way.
  struct Trip {
    int at = 0;  // the stop it's at, or on its way from (UiContent::siteTrip's whole part)
    std::chrono::steady_clock::time_point since{};
    bool there = true;
  };
  Trip trip;

  // How far it goes as things stand: the scheme counts once its card is open.
  int TripTo(const UiCheck& asked) const {
    return TripGoal(asked.end, stop == UiStop::Internet && !stopMove.Moving() && !slide && asked.siteWay >= 0);
  }

  // What the host says anew about it against what it said before: a new question starts from the computer, the
  // scheme opened under the road; the same site sent another way goes on from the last stop.
  void NoteTrip(const std::optional<UiCheck>& was) {
    const UiCheck* now = AskedSite(content);
    if (now == nullptr) {
      trip = {};
    } else if (!was || was->site != now->site ||
               (now->status == UiCheck::Status::Running && was->status != UiCheck::Status::Running)) {
      trip = {.at = 0, .since = std::chrono::steady_clock::now(), .there = false};
      if (page == UiPage::Settings) {
        if (stop != UiStop::Internet) {
          SetStop(UiStop::Internet, false);
        }
        scrollWas = scroll;
        scroll = 0;
      }
    } else if (was->status != UiCheck::Status::Running && (was->end != now->end || was->siteWay != now->siteWay)) {
      trip.at = std::min(trip.at, kTripStops);
      trip.since = std::chrono::steady_clock::now();
    }
    SetTrip();
  }

  // Its place of now into the content; true while it moves or waits for the core. At once at its end with the
  // window away, a modal box up or Windows' animations off.
  bool SetTrip() {
    const UiCheck* asked = AskedSite(content);
    if (asked == nullptr) {
      content.siteTrip = -1;
      content.siteThere = true;
      return false;
    }
    using Ms = std::chrono::milliseconds;
    constexpr Ms kAtStop{45};  // a breath at each stop
    constexpr Ms kStretch{130};
    constexpr Ms kTail{560};   // from the last stop to the way's end
    const auto now = std::chrono::steady_clock::now();
    const bool running = asked->status == UiCheck::Status::Running;
    const int goal = TripTo(*asked);
    const bool still = !Motion() || hwnd == nullptr || IsWindowVisible(hwnd) == FALSE || Blocked();
    const auto leg = [&] { return kAtStop + (trip.at < kTripStops ? kStretch : kTail); };
    while (trip.at < goal && (still || now - trip.since >= leg())) {
      trip.since += leg();
      ++trip.at;
    }
    if (trip.at >= goal) {
      trip.at = goal;
      trip.since = now;  // the next leg, if there's one after the core's answer, starts from here
    }
    trip.there = trip.there || (!running && trip.at >= std::min(goal, kTripStops));
    const bool moving = trip.at < goal;
    float along = 0;
    if (moving) {
      const float run = std::chrono::duration<float>(leg() - kAtStop).count();
      const float t = std::clamp(std::chrono::duration<float>(now - trip.since - kAtStop).count() / run, 0.0f, 1.0f);
      along = t * t * (3 - 2 * t);
    }
    content.siteTrip = moving ? static_cast<float>(trip.at) + along : -1.0f;
    content.siteThere = trip.there;
    return !still && (moving || running);
  }

  // A frame of it; the page laid out again as the answer comes. True while there's a next one.
  bool StepTrip() {
    const bool there = content.siteThere;
    const bool more = SetTrip();
    if (content.siteThere != there) {
      Relayout();
    }
    return more && page == UiPage::Settings;
  }

  // A frame of a question coming in (Painter::questionShown); true while it still is.
  bool StepQuestion() {
    if (!question || IsWindowVisible(hwnd) == FALSE || !Motion() || Blocked()) {
      painter.questionShown = 1;
      return false;
    }
    const float t = std::chrono::duration<float, std::milli>(std::chrono::steady_clock::now() - questionAt).count() /
                    static_cast<float>(kQuestionInMs);
    painter.questionShown = std::min(1.0f, t);
    return t < 1.0f;
  }

  // A modal box over the window (MessageBox, a file dialog) disables it. Such
  // a box shows itself only once its loop finds the queue empty, and a frame
  // asking for the next one keeps a paint there: the box stayed invisible and
  // the disabled window looked hung (22.10.2026, the cross's question). No
  // frames are asked for meanwhile; WM_ENABLE starts them again.
  bool Blocked() const { return IsWindowEnabled(hwnd) == FALSE; }

  Impl(HINSTANCE inst, CommandHandler handler) : instance(inst), onCommand(std::move(handler)) {
    WNDCLASSW wc{};
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = &Impl::WindowProc;
    wc.hInstance = instance;
    // IDC_ARROW (32512) spelled out: the macro goes through the UNICODE-dependent
    // MAKEINTRESOURCE, which the CI's clang won't match with LoadCursorW.
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.lpszClassName = kClassName;
    RegisterClassW(&wc);  // already registered is fine
    // WS_CLIPCHILDREN: a repaint (a hover anywhere repaints it all) leaves an
    // edit box in place over its row alone - drawn over, it flickered as the
    // mouse moved (15.10.2026).
    // No minimize or maximize: a window of the tray's - the cross hides it
    // there; its edges still size it (a long log).
    window.reset(CreateWindowExW(0, kClassName, L"Sovereign",
                                 (WS_OVERLAPPEDWINDOW & ~(WS_MINIMIZEBOX | WS_MAXIMIZEBOX)) | WS_CLIPCHILDREN, CW_USEDEFAULT,
                                 CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, nullptr, nullptr, instance, this));
    THROW_LAST_ERROR_IF(!window);
    const BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof dark);
    // The frame again, now with the title bar ours (WM_NCCALCSIZE).
    SetWindowPos(hwnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    IconsForDpi();
    dropTarget = MakeProgramDrop(
        hwnd, {.over = [this](POINT at, const std::vector<BroughtProgram>& programs) { return Bring(at, programs); },
               .leave = [this] { SendAway(); },
               .drop = [this](POINT, const std::vector<BroughtProgram>& programs) { DropBrought(programs); }});
    LOG_IF_FAILED(RegisterDragDrop(hwnd, dropTarget.get()));  // without it the window only takes no files
  }

  // The window's own icons (Alt+Tab, the taskbar), at its monitor's sizes.
  void IconsForDpi() {
    const UINT dpi = GetDpiForWindow(hwnd);
    wil::unique_hicon large = LoadAppIcon(GetSystemMetricsForDpi(SM_CXICON, dpi));
    wil::unique_hicon little = LoadAppIcon(GetSystemMetricsForDpi(SM_CXSMICON, dpi));
    SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(large.get()));
    SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(little.get()));
    bigIcon = std::move(large);  // the ones before go only now: the window had them till here
    smallIcon = std::move(little);
  }

  ~Impl() {
    if (hwnd != nullptr) {
      RevokeDragDrop(hwnd);
    }
    // The window goes before the members its procedure uses.
    window.reset();
  }
  Impl(const Impl&) = delete;
  Impl& operator=(const Impl&) = delete;
  Impl(Impl&&) = delete;
  Impl& operator=(Impl&&) = delete;

  static LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    if (message == WM_NCCREATE) {
      // The creation parameter arrives as an LPARAM - the cast is the API's shape.
      const auto* create = reinterpret_cast<CREATESTRUCTW*>(lParam);  // NOLINT(performance-no-int-to-ptr)
      SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
      static_cast<Impl*>(create->lpCreateParams)->hwnd = hwnd;
    }
    auto* self = reinterpret_cast<Impl*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));  // NOLINT(performance-no-int-to-ptr)
    if (message == WM_NCDESTROY) {
      SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
      if (self != nullptr) {
        self->hwnd = nullptr;
      }
    }
    return self != nullptr ? self->Handle(hwnd, message, wParam, lParam) : DefWindowProcW(hwnd, message, wParam, lParam);
  }

  UINT Dpi() const { return GetDpiForWindow(hwnd); }
  float ToDip(int px) const { return static_cast<float>(px) * 96.0f / static_cast<float>(Dpi()); }

  D2D1_SIZE_F ClientDip() const {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    return {ToDip(rc.right), ToDip(rc.bottom)};
  }

  // The item under a point: the last laid out wins - drawn last, it's on top
  // (a "?" over its row, a button in a check's line).
  int HitAt(POINT px, bool anyItem = false) const {
    const float x = ToDip(px.x);
    const float y = ToDip(px.y);
    for (std::size_t i = layout.items.size(); i-- > 0;) {
      const Item& item = layout.items[i];
      if (question && item.action != ItemAction::Answer) {
        continue;  // a question open: the page under it takes nothing
      }
      if ((!anyItem && !Interactive(item)) || !Contains(Hit(item), x, y)) {
        continue;
      }
      if (item.scrolls && (y < layout.viewTop || y >= layout.viewBottom)) {
        continue;
      }
      return static_cast<int>(i);
    }
    return -1;
  }

  // The settings' card head (Kind::Instrument) under the pointer, clickable or not: its shy "?" and ↻
  // show while the pointer is anywhere on it. -1: none.
  int HeadAt(POINT px) const {
    if (question) {
      return -1;
    }
    const float x = ToDip(px.x);
    const float y = ToDip(px.y);
    for (std::size_t i = 0; i < layout.items.size(); ++i) {
      const Item& item = layout.items[i];
      if (item.kind == Kind::Instrument && Contains(Seen(item), x, y) &&
          (!item.scrolls || (y >= layout.viewTop && y < layout.viewBottom))) {
        return static_cast<int>(i);
      }
    }
    return -1;
  }

  // What shows a tip: a "?" at once, an icon button (its name) after a while.
  bool IsKind(int index, Kind kind) const {
    return index >= 0 && static_cast<std::size_t>(index) < layout.items.size() &&
           layout.items[static_cast<std::size_t>(index)].kind == kind;
  }

  // Shows its words after a while: an icon button its name, anything with a
  // tip of its own that. A "?" isn't one: its shows at once.
  // (With a program over the window the words are by the pointer already.)
  bool HasTip(int index) const {
    return !brought && index >= 0 && static_cast<std::size_t>(index) < layout.items.size() && !IsKind(index, Kind::Hint) &&
           !TipText(layout.items[static_cast<std::size_t>(index)]).empty();
  }

  // The pointer is over `h` now: a "?" shows its tip, anything else with one
  // (HasTip) starts the wait for it - none if it comes straight from another
  // tip (along the title bar's keys: the names one after another).
  void Hover(int h) {
    if (h == in.hover) {
      return;
    }
    const bool tipShown = in.tip >= 0 && !IsKind(in.tip, Kind::Hint);
    in.hover = h;
    KillTimer(hwnd, kTipTimer);
    tipDue.reset();
    in.tip = IsKind(h, Kind::Hint) || (tipShown && HasTip(h)) ? h : -1;
    if (in.tip < 0 && HasTip(h)) {
      SetTimer(hwnd, kTipTimer, kTipDelayMs, nullptr);
      tipDue = std::chrono::steady_clock::now() + std::chrono::milliseconds(kTipDelayMs);
    }
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  bool InLog(POINT px) const { return layout.logBox && Contains(*layout.logBox, ToDip(px.x), ToDip(px.y)); }

  // The log row under a point, clamped to the rows there are (a drag past the list's ends); unclamped
  // (a click), -1 under the last one too. -1 if none.
  int LogLineAt(POINT px, bool clamp = true) const {
    if (!layout.logBox || log.shown.empty()) {
      return -1;
    }
    const float y = ToDip(px.y) - layout.logBox->top + log.scroll;
    const auto line = static_cast<int>(std::floor(y / kLogRow));
    if (!clamp && (line < 0 || line >= log.Count())) {
      return -1;
    }
    return std::clamp(line, 0, log.Count() - 1);
  }

  // On the log's scrollbar strip, with something to scroll.
  bool OnLogBar(POINT px) const {
    if (!layout.logBox || !InLog(px)) {
      return false;
    }
    return LogThumb(*layout.logBox, log) && ToDip(px.x) >= layout.logBox->right - kLogBar;
  }

  // The thumb's top dragged to `top` (DIPs): the lines scrolled to match.
  void DragLogThumb(float top) {
    if (!layout.logBox) {
      return;
    }
    const D2D1_RECT_F box = *layout.logBox;
    const auto thumb = LogThumb(box, log);
    if (!thumb) {
      return;
    }
    const float view = box.bottom - box.top;
    const float room = view - (thumb->bottom - thumb->top);
    const float at = room > 0 ? std::clamp((top - box.top) / room, 0.0f, 1.0f) : 0.0f;
    ScrollLog(at * (log.Height() - view) - log.scroll);
  }

  static HCURSOR PanCursor() { return LoadCursorW(nullptr, MAKEINTRESOURCEW(32645)); }  // IDC_SIZENS

  // The middle button's scrolling, as browsers have it: held and moved, it
  // ends on release; clicked, it goes on until the next press, a key or the wheel.
  void StartPan(POINT px) {
    SetCapture(hwnd);  // first: taken from another, WM_CAPTURECHANGED would end it
    log.pan = D2D1::Point2F(ToDip(px.x), ToDip(px.y));
    panSince = GetTickCount64();
    panMoved = false;
    SetTimer(hwnd, kPanTimer, kPanFrameMs, nullptr);
    SetCursor(PanCursor());
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  void StopPan() {
    if (!log.pan) {
      return;
    }
    log.pan.reset();
    KillTimer(hwnd, kPanTimer);
    if (GetCapture() == hwnd) {
      ReleaseCapture();
    }
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  // A frame of it: the farther the pointer from where it was pressed, the
  // faster - a few lines a second near, thousands far.
  void PanStep() {
    POINT px{};
    GetCursorPos(&px);
    ScreenToClient(hwnd, &px);
    if (!log.pan) {
      return;
    }
    const float off = ToDip(px.y) - log.pan->y;
    const float beyond = std::abs(off) - kPanStill;
    if (beyond <= 0) {
      return;
    }
    panMoved = true;
    ScrollLog(std::copysign(beyond * 0.12f + beyond * beyond * 0.003f, off));
  }

  // The log's scroll within its lines, or at the bottom while following.
  void ClampLog() {
    if (!layout.logBox) {
      return;
    }
    const float view = layout.logBox->bottom - layout.logBox->top;
    const float max = std::max(0.0f, log.Height() - view);
    log.scroll = log.follow ? max : std::clamp(log.scroll, 0.0f, max);
  }

  void ScrollLog(float dip) {
    if (!layout.logBox) {
      return;
    }
    const float view = layout.logBox->bottom - layout.logBox->top;
    const float max = std::max(0.0f, log.Height() - view);
    log.scroll = std::clamp(log.scroll + dip, 0.0f, max);
    log.follow = log.scroll >= max - 1;
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  // The log scrolled just enough for `row` to be in view.
  void ShowLogRow(int row) {
    if (!layout.logBox || row < 0) {
      return;
    }
    const float view = layout.logBox->bottom - layout.logBox->top;
    const float top = static_cast<float>(row) * kLogRow;
    if (top < log.scroll) {
      ScrollLog(top - log.scroll);
    } else if (top + kLogRow > log.scroll + view) {
      ScrollLog(top + kLogRow - view - log.scroll);
    }
  }

  // The routing board's "сейчас: …" (UiContent::routeNow): the sites that went each way in the
  // last ten minutes, the newest first, a few by name and the rest counted. Directly, through the
  // VPN and through WARP - off the box's tracker (UiContent::routeSeen), where only what was routed
  // is: the log also has the client's own probes and a smart race's losing way, and "Через VPN"
  // named sites that went directly (15.11.2026). The blocked are not tracked (a refused connection
  // isn't one): off the log's lines, and by the whole name - "adservice.google.com" says what
  // was blocked, "google.com" read as if all of Google was. A line has its time as "HH:MM" only:
  // read against the local clock, round midnight too.
  void NoteRouteNow() {
    constexpr std::size_t kNamed = 3;
    constexpr int kRecent = 10;       // minutes
    constexpr std::size_t kName = 26;  // a longer host is cut
    constexpr std::size_t kProgram = 16;  // ...and a program's name
    for (std::vector<std::wstring>& way : content.routeNow) {
      way.clear();
    }
    content.routeNowMore.fill(0);
    std::array<std::unordered_set<std::wstring>, 4> seen;
    // An address of numbers says nothing at a glance; a trailing dot is dropped.
    const auto named = [](std::wstring host) -> std::wstring {
      while (!host.empty() && host.back() == L'.') {
        host.pop_back();
      }
      const bool numbers = std::all_of(host.begin(), host.end(), [](wchar_t ch) { return (ch >= L'0' && ch <= L'9') || ch == L'.'; });
      return numbers || host.find(L':') != std::wstring::npos ? std::wstring() : host;
    };
    // A site is cut at its end; a whole blocked name at its start, by whole labels, so the site
    // it's under stays (CutHostStart). Two names cut alike are named once, the other counted. After
    // it the program whose rule sent it that way, if one did: "apple.com" on «Напрямую» with only
    // Telegram.exe listed there read as a leak (22.12.2026, his screenshot).
    const auto note = [&](std::size_t way, const std::wstring& name, std::wstring program = {}) {
      if (name.empty() || way >= seen.size() || !seen[way].insert(name).second) {
        return;
      }
      const bool whole = way == static_cast<std::size_t>(kBucketBlock);
      std::wstring shown = name.size() <= kName ? name
                           : whole              ? CutHostStart(name, kName)
                                                : name.substr(0, kName - 1) + L"…";
      if (program.size() > 4 && _wcsicmp(program.c_str() + program.size() - 4, L".exe") == 0) {
        program.resize(program.size() - 4);
      }
      if (!program.empty()) {
        shown += L" (" + (program.size() <= kProgram ? program : program.substr(0, kProgram - 1) + L"…") + L")";
      }
      std::vector<std::wstring>& list = content.routeNow[way];
      if (list.size() < kNamed && std::find(list.begin(), list.end(), shown) == list.end()) {
        list.push_back(std::move(shown));
      } else {
        ++content.routeNowMore[way];
      }
    };
    for (const auto& [host, bucket, program] : content.routeSeen) {
      std::wstring name = named(host);
      // The site it's registered under says more at a glance than the host: "datadoghq.com", not
      // "http-intake.logs.us5.datadoghq.com" (a zone of two parts, co.uk or com.ru, counts as one).
      if (const std::size_t last = name.rfind(L'.'); last != std::wstring::npos && last > 0) {
        static constexpr std::array<std::wstring_view, 9> kZones = {L"co", L"com", L"net", L"org", L"gov", L"edu", L"ac", L"msk", L"spb"};
        std::size_t start = name.rfind(L'.', last - 1);
        if (start != std::wstring::npos && start > 0 && name.size() - last == 3 &&
            std::find(kZones.begin(), kZones.end(), std::wstring_view(name).substr(start + 1, last - start - 1)) != kZones.end()) {
          start = name.rfind(L'.', start - 1);
        }
        if (start != std::wstring::npos) {
          name.erase(0, start + 1);
        }
      }
      if (bucket == kBucketDirect || bucket == kBucketProxy || bucket == kBucketWarp) {
        note(static_cast<std::size_t>(bucket), name, program);
      }
    }
    SYSTEMTIME local{};
    GetLocalTime(&local);
    const int minutes = local.wHour * 60 + local.wMinute;
    for (std::size_t i = log.events.size(); i-- > 0;) {
      const LogEvent& event = log.events[i];
      if (event.hidden || event.route != LogRoute::Block) {
        continue;
      }
      const std::wstring& stamp = event.time;
      if (stamp.size() != 5 || stamp[2] != L':') {
        continue;
      }
      const int at = (stamp[0] - L'0') * 600 + (stamp[1] - L'0') * 60 + (stamp[3] - L'0') * 10 + (stamp[4] - L'0');
      if ((minutes - at + 24 * 60) % (24 * 60) > kRecent) {
        break;  // the lines run in time: the rest is older
      }
      note(static_cast<std::size_t>(kBucketBlock), named(event.title));
    }
  }

  // The window's own of what the page shows, into the content it's built from.
  void StampContent() {
    content.addOpen = addOpen;
    content.smartOpen = smartOpen;
    content.profileTab = profileTab;
    content.sharePick = sharePick;
    content.shareShown = shareShown;
    content.lidUp = lidUp;
    content.settingsStop = stop;
    content.settingsLast = stopLast;
    content.serverOrder = serverOrder;
    content.serverFolds = serverFolds;
    content.question = question;
  }

  void Relayout() {
    const D2D1_SIZE_F size = ClientDip();
    LogState state;
    state.paused = log.paused;
    state.held = log.held.size();
    state.counts = log.counts;
    state.filter = log.filter;
    state.search = log.search;
    state.only = !log.only.empty();
    state.onlyTitle = log.onlyTitle;
    state.back = logFrom;
    state.route = log.route == LogRoute::Direct  ? L"сайты напрямую"
                  : log.route == LogRoute::Proxy ? L"сайты через VPN"
                  : log.route == LogRoute::Block ? L"заблокированные сайты"
                  : log.route == LogRoute::Warp  ? L"сайты через WARP"
                                                 : L"";
    if (RoutesShown()) {
      NoteRouteNow();
    }
    if (const int line = log.Pin(); line >= 0) {
      const auto at = static_cast<std::size_t>(line);
      const LogEvent& event = log.events[at];
      state.selected = true;
      state.detail = ReadableLine(log.lines[at]);
      state.title = event.title.empty() ? state.detail : event.title;
      state.rawOpen = logRawOpen;
      state.site = SiteOf(event) != nullptr;
      state.server = log.AboutWay(log.caret);
      if (logNoteLine != line) {
        logNote.clear();
      }
      if (!logNote.empty()) {
        state.about = logNote;
      } else {
        // With what; for a row of kinds together, how many times since when and which one this is.
        state.about = event.detail;
        const int times = log.only.empty() ? log.Repeats(log.caret) : event.count;
        const std::wstring clock = LineClock(log.lines[at]);
        std::wstring when;
        if (times > 1 && log.only.empty()) {
          std::wstring since;
          for (std::size_t i = 0; i < log.events.size(); ++i) {
            if (!log.events[i].hidden && log.events[i].key == event.key) {
              since = LineClock(log.lines[i]);
              break;
            }
          }
          when = since.empty() || since == clock ? std::format(L"×{}", times)
                                                 : std::format(L"×{} с {} · запись {}", times, since, clock);
        } else if (times > 1) {
          when = std::format(L"×{} подряд в {}", times, clock);
        } else {
          when = clock;
        }
        if (!when.empty()) {
          state.about = state.about.empty() ? when : state.about + L" · " + when;
        }
      }
    }
    StampContent();
    const std::optional<D2D1_RECT_F> wasLog = layout.logBox;
    const float wanted = scroll;
    Layout next = painter.Build(content, page, openProfile, size.width, size.height, scroll, state,
                                ConfigState{code.dirty, code.saved, code.error, code.note, {}});
    NoteDrift(std::exchange(layout, std::move(next)), wanted, size.width);
    // The card came under the list (a row picked): the rows stay where they were on the screen, not
    // pushed up by it - the bottom no longer followed. It went: at the bottom again, followed again.
    if (wasLog && layout.logBox && std::abs(wasLog->top - layout.logBox->top) < 0.5f) {
      const float before = wasLog->bottom - wasLog->top;
      const float now = layout.logBox->bottom - layout.logBox->top;
      const float max = std::max(0.0f, log.Height() - now);
      if (now < before - 0.5f && log.follow && log.HasSelection()) {
        log.scroll = std::min(log.scroll, max);
        log.follow = log.scroll >= max - 1;
      } else if (now > before + 0.5f && !log.follow && log.scroll >= max - 1) {
        log.follow = true;
      }
    }
    ClampLog();
    Follow();
    // The same spot may hold another item now (the content refreshes every
    // second under a resting pointer): it is pointed at anew, its tip timed
    // as if the pointer had just come; the same item keeps its tip.
    const int over = brought && !brought->dropped              ? BroughtWell()
                     : mouse && !(carry && !carry->dropped) ? HitAt(*mouse)
                                                            : -1;
    in.head = mouse ? HeadAt(*mouse) : -1;
    if (over != in.hover) {
      Hover(over);
    } else {
      in.tip = IsKind(over, Kind::Hint) || (in.tip >= 0 && HasTip(over)) ? over : -1;
    }
    if (in.focus >= static_cast<int>(layout.items.size()) ||
        (in.focus >= 0 && (!Interactive(layout.items[static_cast<std::size_t>(in.focus)]) ||
                           (question && layout.items[static_cast<std::size_t>(in.focus)].action != ItemAction::Answer)))) {
      in.focus = -1;
    }
    KickFlow();  // the routing scheme's traffic, or stopped
    PlaceCode();
    PlaceEdit();
    PlaceSecrets();
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  // A question over the page (MainWindow::Ask): whatever was going on in it
  // stops, the card comes in.
  void Ask(UiQuestion asked, std::function<void()> yes, std::function<void()> other = {}) {
    LeaveEdit();
    StopPan();
    selecting = false;
    barGrab.reset();
    DropSecrets();
    question = std::move(asked);
    onYes = std::move(yes);
    onOther = std::move(other);
    onDate = nullptr;
    onSecret = nullptr;
    in.focus = in.pressed = in.tip = -1;
    in.focusVisible = false;
    questionAt = std::chrono::steady_clock::now();
    painter.questionShown = Motion() ? 0.0f : 1.0f;
    Relayout();
  }

  // The question answered (1 yes, 2 the other way, 0 no) or dropped: the page takes clicks again.
  void Answer(int which) {
    if (!question) {
      return;
    }
    if (which >= kAnswerMonthBack && question->calendar) {
      // A calendar's key: the date moves, the card stays.
      UiCalendar& cal = *question->calendar;
      switch (which) {
        case kAnswerMonthBack: CalendarShiftMonths(cal, -1); break;
        case kAnswerMonthOn: CalendarShiftMonths(cal, 1); break;
        case kAnswerYearBack: CalendarShiftMonths(cal, -12); break;
        case kAnswerYearOn: CalendarShiftMonths(cal, 12); break;
        default:
          if (which > kAnswerDay) {
            cal.day = std::clamp(which - kAnswerDay, 1, DaysInMonth(cal.year, cal.month));
          }
          break;
      }
      Relayout();
      return;
    }
    const std::optional<UiCalendar> date = question->calendar;
    std::wstring password;
    const auto wipe = wil::scope_exit([&] { SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t)); });
    if (which == 1 && question->secret && !TakeSecret(password)) {
      return;  // not one yet: the card stays and says why
    }
    const std::function<void(const std::wstring&)> secret = std::exchange(onSecret, nullptr);
    const std::function<void()> yes = std::exchange(onYes, nullptr);
    const std::function<void()> other = std::exchange(onOther, nullptr);
    const std::function<void(const UiCalendar&)> picked = std::exchange(onDate, nullptr);
    question.reset();
    in.focus = in.pressed = -1;
    Relayout();
    if (which == 1 && date && picked) {
      picked(*date);
      return;
    }
    if (which == 1 && secret) {
      secret(password);
      return;
    }
    const std::function<void()>& then = which == 1 ? yes : other;
    if (which != 0 && then) {
      then();
    }
  }

  // A date asked on a calendar (MainWindow::AskDate): yes hands over what it
  // holds, the arrows, Page Up/Down (with Ctrl: the year) and Enter work it.
  void AskDate(UiQuestion asked, std::function<void(const UiCalendar&)> picked, std::function<void()> other) {
    Ask(std::move(asked), nullptr, std::move(other));
    onDate = std::move(picked);
  }

  /* ---- a password on a question's card ---- */

  // The fields' boxes: the system's own (dots, the caret, the layout's hint
  // of Caps Lock), over the plates DrawQuestion draws, there while the card is.
  struct Secrets {
    std::array<wil::unique_hwnd, 2> box;
    wil::unique_hfont font;
    TEXTMETRICW letters{};  // the font's, at `dpi`
    UINT dpi = 0;
    int last = 0;        // the one the caret was in: back in it with the window
    bool shown = false;  // out of sight till the card has come in
  };
  Secrets secrets;

  void AskPassword(UiQuestion asked, std::function<void(const std::wstring&)> typed) {
    Ask(std::move(asked), nullptr);
    onSecret = std::move(typed);
    FocusSecret(0);
  }

  int SecretCount() const { return !question || !question->secret ? 0 : question->secret->repeat ? 2 : 1; }

  // Which of the fields a window is; -1: none.
  int SecretOf(HWND box) const {
    for (std::size_t i = 0; i < secrets.box.size(); ++i) {
      if (box != nullptr && secrets.box.at(i).get() == box) {
        return static_cast<int>(i);
      }
    }
    return -1;
  }

  void FocusSecret(int which) {
    const HWND box = secrets.box.at(static_cast<std::size_t>(which)).get();
    if (box != nullptr) {
      SetFocus(box);
      SendMessageW(box, EM_SETSEL, 0, -1);
    }
  }

  // Under the pointer: a field's plate, its lock and name too. -1: none.
  int SecretAt(POINT px) const {
    const int count = SecretCount();
    if (count == 0) {
      return -1;
    }
    const D2D1_SIZE_F size = ClientDip();
    const Painter::AskBoxes b = painter.AskBox(*question, size.width, size.height);
    for (int i = 0; i < count; ++i) {
      if (Contains(b.fields.at(static_cast<std::size_t>(i)), ToDip(px.x), ToDip(px.y))) {
        return i;
      }
    }
    return -1;
  }

  // Made with the card, put over its plates, gone with it.
  void PlaceSecrets() {
    const int count = SecretCount();
    if (count == 0) {
      DropSecrets();
      return;
    }
    const UINT dpi = Dpi();
    constexpr float kLetters = 14;
    const bool geist = GeistForBoxes();
    const bool refont = !secrets.font || secrets.dpi != dpi;  // (the content comes every second: not each time)
    wil::unique_hfont before;  // in use by the boxes until they have the new one
    if (refont) {
      before = std::exchange(secrets.font, wil::unique_hfont(CreateFontW(
          -Scale(kLetters, dpi), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
          CLIP_DEFAULT_PRECIS, CLEARTYPE_NATURAL_QUALITY, DEFAULT_PITCH, geist ? L"Geist" : L"Segoe UI")));
      secrets.dpi = dpi;
      const wil::unique_hdc_window dc = wil::GetDC(hwnd);
      const auto selected = wil::SelectObject(dc.get(), secrets.font.get());
      GetTextMetricsW(dc.get(), &secrets.letters);
    }
    const TEXTMETRICW& letters = secrets.letters;
    if (!editBrush) {
      editBrush.reset(CreateSolidBrush(ui::kCardColor));
    }
    secrets.shown = painter.questionShown >= 1;
    const D2D1_SIZE_F size = ClientDip();
    const Painter::AskBoxes b = painter.AskBox(*question, size.width, size.height);
    for (std::size_t i = 0; i < static_cast<std::size_t>(count); ++i) {
      wil::unique_hwnd& box = secrets.box.at(i);
      const bool made = !box;
      if (made) {
        box.reset(CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_AUTOHSCROLL | ES_PASSWORD, 0, 0, 0, 0, hwnd, nullptr,
                                  instance, nullptr));
        if (!box) {
          continue;
        }
        SendMessageW(box.get(), EM_LIMITTEXT, 256, 0);
        SetWindowSubclass(box.get(), SecretProc, 1, reinterpret_cast<DWORD_PTR>(this));
      }
      if (made || refont) {
        SendMessageW(box.get(), WM_SETFONT, reinterpret_cast<WPARAM>(secrets.font.get()), TRUE);
        SendMessageW(box.get(), EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                     MAKELPARAM(Scale(kTypedIn, dpi), Scale(kTypedIn, dpi)));
      }
      const D2D1_RECT_F at = painter.SecretLetters(b.fields.at(i));
      const float middle = (at.top + at.bottom) / 2;
      const int left = Scale(at.left, dpi);
      const int top = geist ? Scale(middle + kLetters * kGeistMiddle, dpi) - letters.tmAscent
                            : Scale(middle, dpi) - letters.tmHeight / 2;
      SetWindowPos(box.get(), nullptr, left, top, Scale(at.right, dpi) - left, letters.tmHeight + Scale(2, dpi),
                   SWP_NOZORDER | SWP_NOACTIVATE | (secrets.shown ? SWP_SHOWWINDOW : 0U));
    }
  }

  // The boxes gone, what was typed in them wiped first.
  void DropSecrets() {
    std::array<wil::unique_hwnd, 2> gone;
    std::swap(gone, secrets.box);  // not ours any more: what they say while going isn't listened to
    secrets.last = 0;
    secrets.shown = false;
    for (const wil::unique_hwnd& box : gone) {
      if (box) {
        if (GetFocus() == box.get()) {
          SetFocus(hwnd);
        }
        SetWindowTextW(box.get(), L"");
      }
    }
  }

  static std::wstring Typed(HWND box) {
    std::wstring text(static_cast<std::size_t>(GetWindowTextLengthW(box)) + 1, L'\0');
    text.resize(static_cast<std::size_t>(GetWindowTextW(box, text.data(), static_cast<int>(text.size()))));
    return text;
  }

  // The password typed, if it's one to take; else the card says what's wrong with it.
  bool TakeSecret(std::wstring& password) {
    if (!question || !question->secret || !secrets.box[0]) {
      return false;
    }
    UiSecret& s = *question->secret;
    password = Typed(secrets.box[0].get());
    int wrong = -1;
    if (password.empty()) {
      s.error = L"Введи пароль";
      wrong = 0;
    } else if (password.size() < s.least) {
      s.error = L"Коротко: нужно не меньше " + std::to_wstring(s.least) + L" знаков";
      wrong = 0;
    } else if (s.repeat) {
      std::wstring again = Typed(secrets.box[1].get());
      if (again != password) {
        s.error = again.empty() ? L"Введи его ещё раз — чтобы не ошибиться" : L"Пароли не совпали";
        wrong = 1;
      }
      SecureZeroMemory(again.data(), again.size() * sizeof(wchar_t));
    }
    if (wrong < 0) {
      return true;
    }
    FocusSecret(wrong);
    Relayout();
    return false;
  }

  static LRESULT CALLBACK SecretProc(HWND box, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR data) {
    auto* self = reinterpret_cast<Impl*>(data);  // NOLINT(performance-no-int-to-ptr) - the subclass's reference data
    switch (message) {
      case WM_KEYDOWN:
        if (HeldDown(wParam, lParam)) {
          return 0;
        }
        if (wParam == VK_RETURN) {
          if (self->SecretOf(box) == 0 && self->SecretCount() == 2 && GetWindowTextLengthW(self->secrets.box[1].get()) == 0 &&
              GetWindowTextLengthW(box) > 0) {
            self->FocusSecret(1);
          } else {
            self->Answer(1);
          }
          return 0;
        }
        if (wParam == VK_ESCAPE) {
          self->Answer(0);
          return 0;
        }
        if (wParam == VK_TAB) {
          const bool back = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
          const int next = self->SecretOf(box) + (back ? -1 : 1);
          if (next >= 0 && next < self->SecretCount()) {
            self->FocusSecret(next);
          } else {  // on to the card's buttons
            SetFocus(self->hwnd);
            self->in.focus = -1;
            self->MoveFocus(back);
          }
          return 0;
        }
        break;
      case WM_CHAR:
        if (wParam == VK_RETURN || wParam == VK_ESCAPE || wParam == VK_TAB) {
          return 0;  // no beep
        }
        break;
      case WM_SETFOCUS:
      case WM_KILLFOCUS:
        if (const int which = self->SecretOf(box); which >= 0 && self->question && self->question->secret) {
          const bool came = message == WM_SETFOCUS;
          if (came) {
            self->secrets.last = which;
            self->in.focus = -1;
            self->in.focusVisible = false;
          }
          self->question->secret->focused = came ? which : -1;
          self->content.question = self->question;
          InvalidateRect(self->hwnd, nullptr, FALSE);
        }
        break;
      case WM_NCDESTROY:
        RemoveWindowSubclass(box, SecretProc, 1);
        break;
      default:
        break;
    }
    return DefSubclassProc(box, message, wParam, lParam);
  }

  // A key on a calendar's card: false if the question has none or the key
  // isn't one of its.
  bool CalendarKey(WPARAM key, bool ctrl) {
    if (!question || !question->calendar) {
      return false;
    }
    UiCalendar& cal = *question->calendar;
    switch (key) {
      case VK_LEFT: CalendarShiftDays(cal, -1); break;
      case VK_RIGHT: CalendarShiftDays(cal, 1); break;
      case VK_UP: CalendarShiftDays(cal, -7); break;
      case VK_DOWN: CalendarShiftDays(cal, 7); break;
      case VK_PRIOR: CalendarShiftMonths(cal, ctrl ? -12 : -1); break;
      case VK_NEXT: CalendarShiftMonths(cal, ctrl ? 12 : 1); break;
      case VK_HOME: cal.day = 1; break;
      case VK_END: cal.day = DaysInMonth(cal.year, cal.month); break;
      default: return false;
    }
    Relayout();
    return true;
  }

  // An edit box over the item for `anchor` and `index` on the page shown
  // (RenameProfile: over the title).
  void EditOver(UiCommand anchor, int index, UiCommand onEnter, const std::wstring& initial, bool digitsOnly) {
    for (const Item& it : layout.items) {
      const bool title = anchor == UiCommand::RenameProfile && it.kind == Kind::Title;
      const bool button = it.action == ItemAction::Command && it.command == anchor && it.index == index;
      if (title || button) {
        D2D1_RECT_F rect = it.rect;
        if (title) {
          // On to the dash, over the report: the box has margins, so at the name's own width it cut any name
          // ("ACE VPN" for "SPACE VPN", 22.12.2026), and there's room to type a longer one. A name too long for
          // the title bar is on the page under it, whole.
          in.focusVisible = false;  // the name's ring stuck out from under the box
          InvalidateRect(hwnd, nullptr, FALSE);
          rect.left -= kTypedIn;  // what's typed starts where the name did
          rect.right = rect.left + 640;  // the 64 letters a name may have
          for (const Item& key : layout.items) {
            if (key.action == ItemAction::Hide) {
              rect.right = std::min(rect.right, key.rect.left);
            }
          }
        } else if (anchor == UiCommand::BoardAdd) {
          // A way's "+": a site is typed from it to the scheme's right, from the scheme's left
          // where that leaves too little for an address.
          rect = {layout.boardRight - it.rect.left >= kTypeRoom ? it.rect.left : layout.boardLeft, it.rect.top,
                  layout.boardRight, it.rect.top + kTag};
        } else if (anchor == UiCommand::ChipMenu) {
          // A chip: what's in it, or its name, across the scheme on its line.
          rect = {layout.boardLeft, it.rect.top, layout.boardRight, it.rect.top + kTag};
        }
        if (anchor == UiCommand::AddOwnServer && it.kind == Kind::Chip) {
          // The last of the add keys: the address is typed over the card's head, from its left line to
          // its right one - the label, the "+" and the keys are under the box.
          for (const Item& card : layout.items) {
            if (card.kind == Kind::Card && Contains(card.rect, it.rect.left, it.rect.top)) {
              rect = {card.rect.left + 20, it.rect.top, card.rect.right - 20, it.rect.bottom};
              break;
            }
          }
        }
        const bool onScheme = anchor == UiCommand::BoardAdd || anchor == UiCommand::ChipMenu;
        if (it.kind == Kind::Find) {
          EditInWell(it, onEnter, index, initial);
        } else if (anchor == UiCommand::LanChipMenu || anchor == UiCommand::LanAdd) {
          EditRow(it, onEnter, index, initial);
        } else if (anchor == UiCommand::OwnPassword) {  // the box after the plate's lock and kSecretLabel
          const D2D1_RECT_F plate = SecretPlate(layout.items, it);
          const float label = plate.left + 40 + painter.BodyWidth(kSecretLabel) + 8;
          BeginEdit({label, plate.top, plate.right - 6, plate.bottom}, onEnter, index, initial, digitsOnly);
          if (edit.box) {
            in.edit = plate;
            in.editSecret = true;
            in.editScrolls = it.scrolls;
            InvalidateRect(hwnd, nullptr, FALSE);
          }
        } else if (onScheme) {  // the box sits 4 inside a plate of its own (Interaction::edit)
          BeginEdit({rect.left + 4, rect.top, rect.right - 4, rect.bottom}, onEnter, index, initial, digitsOnly);
          if (edit.box) {
            in.edit = rect;
            in.editWay = anchor == UiCommand::BoardAdd ? index : it.rail;
            InvalidateRect(hwnd, nullptr, FALSE);
          }
        } else {
          BeginEdit(rect, onEnter, index, initial, digitsOnly);
        }
        AnchorEdit(it);
        return;
      }
    }
  }

  // The box just opened lies over `it`; on a configuration's page it's that one's.
  void AnchorEdit(const Item& it) {
    if (!edit.box) {
      return;
    }
    RECT box{};
    GetWindowRect(edit.box.get(), &box);
    MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&box), 2);
    edit.over = EditAnchor{.kind = it.kind,
                           .action = it.action,
                           .command = it.command,
                           .index = it.index,
                           .top = it.rect.top,
                           .boxTop = static_cast<int>(box.top)};
    if (page == UiPage::Profile && edit.index >= 0 && edit.index == ProfileNow(openProfile)) {
      edit.profile = openProfile;
    }
  }

  // The page laid anew - a banner came or went, a line grew: the box goes along with what it lies over. It stayed
  // where it was, over another line.
  void PlaceEdit() {
    if (!edit.box || !edit.over) {
      return;
    }
    const EditAnchor& over = *edit.over;
    const int index = edit.profile.empty() || over.index != edit.index ? over.index : ProfileNow(edit.profile);
    const auto it = std::find_if(layout.items.begin(), layout.items.end(), [&](const Item& item) {
      return item.kind == over.kind && item.action == over.action && item.command == over.command && item.index == index;
    });
    if (it == layout.items.end()) {
      return;
    }
    const int top = over.boxTop + static_cast<int>(std::lround((it->rect.top - over.top) * static_cast<float>(Dpi()) / 96.0f));
    RECT box{};
    GetWindowRect(edit.box.get(), &box);
    MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&box), 2);
    if (box.top == top) {
      return;
    }
    if (in.edit) {
      const float by = static_cast<float>(top - box.top) * 96.0f / static_cast<float>(Dpi());
      in.edit->top += by;
      in.edit->bottom += by;
    }
    SetWindowPos(edit.box.get(), nullptr, box.left, top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
  }

  // Where the configuration `id` is in the list now: a menu pumps messages, and the list may have changed
  // while it was open. -1: gone.
  int ProfileNow(const std::string& id) const {
    const auto found = std::find_if(content.profiles.begin(), content.profiles.end(),
                                    [&](const UiProfile& p) { return p.id == id; });
    return found == content.profiles.end() ? -1 : static_cast<int>(found - content.profiles.begin());
  }

  // The Menu key, Shift+F10: the menu of what's in focus, as a right click on it.
  void FocusedMenu() {
    if (in.focus < 0 || static_cast<std::size_t>(in.focus) >= layout.items.size()) {
      return;
    }
    const D2D1_RECT_F& rect = layout.items[static_cast<std::size_t>(in.focus)].rect;
    const float scale = static_cast<float>(Dpi()) / 96.0f;
    POINT at{static_cast<LONG>((rect.left + std::min(24.0f, (rect.right - rect.left) / 2)) * scale),
             static_cast<LONG>((rect.top + rect.bottom) / 2 * scale)};
    ClientToScreen(hwnd, &at);
    ItemMenu(at);
  }

  // Right-click on an item: what can be done with it - a server, a
  // configuration, a check, a program, the exit, a field. The row
  // under a "?" or a button counts; nothing for the rest.
  void ItemMenu(POINT screen) {
    POINT client = screen;
    ScreenToClient(hwnd, &client);
    const float x = ToDip(client.x);
    const float y = ToDip(client.y);
    const Item* found = nullptr;
    for (std::size_t i = layout.items.size(); i-- > 0;) {
      const Item& it = layout.items[i];
      const bool rowKind = it.kind == Kind::Way || it.kind == Kind::ProfileRow || it.kind == Kind::CheckRow ||
                           it.kind == Kind::Switch || it.kind == Kind::AppRow ||
                           it.kind == Kind::Field || it.kind == Kind::ServerCard || it.kind == Kind::Power ||
                           it.kind == Kind::ServerGroup || (it.kind == Kind::Choice && (it.lone || it.profile >= 0));
      if (rowKind && Contains(it.rect, x, y) && (!it.scrolls || (y >= layout.viewTop && y < layout.viewBottom))) {
        found = &it;
        break;
      }
    }
    if (found == nullptr) {
      return;
    }
    const Item item = *found;  // a copy: a command may relayout
    UiArgs args;
    args.index = item.index;
    args.sub = item.sub;
    args.owner = hwnd;
    args.anchor = screen;
    wil::unique_hmenu menu(CreatePopupMenu());
    if (!menu) {
      return;
    }
    const auto add = [&](UINT id, const std::wstring& text, bool enabled = true) {
      AppendMenuW(menu.get(), enabled ? MF_STRING : MF_STRING | MF_GRAYED, id, MenuText(text).c_str());
    };
    const auto separator = [&] { AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr); };
    const auto at = [](const auto& list, int i) { return i >= 0 && static_cast<std::size_t>(i) < list.size(); };
    std::wstring name = item.text;  // what "copy the name" copies
    std::wstring ip;
    const UiProfile* profile = nullptr;
    switch (item.kind) {
      case Kind::Choice:  // a lone way's server (`lone`): the head is its way's row
      case Kind::Way: {
        // Only a Hysteria 2 way has a menu: its bandwidth - every Hysteria 2
        // way's (RoutingSettings::hysteriaMbps), the one set ticked. On the
        // server's head it read as the server's own, whichever way it showed
        // (03.12.2026) - but a lone way's head (`lone`) is that way's row, with
        // none under it. The rest went (17.10.2026, he saw no use): picking is
        // the row's click, the latency the stopwatch's.
        // One's own server has no configuration's head over it (wf-spec 20): the way to it is here.
        const bool headed = item.kind == Kind::Choice && at(content.profiles, item.profile);
        if (headed) {
          profile = &content.profiles[static_cast<std::size_t>(item.profile)];
          args.index = item.profile;
          add(kMenuOpen, L"Открыть конфигурацию");
          if (profile->subscription) {
            add(kMenuRefresh, L"Обновить подписку");
          }
        }
        const auto i = static_cast<std::size_t>(item.index);
        if (item.command != UiCommand::SetProtocol || item.index < 0 || i >= content.protocolTitles.size() ||
            !content.protocolTitles[i].starts_with(L"Hysteria 2") || (item.kind == Kind::Choice && !item.lone)) {
          if (!headed) {
            return;
          }
          break;
        }
        if (headed) {
          separator();
        }
        AppendMenuW(menu.get(), MF_STRING | MF_GRAYED, 0, L"Полоса Hysteria 2 (на все её серверы)");
        separator();
        for (std::size_t s = 0; s < kHysteriaSpeeds.size(); ++s) {
          const int speed = kHysteriaSpeeds.at(s);
          const std::wstring text = speed == 0 ? std::wstring(L"Авто — подбирает сама (BBR)")
                                               : std::format(L"Постоянно {} Мбит/с (Brutal)", speed);
          AppendMenuW(menu.get(), MF_STRING | (speed == content.routing.hysteriaMbps ? MF_CHECKED : 0U),
                      kMenuHysteriaSpeed + static_cast<UINT>(s), text.c_str());
        }
        separator();
        AppendMenuW(menu.get(), MF_STRING | MF_GRAYED, 0, L"Brutal шлёт ровно с этой скоростью и не сбавляет");
        AppendMenuW(menu.get(), MF_STRING | MF_GRAYED, 0, L"при потерях: не ставь больше скорости своего канала.");
        break;
      }
      case Kind::ProfileRow:
        if (item.action != ItemAction::OpenProfile || !at(content.profiles, item.index)) {
          return;
        }
        profile = &content.profiles[static_cast<std::size_t>(item.index)];
        add(kMenuOpen, L"Открыть");
        add(kMenuToggle, profile->enabled ? L"Выключить" : L"Включить");
        if (profile->subscription) {
          add(kMenuRefresh, L"Обновить");
          if (profile->heldBack) {
            add(kMenuRefreshDirect, L"Скачать напрямую (сервер увидит IP)…");
          }
          add(kMenuCopyLink, L"Копировать ссылку");
        }
        add(kMenuRename, L"Переименовать");
        separator();
        add(kMenuRemove, L"Удалить…");
        break;
      case Kind::Switch:  // a server on its configuration's page
        if (item.command != UiCommand::ToggleServer) {
          return;
        }
        // The config's name for it, where the row says the protocol instead.
        if (at(content.profiles, item.index) &&
            at(content.profiles[static_cast<std::size_t>(item.index)].servers, item.sub)) {
          const UiServer& server = content.profiles[static_cast<std::size_t>(item.index)].servers[static_cast<std::size_t>(item.sub)];
          name = server.tag.empty() ? server.name : server.tag;
        }
        add(kMenuCopyName, L"Копировать имя");
        break;
      case Kind::ServerGroup:  // a configuration over its servers: to it, and a subscription's fresh list
        if (!at(content.profiles, item.sub)) {
          return;
        }
        profile = &content.profiles[static_cast<std::size_t>(item.sub)];
        args.index = item.sub;
        add(kMenuOpen, L"Открыть конфигурацию");
        if (profile->subscription) {
          add(kMenuRefresh, L"Обновить подписку");
        }
        break;
      case Kind::CheckRow: {
        add(kMenuRun, L"Проверить снова", !content.checksRunning);
        separator();
        add(kMenuCopyResult, L"Копировать результат", item.index > 1);
        add(kMenuCopyAll, L"Копировать все результаты");
        break;
      }
      case Kind::AppRow:
        add(kMenuRemove, L"Убрать из списка");
        add(kMenuCopyName, L"Копировать имя");
        break;
      case Kind::ServerCard:
        add(kMenuOpen, L"Выбрать сервер…", item.enabled);
        add(kMenuTestDelays, L"Замерить заново", true);
        add(kMenuCheckProtection, L"Проверить защиту от утечек", content.on && !content.checksRunning);
        separator();
        add(kMenuCopyIp, content.exitIp.empty() ? std::wstring(L"Копировать IP выхода")
                                                : L"Копировать IP выхода: " + content.exitIp,
            !content.exitIp.empty());
        add(kMenuToggleExitIp, content.hideExitIp ? L"Показывать IP" : L"Скрыть IP");
        ip = content.exitIp;
        break;
      case Kind::Field:
        add(kMenuCopyValue, L"Копировать «" + item.detail + L"»", !item.detail.empty());
        break;
      case Kind::Power:
        // The case's click stays the switch: the rest of it here - the red
        // packets the spiral throws out, whose they were.
        add(kMenuBlockedApps, L"Кто обращается к закрытому…", content.on);
        break;
      default: return;
    }
    const std::string profileId = profile != nullptr ? profile->id : std::string();
    const auto command = static_cast<UINT>(TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                                                          screen.x, screen.y, 0, hwnd, nullptr));
    if (command >= kMenuHysteriaSpeed && command < kMenuHysteriaSpeed + kHysteriaSpeeds.size()) {
      args.index = kHysteriaSpeeds.at(command - kMenuHysteriaSpeed);
      onCommand(UiCommand::SetHysteriaMbps, args);
      return;
    }
    if (profile != nullptr) {
      args.index = ProfileNow(profileId);
      if (args.index < 0) {
        return;
      }
      profile = &content.profiles[static_cast<std::size_t>(args.index)];
    }
    switch (command) {
      case kMenuTestDelays:
        // Only a round that starts: one asked for with the VPN off stayed set and the next round of
        // its own re-sorted the list under his pointer.
        reorderAfterTest = reorderAfterTest || content.canTestDelays;
        onCommand(UiCommand::TestDelays, args);
        break;
      case kMenuCheckProtection:
        args.index = static_cast<int>(kCheckExit);
        onCommand(UiCommand::RunChecks, args);
        break;
      case kMenuCopyName: PutOnClipboard(hwnd, name); break;
      case kMenuCopyIp: PutOnClipboard(hwnd, ip); break;
      case kMenuCopyValue: PutOnClipboard(hwnd, item.detail); break;
      case kMenuOpen:
        if (item.kind == Kind::ServerCard) {
          Go(UiPage::Servers);
        } else if (profile != nullptr) {
          openProfile = profile->id;
          Go(UiPage::Profile);
        }
        break;
      case kMenuToggle:
        onCommand(UiCommand::ToggleProfile, args);
        break;
      case kMenuRefresh: onCommand(UiCommand::RefreshProfile, args); break;
      case kMenuRefreshDirect: onCommand(UiCommand::RefreshDirect, args); break;
      case kMenuCopyLink: onCommand(UiCommand::CopyProfileLink, args); break;
      case kMenuRename:
        if (profile != nullptr) {
          const std::wstring current = profile->name;
          openProfile = profile->id;
          Go(UiPage::Profile);
          EditOver(UiCommand::RenameProfile, args.index, UiCommand::RenameProfile, current, false);
        }
        break;
      case kMenuRemove:
        onCommand(item.kind == Kind::AppRow ? UiCommand::RemoveApp : UiCommand::RemoveProfile, args);
        break;
      case kMenuRun:
        args.index = item.sub;
        onCommand(UiCommand::RunChecks, args);
        break;
      case kMenuCopyResult:
        if (at(content.checks, item.sub)) {
          PutOnClipboard(hwnd, CheckText(content.checks[static_cast<std::size_t>(item.sub)]));
        }
        break;
      case kMenuCopyAll: {
        std::wstring all;
        for (const UiCheck& check : content.checks) {
          all += CheckText(check) + L"\r\n";
        }
        PutOnClipboard(hwnd, all);
        break;
      }
      case kMenuToggleExitIp: onCommand(UiCommand::ToggleExitIp, args); break;
      case kMenuBlockedApps: onCommand(UiCommand::BlockedApps, args); break;
      default: break;
    }
  }

  // A check as text: "Утечка DNS: i3D.net (DE) — резолверы не в России."
  static std::wstring CheckText(const UiCheck& check) {
    std::wstring text = check.title + L": " + (check.status == UiCheck::Status::NotRun ? L"не проверялось" : check.summary);
    if (!check.detail.empty()) {
      text += L" — " + check.detail;
    }
    return text;
  }

  void Go(UiPage p) {
    LeaveEdit();
    if (page == UiPage::Config && p != UiPage::Config && !LeaveCode(p)) {
      return;  // asked first: the text isn't saved
    }
    // A configuration opened from anywhere: the list's tab is the one it is on, so "Назад" lands by it;
    // back from it, the one it is on now (its "Мой сервер" switched there).
    if (p == UiPage::Profile || (p == UiPage::Subscription && page == UiPage::Profile)) {
      const auto opened = std::find_if(content.profiles.begin(), content.profiles.end(),
                                       [&](const UiProfile& it) { return it.id == openProfile; });
      if (opened != content.profiles.end()) {
        profileTab = opened->ownHost.empty() ? 0 : 1;
      }
    }
    if (p != page) {
      if (page == UiPage::Logs) {
        if (p == UiPage::Settings && logFrom == UiPage::Settings) {
          SetStop(UiStop::Internet, true);  // back to the board it was opened from
        }
        logFrom = UiPage::Overview;  // left; the next way in is the board's "ещё N" only if it says so
      }
      if (page == UiPage::Share || p == UiPage::Share) {  // the code under its cover again, the first link
        sharePick = 0;
        shareShown = false;
      }
      if (page == UiPage::Settings) {  // their road again, no card of it
        SetStop(UiStop::None, true);
      }
      page = p;
      scroll = 0;
      in.focus = -1;
      in.pressed = -1;
      Fit();  // the page's size
    }
    Relayout();
    KickVitrine();  // back on the overview, the case's idle life starts again
  }

  // The settings' stop whose card is open, or none. Opened from the road alone, it unfolds and folds back; from one
  // stop to another the light slides over (Slip); opened from elsewhere (`still`), it's there at once.
  // The kill switch's lid is down again: its card was turned away from.
  void SetStop(UiStop to, bool still) {
    if (lidUp) {
      lidUp = false;
      KillTimer(hwnd, kLidTimer);
    }
    if (still) {
      stopMove.known = false;
      slide.reset();
    } else {
      Slip(to);
    }
    smartOpen = smartOpen && !still && to == UiStop::None;  // the scheme opened anew: folded (not while it folds away)
    stopLast = to != UiStop::None ? to : stop;
    stop = to;
    StampContent();
    NoteFolds();
  }

  // The settings with this stop's card open, from any page - or from another stop's card, the road in sight again.
  void GoStop(UiStop to) {
    logFrom = UiPage::Overview;  // from the board's log too: to this stop, not back to the board
    if (page != UiPage::Settings) {
      SetStop(to, true);
    } else if (to != stop) {
      SetStop(to, false);
      scroll = 0;
    }
    Go(UiPage::Settings);
  }

  void Activate(const Item& item) {
    switch (item.action) {
      case ItemAction::None:
      case ItemAction::Hint: return;
      case ItemAction::Page: Go(static_cast<UiPage>(item.index)); return;
      case ItemAction::EditName:
        if (item.index >= 0 && static_cast<std::size_t>(item.index) < content.profiles.size()) {
          EditOver(UiCommand::RenameProfile, item.index, UiCommand::RenameProfile,
                   content.profiles[static_cast<std::size_t>(item.index)].name, false);
        }
        return;
      case ItemAction::OpenProfile:
        if (item.index >= 0 && static_cast<std::size_t>(item.index) < content.profiles.size()) {
          openProfile = content.profiles[static_cast<std::size_t>(item.index)].id;
          Go(UiPage::Profile);
        }
        return;
      case ItemAction::ProfileTab:
        if (std::clamp(item.index, 0, 1) != profileTab) {
          profileTab = std::clamp(item.index, 0, 1);
          scroll = 0;
          in.pressed = -1;
          Relayout();
        }
        return;
      case ItemAction::LogFilter:
        log.filter = std::clamp(item.index, 0, kLogFilters - 1);
        log.only.clear();
        log.onlyTitle.clear();
        log.Rebuild();
        log.follow = true;
        ClampLog();
        Relayout();
        return;
      case ItemAction::CopyLogs:
        PutOnClipboard(hwnd, LogText(item.index != 1 && log.HasSelection()));
        return;
      case ItemAction::LogMore: LogMoreMenu(item.rect); return;
      case ItemAction::FindLog:
        EditInWell(item, UiCommand::RenameProfile, -1, log.search);
        edit.search = true;
        AnchorEdit(item);
        return;
      case ItemAction::RouteLog:  // the routing board's "ещё N": the log, the sites of that way only
        log.route = item.index == kBucketDirect  ? LogRoute::Direct
                    : item.index == kBucketBlock ? LogRoute::Block
                    : item.index == kBucketWarp  ? LogRoute::Warp
                                                 : LogRoute::Proxy;
        log.only.clear();
        log.onlyTitle.clear();
        log.search.clear();
        log.filter = 0;
        log.anchor = log.caret = -1;
        log.follow = true;
        log.Rebuild();
        ClampLog();
        logFrom = page == UiPage::Settings ? UiPage::Settings : UiPage::Overview;
        Go(UiPage::Logs);
        return;
      case ItemAction::LogOnly: ToggleLogOnly(item.index == 1); return;
      case ItemAction::LogServer: Go(UiPage::Servers); return;
      case ItemAction::LogRaw:
        logRawOpen = !logRawOpen;
        Relayout();
        return;
      case ItemAction::LogSite: {
        const float scale = static_cast<float>(Dpi()) / 96.0f;
        POINT at{static_cast<LONG>(item.rect.left * scale), static_cast<LONG>(item.rect.bottom * scale)};
        ClientToScreen(hwnd, &at);
        RouteLogSite(at);
        return;
      }
      case ItemAction::PauseLogs:
        log.paused = !log.paused;
        if (!log.paused) {
          AddLogs(std::exchange(log.held, {}), false);
        }
        Relayout();
        return;
      case ItemAction::SaveLogs: SaveLogs(); return;
      case ItemAction::ProfileMore: ProfileMoreMenu(item); return;
      case ItemAction::ToggleAdd:
        addOpen = !addOpen;
        NoteFolds();
        Relayout();
        return;
      case ItemAction::ToggleSmart:
        smartOpen = !smartOpen;
        Relayout();
        return;
      case ItemAction::ToggleServer: {
        const auto at = std::find_if(serverFolds.begin(), serverFolds.end(),
                                     [&](const auto& entry) { return entry.first == item.text2; });
        if (at != serverFolds.end()) {
          at->second = item.index == 0;
        } else {
          serverFolds.emplace_back(item.text2, item.index == 0);
        }
        Relayout();
        return;
      }
      case ItemAction::Hide: PostMessageW(hwnd, WM_CLOSE, 0, 0); return;
      case ItemAction::Answer: Answer(item.index); return;
      case ItemAction::LiftLid:  // the switch under it takes the next click, for a while
        lidUp = true;
        SetTimer(hwnd, kLidTimer, kLidUpMs, nullptr);
        Relayout();
        return;
      case ItemAction::SharePick:
        sharePick = item.index;
        Relayout();
        return;
      case ItemAction::ShareReveal:
        shareShown = !shareShown;
        Relayout();
        return;
      case ItemAction::PickStop: {
        const auto to = static_cast<UiStop>(std::clamp(item.index, 0, kUiStops));
        SetStop(to == stop ? UiStop::None : to, false);
        Relayout();
        return;
      }
      case ItemAction::OpenStop: GoStop(static_cast<UiStop>(std::clamp(item.index, 0, kUiStops))); return;
      case ItemAction::Command: break;
    }
    // "Поделиться" on a configuration's page: its links read (main.cpp), the page they'll be on opened.
    const bool toShare = item.command == UiCommand::OwnShare && page != UiPage::Share;
    if (item.command == UiCommand::SaveConfigText) {  // the page's own text: checked here, handed over by SaveCode
      SaveCode();
      return;
    }
    if (item.command == UiCommand::ToggleKillSwitch && lidUp) {  // turned: the lid shuts over it again
      lidUp = false;
      KillTimer(hwnd, kLidTimer);
    }
    UiArgs args;
    args.index = item.target >= 0 ? item.target : item.index;
    args.sub = item.sub;
    args.owner = hwnd;
    const float scale = static_cast<float>(Dpi()) / 96.0f;
    // Under the row's text, in by an instrument's name too: the DNS's menu opened on the card's edge.
    POINT anchor{static_cast<LONG>((item.rect.left + item.indent) * scale), static_cast<LONG>(item.rect.bottom * scale)};
    ClientToScreen(hwnd, &anchor);
    args.anchor = anchor;
    const bool addKey = item.kind == Kind::Chip && !item.glyph.empty();  // an add key: the keys roll back after it
    if (item.command == UiCommand::ExportConfig) {
      args.text = CodeText();  // what's on the page, saved or not
    }
    if (item.command == UiCommand::TestDelays && content.canTestDelays) {
      reorderAfterTest = true;  // asked for and started: its end re-sorts the servers (Update)
    }
    onCommand(item.command, args);  // (it may lay the page out anew: `item` is not used past it)
    if (toShare) {
      Go(UiPage::Share);
      return;
    }
    if (addKey && addOpen) {
      addOpen = false;
      NoteFolds();
      Relayout();
    }
  }

  // As the core wrote them (CRLF), oldest first. Selected: all the lines of the selected rows (a row
  // of kinds together is all of its kind's, LogView::LinesOf). Else what's shown - every line while
  // nothing narrows it, or `everything` - under a line with the date the lines' times are of and
  // what was shown (the lines have the time only).
  std::wstring LogText(bool selectedOnly, bool everything = false) const {
    std::wstring text;
    if (selectedOnly) {
      for (const int line : log.LinesOf(true)) {
        text += log.lines[static_cast<std::size_t>(line)];
        text += L"\r\n";
      }
      return text;
    }
    SYSTEMTIME now{};
    GetLocalTime(&now);
    text = std::format(L"Журнал Sovereign, {:02}.{:02}.{:04} {:02}:{:02}", now.wDay, now.wMonth, now.wYear, now.wHour,
                       now.wMinute);
    const bool narrowed = !everything && log.Narrowed();
    if (narrowed) {
      std::wstring what;
      const auto add = [&what](const std::wstring& part) { what += what.empty() ? part : L", " + part; };
      if (!log.only.empty()) {
        add(L"только «" + log.onlyTitle + L"»");
      } else if (log.filter > 0) {
        add(kLogFilterNames[log.filter]);
      }
      if (log.route != LogRoute::None) {
        add(log.route == LogRoute::Direct  ? L"сайты напрямую"
            : log.route == LogRoute::Proxy ? L"сайты через VPN"
            : log.route == LogRoute::Block ? L"заблокированные сайты"
                                           : L"сайты через WARP");
      }
      if (!log.search.empty()) {
        add(L"с «" + log.search + L"»");
      }
      text += L" · показано: " + what;
    }
    text += L"\r\n\r\n";
    if (narrowed) {
      for (const int line : log.LinesOf(false)) {
        text += log.lines[static_cast<std::size_t>(line)];
        text += L"\r\n";
      }
      return text;
    }
    for (const std::wstring& line : log.lines) {
      text += line;
      text += L"\r\n";
    }
    return text;
  }

  // "Только такие": the picked row's kind, its lines one by one; again (or `back`, the header's way
  // back - with a way's sites too): all the rows.
  void ToggleLogOnly(bool back) {
    if (!log.only.empty() || back) {
      log.only.clear();
      log.onlyTitle.clear();
      log.route = LogRoute::None;
      log.follow = true;
    } else if (log.HasSelection()) {
      const LogEvent& event = log.Event(log.caret);
      log.only = event.key;
      log.onlyTitle = log.Title(log.caret);
      log.follow = true;
    }
    log.Rebuild();
    ClampLog();
    Relayout();
  }

  // The window's copy only: the service keeps its own, the next lines come.
  void ClearLogs() {
    log.Clear();
    log.held.clear();
    log.only.clear();
    log.onlyTitle.clear();
    log.anchor = log.caret = -1;
    log.follow = true;
    log.Rebuild();
    ClampLog();
    Relayout();
  }

  // "Сохранить в файл…" - what's shown, said so while it's not all - and then the whole log too.
  void AppendSaveItems(HMENU menu, UINT flags) const {
    if (log.Narrowed()) {
      AppendMenuW(menu, flags, kLogMenuSave, L"Сохранить показанное…");
      AppendMenuW(menu, flags, kLogMenuSaveAll, L"Сохранить весь журнал…");
    } else {
      AppendMenuW(menu, flags, kLogMenuSave, L"Сохранить в файл…");
    }
  }

  // The "⋯" key's menu, under it: save, how much the core writes, clear.
  void LogMoreMenu(D2D1_RECT_F key) {
    wil::unique_hmenu menu(CreatePopupMenu());
    if (!menu) {
      return;
    }
    const float scale = static_cast<float>(Dpi()) / 96.0f;
    POINT at{static_cast<LONG>(key.right * scale), static_cast<LONG>(key.bottom * scale)};
    ClientToScreen(hwnd, &at);
    const std::wstring level =
        L"Подробность записи: " + (content.logLevel.empty() ? std::wstring(L"авто") : content.logLevel) + L"…";
    const UINT some = log.lines.empty() ? MF_STRING | MF_GRAYED : MF_STRING;
    AppendSaveItems(menu.get(), some);
    AppendMenuW(menu.get(), MF_STRING, kLogMenuLevel, level.c_str());
    AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu.get(), some, kLogMenuClear, L"Очистить");
    const auto command = static_cast<UINT>(
        TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTALIGN | TPM_TOPALIGN, at.x, at.y, 0, hwnd, nullptr));
    switch (command) {
      case kLogMenuSave: SaveLogs(); break;
      case kLogMenuSaveAll: SaveLogs(true); break;
      case kLogMenuLevel: {
        UiArgs args;
        args.owner = hwnd;
        args.anchor = at;
        onCommand(UiCommand::ChooseLogLevel, args);
        break;
      }
      case kLogMenuClear: ClearLogs(); break;
      default: break;
    }
  }

  // A configuration's "Ещё", under the key: what's done with it now and then. Its words are the
  // right-click menu's on the list (ItemMenu), its server's owner and support by them.
  void ProfileMoreMenu(const Item& key) {
    if (key.index < 0 || static_cast<std::size_t>(key.index) >= content.profiles.size()) {
      return;
    }
    const UiProfile profile = content.profiles[static_cast<std::size_t>(key.index)];  // a copy: the menu pumps messages
    wil::unique_hmenu menu(CreatePopupMenu());
    if (!menu) {
      return;
    }
    const auto add = [&](UINT id, const wchar_t* text, UINT state = MF_ENABLED) {
      AppendMenuW(menu.get(), MF_STRING | state, id, text);
    };
    const bool own = !profile.ownHost.empty();
    if (profile.subscription) {
      add(kMenuCopyLink, L"Копировать ссылку");
      add(kMenuSupport,
          content.reportPending ? L"Проверяю серверы…"
          : profile.support     ? L"Написать в поддержку"
                                : L"Отчёт для поддержки",
          content.reportPending ? MF_GRAYED : MF_ENABLED);
      if (profile.heldBack) {
        add(kMenuRefreshDirect, L"Скачать напрямую (сервер увидит IP)…");
      }
      if (profile.edited || profile.waiting) {
        add(kMenuRevert, L"Вернуть конфиг как в подписке");
      }
    }
    if (profile.subscription || own) {
      add(kMenuRename, L"Переименовать");
    }
    // Which tab it's on (12.11.2026): a server of one's own is on "Мои серверы", a subscription from it too.
    if (profile.subscription || own || !profile.servers.empty()) {
      add(kMenuOwnServer, L"Это мой сервер", own ? MF_CHECKED : MF_UNCHECKED);
    }
    AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
    // Said as what it is: a server of one's own only leaves the list, the server and its VPN stay.
    add(kMenuRemove, own                    ? L"Убрать из списка…"
                     : profile.subscription ? L"Удалить подписку…"
                                            : L"Удалить конфиг…");
    const float scale = static_cast<float>(Dpi()) / 96.0f;
    POINT at{static_cast<LONG>(key.rect.right * scale), static_cast<LONG>(key.rect.bottom * scale)};
    ClientToScreen(hwnd, &at);
    const auto command = static_cast<UINT>(
        TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTALIGN | TPM_TOPALIGN, at.x, at.y, 0, hwnd, nullptr));
    UiArgs args;
    args.index = ProfileNow(profile.id);
    args.owner = hwnd;
    args.anchor = at;
    if (args.index < 0) {
      return;
    }
    switch (command) {
      case kMenuCopyLink: onCommand(UiCommand::CopyProfileLink, args); break;
      case kMenuSupport: onCommand(UiCommand::SupportReport, args); break;
      case kMenuRefreshDirect: onCommand(UiCommand::RefreshDirect, args); break;
      case kMenuRevert: onCommand(UiCommand::RevertConfig, args); break;
      case kMenuRename:
        EditOver(UiCommand::RenameProfile, args.index, UiCommand::RenameProfile, profile.name, false);
        break;
      case kMenuOwnServer: onCommand(UiCommand::ToggleOwnServer, args); break;
      case kMenuRemove: onCommand(UiCommand::RemoveProfile, args); break;
      default: break;
    }
  }

  // Ctrl+C: the selected lines, or all shown if none are.
  void CopyLogs() { PutOnClipboard(hwnd, LogText(log.HasSelection())); }

  void SelectAllLogs() {
    if (log.Count() > 0) {
      log.anchor = 0;
      log.caret = log.Count() - 1;
      Relayout();
    }
  }

  // What's shown (or `everything`) into a text file the user picks (UTF-8, CRLF): LogText's.
  void SaveLogs(bool everything = false) {
    std::wstring path;
    try {
      const auto dialog = wil::CoCreateInstance<IFileSaveDialog>(CLSID_FileSaveDialog);
      const COMDLG_FILTERSPEC filter{L"Текст", L"*.txt"};
      THROW_IF_FAILED(dialog->SetFileTypes(1, &filter));
      THROW_IF_FAILED(dialog->SetDefaultExtension(L"txt"));
      SYSTEMTIME now{};
      GetLocalTime(&now);
      const std::wstring name = std::format(L"sovereign-log-{:04}{:02}{:02}-{:02}{:02}.txt", now.wYear, now.wMonth,
                                            now.wDay, now.wHour, now.wMinute);
      THROW_IF_FAILED(dialog->SetFileName(name.c_str()));
      const HRESULT shown = dialog->Show(hwnd);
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
    const std::wstring text = LogText(false, everything);
    std::string utf8;
    if (!text.empty()) {
      const int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr,
                                        nullptr);
      utf8.resize(static_cast<std::size_t>(n));
      WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), n, nullptr, nullptr);
    }
    std::ofstream out(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
    out << utf8;
    out.close();  // a disk that is full says so here
    if (out.fail()) {
      UiQuestion note;
      note.title = L"Не удалось записать файл";
      note.text = L"Может быть, папка только для чтения или файл открыт в другой программе. Попробуй сохранить в другое место.";
      note.yes = L"Понятно";
      note.no.clear();
      note.tone = UiQuestion::Tone::Warning;
      Ask(std::move(note), nullptr);
    }
  }

  // The selected row's site, sent each of the ways but the one it went (WARP's while it's on) - as
  // the routing board's "+" would; the way it went is ticked and does nothing.
  void AppendSiteWays(HMENU menu) const {
    const LogEvent* event = log.HasSelection() ? &log.Event(log.caret) : nullptr;
    const std::wstring* site = event != nullptr ? SiteOf(*event) : nullptr;
    if (site == nullptr) {
      return;
    }
    const auto way = [&](int bucket, LogRoute route, const wchar_t* text) {
      AppendMenuW(menu, event->route == route ? MF_STRING | MF_CHECKED | MF_GRAYED : MF_STRING,
                  kLogMenuWay + static_cast<UINT>(bucket), text);
    };
    way(kBucketDirect, LogRoute::Direct, L"Открывать напрямую");
    way(kBucketProxy, LogRoute::Proxy, L"Открывать через VPN");
    if (content.routing.warp) {
      way(kBucketWarp, LogRoute::Warp, L"Открывать через WARP");
    }
    way(kBucketBlock, LogRoute::Block, L"Блокировать");
  }

  // A menu's pick of AppendSiteWays: the rule added, the card says so while it shows that line.
  bool RouteSiteFrom(UINT command) {
    if (command < kLogMenuWay || command > kLogMenuWay + kBucketWarp || !log.HasSelection()) {
      return false;
    }
    const std::wstring* site = SiteOf(log.Event(log.caret));
    if (site == nullptr) {
      return true;
    }
    const int bucket = static_cast<int>(command - kLogMenuWay);
    const std::wstring name = *site;  // (the command may rebuild the log)
    logNote = std::format(L"Правило добавлено: {} теперь {} («Настройки» → «Интернет»)", name,
                          kWayWords.at(static_cast<std::size_t>(bucket)));
    logNoteLine = log.Pin();
    UiArgs args;
    args.index = bucket;
    args.text = name;
    args.owner = hwnd;
    onCommand(UiCommand::BoardSiteText, args);
    Relayout();
    return true;
  }

  // The card's "Направить…": the ways, under the key.
  void RouteLogSite(POINT at) {
    wil::unique_hmenu menu(CreatePopupMenu());
    if (!menu) {
      return;
    }
    AppendSiteWays(menu.get());
    const auto command = static_cast<UINT>(
        TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_LEFTALIGN | TPM_TOPALIGN, at.x, at.y, 0, hwnd, nullptr));
    RouteSiteFrom(command);
  }

  // Right-click on the log: what can be done with its lines. A click on a
  // line outside the selection selects it first.
  void LogMenu(POINT screen) {
    POINT client = screen;
    ScreenToClient(hwnd, &client);
    if (const int line = LogLineAt(client, false); line >= 0 && InLog(client) && !log.Selected(line)) {
      log.anchor = log.caret = line;
      Relayout();
    }
    wil::unique_hmenu menu(CreatePopupMenu());
    if (!menu) {
      return;
    }
    const UINT any = log.Count() > 0 ? MF_STRING : MF_STRING | MF_GRAYED;
    const bool one = log.HasSelection() && log.anchor == log.caret;
    // What the picked row is about first: its site another way, its kind alone, its server.
    if (one) {
      const int before = GetMenuItemCount(menu.get());
      AppendSiteWays(menu.get());
      AppendMenuW(menu.get(), MF_STRING, kLogMenuOnly, log.only.empty() ? L"Только такие" : L"Все записи");
      if (log.AboutWay(log.caret)) {
        AppendMenuW(menu.get(), MF_STRING, kLogMenuServer, L"Показать сервер");
      }
      if (GetMenuItemCount(menu.get()) > before) {
        AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
      }
    }
    AppendMenuW(menu.get(), log.HasSelection() ? MF_STRING : MF_STRING | MF_GRAYED, kLogMenuCopy,
                L"Копировать\tCtrl+C");
    AppendMenuW(menu.get(), any, kLogMenuCopyAll, log.Narrowed() ? L"Копировать показанное" : L"Копировать всё");
    AppendMenuW(menu.get(), any, kLogMenuSelectAll, L"Выделить всё\tCtrl+A");
    AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
    AppendSaveItems(menu.get(), any);
    AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu.get(), log.lines.empty() ? MF_STRING | MF_GRAYED : MF_STRING, kLogMenuClear, L"Очистить");
    const auto command = static_cast<UINT>(TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                                                          screen.x, screen.y, 0, hwnd, nullptr));
    if (RouteSiteFrom(command)) {
      return;
    }
    switch (command) {
      case kLogMenuCopy: PutOnClipboard(hwnd, LogText(true)); break;
      case kLogMenuCopyAll: PutOnClipboard(hwnd, LogText(false)); break;
      case kLogMenuSelectAll: SelectAllLogs(); break;
      case kLogMenuSave: SaveLogs(); break;
      case kLogMenuSaveAll: SaveLogs(true); break;
      case kLogMenuClear: ClearLogs(); break;
      case kLogMenuOnly: ToggleLogOnly(false); break;
      case kLogMenuServer: Go(UiPage::Servers); break;
      default: break;
    }
  }

  void AddLogs(const std::vector<std::wstring>& lines, bool replace) {
    if (replace) {
      log.Clear();
      log.held.clear();
      log.anchor = log.caret = -1;
      log.follow = true;
    } else if (log.paused) {
      // Waits for the resume; the oldest go past what the log keeps.
      log.held.insert(log.held.end(), lines.begin(), lines.end());
      if (log.held.size() > kLogKeep) {
        log.held.erase(log.held.begin(), log.held.end() - static_cast<std::ptrdiff_t>(kLogKeep));
      }
      if (page == UiPage::Logs && IsWindowVisible(hwnd)) {
        Relayout();  // the "+N"
      }
      return;
    }
    for (const std::wstring& line : lines) {
      log.Push(line);
    }
    // The row on top of what the user looks at - its kind (kinds together) or its line (one by
    // one): found again after, the view kept on it whatever came or went above.
    const auto first = static_cast<int>(std::max(0.0f, std::floor(log.scroll / kLogRow)));
    const bool kinds = log.only.empty();
    int firstLine = first < log.Count() ? log.shown[static_cast<std::size_t>(first)] : -1;
    const std::wstring firstKey = kinds && first < log.Count() ? log.Event(first).key : std::wstring();
    if (log.lines.size() > kLogKeep) {
      const std::size_t cut = log.lines.size() - kLogKeep;
      log.Cut(cut);  // the oldest go
      firstLine -= static_cast<int>(cut);
    }
    // Read up the list or on a row: the rows keep their places, only counting up (LogView::Rebuild).
    log.Rebuild(!log.follow || log.HasSelection());
    if (!log.follow && (firstLine >= 0 || !firstKey.empty())) {
      int row = -1;
      for (int r = 0; r < log.Count() && row < 0; ++r) {
        if (kinds ? log.Event(r).key == firstKey : log.shown[static_cast<std::size_t>(r)] == firstLine) {
          row = r;
        }
      }
      if (row >= 0) {
        log.scroll = std::max(0.0f, log.scroll + static_cast<float>(row - first) * kLogRow);
      }
    }
    ClampLog();
    if (page == UiPage::Logs && IsWindowVisible(hwnd)) {
      Relayout();
    }
  }

  // Tab order: the interactive items as laid out, rail first.
  void MoveFocus(bool back) {
    std::vector<int> order;
    for (std::size_t i = 0; i < layout.items.size(); ++i) {
      // A tip's own ("?", a way's name) takes no focus: there's nothing to press.
      const Item& it = layout.items[i];
      if (Interactive(it) && it.action != ItemAction::Hint && it.kind != Kind::Day &&
          (!question || it.action == ItemAction::Answer)) {
        order.push_back(static_cast<int>(i));
      }
    }
    if (order.empty()) {
      return;
    }
    auto at = std::find(order.begin(), order.end(), in.focus);
    if (const int fields = SecretCount(); fields > 0 && at != order.end() && at == (back ? order.begin() : order.end() - 1)) {
      FocusSecret(back ? fields - 1 : 0);  // round to a password's fields
      return;
    }
    if (at == order.end()) {
      in.focus = back ? order.back() : order.front();
    } else if (back) {
      in.focus = at == order.begin() ? order.back() : *(at - 1);
    } else {
      in.focus = (at + 1) == order.end() ? order.front() : *(at + 1);
    }
    in.focusVisible = true;
    ScrollIntoView(layout.items[static_cast<std::size_t>(in.focus)]);
    InvalidateRect(hwnd, nullptr, FALSE);
  }

  void ScrollIntoView(const Item& item) {
    if (!item.scrolls) {
      return;
    }
    const float margin = 16;
    if (item.rect.top < layout.viewTop + margin) {
      scroll -= layout.viewTop + margin - item.rect.top;
    } else if (item.rect.bottom > layout.viewBottom - margin) {
      scroll += item.rect.bottom - (layout.viewBottom - margin);
    } else {
      return;
    }
    const int focus = in.focus;
    Relayout();
    in.focus = focus;
  }

  void ScrollBy(float dip) {
    LeaveEdit();
    scroll += dip;
    Relayout();
  }

  /* ---- typing in place ---- */

  // What a box lies over, and where both were as it opened: the page may be laid anew under it (PlaceEdit).
  struct EditAnchor {
    Kind kind{};
    ItemAction action{};
    UiCommand command{};
    int index = 0;
    float top = 0;   // the item's, DIPs
    int boxTop = 0;  // the box's, pixels
  };

  struct InlineEdit {
    wil::unique_hwnd box;
    UiCommand onEnter = UiCommand::RenameProfile;
    int index = 0;
    bool search = false;  // the log's: what's typed filters the rows as it's typed, nothing goes to the tray
    bool secret = false;  // a password (OwnPasswordText): dots, as typed, not kept past Enter
    std::wstring initial;  // what it opened with
    std::string profile;  // on a configuration's page: whose, `index` being its place in the list as it opened
    std::optional<EditAnchor> over;
  };
  InlineEdit edit;
  wil::unique_hfont editFont;
  wil::unique_hbrush editBrush;

  // From the middle of a line of Geist down to its baseline, of its size (its ascent 1005 and descent 295 of 1000).
  static constexpr float kGeistMiddle = 0.355f;

  // Geist for the edit boxes too: they are the system's and draw with GDI, which knows nothing of DirectWrite's
  // collection. For this process alone, till it ends; GDI names a variable font's weights as fonts of their own
  // ("Geist SemiBold").
  static bool GeistForBoxes() {
    static const bool there = [] {
      const auto [data, bytes] = GeistFile();
      DWORD fonts = 0;
      return data != nullptr && AddFontMemResourceEx(data, bytes, nullptr, &fonts) != nullptr;
    }();
    return there;
  }

  // A search well typed in (the log's, a route's address): the box after its magnifier and inside its ring,
  // on a plate of the box's own colour over the whole well. Before 0.6.42 the box lay over the well as it
  // was: over the ring's sides, lower than the well and of another shade - the well looked holed at its edges.
  void EditInWell(const Item& well, UiCommand onEnter, int index, const std::wstring& initial) {
    BeginEdit({well.rect.left + kFindText - kTypedIn, well.rect.top, well.rect.right - 6, well.rect.bottom}, onEnter, index, initial,
              false);
    if (edit.box) {
      in.edit = well.rect;
      in.editFind = true;
      in.editScrolls = well.scrolls;
      InvalidateRect(hwnd, nullptr, FALSE);
    }
  }

  // A device of the local network typed in, its name or its address: on a plate over the row (RowPlate), the
  // row's sign on it and the letters where the row's words were. A bare box over the row lay on its light as a patch,
  // and an address had nothing but a caret in an empty line (25.12.2026).
  void EditRow(const Item& row, UiCommand onEnter, int index, const std::wstring& initial) {
    Item over = row;
    const D2D1_RECT_F plate = RowPlate(over);
    const float left = RowWords(over) - (over.logo.empty() ? kTypedIn : kRowSign - 16);
    BeginEdit({left, plate.top, plate.right - 6, plate.bottom}, onEnter, index, initial, false);
    if (edit.box) {
      in.edit = plate;
      in.editScrolls = over.scrolls;
      in.editRow = std::move(over);
      InvalidateRect(hwnd, nullptr, FALSE);
    }
  }

  void BeginEdit(D2D1_RECT_F rect, UiCommand onEnter, int index, const std::wstring& initial, bool digitsOnly) {
    EndEdit(false);
    in.edit.reset();
    in.editRow.reset();
    in.editFind = false;
    in.editSecret = false;
    in.editScrolls = true;
    const UINT dpi = Dpi();
    // The letters of what it lies over, so that a click into a line doesn't change them (23.12.2026, his "че за
    // шрифт когда пишешь жирный": the box had Segoe UI, semibold and larger, everywhere): the page's name in the
    // heading's (heading_), all else in the body's (body_). The log's search has RenameProfile too, over no name.
    const bool title = onEnter == UiCommand::RenameProfile && index >= 0;
    const float size = title ? 15.75f : 14.0f;
    const bool geist = GeistForBoxes();
    const wchar_t* const face = title ? (geist ? L"Geist SemiBold" : L"Segoe UI Semibold") : (geist ? L"Geist" : L"Segoe UI");
    editFont.reset(CreateFontW(-Scale(size, dpi), 0, 0, 0, title ? FW_SEMIBOLD : FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_NATURAL_QUALITY,
                               DEFAULT_PITCH, face));
    TEXTMETRICW letters{};
    {
      const wil::unique_hdc_window dc = wil::GetDC(hwnd);
      const auto selected = wil::SelectObject(dc.get(), editFont.get());
      GetTextMetricsW(dc.get(), &letters);
    }
    if (!editBrush) {
      editBrush.reset(CreateSolidBrush(ui::kCardColor));
    }
    const int left = Scale(rect.left, dpi);
    const int right = Scale(rect.right, dpi);
    // Its line on the line of the page's own text, which stands there in the middle of its row.
    const float middle = (rect.top + rect.bottom) / 2;
    const int top = geist ? Scale(middle + size * kGeistMiddle, dpi) - letters.tmAscent
                          : Scale(middle, dpi) - letters.tmHeight / 2;
    const int height = letters.tmHeight + Scale(2, dpi);
    const bool secret = onEnter == UiCommand::OwnPasswordText;
    edit.box.reset(CreateWindowExW(
        0, L"EDIT", initial.c_str(),
        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | (digitsOnly ? ES_NUMBER : 0) | (secret ? ES_PASSWORD : 0), left, top,
        right - left, height, hwnd, nullptr, instance, nullptr));
    if (!edit.box) {
      return;
    }
    edit.onEnter = onEnter;
    edit.index = index;
    edit.search = false;
    edit.secret = secret;
    edit.initial = initial;
    edit.profile.clear();
    edit.over.reset();
    SendMessageW(edit.box.get(), WM_SETFONT, reinterpret_cast<WPARAM>(editFont.get()), TRUE);
    SendMessageW(edit.box.get(), EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(Scale(kTypedIn, dpi), Scale(kTypedIn, dpi)));
    // A name is short; a rule's sites, a DNS server's URL may be long (64 cut
    // them silently before 0.4.85).
    const bool name = onEnter == UiCommand::RenameProfile || onEnter == UiCommand::ChipRuleName ||
                      onEnter == UiCommand::LanHostName;
    SendMessageW(edit.box.get(), EM_LIMITTEXT, digitsOnly || name ? 64 : 300, 0);
    // The own server's "root@" is a start to type on, not a value to type over: the caret after it. Selected,
    // a pasted address took it away (09.12.2026: "приходится вручную двигать курсор правее").
    if (onEnter == UiCommand::AddOwnServerText) {
      const auto end = static_cast<LPARAM>(initial.size());
      SendMessageW(edit.box.get(), EM_SETSEL, static_cast<WPARAM>(end), end);
    } else {
      SendMessageW(edit.box.get(), EM_SETSEL, 0, -1);
    }
    SetWindowSubclass(edit.box.get(), EditProc, 1, reinterpret_cast<DWORD_PTR>(this));
    SetFocus(edit.box.get());
  }

  // Whether losing the focus keeps what's typed. A password goes only by Enter: a click on "Отмена" isn't a login.
  // A site asked about already isn't asked again by a click past its well - on its "×", on another way for it.
  bool KeptAside() const {
    if (edit.secret || edit.onEnter != UiCommand::CheckRouteText) {
      return !edit.secret;
    }
    std::wstring text(static_cast<std::size_t>(GetWindowTextLengthW(edit.box.get())) + 1, L'\0');
    text.resize(static_cast<std::size_t>(GetWindowTextW(edit.box.get(), text.data(), static_cast<int>(text.size()))));
    return text != edit.initial;
  }

  // Left by anything but Enter and Esc: a click past it, the wheel, another page, the window sized or shut.
  void LeaveEdit() {
    if (edit.box) {
      EndEdit(KeptAside());
    }
  }

  // The box gone; with keep, what was typed goes to the tray.
  void EndEdit(bool keep) {
    if (!edit.box) {
      return;
    }
    std::wstring text(static_cast<std::size_t>(GetWindowTextLengthW(edit.box.get())) + 1, L'\0');
    text.resize(static_cast<std::size_t>(GetWindowTextW(edit.box.get(), text.data(), static_cast<int>(text.size()))));
    const UiCommand command = edit.onEnter;
    // The list may have changed while it was typed: a configuration's name, period or password is still that one's.
    const std::string profile = std::exchange(edit.profile, {});
    const int index = profile.empty() ? edit.index : ProfileNow(profile);
    keep = keep && (profile.empty() || index >= 0);
    const bool search = std::exchange(edit.search, false);
    const bool secret = std::exchange(edit.secret, false);
    if (secret) {
      SetWindowTextW(edit.box.get(), L"");  // the box's own copy, before it goes
    }
    edit.box.reset();  // its WM_KILLFOCUS finds no box: nothing twice
    in.edit.reset();
    in.editRow.reset();
    in.editFind = false;
    in.editSecret = false;
    in.editScrolls = true;
    InvalidateRect(hwnd, nullptr, FALSE);
    SetFocus(hwnd);
    if (search) {
      if (keep) {
        SetLogSearch(text);  // as typed already (EN_CHANGE); Esc emptied it
      }
      return;
    }
    if (secret) {  // as typed - a space in a password is the password's
      if (keep && !text.empty()) {
        UiArgs args;
        args.index = index;
        args.owner = hwnd;
        args.text = text;
        onCommand(command, args);
        SecureZeroMemory(args.text.data(), args.text.size() * sizeof(wchar_t));
      }
      SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
      return;
    }
    const auto first = text.find_first_not_of(L" \t");
    if (!keep) {
      return;
    }
    UiArgs args;
    args.index = index;
    args.owner = hwnd;
    if (first == std::wstring::npos) {
      if (command == UiCommand::CheckRouteText && !edit.initial.empty()) {
        onCommand(UiCommand::ForgetSite, args);  // the asked site wiped out: its answer goes, as by the "×"
      } else if ((command == UiCommand::ChipRuleName || command == UiCommand::LanHostName) && !edit.initial.empty()) {
        onCommand(command, args);  // a name wiped out: what it was over is called by itself again
      }
      return;
    }
    args.text = text.substr(first, text.find_last_not_of(L" \t") - first + 1);
    onCommand(command, args);
  }

  // The log's rows with `text` in them (case aside), the newest in view.
  void SetLogSearch(std::wstring_view text) {
    const auto first = text.find_first_not_of(L" \t");
    std::wstring sought(first == std::wstring_view::npos ? std::wstring_view()
                                                         : text.substr(first, text.find_last_not_of(L" \t") - first + 1));
    if (sought == log.search) {
      return;
    }
    log.search = std::move(sought);
    log.Rebuild();
    log.follow = true;
    ClampLog();
    Relayout();
  }

  static LRESULT CALLBACK EditProc(HWND box, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR data) {
    auto* self = reinterpret_cast<Impl*>(data);  // NOLINT(performance-no-int-to-ptr) - the subclass's reference data
    switch (message) {
      case WM_KEYDOWN:
        if (HeldDown(wParam, lParam)) {
          return 0;  // the Enter that opened the box, still down
        }
        if (wParam == VK_RETURN || wParam == VK_ESCAPE) {
          if (wParam == VK_ESCAPE && self->edit.search) {
            SetWindowTextW(box, L"");  // the log's search: Esc takes it away
          }
          self->EndEdit(wParam == VK_RETURN);
          return 0;
        }
        break;
      case WM_CHAR:
        if (wParam == VK_RETURN || wParam == VK_ESCAPE) {
          return 0;  // no beep
        }
        break;
      case WM_KILLFOCUS:
        PostMessageW(self->hwnd, kEndEditMessage, 0, 0);
        break;
      case WM_NCDESTROY:
        RemoveWindowSubclass(box, EditProc, 1);
        break;
      default:
        break;
    }
    return DefSubclassProc(box, message, wParam, lParam);
  }

  // The Config page's text (08.12.2026): a RichEdit (Msftedit) over the page's card (Layout::codeBox), there
  // while the page is up and no question is over it. Plain text with its own undo; checked a moment after the
  // last key (kCodeTimer) and on Ctrl+S, which hands it to the tray (UiCommand::SaveConfigText) - on disk once
  // the configuration's configSaves grows past what it was then.
  struct Code {
    wil::unique_hwnd box;
    wil::unique_hfont font;
    std::string profile;     // whose
    bool dirty = false;      // typed in since it was opened or written
    bool saved = false;      // written, nothing typed since
    int saves = -1;          // its configSaves when handed over; -1: nothing handed over
    std::wstring error;      // what the check says, with the line
    std::wstring note;       // a past version put in: which
    std::optional<UiPage> leaveTo;  // "Сохранить" on leaving: where to, once it's written
    bool loading = false;    // the text being put in, not typed
    bool shown = false;
    bool hadFocus = false;   // the window deactivated with the caret in it: back in it on return
    RECT placed{};
  };
  Code code;

  int CodeIndex() const { return ProfileNow(code.profile); }

  void MakeCode() {
    if (code.box) {
      return;
    }
    static const HMODULE richEdit = LoadLibraryExW(L"Msftedit.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (richEdit == nullptr) {
      return;
    }
    code.box.reset(CreateWindowExW(0, MSFTEDIT_CLASS, L"",
                                   WS_CHILD | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL |
                                       ES_NOHIDESEL,
                                   0, 0, 0, 0, hwnd, nullptr, instance, nullptr));
    if (!code.box) {
      return;
    }
    HWND box = code.box.get();
    SendMessageW(box, EM_SETTEXTMODE, TM_PLAINTEXT | TM_MULTILEVELUNDO, 0);  // while it's empty, or it's refused
    SendMessageW(box, EM_EXLIMITTEXT, 0, 8 << 20);  // CheckConfigText says no past 4 MB: in words, not cut off
    SendMessageW(box, EM_SETTARGETDEVICE, 0, 1);    // a line is a line: no wrapping
    SendMessageW(box, EM_SETBKGNDCOLOR, 0, ui::kCardColor);
    SendMessageW(box, EM_SETUNDOLIMIT, 1000, 0);
    SendMessageW(box, EM_SETEVENTMASK, 0, ENM_CHANGE);
    SetWindowTheme(box, L"DarkMode_Explorer", nullptr);  // its scroll bars dark, as the menus (main.cpp ForceDark)
    FontCode();
    SetWindowSubclass(box, CodeProc, 2, reinterpret_cast<DWORD_PTR>(this));
  }

  // Consolas at the window's DPI, in the page's ink, a step off the card's edges.
  void FontCode() {
    if (!code.box) {
      return;
    }
    HWND box = code.box.get();
    const UINT dpi = Dpi();
    code.loading = true;
    code.font.reset(CreateFontW(-Scale(13, dpi), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas"));
    SendMessageW(box, WM_SETFONT, reinterpret_cast<WPARAM>(code.font.get()), FALSE);
    CHARFORMAT2W ink{};
    ink.cbSize = sizeof ink;
    ink.dwMask = CFM_COLOR;
    ink.crTextColor = ui::kPrimaryText;
    SendMessageW(box, EM_SETCHARFORMAT, SCF_DEFAULT, reinterpret_cast<LPARAM>(&ink));
    SendMessageW(box, EM_SETCHARFORMAT, SCF_ALL, reinterpret_cast<LPARAM>(&ink));
    SendMessageW(box, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(Scale(4, dpi), Scale(4, dpi)));
    code.loading = false;
  }

  // Its text, lines ending in \n (RichEdit ends a paragraph with \r).
  std::wstring CodeText() const {
    if (!code.box) {
      return {};
    }
    GETTEXTLENGTHEX length{GTL_NUMCHARS | GTL_PRECISE, 1200};
    const LRESULT count = SendMessageW(code.box.get(), EM_GETTEXTLENGTHEX, reinterpret_cast<WPARAM>(&length), 0);
    if (count <= 0) {
      return {};
    }
    std::wstring raw(static_cast<std::size_t>(count) + 1, L'\0');
    GETTEXTEX get{};
    get.cb = static_cast<DWORD>(raw.size() * sizeof(wchar_t));
    get.flags = GT_DEFAULT;
    get.codepage = 1200;
    const LRESULT got =
        SendMessageW(code.box.get(), EM_GETTEXTEX, reinterpret_cast<WPARAM>(&get), reinterpret_cast<LPARAM>(raw.data()));
    raw.resize(static_cast<std::size_t>(std::clamp<LRESULT>(got, 0, count)));
    std::wstring text;
    text.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
      if (raw[i] != L'\r') {
        text += raw[i];
      } else {
        text += L'\n';
        if (i + 1 < raw.size() && raw[i + 1] == L'\n') {
          ++i;
        }
      }
    }
    return text;
  }

  // `text` in it: as it opens (no undo back past it, not typed), or as a change (one Ctrl+Z takes it back).
  void PutCode(std::wstring_view text, bool asChange) {
    HWND box = code.box.get();
    std::wstring lines;
    lines.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
      if (text[i] == L'\r' && i + 1 < text.size() && text[i + 1] == L'\n') {
        continue;
      }
      lines += text[i] == L'\n' ? L'\r' : text[i];
    }
    code.loading = true;
    if (asChange) {
      SendMessageW(box, EM_SETSEL, 0, -1);
      SendMessageW(box, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(lines.c_str()));
    } else {
      SetWindowTextW(box, lines.c_str());
      SendMessageW(box, EM_EMPTYUNDOBUFFER, 0, 0);
      SendMessageW(box, EM_SETMODIFY, FALSE, 0);
    }
    SendMessageW(box, EM_SETSEL, 0, 0);
    SendMessageW(box, WM_VSCROLL, SB_TOP, 0);
    SendMessageW(box, WM_HSCROLL, SB_LEFT, 0);
    code.loading = false;
  }

  // MainWindow::EditConfig: the page of `id`'s text; with asChange, `text` replaces what's in it, undoably.
  void OpenCode(const std::string& id, std::wstring_view text, std::wstring note, bool asChange) {
    if (code.box && code.profile != id) {
      DropCode();
    }
    if (!code.box || !asChange) {
      MakeCode();
      if (!code.box) {
        return;
      }
      code.profile = id;
      code.dirty = code.saved = false;
      code.saves = -1;
      code.error.clear();
      code.note.clear();
      code.leaveTo.reset();
      PutCode(text, false);
    }
    if (asChange) {
      PutCode(text, true);
      code.note = std::move(note);
      code.dirty = true;
      code.saved = false;
      code.error = CheckWords(CheckConfigText(Utf8Of(text)));
    }
    openProfile = id;
    Go(UiPage::Config);
    if (code.shown) {
      SetFocus(code.box.get());
    }
  }

  // The page left: the window goes, and its text with it - the config's keys are in it.
  void DropCode() {
    KillTimer(hwnd, kCodeTimer);
    const bool focused = code.box && GetFocus() == code.box.get();
    if (code.box) {
      code.loading = true;
      SetWindowTextW(code.box.get(), L"");
      SendMessageW(code.box.get(), EM_EMPTYUNDOBUFFER, 0, 0);
    }
    code = Code{};
    if (focused) {
      SetFocus(hwnd);
    }
  }

  // Over the page's card while the page is up and nothing is asked; out of sight otherwise.
  void PlaceCode() {
    if (!code.box) {
      return;
    }
    HWND box = code.box.get();
    const UINT dpi = Dpi();
    RECT at{};
    if (page == UiPage::Config && layout.codeBox && !question) {
      const D2D1_RECT_F r = *layout.codeBox;
      at = {Scale(r.left, dpi), Scale(std::max(r.top, layout.viewTop), dpi), Scale(r.right, dpi), Scale(r.bottom, dpi)};
    }
    if (at.right - at.left < 1 || at.bottom - at.top < 1) {
      if (code.shown) {
        if (GetFocus() == box) {
          SetFocus(hwnd);
        }
        ShowWindow(box, SW_HIDE);
        code.shown = false;
      }
      return;
    }
    if (!code.shown || !EqualRect(&at, &code.placed)) {
      SetWindowPos(box, nullptr, at.left, at.top, at.right - at.left, at.bottom - at.top,
                   SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
      code.placed = at;
      code.shown = true;
    }
  }

  // Typed in: unsaved now; checked once the keys rest.
  void CodeChanged() {
    if (code.loading || SendMessageW(code.box.get(), EM_GETMODIFY, 0, 0) == 0) {
      return;
    }
    const bool news = !code.dirty || code.saved;
    code.dirty = true;
    code.saved = false;
    code.leaveTo.reset();
    SetTimer(hwnd, kCodeTimer, kCodeCheckMs, nullptr);
    if (news) {
      Relayout();
    }
  }

  void CheckCode() {
    KillTimer(hwnd, kCodeTimer);
    if (!code.box) {
      return;
    }
    if (std::wstring error = CheckWords(CheckConfigText(Utf8Of(CodeText()))); error != code.error) {
      code.error = std::move(error);
      Relayout();
    }
  }

  // Ctrl+S, "Сохранить": checked; a config, handed to the tray to write; not, the caret where it breaks.
  bool SaveCode() {
    const int index = CodeIndex();
    if (!code.box || index < 0) {
      return false;
    }
    HWND box = code.box.get();
    KillTimer(hwnd, kCodeTimer);
    code.leaveTo.reset();  // saved from the page: it stays (LeaveCode sets it after)
    std::wstring text = CodeText();
    const ConfigTextCheck check = CheckConfigText(Utf8Of(text));
    if (!check.ok) {
      code.error = CheckWords(check);
      if (check.line > 0) {
        const LRESULT start = SendMessageW(box, EM_LINEINDEX, check.line - 1, 0);
        if (start >= 0) {
          const LRESULT length = SendMessageW(box, EM_LINELENGTH, static_cast<WPARAM>(start), 0);
          const auto column = std::clamp<LRESULT>(static_cast<LRESULT>(check.column) - 1, 0, std::max<LRESULT>(0, length));
          CHARRANGE caret{static_cast<LONG>(start + column), static_cast<LONG>(start + column)};
          SendMessageW(box, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&caret));
          SendMessageW(box, EM_SCROLLCARET, 0, 0);
        }
      }
      Relayout();
      if (code.shown) {
        SetFocus(box);
      }
      return false;
    }
    code.error.clear();
    code.saves = content.profiles[static_cast<std::size_t>(index)].configSaves;
    SendMessageW(box, EM_SETMODIFY, FALSE, 0);  // typed past this: still unsaved when it's written
    UiArgs args;
    args.index = index;
    args.owner = hwnd;
    args.text = std::move(text);
    onCommand(UiCommand::SaveConfigText, args);
    Relayout();
    return true;
  }

  // The tray's news: what was handed over is written (or why not). Where "Сохранить" on leaving goes then.
  std::optional<UiPage> CodeHeard() {
    const int index = CodeIndex();
    if (!code.box || code.saves < 0 || index < 0) {
      return std::nullopt;
    }
    const UiProfile& p = content.profiles[static_cast<std::size_t>(index)];
    if (p.configSaves <= code.saves) {
      return std::nullopt;
    }
    code.saves = -1;
    const auto leaveTo = std::exchange(code.leaveTo, std::nullopt);
    if (!p.configError.empty()) {  // shown here only, the page's line: gone with the editor or the next keys
      code.dirty = true;
      code.saved = false;
      code.error = p.configError;
      SendMessageW(code.box.get(), EM_SETMODIFY, TRUE, 0);
      return std::nullopt;
    }
    const bool typed = SendMessageW(code.box.get(), EM_GETMODIFY, 0, 0) != 0;
    code.dirty = typed;
    code.saved = !typed;
    code.note.clear();
    return typed ? std::nullopt : leaveTo;
  }

  // Leaving the page with the text unsaved: asked first; "Отмена" stays.
  bool LeaveCode(UiPage to) {
    if (!code.dirty) {
      DropCode();
      return true;
    }
    UiQuestion q;
    q.title = L"Правки в конфиге не сохранены";
    q.text = L"Сохранить их перед тем, как уйти? «Не сохранять» — конфиг останется прежним.";
    q.yes = L"Сохранить";
    q.other = L"Не сохранять";
    q.tone = UiQuestion::Tone::Warning;
    Ask(
        std::move(q),
        [this, to] {
          if (SaveCode()) {
            code.leaveTo = to;  // once it's written (CodeHeard): a refusal keeps the text in sight
          }
        },
        [this, to] {
          DropCode();
          Go(to);
        });
    return false;
  }

  // A right click in the text: the editing keys, in words.
  void CodeMenu(LPARAM lParam) {
    HWND box = code.box.get();
    POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
    if (at.x == -1 && at.y == -1) {  // the menu key: at the caret
      GetCaretPos(&at);
      ClientToScreen(box, &at);
    }
    wil::unique_hmenu menu(CreatePopupMenu());
    if (!menu) {
      return;
    }
    CHARRANGE sel{};
    SendMessageW(box, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&sel));
    const auto flags = [](bool can) { return can ? MF_STRING : MF_STRING | MF_GRAYED; };
    const bool some = sel.cpMax > sel.cpMin;
    AppendMenuW(menu.get(), flags(SendMessageW(box, EM_CANUNDO, 0, 0) != 0), 1, L"Отменить\tCtrl+Z");
    AppendMenuW(menu.get(), flags(SendMessageW(box, EM_CANREDO, 0, 0) != 0), 2, L"Вернуть\tCtrl+Y");
    AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu.get(), flags(some), 3, L"Вырезать\tCtrl+X");
    AppendMenuW(menu.get(), flags(some), 4, L"Копировать\tCtrl+C");
    AppendMenuW(menu.get(), flags(SendMessageW(box, EM_CANPASTE, CF_UNICODETEXT, 0) != 0), 5, L"Вставить\tCtrl+V");
    AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu.get(), MF_STRING, 6, L"Выделить всё\tCtrl+A");
    const auto command = static_cast<UINT>(
        TrackPopupMenu(menu.get(), TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, at.x, at.y, 0, hwnd, nullptr));
    switch (command) {
      case 1: SendMessageW(box, EM_UNDO, 0, 0); break;
      case 2: SendMessageW(box, EM_REDO, 0, 0); break;
      case 3: SendMessageW(box, WM_CUT, 0, 0); break;
      case 4: SendMessageW(box, WM_COPY, 0, 0); break;
      case 5: SendMessageW(box, WM_PASTE, 0, 0); break;
      case 6: SendMessageW(box, EM_SETSEL, 0, -1); break;
      default: break;
    }
  }

  // Enter: the new line indented as this one, a step more after "{" or "[".
  void CodeNewLine() {
    HWND box = code.box.get();
    CHARRANGE sel{};
    SendMessageW(box, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&sel));
    const LRESULT line = SendMessageW(box, EM_EXLINEFROMCHAR, 0, sel.cpMin);
    const LRESULT start = SendMessageW(box, EM_LINEINDEX, static_cast<WPARAM>(line), 0);
    std::wstring before;
    if (start >= 0 && sel.cpMin > start) {
      before.assign(static_cast<std::size_t>(sel.cpMin - start) + 1, L'\0');
      TEXTRANGEW range{{static_cast<LONG>(start), sel.cpMin}, before.data()};
      before.resize(static_cast<std::size_t>(
          std::max<LRESULT>(0, SendMessageW(box, EM_GETTEXTRANGE, 0, reinterpret_cast<LPARAM>(&range)))));
    }
    const std::size_t spaces = std::min(before.find_first_not_of(L' '), before.size());
    const std::size_t last = before.find_last_not_of(L' ');
    const bool opens = last != std::wstring::npos && (before[last] == L'{' || before[last] == L'[');
    const std::wstring next = L"\r" + std::wstring(spaces + (opens ? 2 : 0), L' ');
    SendMessageW(box, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(next.c_str()));
  }

  // The square where the two scroll bars meet: DarkMode_Explorer darkens the bars but leaves it a lighter grey.
  // Painted as their track, after the frame is.
  static void DarkCodeCorner(HWND box) {
    SCROLLBARINFO across{};
    across.cbSize = sizeof across;
    SCROLLBARINFO down{};
    down.cbSize = sizeof down;
    if (!GetScrollBarInfo(box, OBJID_HSCROLL, &across) || !GetScrollBarInfo(box, OBJID_VSCROLL, &down) ||
        (across.rgstate[0] & STATE_SYSTEM_INVISIBLE) != 0 || (down.rgstate[0] & STATE_SYSTEM_INVISIBLE) != 0) {
      return;
    }
    RECT frame{};
    GetWindowRect(box, &frame);
    RECT corner{down.rcScrollBar.left - frame.left, across.rcScrollBar.top - frame.top,
                down.rcScrollBar.right - frame.left, across.rcScrollBar.bottom - frame.top};
    if (IsRectEmpty(&corner) != FALSE) {
      return;
    }
    HDC dc = GetWindowDC(box);
    if (dc == nullptr) {
      return;
    }
    static const HBRUSH track = CreateSolidBrush(RGB(23, 23, 23));  // the dark theme's scroll bar track
    FillRect(dc, &corner, track);
    ReleaseDC(box, dc);
  }

  static LRESULT CALLBACK CodeProc(HWND box, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR data) {
    auto* self = reinterpret_cast<Impl*>(data);  // NOLINT(performance-no-int-to-ptr) - the subclass's reference data
    const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    const bool alt = (GetKeyState(VK_MENU) & 0x8000) != 0;
    switch (message) {
      case WM_KEYDOWN:
        if (wParam == VK_ESCAPE) {
          if (!HeldDown(wParam, lParam)) {
            PostMessageW(self->hwnd, kCodeKeyMessage, VK_ESCAPE, 0);  // the page goes: not from inside its window
          }
          return 0;
        }
        if (ctrl && !alt && wParam == 'S') {
          self->SaveCode();
          return 0;
        }
        if (wParam == VK_TAB && !ctrl && !alt) {
          if ((GetKeyState(VK_SHIFT) & 0x8000) == 0) {
            SendMessageW(box, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(L"  "));  // two spaces, as the JSON's steps
          }
          return 0;
        }
        if (wParam == VK_RETURN && !ctrl && !alt) {
          self->CodeNewLine();
          return 0;
        }
        break;
      case WM_CHAR:
        if (wParam == VK_ESCAPE || wParam == VK_TAB || wParam == VK_RETURN || wParam == 0x13) {  // 0x13: Ctrl+S
          return 0;  // done on its key, no beep and no second time
        }
        break;
      case WM_CONTEXTMENU:
        self->CodeMenu(lParam);
        return 0;
      case WM_NCPAINT: {
        const LRESULT result = DefSubclassProc(box, message, wParam, lParam);
        DarkCodeCorner(box);
        return result;
      }
      case WM_NCDESTROY:
        RemoveWindowSubclass(box, CodeProc, 2);
        break;
      default:
        break;
    }
    return DefSubclassProc(box, message, wParam, lParam);
  }

  LRESULT Handle(HWND w, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
      case WM_PAINT: {
        if (tipDue && std::chrono::steady_clock::now() >= *tipDue) {
          tipDue.reset();
          KillTimer(w, kTipTimer);
          if (HasTip(in.hover)) {
            in.tip = in.hover;
          }
        }
        const bool coming = StepQuestion();
        const bool folding = StepFold();
        const bool sliding = StepRoad();
        const bool riding = StepTrip();
        const bool warming = StepWarm();
        const bool carrying = StepCarry();
        const bool drifting = drift.Moving(std::chrono::steady_clock::now());
        PAINTSTRUCT ps;
        BeginPaint(w, &ps);
        Paint();
        EndPaint(w, &ps);
        if (!coming && secrets.box[0] && !secrets.shown) {
          PlaceSecrets();  // the card has come in
        }
        if (coming || folding || sliding || riding || warming || carrying || drifting) {
          InvalidateRect(w, nullptr, FALSE);  // the next frame: this one waited for the screen's refresh
        }
        return 0;
      }
      case WM_ENABLE:
        if (wParam != FALSE) {
          KickVitrine();  // the modal box is gone (Blocked)
          KickFlow();
          InvalidateRect(w, nullptr, FALSE);  // and a site still being asked about goes on (StepTrip)
        }
        return 0;
      case WM_ERASEBKGND: return 1;  // Direct2D paints everything
      case WM_NCCALCSIZE:
        if (wParam == TRUE) {
          // No system title bar: ours is in the client (Painter::Caption);
          // the sides and the bottom keep their sizing borders.
          auto* params = reinterpret_cast<NCCALCSIZE_PARAMS*>(lParam);  // NOLINT(performance-no-int-to-ptr)
          const LONG top = params->rgrc[0].top;
          const LRESULT result = DefWindowProcW(w, message, wParam, lParam);
          params->rgrc[0].top = top;
          return result;
        }
        return DefWindowProcW(w, message, wParam, lParam);
      case WM_NCHITTEST: {
        // The sides, the bottom, the corners - the system's; the top edge
        // sizes it; anything not taking a click drags it - the title bar but
        // for its buttons, the cards, the empty space (he asked, 22.10.2026).
        // The log keeps its press: it selects lines, its bar scrolls.
        const LRESULT hit = DefWindowProcW(w, message, wParam, lParam);
        if (hit != HTCLIENT) {
          return hit;
        }
        POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
        ScreenToClient(w, &at);
        const UINT dpi = GetDpiForWindow(w);
        const int frame = GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
        if (at.y < frame) {
          RECT rc{};
          GetClientRect(w, &rc);
          return at.x < frame * 2 ? HTTOPLEFT : at.x >= rc.right - frame * 2 ? HTTOPRIGHT : HTTOP;
        }
        if (edit.box && in.edit && Contains(*in.edit, ToDip(at.x), ToDip(at.y))) {
          return HTCLIENT;  // the box's plate, beside the box: its own (WM_LBUTTONDOWN)
        }
        if (HitAt(at) >= 0 ||
            (!question && (InLog(at) || log.pan.has_value() || barGrab.has_value() || selecting))) {
          return HTCLIENT;
        }
        return HTCAPTION;
      }
      case WM_SIZE:
        LeaveEdit();
        if (target) {
          target->Resize(D2D1::SizeU(LOWORD(lParam), HIWORD(lParam)));
        }
        Relayout();
        if (wParam != SIZE_MINIMIZED) {
          KickVitrine();  // restored from the taskbar: the idle timer stopped while it was minimized
          KickFlow();
        }
        return 0;
      case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lParam);  // NOLINT(performance-no-int-to-ptr)
        const UINT dpi = GetDpiForWindow(w);
        info->ptMinTrackSize = {Scale(kMinWidth, dpi), Scale(kMinHeight, dpi)};
        return 0;
      }
      case WM_ENTERSIZEMOVE: {
        RECT client{};
        GetClientRect(w, &client);
        sizing = SIZE{client.right, client.bottom};
        sizingDpi = GetDpiForWindow(w);
        return 0;
      }
      case WM_EXITSIZEMOVE:
        Learn();
        return 0;
      case WM_WINDOWPOSCHANGED: {
        const auto* pos = reinterpret_cast<const WINDOWPOS*>(lParam);  // NOLINT(performance-no-int-to-ptr)
        if (!fitting && (pos->flags & (SWP_NOMOVE | SWP_NOSIZE)) != (SWP_NOMOVE | SWP_NOSIZE)) {
          Pin();  // put by the tray, the user or the system: pages grow from there
        }
        return DefWindowProcW(w, message, wParam, lParam);  // its WM_SIZE and WM_MOVE
      }
      case WM_NCLBUTTONDOWN:
        // The empty space and the cards drag the window (WM_NCHITTEST), so a click there never came as the page's:
        // a box typed in kept the caret until some key was pressed (23.12.2026, his "строка постоянно активная").
        LeaveEdit();
        return DefWindowProcW(w, message, wParam, lParam);
      case WM_NCLBUTTONDBLCLK:
        // Not the system's: the top's or the bottom's would stretch it to the screen's height.
        if (Unlearn(wParam, POINT{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)})) {
          return 0;
        }
        return DefWindowProcW(w, message, wParam, lParam);
      case WM_DPICHANGED: {
        // The system's suggestion keeps the window the same physical size.
        const auto* suggested = reinterpret_cast<const RECT*>(lParam);  // NOLINT(performance-no-int-to-ptr)
        target.reset();
        painter.ForgetIcons();
        IconsForDpi();
        SetWindowPos(w, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                     suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
        FontCode();
        Relayout();
        return 0;
      }
      case WM_MOUSEMOVE: {
        const POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
        mouse = at;
        if (log.pan) {
          SetCursor(PanCursor());  // captured: no WM_SETCURSOR comes
          return 0;
        }
        if (barGrab) {
          DragLogThumb(ToDip(at.y) - *barGrab);
          return 0;
        }
        if (const bool hot = page == UiPage::Logs && !question && OnLogBar(at); hot != log.barHot) {
          log.barHot = hot;
          InvalidateRect(w, nullptr, FALSE);
        }
        if (selecting && layout.logBox) {
          const D2D1_RECT_F box = *layout.logBox;
          if (const int line = LogLineAt(at); line >= 0 && line != log.caret) {
            log.caret = line;
            // Past the box's edge: the lines follow the mouse.
            if (ToDip(at.y) < box.top) {
              ScrollLog(-kLogRow);
            } else if (ToDip(at.y) > box.bottom) {
              ScrollLog(kLogRow);
            }
            Relayout();  // the card under the list: the row's line
          }
          return 0;
        }
        if (carry && !carry->dropped) {
          carry->at = {ToDip(at.x), ToDip(at.y)};
          InvalidateRect(w, nullptr, FALSE);
          return 0;
        }
        if (chipGrab && (wParam & MK_LBUTTON) != 0) {
          const D2D1_POINT_2F to{ToDip(at.x), ToDip(at.y)};
          if (std::hypot(to.x - chipGrab->at.x, to.y - chipGrab->at.y) >= kCarryFrom) {
            TakeChip(Grab(*chipGrab), to);
            return 0;
          }
        }
        if (const int head = HeadAt(at); head != in.head) {
          in.head = head;
          InvalidateRect(w, nullptr, FALSE);
        }
        Hover(HitAt(at));
        TRACKMOUSEEVENT tme{sizeof tme, TME_LEAVE, w, 0};
        TrackMouseEvent(&tme);
        return 0;
      }
      case WM_MOUSELEAVE:
        mouse.reset();
        log.barHot = barGrab.has_value();
        in.head = -1;
        Hover(-1);
        return 0;
      case WM_TIMER:
        if (wParam == kVitrineTimer) {
          // One more frame after the last move: it lands on its rest exactly.
          // At rest the timer slows to the idle life's pace (and a move
          // begun meanwhile is KickVitrine's, back at the quick one).
          const ULONGLONG now = GetTickCount64();
          if (IsWindowVisible(w) == FALSE || (!VitrineMoving(now) && !VitrineIdling())) {
            KillTimer(w, kVitrineTimer);
          } else if (Unseen()) {
            SetTimer(w, kVitrineTimer, kUnseenCheckMs, nullptr);
            return 0;
          } else {
            SetTimer(w, kVitrineTimer, VitrineFrameMs(now), nullptr);
          }
          InvalidateRect(w, nullptr, FALSE);
          return 0;
        }
        if (wParam == kFlowTimer) {
          if (!Flowing()) {
            KillTimer(w, kFlowTimer);
          } else if (Unseen()) {
            SetTimer(w, kFlowTimer, kUnseenCheckMs, nullptr);
            return 0;
          } else {
            SetTimer(w, kFlowTimer, kFlowFrameMs, nullptr);
          }
          InvalidateRect(w, nullptr, FALSE);
          return 0;
        }
        if (wParam == kRestTimer) {
          KillTimer(w, kRestTimer);
          if (IsWindowVisible(w) == FALSE) {
            target.reset();
            painter.GiveBack();
          }
          return 0;
        }
        if (wParam == kPanTimer) {
          if (log.pan) {
            PanStep();
          }
          return 0;
        }
        if (wParam == kLidTimer) {
          KillTimer(w, kLidTimer);
          lidUp = false;
          Relayout();
          return 0;
        }
        if (wParam == kCodeTimer) {
          CheckCode();
          return 0;
        }
        if (wParam == kTipTimer) {
          KillTimer(w, kTipTimer);
          tipDue.reset();
          if (HasTip(in.hover)) {
            in.tip = in.hover;
            InvalidateRect(w, nullptr, FALSE);
          }
          return 0;
        }
        return DefWindowProcW(w, message, wParam, lParam);
      case WM_LBUTTONDOWN: {
        const POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
        if (log.pan) {
          StopPan();  // a press ends it, and does nothing else
          return 0;
        }
        if (edit.box && in.edit && Contains(*in.edit, ToDip(at.x), ToDip(at.y))) {
          // On a box's plate beside it (the password's lock and words, a well's magnifier): the box's. It took
          // the box away and pressed what the plate lies over - for the password, "Отмена".
          SetFocus(edit.box.get());
          return 0;
        }
        if (const int field = SecretAt(at); field >= 0) {
          SetFocus(secrets.box.at(static_cast<std::size_t>(field)).get());
          return 0;
        }
        if (SecretOf(GetFocus()) < 0) {  // the caret stays in a password's field through a click past it
          SetFocus(w);
        }
        SetCapture(w);
        in.focusVisible = false;
        // A press puts a tip away (a "?"'s stays: it's what it's for), and it
        // stays away until the pointer comes to something else.
        KillTimer(w, kTipTimer);
        tipDue.reset();
        if (!IsKind(in.tip, Kind::Hint)) {
          in.tip = -1;
        }
        if (question) {
          in.pressed = HitAt(at);  // its buttons only: the log under it keeps its lines
          InvalidateRect(w, nullptr, FALSE);
          return 0;
        }
        if (const auto thumb = page == UiPage::Logs && OnLogBar(at) && layout.logBox ? LogThumb(*layout.logBox, log)
                                                                                     : std::nullopt) {
          // The thumb taken where pressed; a press beside it brings it there.
          const float y = ToDip(at.y);
          const float grab = y >= thumb->top && y < thumb->bottom ? y - thumb->top : (thumb->bottom - thumb->top) / 2;
          barGrab = grab;
          log.barHot = true;
          DragLogThumb(y - grab);
          return 0;
        }
        if (InLog(at)) {
          // Under the last row: nothing picked, the card goes.
          const int line = LogLineAt(at, false);
          if ((wParam & MK_SHIFT) != 0 && log.HasSelection() && line >= 0) {
            log.caret = line;
          } else {
            log.anchor = log.caret = line;
          }
          selecting = line >= 0;
          Relayout();  // the row's card under the list
          ShowLogRow(log.caret);  // which the card's coming may have covered
          return 0;
        }
        in.pressed = HitAt(at);
        chipGrab.reset();
        if (in.pressed >= 0) {
          if (const Item& chip = layout.items[static_cast<std::size_t>(in.pressed)]; chip.loose) {
            const D2D1_POINT_2F to{ToDip(at.x), ToDip(at.y)};
            chipGrab = Grab{chip.who, chip.rail, to, {to.x - chip.rect.left, to.y - chip.rect.top}};
          }
        }
        InvalidateRect(w, nullptr, FALSE);
        return 0;
      }
      case WM_LBUTTONUP: {
        chipGrab.reset();
        if (carry && !carry->dropped) {
          carry->at = {ToDip(GET_X_LPARAM(lParam)), ToDip(GET_Y_LPARAM(lParam))};
          carry->over = WayUnder(*carry);
          DropChip();
          return 0;
        }
        if (barGrab) {
          barGrab.reset();
          ReleaseCapture();
          log.barHot = mouse && OnLogBar(*mouse);
          InvalidateRect(w, nullptr, FALSE);
          return 0;
        }
        const bool selected = std::exchange(selecting, false);
        const int pressed = std::exchange(in.pressed, -1);  // before the release: WM_CAPTURECHANGED forgets it
        ReleaseCapture();
        if (selected) {
          return 0;
        }
        const int h = HitAt({GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)});
        InvalidateRect(w, nullptr, FALSE);
        if (h >= 0 && h == pressed) {
          in.focus = h;
          const Item item = layout.items[static_cast<std::size_t>(h)];  // a copy: the command may relayout
          if (item.kind == Kind::Power) {
            // Where the glass was struck: the crack starts there (VitrineTo).
            pendingHit = ToScene(VitrinePlaceFor(item.rect),
                                 {ToDip(GET_X_LPARAM(lParam)), ToDip(GET_Y_LPARAM(lParam))});
            pendingHitAt = GetTickCount64();
          }
          Activate(item);
        }
        return 0;
      }
      case WM_CAPTURECHANGED:
        selecting = false;
        barGrab.reset();
        StopPan();
        chipGrab.reset();
        if (std::exchange(in.pressed, -1) >= 0) {  // no release will come: the button isn't held any more
          InvalidateRect(w, nullptr, FALSE);
        }
        if (carry && !carry->dropped) {  // taken away: another window came over this one
          PutBack();
        }
        return 0;
      case WM_MBUTTONDOWN: {
        // The middle button on the log: scrolling by where the pointer goes.
        const POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
        if (log.pan) {
          StopPan();
        } else if (!question && page == UiPage::Logs && layout.logBox && InLog(at) && LogThumb(*layout.logBox, log)) {
          StartPan(at);
        }
        return 0;
      }
      case WM_MBUTTONUP:
        if (log.pan && (panMoved || GetTickCount64() - panSince >= kPanHoldMs)) {
          StopPan();
        }
        return 0;
      case WM_RBUTTONDOWN:
        if (log.pan) {
          StopPan();
          panEndedByRight = true;
          return 0;
        }
        return DefWindowProcW(w, message, wParam, lParam);
      case WM_MOUSEWHEEL: {
        StopPan();
        if (question) {
          return 0;  // the page stays where the question found it
        }
        POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
        ScreenToClient(w, &at);
        const float step = -static_cast<float>(GET_WHEEL_DELTA_WPARAM(wParam)) / WHEEL_DELTA;
        if (InLog(at)) {
          ScrollLog(step * 2 * kLogRow);
        } else {
          ScrollBy(step * kWheelStep);
        }
        return 0;
      }
      case WM_KEYDOWN:
        // Held down, a key that answers or goes back counts once: an Enter that opened a question said "yes" to
        // it as well, a held one switched the VPN on and off for as long as it was down.
        return HeldDown(wParam, lParam) || Key(wParam) ? 0 : DefWindowProcW(w, message, wParam, lParam);
      case WM_CONTEXTMENU:
        if (std::exchange(panEndedByRight, false) || question) {
          return 0;
        }
        if (page == UiPage::Logs && layout.logBox) {
          POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
          if (at.x == -1 && at.y == -1) {
            // From the keyboard (Shift+F10): at the log's corner.
            const float scale = static_cast<float>(Dpi()) / 96.0f;
            at = {static_cast<LONG>(layout.logBox->left * scale) + 16, static_cast<LONG>(layout.logBox->top * scale) + 16};
            ClientToScreen(w, &at);
          }
          LogMenu(at);
          return 0;
        }
        if (POINT at{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)}; at.x != -1 || at.y != -1) {
          ItemMenu(at);
        } else {
          FocusedMenu();
        }
        return 0;
      case WM_ACTIVATE:
        if (LOWORD(wParam) == WA_INACTIVE) {
          StopPan();
          deactivatedAt = GetTickCount64();
          code.hadFocus = code.box && GetFocus() == code.box.get();
        } else if (HIWORD(wParam) == 0 && secrets.box[0]) {
          SetFocus(secrets.box.at(static_cast<std::size_t>(secrets.last)).get());
          return 0;
        } else if (HIWORD(wParam) == 0 && code.hadFocus && code.shown) {
          SetFocus(code.box.get());  // back to the window: back in the config's text, where the caret was
          return 0;
        }
        return DefWindowProcW(w, message, wParam, lParam);
      case kCodeKeyMessage:
        if (page == UiPage::Config) {
          Go(BackOf(page, logFrom));
        }
        return 0;
      case WM_COMMAND:
        if (HIWORD(wParam) == EN_CHANGE && code.box &&
            reinterpret_cast<HWND>(lParam) == code.box.get()) {  // NOLINT(performance-no-int-to-ptr) - the control's window
          CodeChanged();
          return 0;
        }
        if (HIWORD(wParam) == EN_CHANGE &&
            SecretOf(reinterpret_cast<HWND>(lParam)) >= 0) {  // NOLINT(performance-no-int-to-ptr) - the control's window
          if (question && question->secret && !question->secret->error.empty()) {
            question->secret->error.clear();  // it was about what was typed before
            Relayout();
          }
          return 0;
        }
        // The log's search box: the rows follow what's typed.
        if (HIWORD(wParam) == EN_CHANGE && edit.box && edit.search &&
            reinterpret_cast<HWND>(lParam) == edit.box.get()) {  // NOLINT(performance-no-int-to-ptr) - the control's window
          std::wstring text(static_cast<std::size_t>(GetWindowTextLengthW(edit.box.get())) + 1, L'\0');
          text.resize(static_cast<std::size_t>(GetWindowTextW(edit.box.get(), text.data(), static_cast<int>(text.size()))));
          SetLogSearch(text);
          return 0;
        }
        return DefWindowProcW(w, message, wParam, lParam);
      case kEndEditMessage:
        if (edit.box && GetFocus() != edit.box.get()) {
          LeaveEdit();
        }
        return 0;
      case WM_CTLCOLOREDIT:
        if ((edit.box && reinterpret_cast<HWND>(lParam) == edit.box.get()) ||  // NOLINT(performance-no-int-to-ptr)
            SecretOf(reinterpret_cast<HWND>(lParam)) >= 0) {                   // NOLINT(performance-no-int-to-ptr)
          const auto dc = reinterpret_cast<HDC>(wParam);  // NOLINT(performance-no-int-to-ptr)
          SetTextColor(dc, ui::kPrimaryText);
          SetBkColor(dc, ui::kCardColor);
          return reinterpret_cast<LRESULT>(editBrush.get());
        }
        return DefWindowProcW(w, message, wParam, lParam);
      case WM_CLOSE:
        // Only the view closes: the tray keeps running.
        LeaveEdit();
        ShowWindow(w, SW_HIDE);
        return 0;
      case WM_SHOWWINDOW:
        if (wParam == FALSE) {
          Answer(0);  // hidden, a question goes unanswered: no
          // Hidden, the window hears no more of the pointer: where it was is
          // no longer where it is, and the window shown lights nothing up.
          mouse.reset();
          Hover(-1);
          SetTimer(w, kRestTimer, kRestMs, nullptr);  // not at once: closed and opened again, it's there at once
        } else {
          KillTimer(w, kRestTimer);
        }
        return DefWindowProcW(w, message, wParam, lParam);
      default:
        return DefWindowProcW(w, message, wParam, lParam);
    }
  }

  bool Key(WPARAM key) {
    if (key == VK_ESCAPE && carry && !carry->dropped) {  // the chip goes back
      PutBack();
      ReleaseCapture();
      return true;
    }
    if (log.pan) {
      StopPan();  // a key ends the middle button's scrolling, and does nothing else
      return true;
    }
    const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
    if (question) {
      // Only its buttons: the page under it waits for the answer. Enter
      // with neither in focus is yes.
      if (CalendarKey(key, ctrl)) {
        return true;
      }
      switch (key) {
        case VK_ESCAPE: Answer(0); return true;
        case VK_TAB:
        case VK_LEFT:
        case VK_RIGHT: MoveFocus(shift || key == VK_LEFT); return true;
        case VK_RETURN:
        case VK_SPACE:
          if (in.focus >= 0 && static_cast<std::size_t>(in.focus) < layout.items.size() &&
              layout.items[static_cast<std::size_t>(in.focus)].action == ItemAction::Answer) {
            const Item item = layout.items[static_cast<std::size_t>(in.focus)];
            Activate(item);
          } else if (key == VK_RETURN) {
            Answer(1);
          }
          return true;
        default: return true;
      }
    }
    if (ctrl && key >= '1' && key < '1' + kUiPageCount) {
      Go(static_cast<UiPage>(key - '1'));
      return true;
    }
    if (page == UiPage::Config && ctrl && key == 'S') {  // the text not in focus: saved all the same
      SaveCode();
      return true;
    }
    const bool onLog = page == UiPage::Logs && layout.logBox;
    if (onLog && ctrl && key == 'A') {
      SelectAllLogs();
      return true;
    }
    if (onLog && ctrl && key == 'C') {
      CopyLogs();
      return true;
    }
    if (onLog && key == VK_ESCAPE && log.HasSelection()) {
      log.anchor = log.caret = -1;
      Relayout();
      return true;
    }
    // Ctrl+F, F3: into the search, as a click on it.
    if (onLog && ((ctrl && key == 'F') || key == VK_F3)) {
      const auto find = std::find_if(layout.items.begin(), layout.items.end(),
                                     [](const Item& it) { return it.action == ItemAction::FindLog; });
      if (find != layout.items.end()) {
        const Item item = layout.items[static_cast<std::size_t>(find - layout.items.begin())];  // a copy: the command may relayout
        Activate(item);
      }
      return true;
    }
    // F8 (Shift: back): the next row that went wrong - a warning or an error - picked and in view.
    if (onLog && key == VK_F8) {
      const int n = log.Count();
      const int from = log.HasSelection() ? log.caret : (shift ? n : -1);
      for (int step = 1; step <= n; ++step) {
        const int row = ((from + (shift ? -step : step)) % n + n) % n;
        if (const LogTone tone = log.Event(row).tone; tone == LogTone::Warn || tone == LogTone::Bad) {
          log.anchor = log.caret = row;
          Relayout();
          ShowLogRow(row);
          return true;
        }
      }
      return true;  // none: nothing moves
    }
    // ↑↓ on a picked row: the next one picked (Shift: the selection grows); with none, a row's scroll.
    if (onLog && (key == VK_UP || key == VK_DOWN) && log.HasSelection()) {
      const int row = std::clamp(log.caret + (key == VK_UP ? -1 : 1), 0, log.Count() - 1);
      log.caret = row;
      if (!shift) {
        log.anchor = row;
      }
      Relayout();
      ShowLogRow(row);
      return true;
    }
    if (key == VK_ESCAPE) {
      // Back (BackOf); from the overview, away. A site's answer on the settings' road goes first, then the open card.
      if (page == UiPage::Settings && AskedSite(content) != nullptr) {
        UiArgs args;
        args.owner = hwnd;
        onCommand(UiCommand::ForgetSite, args);
      } else if (page == UiPage::Settings && stop != UiStop::None) {
        SetStop(UiStop::None, false);
        Relayout();
      } else if (page != UiPage::Overview) {
        Go(BackOf(page, logFrom));
      } else {
        ShowWindow(hwnd, SW_HIDE);
      }
      return true;
    }
    const float screen = onLog ? layout.logBox->bottom - layout.logBox->top - kLogRow : ClientDip().height * 0.8f;
    const auto scrollBy = [&](float dip) {
      if (onLog) {
        ScrollLog(dip);
      } else {
        ScrollBy(dip);
      }
    };
    const float total = onLog ? log.Height() : layout.contentHeight;
    switch (key) {
      case VK_TAB: MoveFocus(shift); return true;
      case VK_RETURN:
      case VK_SPACE:
        if (in.focus >= 0 && in.focus < static_cast<int>(layout.items.size())) {
          const Item item = layout.items[static_cast<std::size_t>(in.focus)];
          Activate(item);
        }
        return true;
      case VK_DOWN: scrollBy(onLog ? kLogRow : kWheelStep / 2); return true;
      case VK_UP: scrollBy(onLog ? -kLogRow : -kWheelStep / 2); return true;
      case VK_NEXT: scrollBy(screen); return true;
      case VK_PRIOR: scrollBy(-screen); return true;
      case VK_HOME: scrollBy(-total); return true;
      case VK_END: scrollBy(total); return true;
      case VK_LEFT:
      case VK_RIGHT: {  // along the settings' road, as from tab to tab; with no card open the last one unfolds
        if (page != UiPage::Settings || !layout.road) {
          return false;
        }
        const int last = stopLast != UiStop::None ? static_cast<int>(stopLast) : 1;
        const int to = stop == UiStop::None ? last : static_cast<int>(stop) + (key == VK_LEFT ? -1 : 1);
        if (to < 1 || to > kUiStops) {
          return true;
        }
        const bool along = IsKind(in.focus, Kind::Stop);
        SetStop(static_cast<UiStop>(to), false);
        Relayout();
        if (along && layout.road) {
          in.focus = static_cast<int>(layout.road->stops) + to - 1;
        }
        return true;
      }
      default: return false;
    }
  }

  void Paint() {
    if (!target) {
      RECT rc{};
      GetClientRect(hwnd, &rc);
      const auto dpi = static_cast<float>(Dpi());
      const D2D1_RENDER_TARGET_PROPERTIES props =
          D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(), dpi, dpi);
      ID2D1Factory* const d2d = painter.D2d();
      if (d2d == nullptr ||
          FAILED(d2d->CreateHwndRenderTarget(
              props, D2D1::HwndRenderTargetProperties(hwnd, D2D1::SizeU(rc.right, rc.bottom)), target.put()))) {
        return;
      }
      target->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    }
    const ULONGLONG now = GetTickCount64();
    // The pointer on the case and the press ease in and out: frames while they do.
    if (showcase.Touch(IsKind(in.hover, Kind::Power), IsKind(in.pressed, Kind::Power), Clock(now), Motion())) {
      KickVitrine();
    }
    in.vitrine = showcase.Known() ? std::optional(VitrineAt(now)) : std::nullopt;
    in.flow = Flowing() ? static_cast<float>(static_cast<double>(now % 3'600'000) / 1000.0) : 0.0f;
    const auto breath = static_cast<float>(now % 1200) / 1200.0f;  // there and back
    in.pulse = Motion() ? EaseOut(breath < 0.5f ? breath * 2 : 2 - breath * 2) : 1.0f;
    target->BeginDraw();
    const std::optional<Layout> shown = Shown();
    painter.Draw(target.get(), shown ? *shown : layout, content, in, log);
    if (target->EndDraw() == D2DERR_RECREATE_TARGET) {
      target.reset();
      painter.ForgetIcons();
      InvalidateRect(hwnd, nullptr, FALSE);  // this frame is lost: another, on the new one
    }
  }

  // Sized for the monitor under the cursor and put in the corner of its work
  // area - where the notification area usually is, and the tray is where
  // it's opened from.
  void Place() {
    POINT cursor{};
    GetCursorPos(&cursor);
    HMONITOR monitor = MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof mi;
    GetMonitorInfoW(monitor, &mi);
    UINT dpiX = 96;
    UINT dpiY = 96;
    GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &dpiX, &dpiY);
    const RECT work = mi.rcWork;
    const int w = std::min(Scale(kDefaultWidth, dpiX), static_cast<int>(work.right - work.left));
    const int h = std::min(Scale(kDefaultHeight, dpiX), static_cast<int>(work.bottom - work.top));
    const int margin = Scale(kScreenGap, dpiX);
    // Twice: onto a monitor of another scale the first brings WM_DPICHANGED with it, and the size it suggests
    // is the one asked for scaled once more; by the second the window is at that scale already.
    for (int time = 0; time < 2; ++time) {
      SetWindowPos(hwnd, nullptr, std::max(work.left, work.right - w - margin),
                   std::max(work.top, work.bottom - h - margin), w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }
  }

  // The window by page (11.12.2026, he: "страницу настройки, маршруты, журнал или сервера - нужен
  // разный размер, и я вручную растягиваю"): the size is the page's, not the window's. Each has its
  // own - the overview the case's; the log as wide as its rows, the config as its lines, both as tall
  // as the screen; the others as tall as they are, no shorter than the overview - and the window takes
  // it as the page opens or the window shows, from the corner it's nearest to (the tray's: it grows up
  // and to the left), inside the screen. Not while the page's content changes: what's under the
  // pointer doesn't jump. What the user drags a page to is that page's from then on, the width and
  // the height each (Learn, tray.json); a double click on a side gives the page its own width again,
  // on the top or the bottom its height, on a corner or the title bar both (Unlearn).
  void Fit() {
    if (hwnd == nullptr || IsIconic(hwnd) != FALSE || IsZoomed(hwnd) != FALSE) {
      return;
    }
    RECT frame{};
    RECT client{};
    MONITORINFO mi{};
    mi.cbSize = sizeof mi;
    if (GetWindowRect(hwnd, &frame) == FALSE || GetClientRect(hwnd, &client) == FALSE ||
        GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi) == FALSE) {
      return;
    }
    const RECT work = mi.rcWork;
    const UINT dpi = Dpi();
    const int margin = Scale(kScreenGap, dpi);
    // The borders beyond the client area (the sides' and the bottom's, there to be taken).
    const int edgeW = (frame.right - frame.left) - (client.right - client.left);
    const int edgeH = (frame.bottom - frame.top) - (client.bottom - client.top);
    const int minW = Scale(kMinWidth, dpi);
    const int minH = Scale(kMinHeight, dpi);
    const int roomW = std::max(minW, static_cast<int>(work.right - work.left) - 2 * margin);
    const int roomH = std::max(minH, static_cast<int>(work.bottom - work.top) - 2 * margin);
    const SIZE base{std::min(Scale(kDefaultWidth, dpi), roomW) - edgeW, std::min(Scale(kDefaultHeight, dpi), roomH) - edgeH};
    const SIZE want = Wanted(dpi, base, SIZE{roomW - edgeW, roomH - edgeH});
    const int w = std::clamp(static_cast<int>(want.cx) + edgeW, minW, roomW);
    const int h = std::clamp(static_cast<int>(want.cy) + edgeH, minH, roomH);
    if (!pinned) {
      Pin();
    }
    // From the pinned corner; a page that doesn't fit from there is moved in, the gap from the
    // screen's edge kept - and back at the corner on the next page that fits.
    const auto along = [margin](LONG corner, bool fromEnd, int size, LONG lo, LONG hi) {
      int at = static_cast<int>(fromEnd ? corner - size : corner);
      if (at + size > hi) {
        at = static_cast<int>(hi) - margin - size;
      }
      if (at < lo) {
        at = static_cast<int>(lo) + margin;
      }
      return std::clamp(at, static_cast<int>(lo), std::max(static_cast<int>(lo), static_cast<int>(hi) - size));
    };
    const int x = along(pin.x, anchorRight, w, work.left, work.right);
    const int y = along(pin.y, anchorBottom, h, work.top, work.bottom);
    if (x != frame.left || y != frame.top || w != frame.right - frame.left || h != frame.bottom - frame.top) {
      fitting = true;
      SetWindowPos(hwnd, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
      fitting = false;
    }
  }

  // The corner Fit grows pages from: the one nearest to where the window was put - by the tray, the
  // user's drag, the system - not by Fit itself, so a page taller than the room left below doesn't
  // carry the next one away from it. Nearest: the side of the screen's middle the window's middle is
  // on; a window across the whole of it (the log as tall as the screen) keeps the one it had.
  void Pin() {
    RECT frame{};
    MONITORINFO mi{};
    mi.cbSize = sizeof mi;
    if (hwnd == nullptr || IsIconic(hwnd) != FALSE || IsZoomed(hwnd) != FALSE || GetWindowRect(hwnd, &frame) == FALSE ||
        GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi) == FALSE) {
      return;
    }
    const RECT& work = mi.rcWork;
    const LONG margin = Scale(kScreenGap, Dpi());
    const LONG offX = (frame.left + frame.right) - (work.left + work.right);
    const LONG offY = (frame.top + frame.bottom) - (work.top + work.bottom);
    if (std::abs(offX) > margin) {
      anchorRight = offX > 0;
    }
    if (std::abs(offY) > margin) {
      anchorBottom = offY > 0;
    }
    pin = POINT{anchorRight ? frame.right : frame.left, anchorBottom ? frame.bottom : frame.top};
    pinned = true;
  }

  // The client area the page wants, in pixels: the user's for it, else its own; `base` is the
  // overview's, `room` the most the screen has.
  SIZE Wanted(UINT dpi, SIZE base, SIZE room) {
    const UiPageSize user = taught[static_cast<std::size_t>(page)];
    const bool wide = page == UiPage::Logs || page == UiPage::Config;
    LONG width = base.cx;
    if (user.width > 0) {
      width = Scale(static_cast<float>(user.width), dpi);
    } else if (wide) {
      const float bar = static_cast<float>(GetSystemMetricsForDpi(SM_CXVSCROLL, dpi)) * 96.0f / static_cast<float>(dpi);
      const float lines = page == UiPage::Logs ? painter.LogWidth(log) : painter.CodeWidth(CodeText(), bar);
      // As wide as the lines, up to two thirds of the screen: past it a line is a rare one.
      width = std::clamp<LONG>(Scale(lines, dpi), base.cx, std::max(base.cx, room.cx * 2 / 3));
    }
    LONG height = base.cy;
    if (user.height > 0) {
      height = Scale(static_cast<float>(user.height), dpi);
    } else if (wide) {
      height = room.cy;  // the more lines in sight, the better
    } else if (page != UiPage::Overview) {
      StampContent();
      float top = 0;
      const Layout whole = painter.Build(content, page, openProfile, static_cast<float>(width) * 96.0f / static_cast<float>(dpi),
                                         100000.0f, top, LogState{});
      height = std::max<LONG>(base.cy, Scale(kCaption + whole.contentHeight, dpi));
    }
    return {width, height};
  }

  // A drag of the border ended (WM_EXITSIZEMOVE): what it changed - the width, the height or both -
  // is the page's now. A move changes neither; a DPI's change on the way keeps the DIPs.
  void Learn() {
    if (!sizing || IsIconic(hwnd) != FALSE || IsZoomed(hwnd) != FALSE) {
      sizing.reset();
      return;
    }
    RECT client{};
    GetClientRect(hwnd, &client);
    const auto dip = [](LONG px, UINT dpi) {
      return static_cast<int>(std::lround(static_cast<float>(px) * 96.0f / static_cast<float>(dpi)));
    };
    const UINT dpi = Dpi();
    const int width = dip(client.right, dpi);
    const int height = dip(client.bottom, dpi);
    UiPageSize size = taught[static_cast<std::size_t>(page)];
    if (std::abs(width - dip(sizing->cx, sizingDpi)) > 1) {
      size.width = width;
    }
    if (std::abs(height - dip(sizing->cy, sizingDpi)) > 1) {
      size.height = height;
    }
    sizing.reset();
    Teach(size);
  }

  // A double click on the border (`hit`, WM_NCHITTEST's): the page's own width, height or both again.
  bool Unlearn(WPARAM hit, POINT at) {
    bool width = false;
    bool height = false;
    switch (hit) {
      case HTLEFT:
      case HTRIGHT: width = true; break;
      case HTTOP:
      case HTBOTTOM: height = true; break;
      case HTTOPLEFT:
      case HTTOPRIGHT:
      case HTBOTTOMLEFT:
      case HTBOTTOMRIGHT: width = height = true; break;
      case HTCAPTION:  // the title bar's, not the cards' empty space: that's a drag's only
        ScreenToClient(hwnd, &at);
        width = height = ToDip(at.y) < kCaption;
        break;
      default: break;
    }
    if (!width && !height) {
      return false;
    }
    UiPageSize size = taught[static_cast<std::size_t>(page)];
    if (width) {
      size.width = 0;
    }
    if (height) {
      size.height = 0;
    }
    Teach(size);
    Fit();
    return true;
  }

  void Teach(UiPageSize size) {
    UiPageSize& slot = taught[static_cast<std::size_t>(page)];
    if (slot == size) {
      return;
    }
    slot = size;
    UiArgs args;
    args.index = static_cast<int>(page);
    args.size = size;
    onCommand(UiCommand::SetPageSize, args);
  }
};

MainWindow::MainWindow(HINSTANCE instance, CommandHandler onCommand)
    : impl_(std::make_unique<Impl>(instance, std::move(onCommand))) {}

MainWindow::~MainWindow() = default;

void MainWindow::Show(UiPlace place) {
  Impl& m = *impl_;
  if (!m.placed) {
    m.placed = true;
    m.Place();
  }
  const bool hidden = !IsVisible();
  if (place.stop != UiStop::None) {
    m.GoStop(place.stop);
  } else {
    m.Go(place.page);
  }
  if (hidden) {
    m.Fit();  // the page measured anew: the log's new rows, another screen
    if (!m.target) {
      m.Paint();  // the video card taken (a tenth of a second) before the window shows, not while it stands empty
    }
  }
  ShowWindow(m.hwnd, IsIconic(m.hwnd) ? SW_RESTORE : SW_SHOW);
  SetForegroundWindow(m.hwnd);
  m.KickVitrine();  // breaking or flowing while it was hidden: the timer stopped
  m.KickFlow();
}

void MainWindow::ShowProfile(const std::string& id) {
  impl_->openProfile = id;
  Show(UiPage::Profile);
}

void MainWindow::Hide() { ShowWindow(impl_->hwnd, SW_HIDE); }

void MainWindow::Toggle() {
  Impl& m = *impl_;
  // A click on the tray icon takes the focus from the window before the
  // click arrives: a window that just lost it was in front.
  const bool inFront = GetForegroundWindow() == m.hwnd || GetTickCount64() - m.deactivatedAt < kToggleGraceMs;
  if (IsVisible() && inFront) {
    Hide();
  } else {
    Show(IsVisible() || m.code.dirty ? m.page : UiPage::Overview);  // unsaved config text: back to it
  }
}

bool MainWindow::HoldsDevice() const { return impl_->painter.HoldsDevice(); }

bool MainWindow::IsVisible() const { return impl_->hwnd != nullptr && IsWindowVisible(impl_->hwnd) != FALSE; }

IDropTarget* MainWindow::DropTarget() const { return impl_->dropTarget.get(); }

bool MainWindow::ShowsSettings() const {
  return IsVisible() && IsIconic(impl_->hwnd) == FALSE && impl_->page == UiPage::Settings;
}

void MainWindow::Update(const UiContent& content) {
  Impl& m = *impl_;
  m.VitrineTo(content.display);
  m.VitrineTraffic(content);
  m.ApplyBorder(content);
  const bool sameList = content.protocols == m.content.protocols && content.autoOption == m.content.autoOption &&
                        content.hostAuto == m.content.hostAuto;
  // While the servers' page is in sight with figures on it, its rows stay where they are: a new
  // measurement that shuffles 179 and 180 ms made one look for the server again (06.11.2026). It's
  // sorted again when the list changes or the page is out of sight; and when a round ends that he
  // asked for (the stopwatch), or the first that gave figures - laid before any, the order was the
  // subscription's and stayed so while he looked (03.12.2026).
  const bool watching = IsVisible() && m.page == UiPage::Servers && AnyDelayAnswered(m.content);
  const bool roundEnded = m.content.delaysTesting && !content.delaysTesting;
  if (!sameList || m.serverOrder.empty() || (!watching && !content.delaysTesting) ||
      (roundEnded && (!m.serverOrderMeasured || m.reorderAfterTest))) {
    m.serverOrder = ServerOrder(content);
    m.serverOrderMeasured = AnyDelayAnswered(content);
  }
  if (roundEnded) {
    m.reorderAfterTest = false;
  }
  const UiCheck* asked = AskedSite(m.content);
  const std::optional<UiCheck> was = asked != nullptr ? std::optional(*asked) : std::nullopt;
  m.content = content;
  for (std::size_t i = 0; i < kUiPages; ++i) {  // what the worker says anew; not what it hasn't heard of yet
    if (content.pageSizes[i] != m.taughtHeard[i]) {
      m.taught[i] = m.taughtHeard[i] = content.pageSizes[i];
    }
  }
  m.NoteFolds();
  m.NoteTrip(was);
  if (m.log.SetWays(WaysOf(content))) {
    m.log.Rebuild(!m.log.follow || m.log.HasSelection());  // a server's name or place changed: the rows say it now
  }
  if (m.code.box && m.CodeIndex() < 0) {
    m.DropCode();  // its configuration removed: its text with it ("Её больше нет.")
  }
  if (const std::optional<UiPage> leave = m.CodeHeard()) {
    m.Go(*leave);  // "Сохранить" on leaving, and it's written
    return;
  }
  if (IsVisible()) {
    m.Relayout();
  }
}

void MainWindow::EditConfig(int index, const std::wstring& text, const std::wstring& note, bool asChange) {
  Impl& m = *impl_;
  if (index < 0 || static_cast<std::size_t>(index) >= m.content.profiles.size()) {
    return;
  }
  if (!IsVisible()) {
    Show(m.page);
  }
  m.OpenCode(m.content.profiles[static_cast<std::size_t>(index)].id, text, note, asChange);
}

void MainWindow::EditInPlace(UiCommand anchor, int index, UiCommand onEnter, const std::wstring& initial,
                             bool digitsOnly) {
  impl_->EditOver(anchor, index, onEnter, initial, digitsOnly);
}

void MainWindow::Ask(UiQuestion question, std::function<void()> onYes, std::function<void()> onOther) {
  if (!IsVisible()) {
    Show(impl_->page);
  }
  impl_->Ask(std::move(question), std::move(onYes), std::move(onOther));
}

void MainWindow::AskDate(UiQuestion question, std::function<void(const UiCalendar&)> onDate,
                         std::function<void()> onOther) {
  if (!IsVisible()) {
    Show(impl_->page);
  }
  impl_->AskDate(std::move(question), std::move(onDate), std::move(onOther));
}

void MainWindow::AskPassword(UiQuestion question, std::function<void(const std::wstring&)> onPassword) {
  if (!IsVisible()) {
    Show(impl_->page);
  }
  impl_->AskPassword(std::move(question), std::move(onPassword));
}

void MainWindow::SetLogs(const std::vector<std::wstring>& lines) { impl_->AddLogs(lines, true); }

void MainWindow::AppendLogs(const std::vector<std::wstring>& lines) {
  if (!lines.empty()) {
    impl_->AddLogs(lines, false);
  }
}

std::wstring DescribeMainWindowLayout(const UiContent& content, UiPage page, float width, float height) {
  const Painter painter;
  float scroll = 0;
  const std::string profile = content.profiles.empty() ? std::string() : content.profiles.front().id;
  const Layout layout = painter.Build(content, page, profile, width, height, scroll, LogState{});
  return painter.Describe(layout, content, width, height);
}

int MainWindowClickOption(const UiContent& content, UiPage page, float width, float height, std::wstring_view tipFor) {
  const Painter painter;
  float scroll = 0;
  const std::string profile = content.profiles.empty() ? std::string() : content.profiles.front().id;
  const Layout layout = painter.Build(content, page, profile, width, height, scroll, LogState{});
  const auto it = std::find_if(layout.items.begin(), layout.items.end(),
                               [&](const Item& item) { return TipText(item).starts_with(tipFor); });
  THROW_HR_IF(E_INVALIDARG, tipFor.empty() || it == layout.items.end());
  // As Activate gives it: the target where there is one.
  return it->action == ItemAction::Command && it->command == UiCommand::SetProtocol
             ? (it->target >= 0 ? it->target : it->index)
             : -1;
}

void RenderMainWindowSnapshot(const UiContent& content, UiPage page, const std::vector<std::wstring>& logs, UINT width,
                              UINT height, float dpi, const std::wstring& pngPath, std::wstring_view tipFor) {
  const Painter painter;
  IWICImagingFactory* wic = painter.Wic();
  THROW_HR_IF_NULL(E_NOINTERFACE, wic);
  wil::com_ptr<IWICBitmap> bitmap;
  THROW_IF_FAILED(wic->CreateBitmap(width, height, GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, bitmap.put()));
  wil::com_ptr<ID2D1RenderTarget> target;
  const D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
      D2D1_RENDER_TARGET_TYPE_SOFTWARE, D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED), dpi,
      dpi);
  ID2D1Factory* const d2d = painter.D2d();
  THROW_HR_IF_NULL(E_FAIL, d2d);
  THROW_IF_FAILED(d2d->CreateWicBitmapRenderTarget(bitmap.get(), props, target.put()));
  target->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);

  LogView log;
  log.SetWays(WaysOf(content));
  for (const std::wstring& line : logs) {
    log.Push(line);
  }
  log.Rebuild();
  LogState state;
  state.counts = log.counts;
  // Shows what a selected row looks like: a server's trouble, its card under the list (as Relayout's);
  // "select:site", a site's.
  const bool siteCard = tipFor == L"select:site";
  if (siteCard) {
    tipFor = {};
  }
  for (int i = log.Count(); i-- > 0;) {
    if (const LogEvent& event = log.Event(i);
        siteCard ? SiteOf(event) != nullptr : event.topic == LogTopic::Server) {
      log.anchor = log.caret = i;
      state.selected = true;
      state.detail = ReadableLine(log.Line(i));
      state.title = event.title.empty() ? state.detail : event.title;
      const std::wstring clock = LineClock(log.Line(i));
      state.about = event.detail.empty() ? clock : clock.empty() ? event.detail : event.detail + L" · " + clock;
      state.site = SiteOf(event) != nullptr;
      state.server = log.AboutWay(i);
      break;
    }
  }
  float scroll = 0;
  const float scale = 96.0f / dpi;
  const std::string profile = content.profiles.empty() ? std::string() : content.profiles.front().id;
  // The Config page: `logs` are its text, drawn where the editor's window would be; "dirty", "saved"
  // and "note:<which>" are the editor's states (a note is a past version put in: unsaved).
  ConfigState config;
  constexpr std::wstring_view kNotePrefix = L"note:";
  if (page == UiPage::Config) {
    for (const std::wstring& line : logs) {
      config.preview += config.preview.empty() ? line : L"\n" + line;
    }
    config.error = CheckWords(CheckConfigText(Utf8Of(config.preview)));
    const auto shown = std::find_if(content.profiles.begin(), content.profiles.end(),
                                    [&](const UiProfile& p) { return p.id == profile; });
    if (config.error.empty() && shown != content.profiles.end()) {  // a write refused, as CodeHeard puts it
      config.error = shown->configError;
    }
    config.dirty = tipFor == L"dirty" || tipFor.starts_with(kNotePrefix);
    config.saved = tipFor == L"saved";
    if (tipFor.starts_with(kNotePrefix)) {
      config.note = tipFor.substr(kNotePrefix.size());
    }
    if (config.dirty || config.saved) {
      tipFor = {};
    }
  }
  const Layout layout = painter.Build(content, page, profile, static_cast<float>(width) * scale,
                                      static_cast<float>(height) * scale, scroll, state, config);
  if (layout.logBox) {  // at the newest, as the window follows them
    log.scroll = std::max(0.0f, log.Height() - (layout.logBox->bottom - layout.logBox->top));
  }
  Interaction in;
  constexpr std::wstring_view kEditPrefix = L"edit:";
  constexpr std::wstring_view kFindPrefix = L"find:";
  constexpr std::wstring_view kVitrinePrefix = L"vitrine:";
  constexpr std::wstring_view kSecretPrefix = L"secret:";
  constexpr std::wstring_view kDevicePrefix = L"device:";
  constexpr std::wstring_view kRoadPrefix = L"road:";
  constexpr std::wstring_view kCarryPrefix = L"carry:";
  Layout held;  // the scheme with a chip in the hand
  if (tipFor.starts_with(kCarryPrefix)) {
    // A chip of the routing scheme in the hand over another way (Impl::Shown), "carry:3:Steam": the bucket, the chip.
    const int way = tipFor.size() > kCarryPrefix.size() ? tipFor[kCarryPrefix.size()] - L'0' : -1;
    const std::wstring_view name = tipFor.substr(std::min(tipFor.size(), kCarryPrefix.size() + 2));
    const auto it = std::find_if(layout.items.begin(), layout.items.end(),
                                 [&](const Item& item) { return item.loose && item.text == name; });
    THROW_HR_IF(E_INVALIDARG, it == layout.items.end() || way < 0 || way >= static_cast<int>(layout.ways.size()));
    const D2D1_RECT_F& over = layout.ways.at(static_cast<std::size_t>(way));
    Item chip = *it;
    const float right = over.right - 24;
    const float top = (over.top + over.bottom) / 2 - 4;
    chip.rect = {right - (it->rect.right - it->rect.left), top, right, top + (it->rect.bottom - it->rect.top)};
    chip.aloft = 1;
    chip.rail = way;
    in.zones = Interaction::Zones{.shown = 1, .lit = {}, .home = it->rail};
    in.zones->lit.at(static_cast<std::size_t>(way)) = 1;
    held = layout;
    held.items[static_cast<std::size_t>(it - layout.items.begin())].seen = 0.3f;
    held.items.push_back(std::move(chip));
  } else if (tipFor.starts_with(kRoadPrefix)) {
    // A stop of the settings' road under the hand, "road:hover:DNS", or the light on its way from it, "road:slide:DNS".
    const std::wstring_view how = tipFor.substr(kRoadPrefix.size(), tipFor.find(L':', kRoadPrefix.size()) - kRoadPrefix.size());
    const std::wstring_view name = tipFor.substr(kRoadPrefix.size() + how.size() + 1);
    const auto it = std::find_if(layout.items.begin(), layout.items.end(),
                                 [&](const Item& item) { return item.kind == Kind::Stop && item.text == name; });
    THROW_HR_IF(E_INVALIDARG, it == layout.items.end() || !layout.road);
    const int at = static_cast<int>(it - layout.items.begin());
    if (how == L"slide") {
      UiContent before = content;
      before.settingsStop = static_cast<UiStop>(it->index);
      float top = 0;
      const Layout was = painter.Build(before, page, profile, static_cast<float>(width) * scale,
                                       static_cast<float>(height) * scale, top, state, config);
      if (!was.road) {
        THROW_HR(E_INVALIDARG);
      }
      RoadMotion from = RestingRoad(*was.road);
      from.side = it->index < static_cast<int>(content.settingsStop) ? 1.0f : -1.0f;
      in.road = RoadBetween(from, *layout.road, 0.5f);
    } else {
      in.hover = how == L"focus" ? -1 : at;
      in.pressed = how == L"press" ? at : -1;
      in.focus = how == L"focus" ? at : -1;
      in.focusVisible = how == L"focus";
    }
  } else if (tipFor.starts_with(kSecretPrefix)) {
    // The own server's password typed in (EditOver): its plate over the keys' row; the box itself is a window.
    const auto it = std::find_if(layout.items.begin(), layout.items.end(), [](const Item& item) {
      return item.action == ItemAction::Command && item.command == UiCommand::OwnPassword;
    });
    THROW_HR_IF(E_INVALIDARG, it == layout.items.end());
    in.edit = SecretPlate(layout.items, *it);
    in.editSecret = true;
    in.editScrolls = it->scrolls;
  } else if (tipFor.starts_with(kDevicePrefix)) {
    // A device of the local network typed in (EditRow), "device:Принтер", the pointer still on its row; the box
    // itself is a window.
    const auto it = std::find_if(layout.items.begin(), layout.items.end(), [&](const Item& item) {
      return item.action == ItemAction::Command &&
             (item.command == UiCommand::LanChipMenu || item.command == UiCommand::LanAdd) &&
             item.text.starts_with(tipFor.substr(kDevicePrefix.size()));
    });
    THROW_HR_IF(E_INVALIDARG, it == layout.items.end());
    in.hover = static_cast<int>(it - layout.items.begin());
    in.edit = RowPlate(*it);
    in.editRow = *it;
    in.editScrolls = it->scrolls;
  } else if (tipFor.starts_with(kVitrinePrefix)) {
    in.vitrine = VitrineScript(tipFor.substr(kVitrinePrefix.size()));
  } else if (tipFor.starts_with(kEditPrefix)) {
    // A way's line typed over (the box itself is a window: only its plate shows here).
    const std::wstring_view words = tipFor.substr(kEditPrefix.size());
    const auto it = std::find_if(layout.items.begin(), layout.items.end(), [&](const Item& item) {
      return item.kind == Kind::GhostAdd && item.tip.starts_with(words);
    });
    THROW_HR_IF(E_INVALIDARG, it == layout.items.end());
    in.edit = D2D1_RECT_F{layout.boardRight - it->rect.left >= kTypeRoom ? it->rect.left : layout.boardLeft, it->rect.top,
                          layout.boardRight, it->rect.top + kTag};
    in.editWay = it->rail;
  } else if (tipFor.starts_with(kFindPrefix)) {
    // A search well typed in (EditInWell): its plate; the box itself is a window. "find:Куда|DNS": a stop of the
    // road pointed at meanwhile, its tip up.
    const std::size_t bar = std::min(tipFor.find(L'|'), tipFor.size());
    const std::wstring_view words = tipFor.substr(kFindPrefix.size(), bar - kFindPrefix.size());
    if (bar < tipFor.size()) {
      const auto stop = std::find_if(layout.items.begin(), layout.items.end(), [&](const Item& item) {
        return item.kind == Kind::Stop && item.text == tipFor.substr(bar + 1);
      });
      THROW_HR_IF(E_INVALIDARG, stop == layout.items.end());
      in.hover = in.tip = static_cast<int>(stop - layout.items.begin());
    }
    const auto it = std::find_if(layout.items.begin(), layout.items.end(),
                                 [&](const Item& item) { return item.kind == Kind::Find && item.text2.starts_with(words); });
    THROW_HR_IF(E_INVALIDARG, it == layout.items.end());
    in.edit = it->rect;
    in.editFind = true;
    in.editScrolls = it->scrolls;
  } else if (!tipFor.empty()) {
    // Its tip, or its words where it has none: pointed at, without a tip then.
    const auto it = std::find_if(layout.items.begin(), layout.items.end(), [&](const Item& item) {
      return TipText(item).starts_with(tipFor) || (TipText(item).empty() && item.text.starts_with(tipFor));
    });
    THROW_HR_IF(E_INVALIDARG, it == layout.items.end());
    in.hover = static_cast<int>(it - layout.items.begin());
    in.tip = TipText(*it).empty() ? -1 : in.hover;
  }
  target->BeginDraw();
  painter.Draw(target.get(), held.items.empty() ? layout : held, content, in, log);
  THROW_IF_FAILED(target->EndDraw());

  wil::com_ptr<IWICStream> stream;
  THROW_IF_FAILED(wic->CreateStream(stream.put()));
  THROW_IF_FAILED(stream->InitializeFromFilename(pngPath.c_str(), GENERIC_WRITE));
  wil::com_ptr<IWICBitmapEncoder> encoder;
  THROW_IF_FAILED(wic->CreateEncoder(GUID_ContainerFormatPng, nullptr, encoder.put()));
  THROW_IF_FAILED(encoder->Initialize(stream.get(), WICBitmapEncoderNoCache));
  wil::com_ptr<IWICBitmapFrameEncode> frame;
  THROW_IF_FAILED(encoder->CreateNewFrame(frame.put(), nullptr));
  THROW_IF_FAILED(frame->Initialize(nullptr));
  THROW_IF_FAILED(frame->SetSize(width, height));
  WICPixelFormatGUID format = GUID_WICPixelFormat32bppPBGRA;
  THROW_IF_FAILED(frame->SetPixelFormat(&format));
  THROW_IF_FAILED(frame->WriteSource(bitmap.get(), nullptr));
  THROW_IF_FAILED(frame->Commit());
  THROW_IF_FAILED(encoder->Commit());
}

}  // namespace sovereign::tray
