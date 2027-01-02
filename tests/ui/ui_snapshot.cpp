// ui-snapshot: the main window's pages drawn into PNGs with sample content,
// no desktop needed - so a change to the window can be looked at from CI's
// artifacts (the build job uploads them) or anywhere else.
//
//   ui-snapshot.exe <out dir>     every page, at 100% and the overview at 150%
//   ui-snapshot.exe --window      the real window with the same content, to click through
//                                 (--window servers, --window settings: opened on that page)
//   ui-snapshot.exe --site <dir>  the website's pictures (site/img), at twice their size

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <objbase.h>
#include <psapi.h>
#include <richedit.h>
#include <shellapi.h>
#include <shlobj.h>

#include <wil/com.h>
#include <wil/resource.h>
#include <wil/result.h>
#include <wincodec.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "icons.h"
#include "main_window.h"
#include "own_flow.h"
#include "qr_codes.h"
#include "routing.h"
#include "ui_content.h"

namespace {

using sovereign::tray::UiContent;
using sovereign::tray::UiPage;
using sovereign::tray::UiCalendar;
using sovereign::tray::UiQuestion;
using sovereign::tray::UiStop;

// The routing board with a bit of everything, a long site among it.
std::vector<sovereign::tray::UiChip> SampleBoard() {
  using sovereign::tray::UiChip;
  return {
      {.kind = UiChip::Kind::Russia, .index = 0, .bucket = 0, .text = L"Российские сайты", .detail = {}, .icon = {}, .logo = "russia"},
      {.kind = UiChip::Kind::Service, .index = 0, .bucket = 3, .text = L"Netflix", .detail = {}, .icon = {}, .logo = "netflix"},
      {.kind = UiChip::Kind::Service, .index = 1, .bucket = 3, .text = L"ChatGPT", .detail = {}, .icon = {}, .logo = "chatgpt"},
      {.kind = UiChip::Kind::Service, .index = 2, .bucket = 1, .text = L"YouTube", .detail = L"США", .icon = {}, .logo = "youtube"},
      {.kind = UiChip::Kind::Service, .index = 3, .bucket = 0, .text = L"Steam", .detail = {}, .icon = {}, .logo = "steam"},
      // Its app's old rule folded into it (Telegram.exe).
      {.kind = UiChip::Kind::Service, .index = 4, .bucket = 3, .text = L"Telegram", .detail = {}, .icon = {},
       .logo = "telegram", .idle = false, .program = 5},
      {.kind = UiChip::Kind::Rule, .index = 0, .bucket = 0, .text = L"qwen.ai, qwenlm.ai, alicdn.com, aliyun.com",
       .detail = {}, .icon = {}, .logo = {}},
      {.kind = UiChip::Kind::Rule, .index = 1, .bucket = 1, .text = L"10.9.0.0/16, steam.exe", .detail = {},
       .icon = {}, .logo = {}},
    {.kind = UiChip::Kind::Rule, .index = 2, .bucket = 2, .text = L"в имени: tracker", .detail = {}, .icon = {}, .logo = {}},
  {.kind = UiChip::Kind::Pass, .index = 5, .bucket = 2, .text = L"Microsoft", .detail = {}, .icon = {}, .logo = "microsoft",
   .idle = false, .program = -1, .sites = L"login.live.com, config.edge.skype.com"},
  {.kind = UiChip::Kind::Pass, .index = 6, .bucket = 2, .text = L"Google", .detail = {}, .icon = {}, .logo = "google",
   .idle = false, .program = -1, .sites = L"fonts.gstatic.com"},
  {.kind = UiChip::Kind::Pass, .index = 7, .bucket = 2, .text = L"Brave", .detail = {}, .icon = {}, .logo = {},
   .idle = false, .program = -1, .sites = L"usage-ping.brave.com"},
      {.kind = UiChip::Kind::Rule, .index = 3, .bucket = 3, .text = L"chatgpt.com", .detail = {}, .icon = {}, .logo = {}},
      {.kind = UiChip::Kind::Rule, .index = 4, .bucket = 0,
       .text = L"очень-длинный-поддомен.какой-то-банк-с-длинным-именем.example.ru", .detail = {}, .icon = {}, .logo = {}},
  };
}

// A fresh Debian 13 VPS as the look script says it (own_flow.h LookScript).
constexpr std::string_view kOwnLook =
    "@@look 1\nos=debian\nver=13\npretty=Debian GNU/Linux 13 (trixie)\narch=x86_64\nuid=0\n"
    "kernel=6.12.57+deb13-amd64\ncpus=1\nmem=1967\ndisk=24310\nlisten=t 22 sshd\nlisten=u 68 dhclient\n"
    "sshports=22\nufw=none\ncc=cubic\nupgrades=14\n@@look end\n";
// And one put before the client looked for sites next to it: REALITY up with packetlab's own two (30.12.2026).
constexpr std::string_view kOwnLookFar =
    "@@look 1\nos=debian\nver=13\npretty=Debian GNU/Linux 13 (trixie)\narch=x86_64\nuid=0\n"
    "kernel=6.12.57+deb13-amd64\ncpus=1\nmem=1967\ndisk=24310\nlisten=t 22 sshd\nlisten=t 443 haproxy\n"
    "listen=u 443 sing-box\nsshports=22\nsingbox=1.14.12\nufw=active\nufwrules=8\ncc=bbr\npacketlab=1\n"
    "plref=4212b032703a8dfab250876c7abe78af19692f1b\npl=reality\tup\t1\t443/tcp\tVLESS REALITY\n"
    "pl=hy2\tup\t1\t443/udp\tHysteria2\npl=anytls-reality\tup\t1\t443/tcp\tAnyTLS\n"
    "site=reality www.bing.com far\nsite=anytls-reality www.ebay.com far\nupgrades=0\n@@look end\n";

// "Свой сервер" at stage, made the way main.cpp makes it: the look parsed, the plan made, the
// install script's lines read one by one (own_flow.h).
sovereign::tray::UiOwnFlow OwnFlowAt(sovereign::tray::OwnStage stage, bool subscription = false, bool vpnOn = true,
                                     std::string_view look = kOwnLook) {
  using sovereign::tray::OwnStage;
  sovereign::tray::OwnServer server;
  server.host = "203.0.113.7";
  sovereign::tray::OwnFlow flow;
  flow.stage = stage;
  flow.busy = stage == OwnStage::Entering || stage == OwnStage::Installing;
  flow.fingerprint = "ED25519 SHA256:q3Vb0f7mN1pXcZ8kR2tYw4uE6iO9aSdFgHjKlZxCvBn";
  flow.keysTried = {"id_ed25519", "ключ Sovereign"};
  flow.keyUsed = "id_ed25519";
  if (stage == OwnStage::Entering) {
    flow.message = "Смотрю, что на сервере…";
  }
  flow.look = sovereign::tray::ParseLook(look);
  bool blocked = false;
  flow.facts = sovereign::tray::LookFacts(flow.look, flow, blocked);
  flow.blocked = blocked;
  flow.choices = sovereign::tray::PlanChoices(flow.look);
  constexpr std::int64_t kStarted = 1'796'000'000;
  std::int64_t now = kStarted;
  if (stage == OwnStage::Installing || stage == OwnStage::Done || stage == OwnStage::Failed) {
    flow.steps = sovereign::tray::PlanSteps(flow.choices, flow.look);
    flow.startedAt = kStarted;
    sovereign::tray::InstallReader reader;
    const auto say = [&](std::string_view line) {
      now += 7;
      sovereign::tray::ReadInstallLine(reader, flow, line, now);
    };
    // Installing: on the second protocol; Failed: that one fails.
    std::size_t modules = 0;
    const std::vector<sovereign::tray::OwnStep> plan = flow.steps;
    for (const sovereign::tray::OwnStep& planned : plan) {
      const bool module = planned.key == "reality" || planned.key == "hy2" || planned.key == "anytls-reality";
      modules += module ? 1 : 0;
      say("@@sov step " + planned.key);
      if (planned.key == "base") {
        for (const std::string_view line :
             {"  ✓ система обновлена", "  ✓ базовые пакеты", "  ✓ sing-box 1.12.12",
              "  ✓ bbr + fq, буферы 32 МБ, очереди и таймауты",
              "  ✓ открыты: SSH (22), 443/tcp. Порты протоколов откроются при их установке",
              "  ✓ haproxy поднят", "  ✓ конфиг создан", "  ✓ sing-box запущен"}) {
          say(line);
        }
      }
      if (module && modules == 2 && stage != OwnStage::Done) {
        say("Get:12 http://deb.debian.org/debian trixie/main amd64 libev4t64 amd64 1:4.33-2.1 [41.6 kB]");
        say("Setting up hysteria (2.6.5) ...");
        if (stage == OwnStage::Failed) {
          say("@@sov why порт 9445/UDP не открылся снаружи: хостер режет UDP?");
          say("@@sov fail " + planned.key);
        }
        break;
      }
      say("@@sov ok " + planned.key);
    }
    if (stage == OwnStage::Done) {
      say("@@sov tg tg://proxy?server=203.0.113.7&port=443&secret=ee000000000000000000000000000000");
      say("@@sov done");
      sovereign::tray::FinishInstall(flow, now);
    } else if (stage == OwnStage::Failed) {
      sovereign::tray::FailInstall(flow, reader, {}, now);
    }
  }
  return sovereign::tray::ScreenOf(flow, server, subscription, stage == OwnStage::Done, vpnOn, now + 2);
}

// A VPS of the user's own, the VPN on it put by the client: the "Мои серверы" tab's (12.11.2026).
sovereign::tray::UiProfile OwnServerSample() {
  using sovereign::tray::UiServer;
  sovereign::tray::UiProfile own;
  own.id = "p4";
  own.name = L"Мой VPS";
  own.ownHost = L"203.0.113.7";
  own.own = OwnFlowAt(sovereign::tray::OwnStage::Idle, false, false);
  own.detail = L"203.0.113.7 · 6 серверов";
  own.paidTill = L"01.12.2026";
  own.daysLeft = 19;
  own.paidByHand = true;
  own.serverCount = 6;
  own.servers = {UiServer{L"AnyTLS + REALITY", L"TCP\u00A0443", true, L"AnyTLS-REALITY"},
                 UiServer{L"AnyTLS + REALITY", L"TCP\u00A02053", true, L"AnyTLS-REALITY · порт 2053"},
                 UiServer{L"Hysteria 2", L"UDP\u00A0443", true, L"Hysteria2"},
                 UiServer{L"Hysteria 2", L"UDP\u00A020000–20100", true, L"Hysteria2 · порты 20000-20100"},
                 UiServer{L"VLESS + Vision + REALITY", L"TCP\u00A0443", true, L"REALITY"},
                 UiServer{L"VLESS + Vision + REALITY", L"TCP\u00A02053", true, L"REALITY · порт 2053"}};
  return own;
}

// The own server's links on its "Поделиться" page, as share_links.h ServerLinks makes them from packetlab's
// output: a documentation address, made-up keys - nothing in them opens anything.
sovereign::tray::UiShare ShareSample() {
  using sovereign::tray::UiShareLink;
  sovereign::tray::UiShare share;
  share.read = true;
  const std::string sub = "https://203.0.113.7:2096/sub/sample-not-a-real-token";
  share.links = {
      UiShareLink{L"Подписка", {}, L"203.0.113.7:2096", sub, 0},
      UiShareLink{L"sing-box", L"Мой VPS", L"203.0.113.7:2096",
                  "sing-box://import-remote-profile?url=https%3A%2F%2F203.0.113.7%3A2096%2Fsub%2Fsample#Мой VPS", 1},
      UiShareLink{L"Hysteria2", L"packetlab-hy2", L"203.0.113.7:443",
                  "hysteria2://sample@203.0.113.7:443?sni=www.example.com&obfs=salamander&obfs-password=sample"
                  "#packetlab-hy2",
                  2},
      UiShareLink{L"VLESS + REALITY", L"packetlab-reality", L"203.0.113.7:8443",
                  "vless://00000000-0000-4000-8000-000000000000@203.0.113.7:8443?security=reality&sni=www.example.com"
                  "&fp=chrome&pbk=SAMPLESAMPLESAMPLESAMPLESAMPLESAMPLESAMPLE00&sid=00&type=tcp&flow=xtls-rprx-vision"
                  "#packetlab-reality",
                  2},
      UiShareLink{L"AnyTLS", L"packetlab-anytls", L"203.0.113.7:9443",
                  "anytls://sample@203.0.113.7:9443?sni=www.example.com#packetlab-anytls", 2},
      UiShareLink{L"Telegram", {}, L"203.0.113.7:8888",
                  "tg://proxy?server=203.0.113.7&port=8888&secret=ee0000000000000000000000000000000077772e6578616d706c652e636f6d",
                  3}};
  return share;
}

// The QR codes a snapshot shows, read back from its picture as a phone's camera would: the drawing's own
// check - the quiet zone round the code, its modules whole pixels, at any scale.
std::vector<std::string> CodesIn(const std::wstring& png) {
  wil::com_ptr<IWICImagingFactory> wic;
  THROW_IF_FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(wic.put())));
  wil::com_ptr<IWICBitmapDecoder> decoder;
  THROW_IF_FAILED(wic->CreateDecoderFromFilename(png.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnDemand,
                                                 decoder.put()));
  wil::com_ptr<IWICBitmapFrameDecode> frame;
  THROW_IF_FAILED(decoder->GetFrame(0, frame.put()));
  wil::com_ptr<IWICFormatConverter> bgra;
  THROW_IF_FAILED(wic->CreateFormatConverter(bgra.put()));
  THROW_IF_FAILED(bgra->Initialize(frame.get(), GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, nullptr, 0,
                                   WICBitmapPaletteTypeCustom));
  UINT width = 0;
  UINT height = 0;
  THROW_IF_FAILED(bgra->GetSize(&width, &height));
  std::vector<std::uint8_t> pixels(static_cast<std::size_t>(width) * height * 4);
  THROW_IF_FAILED(bgra->CopyPixels(nullptr, width * 4, static_cast<UINT>(pixels.size()), pixels.data()));
  return sovereign::tray::ReadQrCodes(
      {.pixels = pixels.data(), .width = static_cast<int>(width), .height = static_cast<int>(height),
       .stride = static_cast<int>(width * 4)});
}

// The settings' file (main.cpp SaveAllSettings, AskFilePassword): its password made up, and asked for after a wrong one.
UiQuestion MadeUpPassword() {
  return {.title = L"Придумай пароль для файла",
          .text = L"В нём ключи ко всем серверам, поэтому он зашифрован. Забудешь пароль — файл не открыть, "
                  L"восстановить его нельзя.",
          .yes = L"Сохранить",
          .secret = sovereign::tray::UiSecret{.repeat = true, .least = 8},
          .glyph = L"\xE72E"};
}

UiQuestion AskedPassword() {
  return {.title = L"Пароль от файла",
          .text = L"Тот, что придуман при сохранении. Сначала покажу, что внутри, — пока ничего не изменится.",
          .yes = L"Открыть",
          .secret = sovereign::tray::UiSecret{.error = L"Не подошёл. Или файл повреждён"},
          .glyph = L"\xE72E"};
}
UiContent SampleContent() {
  UiContent c;
  c.display = sovereign::tray::Display::On;
  c.on = true;
  // The live traffic round the switch: a film playing through the VPN, a
  // little directly and through WARP, two ads blocked.
  c.down = 420000;
  c.flowVpn = 450000;
  c.flowDirect = 30000;
  c.flowWarp = 60000;
  c.blockedCount = 2;
  c.hasConfig = true;
  c.lanClosed = true;
  c.lanHosts = {
      {.address = L"192.168.31.1", .name = {}, .mac = L"a4:39:b3:00:11:22", .router = true, .allowed = false, .seen = true},
      {.address = L"192.168.31.200", .name = L"Принтер", .mac = {}, .router = false, .allowed = true, .seen = false},
      {.address = L"192.168.31.45", .name = {}, .mac = L"3c:22:fb:aa:bb:cc", .router = false, .allowed = false, .seen = true}};
  using sovereign::tray::UiServer;
  sovereign::tray::UiProfile packetlab;
  packetlab.id = "p1";
  packetlab.name = L"packetlab";
  packetlab.detail = L"2 сервера, 1 выкл. · обновлена сегодня в 19:20";
  packetlab.subscription = true;
  packetlab.host = L"packetlab.tech";
  packetlab.usage = L"трафик 3,2 ГБ из 100,0 ГБ · оплачено до 01.01.2027 (ещё 87 дн.)";
  packetlab.trafficUsed = L"3,2 ГБ";
  packetlab.trafficTotal = L"100,0 ГБ";
  packetlab.trafficShare = 0.032f;
  packetlab.paidTill = L"01.01.2027";
  packetlab.daysLeft = 87;
  packetlab.serverCount = 3;
  packetlab.support = true;
  packetlab.updated = L"сегодня в 19:20";
  packetlab.period = L"каждые 12 ч";
  packetlab.servers = {UiServer{L"AnyTLS · Нидерланды", L"TCP\u00A0443", true},
                       UiServer{L"AnyTLS · Финляндия", L"TCP\u00A02053", true},
                       UiServer{L"REALITY · Германия", L"TCP\u00A0443", false}};
  sovereign::tray::UiProfile keys;
  keys.id = "p2";
  keys.name = L"NL-1 и ещё 2";
  keys.detail = L"свой конфиг · 3 сервера";
  keys.servers = {UiServer{L"NL-1", L"Trojan · WS", true}, UiServer{L"\U0001F1E9\U0001F1EA DE-2", L"Hysteria2", true},
                  UiServer{L"WARP", L"WireGuard", true}};
  sovereign::tray::UiProfile off;
  off.id = "p3";
  off.name = L"sub.example.com";
  off.enabled = false;
  off.subscription = true;
  off.failed = true;
  off.detail = L"выключена · 0 серверов";
  c.profiles = {packetlab, keys, off};  c.appsInclude = false;
  c.apps = {L"steam.exe", L"Telegram.exe", L"qbittorrent.exe", L"notepad.exe"};
  // One exe that is there on any Windows: its real icon; the rest aren't known.
  c.appPaths = {L"", L"", L"", L"C:\\Windows\\System32\\notepad.exe"};
  c.protocols = {L"auto", L"AnyTLS · Нидерланды", L"AnyTLS · Финляндия", L"REALITY · Германия", L"REALITY · Польша"};
  // A flag emoji, as subscriptions name servers: drawn from the flags sprite.
  c.protocols.emplace_back(L"\U0001F1EA\U0001F1FA 4G | Whitelist №1");
  // Where they are, looked up: the EU-flagged one is in Estonia.
  c.locations = {{}, {.country = L"DE", .isp = L"Hetzner Online", .ip = L"5.9.1.2"}, {}, {}, {}, {.country = L"EE", .isp = L"Brainoza", .ip = L"5.181.201.59"}};
  c.protocol = 0;
  c.autoOption = 0;
  c.autoServer = L"AnyTLS · Нидерланды";
  using State = sovereign::tray::UiDelay::State;
  const sovereign::tray::UiDelay nl{.state = State::Ok, .ms = 48, .jitter = 3, .samples = 7, .connect = 212};
  c.delays = {nl, nl, {.state = State::Ok, .ms = 310, .jitter = 41, .loss = 13, .samples = 13, .connect = 940},
              {.state = State::Failed, .error = L"i/o timeout"}, {.state = State::Pending}, nl};
  c.canTestDelays = true;
  c.exitIp = L"185.12.34.56";
  c.exitCountry = L"NL";
  c.exitCountryName = L"Нидерланды";
  c.update = sovereign::tray::UiUpdate::Available;
  c.updateVersion = L"0.3.0";
  c.autostart = true;
  c.version = L"0.12.40";  // the widest a version gets soon
  c.boxVersion = L"1.14.11";
  c.boxIsLatest = false;
  c.boxLatest = L"1.15.10";
  return c;
}

std::vector<std::wstring> SampleLogs() {
  // As the core writes them; the log page reads them as events (log_events.h).
  return {
      L"19:20:01  INFO   sing-box started (0.31s)",
      L"19:20:01  INFO   inbound/tun[tun-in]: started at sovereign-tun",
      L"19:20:02  INFO   network: updated default interface Wi-Fi, index 12",
      L"19:20:03  INFO   [12 0ms] outbound/anytls[AnyTLS · Нидерланды]: outbound connection to youtube.com:443",
      L"19:20:04  INFO   [13 0ms] outbound/direct[direct]: outbound connection to sberbank.ru:443",
      L"19:20:05  INFO   ads: blocked mc.yandex.ru",
      L"19:20:05  INFO   [14 0ms] router: match[4] rule_set=sov-ads => reject",
      L"19:20:09  INFO   ads: blocked mc.yandex.ru",
      L"19:21:30  ERROR  dns: exchange failed for telemetry.example. IN A: context deadline exceeded",
      L"19:22:40  ERROR  outbound/anytls[AnyTLS · Финляндия]: open connection to youtube.com:443: dial tcp 203.0.113.7:443: i/o timeout",
      L"19:22:52  ERROR  outbound/anytls[AnyTLS · Финляндия]: open connection to youtube.com:443: dial tcp 203.0.113.7:443: i/o timeout",
      L"19:23:05  INFO   [15 0ms] outbound/anytls[AnyTLS · Нидерланды]: outbound connection to discord.com:443",
  };
}

// The checks as main.cpp's ContentFrom lays them (kCheck*): the exit and the
// leaks as one line (the overview's banners), why a site won't open (the
// routing page's), seen in the network (the settings'). One leak failing.
std::vector<sovereign::tray::UiCheck> SampleChecks() {
  using Check = sovereign::tray::UiCheck;
  return {
      {L"Выход через VPN", L"198.51.100.210 · DE", L"Этот адрес видят зарубежные сайты.", Check::Status::Ok, L"Что проверяет и как.", Check::Fix::None, {}, -1},
      {L"Утечки", L"есть: IPv6", L"DNS: CloudFlare Inc (DE) — нет\nWebRTC: 198.51.100.210 — нет\nIPv6: 2a01:db8::1 · RU — уходит мимо VPN",
       Check::Status::Fail, L"Что проверяет и как.", Check::Fix::KillSwitch, {}, -1},
      {L"Куда пойдёт сайт или программа?", {}, {}, Check::Status::NotRun, L"Что проверяет и как.", Check::Fix::None, {}, -1},
      {L"Виден в сети", L"работает: общий доступ к файлам", L"Компьютер отвечает соседям по сети.",
       Check::Status::Warn, L"Что проверяет и как.", Check::Fix::None, {}, -1}};
}

// Both failing at once, the most the overview's banner has to say, its way out at the end.
void LeaksBothWays(UiContent& content, bool killSwitch) {
  using Check = sovereign::tray::UiCheck;
  Check& exit = content.checks.at(sovereign::tray::kCheckExit);
  exit.status = Check::Status::Fail;
  exit.fix = Check::Fix::KillSwitch;
  Check& leaks = content.checks.at(sovereign::tray::kCheckLeaks);
  leaks.status = Check::Status::Fail;
  leaks.summary = L"есть: DNS, WebRTC, IPv6";
  leaks.fix = Check::Fix::KillSwitch;
  content.killSwitch = killSwitch;
}

// The longest question there is (main.cpp AskExit): the client closed while it puts the VPN on one's own server,
// the local network held shut.
UiQuestion ClosingMidInstall() {
  return {.title = L"Закрыть посреди установки?",
          .text = L"Идёт установка на твой сервер, а следит за ней этот клиент. Закроешь сейчас — VPN на сервере может "
                  L"остаться недоделанным, и сюда его настройки не придут.\n\nПодключение останется: им управляет служба."
                  L"\n\nЛокальная сеть снова откроется: без VPN её держит закрытой сам Sovereign.",
          .yes = L"Закрыть",
          .tone = UiQuestion::Tone::Danger,
          .glyph = L"\xE7E8"};
}

// The settings' stops and their files' names.
constexpr std::array<std::pair<UiStop, const wchar_t*>, sovereign::tray::kUiStops> kStopNames = {
    {{UiStop::Computer, L"stop-computer"},
     {UiStop::Network, L"stop-network"},
     {UiStop::Filters, L"stop-filters"},
     {UiStop::Dns, L"stop-dns"},
     {UiStop::Drop, L"stop-drop"},
     {UiStop::Internet, L"stop-internet"}}};

// The settings with nothing to say: connected, every check passed, the kill switch and the filters on, the
// newest version.
void CalmSettings(UiContent& calm) {
  calm.checks = SampleChecks();
  for (sovereign::tray::UiCheck& check : calm.checks) {
    check.status = sovereign::tray::UiCheck::Status::Ok;
  }
  calm.killSwitch = true;
  calm.killSwitchActive = true;
  calm.lanClosed = true;
  calm.update = sovereign::tray::UiUpdate::UpToDate;
  calm.routing.blockAds = true;
  calm.routing.trackers = true;
  calm.routing.remoteDns = L"авто · Cloudflare";
  calm.routing.localDns = L"авто · Cloudflare";
  calm.blockedTotal = 12847;
}

// A site asked about on the settings' road, as it came out (diagnostics.cpp JudgeSite's words).
void AskSite(UiContent& content, const wchar_t* site, sovereign::tray::UiCheck::End end, int way,
             const std::wstring& said, const wchar_t* why) {
  using Check = sovereign::tray::UiCheck;
  Check& asked = content.checks.at(sovereign::tray::kCheckRoute);
  asked.site = site;
  asked.end = end;
  asked.siteWay = way;
  asked.summary = site + said;
  asked.detail = why;
  asked.status = end == Check::End::None   ? Check::Status::Running
                 : end == Check::End::Went ? Check::Status::Ok
                                           : Check::Status::Warn;
  asked.canPass = !asked.detail.contains(L"вирусов");
}

// Every way it can come out, and on its way there; their files' names.
std::vector<std::pair<std::wstring, UiContent>> AskedSites(const UiContent& calm) {
  using End = sovereign::tray::UiCheck::End;
  std::vector<std::pair<std::wstring, UiContent>> all;
  const auto add = [&](const wchar_t* name, const wchar_t* site, End end, int way, const wchar_t* said,
                       const wchar_t* why) -> UiContent& {
    UiContent& c = all.emplace_back(name, calm).second;
    c.settingsStop = UiStop::Internet;
    AskSite(c, site, end, way, said, why);
    return c;
  };
  constexpr const wchar_t* kServer = L"По твоему правилу «youtube.com». Сервер — AnyTLS · Франкфурт.";
  add(L"site-vpn", L"youtube.com", End::Went, 1, L" пойдёт через VPN", kServer);
  add(L"site-direct", L"ya.ru", End::Went, 0, L" пойдёт напрямую", L"Зона .ru — это «Российские сайты».");
  add(L"site-block", L"casino.com", End::Blocked, 2, L" закрыт «Блоком»", L"По твоему правилу «casino.com».");
  add(L"site-warp", L"chatgpt.com", End::Went, 3, L" пойдёт через WARP", L"По твоему правилу «chatgpt.com».")
      .routing.warp = true;
  add(L"site-filter", L"doubleclick.net", End::Filter, -1, L" закрыт фильтром «Реклама»",
      L"Он в списке фильтра. Нужен — выбери ему путь, фильтр его пропустит.");
  add(L"site-malware", L"evil.example.org", End::Filter, -1, L" закрыт фильтром «Опасные»",
      L"Он в списках вирусов и подделок. Нужен всё равно — фильтр выключается на «Фильтрах».");
  add(L"site-noname", L"exmple.con", End::NoName, -1, L" не найден",
      L"DNS не знает такого адреса. Проверь, нет ли опечатки.");
  add(L"site-silent", L"rutracker.org", End::Silent, -1, L" не ответил",
      L"Адрес у него есть, но соединения не видно: сайт лежит или не пускает.");
  add(L"site-long", L"static-cdn.very-long-subdomain-name.storage.example-company.international", End::Went, 1,
      L" пойдёт через VPN", L"Своего правила у него нет: идёт, как всё остальное. Сервер — AnyTLS · Франкфурт.");
  const auto program = [&](UiContent& c) -> UiContent& {
    c.checks.at(sovereign::tray::kCheckRoute).program = true;
    return c;
  };
  program(add(L"site-program", L"dota2.exe", End::Went, 0, L" пойдёт напрямую",
              L"По твоему правилу «dota2.exe». Сейчас у неё 14 соединений: 12 напрямую, 2 через VPN, к адресам со "
              L"своим путём."))
      .checks.at(sovereign::tray::kCheckRoute)
      .icon = L"C:\\Windows\\explorer.exe";
  program(add(L"site-program-none", L"Discrod.exe", End::Went, 1, L" пойдёт через VPN",
              L"Своего правила у неё нет: идёт, как всё остальное. Среди запущенных её нет — проверь имя."));
  program(add(L"site-program-block", L"EpicGamesLauncher.exe", End::Blocked, 2, L" закрыта «Блоком»",
              L"По твоему правилу «EpicGamesLauncher.exe»: в сеть она не выйдет совсем, и в домашнюю тоже."));
  UiContent& held = add(L"site-held", L"youtube.com", End::Held, -1, L" не откроется",
                        L"VPN не отвечает, а Kill switch ничего не пускает мимо него.");
  held.on = false;
  held.display = sovereign::tray::Display::Error;
  UiContent& waits = add(L"site-waits", L"youtube.com", End::None, -1, L"", L"");
  waits.siteThere = false;
  UiContent& rides = add(L"site-rides", L"youtube.com", End::Went, 1, L" пойдёт через VPN", kServer);
  rides.siteThere = false;
  rides.siteTrip = 3.6f;
  UiContent& tail = add(L"site-tail", L"youtube.com", End::Went, 1, L" пойдёт через VPN", kServer);
  tail.siteTrip = 5.55f;
  UiContent& folded = add(L"site-folded", L"youtube.com", End::Went, 1, L" пойдёт через VPN", kServer);
  folded.settingsStop = UiStop::None;
  return all;
}

// The firewall off, as the check of what the network sees says it.
void OpenFirewall(UiContent& content) {
  sovereign::tray::UiCheck& seen = content.checks.at(sovereign::tray::kCheckExposure);
  seen.status = sovereign::tray::UiCheck::Status::Fail;
  seen.summary = L"брандмауэр выключен";
}

// Locked out by the kill switch.
void HeldShut(UiContent& content) {
  content.display = sovereign::tray::Display::Error;
  content.killSwitch = true;
  content.killSwitchActive = true;
  content.lockedOut = true;
  content.lockoutReason = L"ни один сервер не отвечает";
}

// His server (20.11.2026, his screenshot): one German box, seven ways, on Auto - two Hysteria 2
// told apart by their notes, ways in the order of the opening, what one carried only in its tip,
// Shadowsocks over ShadowTLS with no UDP, the streams' UDP inside TCP.
void HisBox(UiContent& box) {
  using State = sovereign::tray::UiDelay::State;
  box.protocols = {L"auto", L"hy2", L"hy2-hop", L"tuic", L"anytls", L"reality", L"ss-stls", L"trojan"};
  box.protocolTitles = {L"",           L"Hysteria 2",    L"Hysteria 2", L"TUIC", L"AnyTLS",
                        L"VLESS REALITY", L"Shadowsocks + ShadowTLS", L"Trojan"};
  constexpr const wchar_t* kBox = L"203.0.113.40";
  box.protocolAddresses = {sovereign::tray::UiWayAddress{},
                           {.host = kBox, .port = L"443", .udp = true},
                           {.host = kBox, .port = L"20000–20100", .udp = true},
                           {.host = kBox, .port = L"8443", .udp = true},
                           {.host = kBox, .port = L"2053", .udp = false},
                           {.host = kBox, .port = L"443", .udp = false},
                           {.host = kBox, .port = L"8388", .udp = false},
                           {.host = kBox, .port = L"8444", .udp = false}};
  const sovereign::tray::UiLocation de{.country = L"DE",
                                       .isp = L"PFWeb Solutions",
                                       .ip = L"203.0.113.40",
                                       .countryName = L"Германия",
                                       .city = L"Frankfurt am Main",
                                       .cityName = L"Франкфурт-на-Майне",
                                       .hoster = {}};
  box.locations.assign(box.protocols.size(), de);
  box.locations[0] = {};
  box.protocol = 0;
  box.autoOption = 0;
  box.autoOneHost = true;  // one box: Auto picks its way alone
  box.autoServer = L"hy2-hop";
  box.autoIsBest = true;
  box.delays = {
      {},
      {.state = State::Ok, .ms = 60, .jitter = 2, .samples = 7, .connect = 185, .udpMs = 58, .udpJitter = 2},
      {.state = State::Ok, .ms = 60, .jitter = 2, .samples = 7, .connect = 186, .udpMs = 59, .udpJitter = 3,
       .seenDownKbps = 1'200, .udpWay = true},
      {.state = State::Ok, .ms = 65, .jitter = 3, .samples = 7, .connect = 240, .udpMs = 63, .udpJitter = 4},
      {.state = State::Ok, .ms = 70, .jitter = 4, .samples = 7, .connect = 412, .udpMs = 75, .udpJitter = 9,
       .udpInTcp = true, .measuredKbps = 84'000},
      {.state = State::Ok, .ms = 70, .jitter = 3, .samples = 7, .connect = 350, .udpMs = 72, .udpJitter = 11,
       .udpInTcp = true},
      {.state = State::Ok, .ms = 75, .jitter = 5, .samples = 7, .connect = 430, .udpError = L"no udp"},
      {.state = State::Ok, .ms = 70, .jitter = 4, .samples = 7, .connect = 395, .udpMs = 74, .udpJitter = 12,
       .udpInTcp = true},
  };
  box.serverOrder.clear();
  // His "Подробно" is on (05.12.2026, his screenshots); the sites as his round found them, one not
  // opening; the line without the VPN measured.
  box.delaysDetailed = true;
  using Site = sovereign::tray::SiteCheck::State;
  const std::vector<sovereign::tray::UiSite> sites = {{L"YT", Site::Ok, L"YouTube", "youtube"},
                                                      {L"TG", Site::Ok, L"Telegram", "telegram"},
                                                      {L"GPT", Site::Ok, L"ChatGPT", "chatgpt"},
                                                      {L"IG", Site::Blocked, L"Instagram", "instagram"}};
  box.sites.assign(box.protocols.size(), sites);
  box.sites[0].clear();
  box.directSpeed = {.state = State::Ok, .ms = 9, .jitter = 5, .samples = 7, .connect = 120, .udpMs = 11,
                     .udpJitter = 2};
}

// His list after adding a subscription (11.12.2026, his screenshot): his own server's four ways and
// a subscription's nine servers of a way each, three of its ways not connecting and so not placed -
// each configuration on its card under its name, the lone ways' servers without a chevron, the
// failing ones a row.
void HisSubscription(UiContent& c) {
  using State = sovereign::tray::UiDelay::State;
  using sovereign::tray::UiLocation;
  sovereign::tray::UiProfile own;
  own.id = "own";
  own.name = L"Мой сервер";
  own.ownHost = L"203.0.113.7";
  sovereign::tray::UiProfile sub;
  sub.id = "sub";
  sub.name = L"vpn.example.net";
  sub.subscription = true;
  c.profiles = {own, sub};
  c.protocols = {L"auto", L"hy2", L"tuic", L"anytls", L"reality"};
  c.protocolTitles = {L"", L"Hysteria 2", L"TUIC", L"AnyTLS", L"VLESS + REALITY"};
  constexpr const wchar_t* kOwn = L"203.0.113.7";
  c.protocolOwnNotes.assign(c.protocols.size(), L"");
  c.protocolAddresses = {sovereign::tray::UiWayAddress{},
                         {.host = kOwn, .port = L"443", .udp = true},
                         {.host = kOwn, .port = L"8443", .udp = true},
                         {.host = kOwn, .port = L"2053", .udp = false},
                         {.host = kOwn, .port = L"443", .udp = false}};
  c.protocolSources = {L"", L"own", L"own", L"own", L"own"};
  const UiLocation us{.country = L"US", .isp = L"Example Hosting", .ip = L"203.0.113.7", .countryName = L"США",
                      .city = L"New York", .cityName = L"Нью-Йорк", .hoster = {}};
  c.locations = {{}, us, us, us, us};
  c.delays = {{},
              {.state = State::Ok, .ms = 120, .jitter = 3, .samples = 7, .connect = 265, .udpMs = 118, .udpJitter = 3},
              {.state = State::Ok, .ms = 125, .jitter = 4, .samples = 7, .connect = 290, .udpMs = 122, .udpJitter = 4},
              {.state = State::Ok, .ms = 130, .jitter = 4, .samples = 7, .connect = 340, .udpMs = 131, .udpJitter = 6,
               .udpInTcp = true},
              {.state = State::Ok, .ms = 130, .jitter = 5, .samples = 7, .connect = 410, .udpMs = 133, .udpJitter = 8,
               .udpInTcp = true}};
  struct Placed {
    const wchar_t* country;
    const wchar_t* countryName;
    const wchar_t* cityName;
    const wchar_t* ip;
    const wchar_t* title;
    int connect;
  };
  static constexpr std::array<Placed, 9> kPlaced{{
      {L"FI", L"Финляндия", L"Хельсинки", L"198.51.100.11", L"VLESS + REALITY", 120},
      {L"EE", L"Эстония", L"Таллин", L"198.51.100.12", L"VLESS + REALITY", 150},
      {L"DE", L"Германия", L"Франкфурт-на-Майне", L"198.51.100.13", L"VLESS + REALITY", 180},
      {L"PL", L"Польша", L"Варшава", L"198.51.100.14", L"Trojan", 210},
      {L"US", L"США", L"Нью-Йорк", L"198.51.100.15", L"VLESS + REALITY", 330},
      {L"CH", L"Швейцария", L"Цюрих", L"198.51.100.16", L"VLESS + REALITY", 240},
      {L"NL", L"Нидерланды", L"Амстердам", L"198.51.100.17", L"VLESS + WebSocket + TLS", 200},
      {L"DE", L"Германия", L"Нюрнберг", L"198.51.100.18", L"VLESS + REALITY", 260},
      {L"US", L"США", L"Лос-Анджелес", L"198.51.100.19", L"VLESS + REALITY", 420},
  }};
  for (std::size_t k = 0; k < kPlaced.size(); ++k) {
    const Placed& at = kPlaced.at(k);
    c.protocols.push_back(std::format(L"sub-{}", k));
    c.protocolTitles.emplace_back(at.title);
    c.protocolOwnNotes.push_back(std::format(L"{} #{}", at.countryName, k + 1));
    c.protocolAddresses.push_back({.host = at.ip, .port = L"443", .udp = false});
    c.protocolSources.emplace_back(L"sub");
    c.locations.push_back({.country = at.country, .isp = L"Example Cloud", .ip = at.ip, .countryName = at.countryName,
                           .city = {}, .cityName = at.cityName, .hoster = {}});
    c.delays.push_back({.state = State::Ok, .ms = at.connect / 3, .jitter = 3, .samples = 7, .connect = at.connect});
  }
  // The three that don't connect: their exits never seen, so not placed.
  for (const auto& [title, error] : {std::pair{L"VLESS + Vision + REALITY", L"dial tcp 198.51.100.20:443: i/o timeout"},
                                     std::pair{L"VLESS + WebSocket + TLS", L"tls: handshake failure"},
                                     std::pair{L"VLESS + WebSocket + TLS", L"remote error: tls: bad certificate"}}) {
    c.protocols.push_back(std::format(L"sub-dead-{}", c.protocols.size()));
    c.protocolTitles.emplace_back(title);
    c.protocolOwnNotes.push_back(std::format(L"Обход #{}", c.protocols.size()));
    c.protocolAddresses.push_back({.host = L"198.51.100.20", .port = L"443", .udp = false});
    c.protocolSources.emplace_back(L"sub");
    c.locations.emplace_back();
    c.delays.push_back({.state = State::Failed, .error = error});
  }
  c.protocol = 0;
  c.autoOption = 0;
  c.autoServer = L"sub-0";
  c.autoIsBest = true;
  c.serverOrder.clear();
  c.serverFolds.clear();
  c.sites.assign(c.protocols.size(), {});
  c.delaysDetailed = false;
}

// His own server's port cut on the way (the mockup's case A, wf-spec 50-51): three ways on 443 failing in
// the same words since 10:12-ish, the same server answering on 2053 and 20000-20100 - the three one
// diagnosis's row under the two that work, not three dead rows. Not placed, the dead join the one server.
void HisPorts(UiContent& c) {
  using State = sovereign::tray::UiDelay::State;
  using sovereign::tray::UiWayAddress;
  sovereign::tray::UiProfile own;
  own.id = "own";
  own.name = L"Мой сервер";
  own.ownHost = L"203.0.113.7";
  c.profiles = {own};
  c.protocols = {L"auto", L"hy2-hop", L"anytls-2053", L"anytls", L"vision", L"hy2"};
  c.protocolTitles = {L"", L"Hysteria 2", L"AnyTLS + REALITY", L"AnyTLS + REALITY", L"VLESS + Vision + REALITY",
                      L"Hysteria 2"};
  c.protocolSources = {L"", L"own", L"own", L"own", L"own", L"own"};
  constexpr const wchar_t* kHost = L"203.0.113.7";
  c.protocolAddresses = {UiWayAddress{},
                         {.host = kHost, .port = L"20000–20100", .udp = true},
                         {.host = kHost, .port = L"2053", .udp = false},
                         {.host = kHost, .port = L"443", .udp = false},
                         {.host = kHost, .port = L"443", .udp = false},
                         {.host = kHost, .port = L"443", .udp = true}};
  const sovereign::tray::UiLocation us{.country = L"US", .isp = L"Example Hosting", .ip = kHost,
                                       .countryName = L"США", .city = L"New York", .cityName = L"Нью-Йорк",
                                       .hoster = {}};
  c.locations = {{}, us, us, {}, {}, {}};
  constexpr std::int64_t kSince = 1'797'329'520;  // 2026-12-15 10:12 UTC
  const sovereign::tray::UiDelay dead{.state = State::Failed, .error = L"context deadline exceeded",
                                      .failedSince = kSince};
  c.delays = {{},
              {.state = State::Ok, .ms = 120, .jitter = 3, .samples = 7, .connect = 265, .udpMs = 118, .udpJitter = 3,
               .udpWay = true},
              {.state = State::Ok, .ms = 130, .jitter = 4, .samples = 7, .connect = 340, .udpMs = 131, .udpJitter = 6,
               .udpInTcp = true},
              dead,
              dead,
              dead};
  c.delays[4].failedSince = kSince + 60;
  c.nextCheckAt = kSince + std::int64_t{57} * 60;
  c.protocol = 0;
  c.autoOption = 0;
  c.autoServer = L"hy2-hop";
  c.autoIsBest = true;
  c.serverOrder.clear();
  c.serverFolds.clear();
  c.sites.assign(c.protocols.size(), {});
  c.delaysDetailed = false;
}

// What "где режут?" found (way_trace.h): TCP 443 silent directly, answering by way of another; and QUIC
// that gets no answer where the same UDP port does.
sovereign::tray::WayTrace PortCutTrace() {
  return {.port = 443, .tls = true,
          .steps = {{.id = "line", .ok = true}, {.id = "abroad", .ok = true}, {.id = "tcp", .kind = "silent"},
                    {.id = "port", .ok = true, .port = 2053}, {.id = "through", .ok = true},
                    {.id = "way", .kind = "silent"}},
          .viaSameHost = true, .at = 1'797'332'940};
}
sovereign::tray::WayTrace QuicCutTrace() {
  return {.udp = true, .port = 443, .tls = true,
          .steps = {{.id = "line", .ok = true}, {.id = "abroad", .ok = true}, {.id = "version", .ok = true},
                    {.id = "quic", .kind = "silent"}, {.id = "quicany", .ok = true}, {.id = "way", .kind = "silent"}},
          .at = 1'797'332'980};
}

// Auto on one server (17.12.2026, his: "а если я хочу только на 1 сервере авто режим, а не из всех"):
// his own server's auto over its four ways (AddHostAuto), not listed itself; the subscription's
// servers of a way each have none.
void HostAutoOver(UiContent& c) {
  c.protocols.emplace_back(L"sov-host:203.0.113.7");
  c.protocolTitles.emplace_back(L"Авто");  // a urltest's title (ServerTitles)
  c.protocolOwnNotes.emplace_back();
  c.protocolAddresses.emplace_back();
  c.protocolSources.emplace_back();
  c.locations.emplace_back();
  c.delays.emplace_back();
  c.sites.emplace_back();
  const int own = static_cast<int>(c.protocols.size() - 1);
  c.hostAuto.assign(c.protocols.size(), -1);
  for (std::size_t i = 1; i <= 4; ++i) {
    c.hostAuto[i] = own;
  }
  c.hostAuto.back() = own;
}

// Auto's way `way` (HostAutoOver's server's): a group shows the latency of the way it runs on, as
// main.cpp's View gives it.
void HostAutoRunsOn(UiContent& c, const std::wstring& way) {
  c.autoServer = way;
  const auto at = std::find(c.protocols.begin(), c.protocols.end(), way);
  if (at != c.protocols.end() && c.delays.size() == c.protocols.size()) {
    c.delays.back() = c.delays[static_cast<std::size_t>(at - c.protocols.begin())];
  }
}

// The facts line's rare words (S4): the subscription's lone servers with one pinned, one losing its
// requests, one with sites that don't open, one failing with the next check planned; few days left; a
// configuration that isn't one's own server's as a group.
void TroubledServers(UiContent& c) {
  using State = sovereign::tray::UiDelay::State;
  using Site = sovereign::tray::SiteCheck::State;
  HisSubscription(c);
  constexpr std::int64_t kSince = 1'797'329'520;  // 2026-12-15 10:12 UTC
  constexpr std::size_t kFirst = 5;               // the subscription's first way
  c.profiles[0].ownHost.clear();
  c.profiles[0].name = L"config.json";
  c.profiles[1].daysLeft = 5;
  c.delays[kFirst].loss = 12;
  c.sites[kFirst + 2] = {{L"YT", Site::Blocked, L"YouTube", "youtube"},
                         {L"TG", Site::Ok, L"Telegram", "telegram"},
                         {L"IG", Site::Blocked, L"Instagram", "instagram"}};
  c.delays[kFirst + 3] = {.state = State::Failed, .error = L"context deadline exceeded", .failedSince = kSince};
  c.nextCheckAt = kSince + std::int64_t{57} * 60;
  c.protocol = static_cast<int>(kFirst) + 1;
}

// One's own server that never answered: not placed, named by its configuration.
void UnplacedServer(UiContent& c) {
  HisPorts(c);
  const sovereign::tray::UiDelay dead = c.delays[3];
  for (std::size_t i = 1; i < c.protocols.size(); ++i) {
    c.locations[i] = {};
    c.delays[i] = dead;
  }
  c.autoServer.clear();
}

// His own server's card folded, and what's picked on it: its auto, or a way.
void FoldedPick(UiContent& c, bool itsAuto) {
  HisSubscription(c);
  HostAutoOver(c);
  HostAutoRunsOn(c, L"hy2");
  c.protocol = itsAuto ? static_cast<int>(c.protocols.size() - 1) : 3;
  c.serverFolds = {{L"own\n203.0.113.7", false}};
}

// What a click on the item of that tip picks (MainWindowClickOption): `option`, or it throws.
void ExpectClick(const UiContent& c, UiPage page, std::wstring_view tip, int option) {
  const int picked = sovereign::tray::MainWindowClickOption(c, page, 400, 1000, tip);
  if (picked != option) {
    std::fwprintf(stderr, L"click on \"%.*ls\": option %d, not %d\n", static_cast<int>(tip.size()), tip.data(), picked,
                  option);
    THROW_HR(E_UNEXPECTED);
  }
}

// --- The website's pictures (site/), from a story of its own: one German server with six ways, all of it working,
// every address and name a made-up one (RFC 5737) - nothing of anyone's goes up.

constexpr const wchar_t* kSiteHost = L"203.0.113.40";
constexpr const wchar_t* kSiteSub = L"vpn.example.net";

// The configurations: a subscription with its traffic and its date, one's own server by it.
std::vector<sovereign::tray::UiProfile> SiteProfiles() {
  using sovereign::tray::UiServer;
  sovereign::tray::UiProfile sub;
  sub.id = "sub";
  sub.name = kSiteSub;
  sub.subscription = true;
  sub.host = kSiteSub;
  sub.detail = L"6 серверов · обновлена сегодня в 19:20";
  sub.trafficUsed = L"38,4 ГБ";
  sub.trafficTotal = L"300,0 ГБ";
  sub.trafficShare = 0.128f;
  sub.paidTill = L"14.06.2027";
  sub.daysLeft = 163;
  sub.usage = L"трафик 38,4 ГБ из 300,0 ГБ · оплачено до 14.06.2027 (ещё 163 дн.)";
  sub.serverCount = 6;
  sub.updated = L"сегодня в 19:20";
  sub.period = L"каждые 12 ч";
  sub.servers = {UiServer{L"Hysteria 2", L"UDP\u00A0443", true},          UiServer{L"TUIC", L"UDP\u00A08443", true},
                 UiServer{L"AnyTLS", L"TCP\u00A02053", true},              UiServer{L"VLESS REALITY", L"TCP\u00A0443", true},
                 UiServer{L"Shadowsocks + ShadowTLS", L"TCP\u00A08388", true}, UiServer{L"Trojan", L"TCP\u00A08444", true}};
  return {sub};
}

// The server's ways in the order of their opening, the sites that open through each.
void SiteServers(UiContent& c) {
  using State = sovereign::tray::UiDelay::State;
  using Site = sovereign::tray::SiteCheck::State;
  c.protocols = {L"auto",
                 L"Hysteria 2 · Франкфурт",
                 L"TUIC · Франкфурт",
                 L"VLESS REALITY · Франкфурт",
                 L"Trojan · Франкфурт",
                 L"AnyTLS · Франкфурт",
                 L"Shadowsocks · Франкфурт"};
  c.protocolTitles = {L"", L"Hysteria 2", L"TUIC", L"VLESS REALITY", L"Trojan", L"AnyTLS", L"Shadowsocks + ShadowTLS"};
  c.protocolAddresses = {sovereign::tray::UiWayAddress{},
                         {.host = kSiteHost, .port = L"443", .udp = true},
                         {.host = kSiteHost, .port = L"8443", .udp = true},
                         {.host = kSiteHost, .port = L"443", .udp = false},
                         {.host = kSiteHost, .port = L"8444", .udp = false},
                         {.host = kSiteHost, .port = L"2053", .udp = false},
                         {.host = kSiteHost, .port = L"8388", .udp = false}};
  c.protocolOwnNotes.assign(c.protocols.size(), L"");
  c.protocolSources.assign(c.protocols.size(), L"sub");
  c.protocolSources[0].clear();
  c.locations.assign(c.protocols.size(), {.country = L"DE",
                                          .isp = L"Example Hosting",
                                          .ip = kSiteHost,
                                          .countryName = L"Германия",
                                          .city = L"Frankfurt am Main",
                                          .cityName = L"Франкфурт-на-Майне",
                                          .hoster = {}});
  c.locations[0] = {};
  c.protocol = 0;
  c.autoOption = 0;
  c.autoOneHost = true;
  c.autoServer = L"Hysteria 2 · Франкфурт";
  c.autoIsBest = true;
  c.delays = {
      {},
      {.state = State::Ok, .ms = 41, .jitter = 2, .samples = 7, .connect = 126, .udpMs = 40, .udpJitter = 2,
       .udpWay = true, .measuredKbps = 312'000},
      {.state = State::Ok, .ms = 42, .jitter = 2, .samples = 7, .connect = 171, .udpMs = 41, .udpJitter = 3},
      {.state = State::Ok, .ms = 44, .jitter = 3, .samples = 7, .connect = 238, .udpMs = 46, .udpJitter = 6,
       .udpInTcp = true},
      {.state = State::Ok, .ms = 45, .jitter = 3, .samples = 7, .connect = 264, .udpMs = 47, .udpJitter = 7,
       .udpInTcp = true},
      {.state = State::Ok, .ms = 45, .jitter = 4, .samples = 7, .connect = 281, .udpMs = 48, .udpJitter = 7,
       .udpInTcp = true},
      {.state = State::Ok, .ms = 48, .jitter = 4, .samples = 7, .connect = 307, .udpError = L"no udp"},
  };
  const std::vector<sovereign::tray::UiSite> sites = {{L"YT", Site::Ok, L"YouTube", "youtube"},
                                                      {L"TG", Site::Ok, L"Telegram", "telegram"},
                                                      {L"GPT", Site::Ok, L"ChatGPT", "chatgpt"},
                                                      {L"IG", Site::Ok, L"Instagram", "instagram"}};
  c.sites.assign(c.protocols.size(), sites);
  c.sites[0].clear();
  c.canTestDelays = true;
  c.delaysDetailed = true;
  c.directSpeed = {.state = State::Ok, .ms = 9, .jitter = 2, .samples = 7, .connect = 58, .udpMs = 10,
                   .udpJitter = 2};
  c.exitIp = kSiteHost;
  c.exitCountry = L"DE";
  c.exitCountryName = L"Германия";
}

// The routing everyone begins with after a few drags: the Russian sites and Steam directly, two services
// through WARP, a site in the block.
void SiteRouting(sovereign::tray::UiRouting& r) {
  using sovereign::tray::UiChip;
  r.finalDirect = true;
  r.smart = true;
  r.cookieWindows = true;
  r.warp = true;
  r.warpRegistered = true;
  r.warpState = L"поверх VPN, работает";
  r.warpTone = 1;
  r.lists = L"списки обновлены сегодня в 19:20";
  const auto chip = [](UiChip::Kind kind, int index, int bucket, const wchar_t* text, const char* logo) {
    UiChip made;
    made.kind = kind;
    made.index = index;
    made.bucket = bucket;
    made.text = text;
    made.logo = logo;
    return made;
  };
  using Kind = UiChip::Kind;
  using sovereign::tray::kBucketBlock;
  using sovereign::tray::kBucketDirect;
  using sovereign::tray::kBucketProxy;
  using sovereign::tray::kBucketWarp;
  r.board = {chip(Kind::Russia, 0, kBucketDirect, L"Российские сайты", "russia"),
             chip(Kind::Service, 0, kBucketDirect, L"Steam", "steam"),
             chip(Kind::Rule, 0, kBucketProxy, L"youtube.com", ""),
             chip(Kind::Rule, 1, kBucketProxy, L"github.com", ""),
             chip(Kind::Service, 1, kBucketWarp, L"ChatGPT", "chatgpt"),
             chip(Kind::Service, 2, kBucketWarp, L"Netflix", "netflix"),
             chip(Kind::Rule, 2, kBucketBlock, L"casino.com", "")};
  r.smartVpn = {{"telegram", L"Telegram"}, {"tiktok", L"TikTok"},         {"x", L"X"},
                {"discord", L"Discord"},   {"linkedin", L"LinkedIn"},     {"gemini", L"Gemini"},
                {"claude", L"Claude"},     {"perplexity", L"Perplexity"}, {"spotify", L"Spotify"},
                {"disney", L"Disney+"}};
}

UiContent SiteContent() {
  UiContent c;
  c.display = sovereign::tray::Display::On;
  c.on = true;
  c.hasConfig = true;
  c.down = 1'900'000;
  c.up = 60'000;
  c.flowVpn = 1'600'000;
  c.flowDirect = 240'000;
  c.flowWarp = 120'000;
  c.blockedCount = 2;
  c.profiles = SiteProfiles();
  SiteServers(c);
  CalmSettings(c);
  c.checks.at(sovereign::tray::kCheckExit).summary = L"203.0.113.40 · DE";
  c.checks.at(sovereign::tray::kCheckExit).fix = sovereign::tray::UiCheck::Fix::None;
  c.checks.at(sovereign::tray::kCheckLeaks).summary = L"нет";
  c.checks.at(sovereign::tray::kCheckLeaks).detail.clear();
  c.checks.at(sovereign::tray::kCheckLeaks).fix = sovereign::tray::UiCheck::Fix::None;
  c.checks.at(sovereign::tray::kCheckExposure).summary = L"закрыт";
  c.checks.at(sovereign::tray::kCheckExposure).detail.clear();
  c.protectionMinutes = 4;
  SiteRouting(c.routing);
  c.blockedSince = L"9:12";
  c.autostart = true;
  c.version = L"0.6.128";
  c.boxVersion = L"1.14.13";
  c.boxIsLatest = true;
  c.updateCheckedAt = L"19:20";
  return c;
}

// The core's own lines of an evening, the log page reading them as events (log_events.h).
std::vector<std::wstring> SiteLogs() {
  return {
      L"19:20:01  INFO   sing-box started (0.31s)",
      L"19:20:01  INFO   inbound/tun[tun-in]: started at sovereign-tun",
      L"19:20:02  INFO   network: updated default interface Wi-Fi, index 12",
      L"19:20:09  INFO   [12 0ms] outbound/hysteria2[Hysteria 2 · Франкфурт]: outbound connection to youtube.com:443",
      L"19:20:14  INFO   [13 0ms] outbound/direct[direct]: outbound connection to gosuslugi.ru:443",
      L"19:20:15  INFO   ads: blocked mc.yandex.ru",
      L"19:20:19  INFO   ads: blocked mc.yandex.ru",
      L"19:20:31  INFO   ads: blocked mc.yandex.ru",
      L"19:22:08  INFO   smart: wiki.example.org did not connect on direct (silent), now via proxy",
      L"19:22:40  INFO   [14 0ms] endpoint/wireguard[warp]: outbound connection to chatgpt.com:443",
      L"19:24:17  INFO   [15 0ms] outbound/direct[direct]: outbound connection to steampowered.com:443",
      L"19:25:03  ERROR  dns: exchange failed for old-forum.example. IN A: context deadline exceeded",
      L"19:26:52  INFO   [16 0ms] outbound/hysteria2[Hysteria 2 · Франкфурт]: outbound connection to discord.com:443",
      L"19:27:10  INFO   ads: blocked doubleclick.net",
  };
}

// Each page at twice its size - the site shows it in half.
int SitePictures(const std::wstring& dir) {
  CreateDirectoryW(dir.c_str(), nullptr);
  UiContent c = SiteContent();
  const std::vector<std::wstring> logs = SiteLogs();
  const auto draw = [&](UiPage page, UINT height, const wchar_t* name) {
    sovereign::tray::RenderMainWindowSnapshot(c, page, logs, 800, height * 2, 192, dir + L"\\" + name + L".png");
  };
  draw(UiPage::Overview, 620, L"overview");
  draw(UiPage::Servers, 620, L"servers");
  draw(UiPage::Logs, 620, L"logs");
  c.settingsStop = UiStop::Internet;
  c.smartOpen = true;
  draw(UiPage::Settings, 1120, L"routing");
  c.smartOpen = false;
  AskSite(c, L"youtube.com", sovereign::tray::UiCheck::End::Went, 1, L" пойдёт через VPN",
          L"По твоему правилу «youtube.com». Сервер — Hysteria 2 · Франкфурт.");
  draw(UiPage::Settings, 1060, L"road");
  return 0;
}

int Snapshots(const std::wstring& dir) {
  const UiContent content = SampleContent();
  const std::vector<std::wstring> logs = SampleLogs();
  constexpr const wchar_t* kNames[sovereign::tray::kUiPageCount] = {L"overview", L"servers", L"subscription",
                                                                     L"logs", L"settings"};
  CreateDirectoryW(dir.c_str(), nullptr);
  for (int p = 0; p < sovereign::tray::kUiPageCount; ++p) {
    const std::wstring path = dir + L"\\" + kNames[p] + L".png";
    sovereign::tray::RenderMainWindowSnapshot(content, static_cast<UiPage>(p), logs, 400, 620, 96, path);
  }
  sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Overview, logs, 600, 930, 144, dir + L"\\overview-150.png");
  // The log's card for a site, not a server's trouble: «Направить…» on it.
  sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Logs, logs, 400, 620, 96, dir + L"\\logs-site.png",
                                            L"select:site");
  // Maximized on a laptop: the navigation kept to the page's width, the switch grown with the window.
  sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Overview, logs, 1280, 800, 96, dir + L"\\overview-wide.png");
  // Each variant below drawn from a copy of its own, in a function of its own:
  // one UiContent on the stack at a time, not fourteen (C6262 in analyze).
  const auto variant = [&content](const auto& draw) {
    UiContent copy = content;
    draw(copy);
  };
  // The configurations' second tab, "Мои серверы": a VPS of one's own, and its page; then the
  // first tab with nothing on it.
  variant([&](UiContent& owned) {
    owned.profiles.insert(owned.profiles.begin(), OwnServerSample());
    owned.profileTab = 1;
    sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Subscription, logs, 400, 620, 96,
                                              dir + L"\\subscription-own.png");
    sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 400, 900, 96, dir + L"\\profile-own.png");
    // A subscription from it: three keys in the row. Then a server just added, nothing on it yet.
    const sovereign::tray::UiProfile vps = owned.profiles.front();
    owned.profiles.front().subscription = true;
    owned.profiles.front().updated = L"сегодня, 14:05";
    owned.profiles.front().period = L"каждые 12 ч";
    owned.profiles.front().autoUpdate = true;
    owned.profiles.front().own = OwnFlowAt(sovereign::tray::OwnStage::Idle, true);
    sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 360, 900, 96,
                                              dir + L"\\profile-own-subscription.png");
    owned.profiles.front() = vps;
    owned.profiles.front().servers.clear();
    owned.profiles.front().serverCount = 0;
    owned.profiles.front().enabled = false;
    sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 400, 620, 96,
                                              dir + L"\\profile-own-new.png");
    owned.profiles.front() = vps;
    owned.profiles.resize(1);
    owned.profileTab = 0;
    sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Subscription, logs, 400, 620, 96,
                                              dir + L"\\subscription-none.png");
  });
  // "Поделиться": the code under its cover, out from under it (the subscription, a VLESS key, the narrow
  // window), then while the links are read and when ssh failed.
  bool unreadable = false;
  variant([&](UiContent& shared) {
    shared.profiles.insert(shared.profiles.begin(), OwnServerSample());
    shared.profiles.front().share = ShareSample();
    // Each shown code read back from its picture: the link it is of, and only it - none under the cover.
    const auto reads = [&](const std::wstring& png, int link) {
      const std::vector<std::string> codes = CodesIn(png);
      const bool right = link < 0 ? codes.empty()
                                  : codes == std::vector<std::string>{
                                                 shared.profiles.front().share.links[static_cast<std::size_t>(link)].link};
      if (!right) {
        std::fwprintf(stderr, L"ui-snapshot: %ls: %zu QR codes read, not link %d's\n", png.c_str(), codes.size(), link);
        unreadable = true;
      }
    };
    sovereign::tray::RenderMainWindowSnapshot(shared, UiPage::Share, logs, 400, 1100, 96, dir + L"\\share.png");
    reads(dir + L"\\share.png", -1);
    shared.shareShown = true;
    sovereign::tray::RenderMainWindowSnapshot(shared, UiPage::Share, logs, 400, 1100, 96, dir + L"\\share-shown.png");
    reads(dir + L"\\share-shown.png", 0);
    sovereign::tray::RenderMainWindowSnapshot(shared, UiPage::Share, logs, 600, 1650, 144,
                                              dir + L"\\share-shown-150.png");
    reads(dir + L"\\share-shown-150.png", 0);
    shared.sharePick = 3;
    sovereign::tray::RenderMainWindowSnapshot(shared, UiPage::Share, logs, 360, 1100, 96,
                                              dir + L"\\share-vless-narrow.png");
    reads(dir + L"\\share-vless-narrow.png", 3);
    shared.sharePick = 5;  // Telegram's, the longest
    sovereign::tray::RenderMainWindowSnapshot(shared, UiPage::Share, logs, 500, 1375, 120,
                                              dir + L"\\share-telegram-125.png");
    reads(dir + L"\\share-telegram-125.png", 5);
    shared.profiles.front().share = {.busy = true, .read = false, .error = {}, .links = {}};
    sovereign::tray::RenderMainWindowSnapshot(shared, UiPage::Share, logs, 400, 620, 96, dir + L"\\share-reading.png");
    shared.profiles.front().share = {
        .busy = false,
        .read = true,
        .error = L"Не удалось зайти на сервер: ssh ответил «Permission denied (publickey)».",
        .links = {}};
    sovereign::tray::RenderMainWindowSnapshot(shared, UiPage::Share, logs, 400, 620, 96, dir + L"\\share-failed.png");
  });  // "Свой сервер" stage by stage (docs/design/self-hosted-concept.html), then the narrow window's
  // choice, install, failure and end, where the keys go one under another.
  variant([&](UiContent& owned) {
    using sovereign::tray::OwnStage;
    owned.profiles.insert(owned.profiles.begin(), OwnServerSample());
    owned.profileTab = 1;
    constexpr std::array<std::pair<OwnStage, const wchar_t*>, 9> kStages = {{{OwnStage::Idle, L"idle"},
                                                                             {OwnStage::Entering, L"entering"},
                                                                             {OwnStage::Trust, L"trust"},
                                                                             {OwnStage::Password, L"password"},
                                                                             {OwnStage::Look, L"look"},
                                                                             {OwnStage::Choose, L"choose"},
                                                                             {OwnStage::Installing, L"installing"},
                                                                             {OwnStage::Done, L"done"},
                                                                             {OwnStage::Failed, L"failed"}}};
    for (const auto& [stage, name] : kStages) {
      owned.profiles.front().own = OwnFlowAt(stage);
      sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 400, 1100, 96,
                                                dir + L"\\own-" + name + L".png");
      if (stage == OwnStage::Look || stage == OwnStage::Choose || stage == OwnStage::Done) {  // REALITY on far sites
        const sovereign::tray::UiOwnFlow fresh = owned.profiles.front().own;
        owned.profiles.front().own = OwnFlowAt(stage, false, true, kOwnLookFar);
        sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 400, 1100, 96,
                                                  dir + L"\\own-" + name + L"-far.png");
        sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 360, 1100, 96,
                                                  dir + L"\\own-" + name + L"-far-narrow.png");
        owned.profiles.front().own = fresh;
      }
      if (stage == OwnStage::Password) {  // typed in: the plate over the keys, its lock and "Пароль root"
        sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 400, 1100, 96,
                                                  dir + L"\\own-password-typing.png", L"secret:");
        sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 360, 1100, 96,
                                                  dir + L"\\own-password-typing-narrow.png", L"secret:");
      }
      if (stage == OwnStage::Choose || stage == OwnStage::Installing || stage == OwnStage::Done ||
          stage == OwnStage::Failed) {
        sovereign::tray::RenderMainWindowSnapshot(owned, UiPage::Profile, logs, 360, 1100, 96,
                                                  dir + L"\\own-" + name + L"-narrow.png");
      }
    }
  });
  // The first screen: nothing yet - what the clipboard holds offered, or the ways to bring one.
  // Off on auto (20.11.2026): "Авто" and what it will do, not the last pick's network and latency as if it ran.
  variant([&](UiContent& off) {
    off.on = false;
    off.display = sovereign::tray::Display::Off;
    off.down = 0;
    off.flowVpn = off.flowDirect = off.flowWarp = 0;
    sovereign::tray::RenderMainWindowSnapshot(off, UiPage::Overview, logs, 400, 700, 96, dir + L"\\overview-off-auto.png");
  });
  // The VPN off, the local network shut all the same (25.12.2026): said on the main screen with its way out, and
  // its switch on the network's card; then refused by the service.
  variant([&](UiContent& shut) {
    shut.on = false;
    shut.display = sovereign::tray::Display::Off;
    shut.down = 0;
    shut.flowVpn = shut.flowDirect = shut.flowWarp = 0;
    shut.lanClosed = shut.lanClosedAlways = shut.lanGuard = true;
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Overview, logs, 400, 700, 96, dir + L"\\overview-lan-shut.png");
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Overview, logs, 350, 620, 96,
                                              dir + L"\\overview-lan-shut-narrow.png");
    // The router let in: the plate doesn't name it among what's shut, alone or not.
    const std::vector<sovereign::tray::UiLanHost> hosts = shut.lanHosts;
    shut.lanHosts[0].allowed = true;
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Overview, logs, 350, 620, 96,
                                              dir + L"\\overview-lan-shut-some.png");
    shut.lanHosts.resize(1);
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Overview, logs, 400, 700, 96,
                                              dir + L"\\overview-lan-shut-router.png");
    shut.lanHosts = hosts;
    CalmSettings(shut);
    shut.settingsStop = UiStop::Network;
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Settings, logs, 400, 900, 96, dir + L"\\stop-network-always.png");
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Settings, logs, 350, 900, 96,
                                              dir + L"\\stop-network-always-narrow.png");
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Settings, logs, 400, 900, 96,
                                              dir + L"\\stop-network-always-tip.png", L"Обычно сеть закрыта");
    shut.lanGuard = false;
    shut.lanGuardError = L"фильтры не поставить: отказано в доступе";
    sovereign::tray::RenderMainWindowSnapshot(shut, UiPage::Settings, logs, 400, 900, 96, dir + L"\\stop-network-refused.png");
  });
  variant([&](UiContent& first) {
    first.profiles.clear();
    first.trouble.clear();
    first.on = false;
    first.display = sovereign::tray::Display::Off;
    first.clipboardOffer = L"подписку с packetlab.tech";
    sovereign::tray::RenderMainWindowSnapshot(first, UiPage::Overview, logs, 400, 700, 96, dir + L"\\first-offer.png");
    first.clipboardOffer.clear();
    sovereign::tray::RenderMainWindowSnapshot(first, UiPage::Overview, logs, 400, 700, 96, dir + L"\\first-empty.png");
  });
  // The first subscription on its way: the VPN off, then turned on and waiting for it.
  variant([&](UiContent& coming) {
    sovereign::tray::UiProfile first;
    first.id = "p1";
    first.name = L"packetlab.tech";
    first.host = L"packetlab.tech";
    first.subscription = true;
    first.refreshing = true;
    first.updated = L"ещё не обновлялась";
    first.period = L"каждые 12 ч";
    first.detail = L"скачивается…";
    coming.profiles = {first};
    coming.hasConfig = false;
    coming.combineError = L"подписка ещё скачивается";
    coming.combineNotes.clear();
    coming.trouble.clear();
    coming.on = false;
    coming.display = sovereign::tray::Display::Off;
    sovereign::tray::RenderMainWindowSnapshot(coming, UiPage::Overview, logs, 400, 700, 96, dir + L"\\first-coming.png");
    sovereign::tray::RenderMainWindowSnapshot(coming, UiPage::Subscription, logs, 400, 700, 96,
                                              dir + L"\\first-coming-subscriptions.png");
    sovereign::tray::RenderMainWindowSnapshot(coming, UiPage::Profile, logs, 400, 700, 96,
                                              dir + L"\\first-coming-profile.png");
    coming.on = true;
    coming.display = sovereign::tray::Display::Starting;
    sovereign::tray::RenderMainWindowSnapshot(coming, UiPage::Overview, logs, 400, 700, 96,
                                              dir + L"\\first-coming-wanted.png");
  });
  // A subscription in trouble: the line and its support report on the main screen.
  variant([&](UiContent& troubled) {
    troubled.trouble = L"«packetlab.tech»: не отвечает ни один сервер";
    troubled.troubleProfile = 0;
    troubled.troubleSupport = true;
    sovereign::tray::RenderMainWindowSnapshot(troubled, UiPage::Overview, logs, 400, 760, 96,
                                              dir + L"\\overview-trouble.png");
  });
  // The routing: the settings' Internet stop.
  variant([&](UiContent& routed) {
    routed.settingsStop = UiStop::Internet;
    routed.routing.remoteDns = L"Cloudflare (DoH)";
    routed.routing.localDns = L"Cloudflare (DoH)";
    routed.routing.rules = {{L"qwen.ai, qwenlm.ai, alicdn.com, aliyun.com", L"напрямую"},
                            {L"10.9.0.0/16, steam.exe", L"через VPN"},
                            {L"~tracker", L"блокировать"},
                            {L"chatgpt.com", L"через WARP", true}};
    routed.routing.warp = true;
    routed.routing.warpRegistered = true;
    routed.routing.warpState = L"поверх VPN, работает";
    routed.routing.warpTone = 1;
    routed.blockedTotal = 15481;
    routed.blockedByFilters = 15402;  // the rest the Russian sites' block's
    routed.routeNow = {{{L"ya.ru", L"vk.com", L"sberbank.ru"}, {L"youtube.com", L"telegram.org", L"github.com"}, {L"mc.yandex.ru", L"doubleclick.net"}, {L"gemini.google.com"}}};
    routed.routeNowMore = {9, 14, 6, 0};
    routed.routing.board = SampleBoard();
    routed.routing.lists = L"Списки правил на месте, обновлены 01.10 14:00; обновляются раз в сутки.";
    // A site asked about: the thing that sent it in a ring.
    {
      UiContent asked = routed;
      CalmSettings(asked);
      AskSite(asked, L"www.youtube.com", sovereign::tray::UiCheck::End::Went, 1, L" пойдёт через VPN",
              L"Он часть «YouTube», а этот путь ему выбрал ты. Сервер — AnyTLS · Франкфурт.");
      sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 420, 1180, 96,
                                                dir + L"\\settings-site-chip.png");
      AskSite(asked, L"img.alicdn.com", sovereign::tray::UiCheck::End::Went, 0, L" пойдёт напрямую",
              L"По твоему правилу «alicdn.com».");
      sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 420, 1180, 96,
                                                dir + L"\\settings-site-chip-rule.png");
    }
    // The plain view (one scheme) first, then the detailed one every snapshot below is of.
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1240, 96,
                                              dir + L"\\routing-plain.png");
    routed.routeDetailed = true;
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1640, 96, dir + L"\\routing.png");
    routed.routing.lists = L"Без списков сайтов пока работают не полностью: Steam, фильтры. Причина: сервер ответил 503. "
                           L"Sovereign скачает их сам.";
    routed.routing.listsFailed = true;
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1340, 96,
                                              dir + L"\\routing-lists-failed.png");
    // Nothing blocked by hand: the block is a quiet line, not a card.
    routed.routing.lists.clear();
    routed.routing.board = SampleBoard();
    std::erase_if(routed.routing.board, [](const sovereign::tray::UiChip& chip) { return chip.bucket == 2; });
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96,
                                              dir + L"\\routing-block-empty.png");
    // Only the direct way has things, as his (22.12.2026): the empty ways a line each, their "+" by the name.
    std::erase_if(routed.routing.board, [](const sovereign::tray::UiChip& chip) { return chip.bucket != 0; });
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96,
                                              dir + L"\\routing-bare.png");
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 360, 1140, 96,
                                              dir + L"\\routing-bare-narrow.png");
    routed.routing.board = SampleBoard();
    std::erase_if(routed.routing.board, [](const sovereign::tray::UiChip& chip) { return chip.bucket == 2; });
    // His narrow window (350, 31.10.2026): WARP's note - a long server's name - on a line under the
    // name, not cut to "…".
    routed.routing.warpState = L"напрямую: через VPN не прошёл, пробуем «AnyTLS-Reality | Frankfurt №1»";
    routed.routing.warpTone = -1;
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1140, 96,
                                              dir + L"\\routing-narrow.png");
    // WARP off (in the JSON) with things on it (20.11.2026): an amber "выключен" and a key to turn it
    // on beside the name, its things quiet (their tips: they go as the rest does).
    routed.routing.warp = false;
    routed.routing.warpState = L"выключен";
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96,
                                              dir + L"\\routing-warp-off.png");
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1140, 96,
                                              dir + L"\\routing-warp-off-narrow.png");
    routed.routing.warp = true;
    // On, its device not there yet (24.12.2026): its things quiet; the VPN off, Cloudflare's refusal; then
    // up again and told why it goes the way it does.
    routed.routing.warpRegistered = false;
    routed.routing.warpTone = 0;
    routed.routing.warpState = L"включится, когда подключишься";
    routed.on = false;
    routed.display = sovereign::tray::Display::Off;
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96,
                                              dir + L"\\routing-warp-waits.png", L"Через Cloudflare WARP");
    routed.on = true;
    routed.display = sovereign::tray::Display::On;
    routed.routing.warpTone = -1;
    routed.routing.warpState = L"не включился: Cloudflare не ответил через VPN";
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96,
                                              dir + L"\\routing-warp-refused.png", L"Netflix — через WARP, но он ещё");
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1140, 96,
                                              dir + L"\\routing-warp-refused-narrow.png");
    routed.routing.warpRegistered = true;
    routed.routing.warpState = L"не отвечает: серверы не пропускают UDP";
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96,
                                              dir + L"\\routing-warp-udp.png");
    routed.routing.warpState = L"напрямую: через VPN не прошёл, пробуем «AnyTLS-Reality | Frankfurt №1»";
    // The VPN off (20.11.2026): an amber line over the scheme and a key to turn it on, the lines faint,
    // the node an empty ring, nothing "сейчас:" and no counts though "Подробно" is on.
    routed.on = false;
    routed.display = sovereign::tray::Display::Off;
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96,
                                              dir + L"\\routing-off.png");
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1140, 96,
                                              dir + L"\\routing-off-narrow.png");
    routed.on = true;
    routed.display = sovereign::tray::Display::On;
    // "В обход блокировок" (the only one with «напрямую» since 0.6.19): its key on in the mode's switch,
    // the caption under it says so; the line's end says the blocked go through the VPN. Nothing named «Напрямую» is
    // hidden - it goes there without the race; the services the client sends through the VPN by
    // itself, a quiet chip; what goes each way just now (the core's connections, the block's log).
    routed.routing.finalDirect = true;
    routed.routing.smart = true;
    routed.routing.board = SampleBoard();
    routed.routing.smartVpn = {{"telegram", L"Telegram"}, {"whatsapp", L"WhatsApp"}, {"instagram", L"Instagram"},
                               {"tiktok", L"TikTok"}, {"discord", L"Discord"}};
    routed.routeNow = {std::vector<std::wstring>{L"apple.com (Telegram)", L"gosuslugi.ru", L"vk.com"},
                       std::vector<std::wstring>{L"github.com", L"rutracker.org"},
                       std::vector<std::wstring>{L"adservice.google.com", L"mc.yandex.ru"}, std::vector<std::wstring>{}};
    routed.routeNowMore = {7, 0, 12, 0};
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1440, 96,
                                              dir + L"\\routing-smart.png");
    // The quiet chip unfolded: each of what the client sends itself, on its own; one of them in the hand.
    {
      UiContent open = routed;
      open.routeDetailed = false;
      open.smartOpen = true;
      open.routing.smartVpn = {{"telegram", L"Telegram"},     {"youtube", L"YouTube"},     {"whatsapp", L"WhatsApp"},
                               {"tiktok", L"TikTok"},         {"instagram", L"Instagram"}, {"facebook", L"Facebook"},
                               {"x", L"X"},                   {"discord", L"Discord"},     {"linkedin", L"LinkedIn"},
                               {"chatgpt", L"ChatGPT"},       {"gemini", L"Gemini"},       {"claude", L"Claude"},
                               {"grok", L"Grok"},             {"groq", L"Groq"},           {"perplexity", L"Perplexity"},
                               {"netflix", L"Netflix"},       {"spotify", L"Spotify"},     {"disney", L"Disney+"}};
      for (const auto& [width, name] :
           std::initializer_list<std::pair<int, const wchar_t*>>{{350, L"narrow"}, {420, L"usual"}, {760, L"wide"}}) {
        open.smartOpen = true;
        sovereign::tray::RenderMainWindowSnapshot(open, UiPage::Settings, logs, width, 1240, 96,
                                                  dir + L"\\routing-own-" + name + L".png");
        open.smartOpen = false;
        sovereign::tray::RenderMainWindowSnapshot(open, UiPage::Settings, logs, width, 1240, 96,
                                                  dir + L"\\routing-own-folded-" + name + L".png");
      }
      open.smartOpen = true;
      sovereign::tray::RenderMainWindowSnapshot(open, UiPage::Settings, logs, 420, 1240, 96,
                                                dir + L"\\routing-own-carry.png", L"carry:0:Spotify");
    }
    // Nothing named on the way the rest goes to: it is the line's end, a name and "всё
    // остальное", no list and no "+" (his: 'нижняя ветка не нужна').
    std::erase_if(routed.routing.board, [](const sovereign::tray::UiChip& chip) { return chip.bucket == 0; });
    routed.routeNow = {};
    routed.routeNowMore = {};
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1140, 96,
                                              dir + L"\\routing-rest-bare.png");
    // What the client worked out itself: a line each under the board.
    routed.routing.learned = {L"linkedin.com — через VPN (молчание)", L"rutracker.org — через VPN (сброс соединения)",
                              L"адрес 5.9.10.11 — через VPN (обрыв после рукопожатия)"};
    routed.routing.learnedMore = 2;
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1340, 96,
                                              dir + L"\\routing-smart-learned.png");
    routed.routing.learned.clear();
    routed.routing.learnedMore = 0;
  });
  // The protection checked by itself: a leak's banner on the overview, the
  // kill switch off; the route line on the routing page, exposure in the settings.
  variant([&](UiContent& checked) {
    checked.checks = SampleChecks();
    checked.killSwitch = false;
    checked.protectionMinutes = 12;
    sovereign::tray::RenderMainWindowSnapshot(checked, UiPage::Overview, logs, 400, 760, 96,
                                              dir + L"\\overview-leak.png");
    checked.settingsStop = UiStop::Internet;
    sovereign::tray::RenderMainWindowSnapshot(checked, UiPage::Settings, logs, 400, 1540, 96,
                                              dir + L"\\routing-checks.png");
    // Its address typed in, and the log's search: the whole well a plate of the box's colour, its ring whole.
    sovereign::tray::RenderMainWindowSnapshot(checked, UiPage::Settings, logs, 400, 1540, 96,
                                              dir + L"\\routing-checks-typing.png", L"find:");
    checked.settingsStop = UiStop::None;
    sovereign::tray::RenderMainWindowSnapshot(checked, UiPage::Logs, logs, 400, 620, 96,
                                              dir + L"\\logs-find-typing.png", L"find:");
    LeaksBothWays(checked, true);
    sovereign::tray::RenderMainWindowSnapshot(checked, UiPage::Overview, logs, 360, 760, 96,
                                              dir + L"\\overview-leaks-360.png");
    checked.checks = SampleChecks();
    checked.killSwitch = false;
    checked.checksRunning = true;
    // The narrowest window: values that do not fit beside their title go under it.
    sovereign::tray::RenderMainWindowSnapshot(checked, UiPage::Servers, logs, 360, 700, 96,
                                              dir + L"\\servers-360.png");
    sovereign::tray::RenderMainWindowSnapshot(checked, UiPage::Settings, logs, 360, 440, 96,
                                              dir + L"\\settings-360.png");
  });
  // His narrow window (20.11.2026): only the router let in and nobody else seen, ads blocked, three cut
  // just now - the LAN card's name, "Других устройств…" and the "Пропустить" button all fit.
  variant([&](UiContent& narrow) {
    narrow.lanHosts.resize(1);
    narrow.lanHosts[0].allowed = true;
    narrow.routing.blockAds = true;
    narrow.blockedJustNow = 3;
    narrow.blockedLately = {L"mobile.events.data.microsoft.com"};
    // What's let through the filters (05.12.2026): "Не закрывать", the newest first, as many as fit.
    narrow.routing.board = SampleBoard();
    narrow.passedNames = {L"usage-ping.brave.com"};
    narrow.passedAt = L"9:40";
    narrow.settingsStop = UiStop::Network;
    sovereign::tray::RenderMainWindowSnapshot(narrow, UiPage::Settings, logs, 360, 660, 96,
                                              dir + L"\\settings-360-lan.png");
    narrow.settingsStop = UiStop::Filters;
    sovereign::tray::RenderMainWindowSnapshot(narrow, UiPage::Settings, logs, 360, 900, 96,
                                              dir + L"\\settings-360-filters.png");
  });
  // A device let into the closed network named, another's address typed (EditRow): the plate over the
  // row, its sign on it.
  variant([&](UiContent& typed) {
    typed.settingsStop = UiStop::Network;
    sovereign::tray::RenderMainWindowSnapshot(typed, UiPage::Settings, logs, 400, 700, 96,
                                              dir + L"\\settings-lan-naming.png", L"device:Принтер");
    sovereign::tray::RenderMainWindowSnapshot(typed, UiPage::Settings, logs, 360, 700, 96,
                                              dir + L"\\settings-lan-address.png", L"device:Ещё");
  });
  // A configuration's page: the first one's.
  sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Profile, logs, 400, 620, 96, dir + L"\\profile.png");
  // Its Config page: the text as the editor's window would hold it (a window: drawn in its place here),
  // as opened, typed in, written, a past version put in, broken, and too narrow for the past's words.
  {
    const std::vector<std::wstring> config = {
        L"{",
        L"  \"outbounds\": [",
        L"    {",
        L"      \"type\": \"vless\",",
        L"      \"tag\": \"Германия · VLESS\",",
        L"      \"server\": \"de.example.net\",",
        L"      \"server_port\": 443,",
        L"      \"uuid\": \"00000000-0000-4000-8000-000000000000\",",
        L"      \"flow\": \"xtls-rprx-vision\",",
        L"      \"tls\": {",
        L"        \"enabled\": true,",
        L"        \"server_name\": \"www.example.com\",",
        L"        \"reality\": {\"enabled\": true, \"public_key\": \"AAAA\", \"short_id\": \"0123\"}",
        L"      }",
        L"    },",
        L"    {",
        L"      \"type\": \"hysteria2\",",
        L"      \"tag\": \"Нидерланды · Hysteria2 — очень длинная строка, чтобы проверить прокрутку вбок\",",
        L"      \"server\": \"nl.example.net\",",
        L"      \"server_port\": 8443,",
        L"      \"password\": \"example\"",
        L"    }",
        L"  ]",
        L"}"};
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 400, 620, 96, dir + L"\\config.png");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 400, 620, 96, dir + L"\\config-dirty.png",
                                              L"dirty");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 400, 620, 96, dir + L"\\config-saved.png",
                                              L"saved");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 400, 620, 96, dir + L"\\config-note.png",
                                              L"note:Открыта версия: вчера в 08:10");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 360, 620, 96, dir + L"\\config-360.png",
                                              L"dirty");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 960, 700, 96, dir + L"\\config-wide.png");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 400, 620, 96, dir + L"\\config-tip.png",
                                              L"Каким конфиг был");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 360, 620, 96,
                                              dir + L"\\config-360-tip.png", L"Прошлые версии конфига");
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 400, 620, 96,
                                              dir + L"\\config-tip-save.png", L"Проверить и записать");
    // The back key's tip beside it, not over the editor's keys under the title bar.
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, config, 400, 620, 96,
                                              dir + L"\\config-tip-back.png", L"Назад (Esc)");
    std::vector<std::wstring> broken = config;
    broken[6] = L"      \"server_port\": 443";  // the comma gone
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Config, broken, 400, 620, 96, dir + L"\\config-error.png",
                                              L"dirty");
    variant([&](UiContent& refused) {  // handed over, not written: the service away with the key
      refused.profiles.front().configError =
          L"Ключ к зашифрованным файлам у службы Sovereign, а она не отвечает — попробуй через минуту.";
      sovereign::tray::RenderMainWindowSnapshot(refused, UiPage::Config, config, 400, 620, 96,
                                                dir + L"\\config-refused.png", L"dirty");
    });
    // Its row on the configuration's page, tall enough to be in sight.
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Profile, logs, 400, 800, 96,
                                              dir + L"\\profile-config-row.png");
  }
  // The settings' road with nothing picked, a new version out; then all well, at the window's own width and
  // at a wide one.
  sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Settings, logs, 420, 660, 96, dir + L"\\settings.png");
  variant([&](UiContent& calm) {
    CalmSettings(calm);
    sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-calm.png");
    sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 760, 660, 96,
                                              dir + L"\\settings-calm-wide.png");
    // Each stop's card, and one of them half way open.
    for (const auto& [stop, name] : kStopNames) {
      calm.settingsStop = stop;
      sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 660, 96,
                                                dir + L"\\settings-" + name + L".png");
    }
    calm.settingsStop = UiStop::Computer;
    calm.settingsFold = 0.5f;
    sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-folding.png");
    calm.settingsStop = UiStop::Internet;
    sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-folding-internet.png");
    calm.settingsFold = -1;
    // The road under the hand: a stop pointed at, pressed, with the keyboard on it - one of the others and the one
    // picked - and the light half the way from one to another.
    calm.settingsStop = UiStop::Dns;
    for (const auto& [how, name] : std::initializer_list<std::pair<const wchar_t*, const wchar_t*>>{
             {L"road:hover:Компьютер", L"hover-computer"},
             {L"road:hover:Сеть", L"hover-network"},
             {L"road:hover:Фильтры", L"hover-filters"},
             {L"road:hover:DNS", L"hover-picked"},
             {L"road:hover:Обрыв", L"hover-drop"},
             {L"road:hover:Интернет", L"hover-internet"},
             {L"road:press:Фильтры", L"press"},
             {L"road:press:DNS", L"press-picked"},
             {L"road:focus:Обрыв", L"focus"},
             {L"road:focus:DNS", L"focus-picked"},
             {L"road:slide:Компьютер", L"slide"},
             {L"road:slide:Интернет", L"slide-back"}}) {
      sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 840, 1000, 192,
                                                dir + L"\\settings-road-" + name + L".png", how);
    }
    // Typing over the road with a stop pointed at: its tip leaves the typed line alone.
    for (const auto& [how, name] : std::initializer_list<std::pair<const wchar_t*, const wchar_t*>>{
             {L"find:Куда|Компьютер", L"tip-first"}, {L"find:Куда|DNS", L"tip"}, {L"find:Куда|Интернет", L"tip-last"}}) {
      sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 660, 96,
                                                dir + L"\\settings-typing-" + name + L".png", how);
    }
    // A chip of the scheme in the hand: the ways it can go to, the one it's over in its colour.
    calm.settingsStop = UiStop::Internet;
    calm.routing.board = SampleBoard();
    for (const auto& [how, name] : std::initializer_list<std::pair<const wchar_t*, const wchar_t*>>{
             {L"carry:3:Steam", L"warp"}, {L"carry:2:Steam", L"block"}, {L"carry:1:Российские сайты", L"vpn"}}) {
      sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 1180, 96,
                                                dir + L"\\settings-carry-" + name + L".png", how);
    }
    calm.routing.board.clear();
    calm.settingsStop = UiStop::None;
    calm.routing.smart = true;
    sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-smart.png");
    calm.on = false;
    calm.killSwitchActive = false;
    calm.display = sovereign::tray::Display::Off;
    sovereign::tray::RenderMainWindowSnapshot(calm, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-off.png");
  });
  // "Куда пойдёт сайт или программа?": the one asked about along the road, every way it can end; two of them wide
  // and at the narrowest.
  variant([&](UiContent& calm) {
    CalmSettings(calm);
    for (const auto& [name, asked] : AskedSites(calm)) {
      const std::wstring shot = std::format(L"{}\\settings-{}", dir, name);
      sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 420, 1180, 96,
                                                shot + L".png");
      if (name == L"site-vpn" || name == L"site-block") {
        sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 900, 1100, 96,
                                                  shot + L"-wide.png");
        sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 350, 1300, 96,
                                                  shot + L"-narrow.png");
      }
    }
  });
  // What's wrong said over the road: the firewall off, a leak, the internet held shut.
  variant([&](UiContent& wrong) {
    CalmSettings(wrong);
    OpenFirewall(wrong);
    sovereign::tray::RenderMainWindowSnapshot(wrong, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-firewall.png");
    wrong.settingsStop = UiStop::Network;
    sovereign::tray::RenderMainWindowSnapshot(wrong, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-firewall-open.png");
    wrong.settingsStop = UiStop::None;
    wrong.checks = SampleChecks();
    sovereign::tray::RenderMainWindowSnapshot(wrong, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-leak.png");
    HeldShut(wrong);
    sovereign::tray::RenderMainWindowSnapshot(wrong, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-locked.png");
  });
  // Windows' location on: said over the road, on the computer's stop and its card, the row's "?" open; the Store's
  // apps only, at the narrowest.
  variant([&](UiContent& seen) {
    CalmSettings(seen);
    seen.location = sovereign::tray::LocationAccess::Everyone;
    sovereign::tray::RenderMainWindowSnapshot(seen, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-location.png");
    seen.settingsStop = UiStop::Computer;
    sovereign::tray::RenderMainWindowSnapshot(seen, UiPage::Settings, logs, 420, 760, 96,
                                              dir + L"\\settings-location-open.png", L"VPN меняет адрес");
    seen.location = sovereign::tray::LocationAccess::StoreApps;
    sovereign::tray::RenderMainWindowSnapshot(seen, UiPage::Settings, logs, 350, 800, 96,
                                              dir + L"\\settings-location-narrow.png");
  });
  // The DNS server in use silent while another answers: folded, and its stop open under a worse trouble.
  variant([&](UiContent& dns) {
    CalmSettings(dns);
    dns.routing.dnsAdvice = {.direct = false, .now = L"Cloudflare", .take = L"Google", .nowMs = 0, .takeMs = 31, .pick = 1};
    sovereign::tray::RenderMainWindowSnapshot(dns, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-dns-silent.png");
    OpenFirewall(dns);
    dns.settingsStop = UiStop::Dns;
    dns.routing.dnsAdvice = {.direct = true, .now = L"DNS Windows", .take = L"Cloudflare", .nowMs = 240, .takeMs = 42, .pick = 0};
    sovereign::tray::RenderMainWindowSnapshot(dns, UiPage::Settings, logs, 420, 660, 96,
                                              dir + L"\\settings-dns-slow.png");
  });
  // Updates installed unasked, one downloaded and waiting for a quiet
  // moment: its key in the bar, "update now" under the foot, the row's "?"
  // open; and looked for only when asked, nothing found yet.
  variant([&](UiContent& updating) {
    updating.updateMode = sovereign::tray::UpdateMode::Install;
    updating.update = sovereign::tray::UiUpdate::Waiting;
    updating.settingsStop = UiStop::Computer;
    sovereign::tray::RenderMainWindowSnapshot(updating, UiPage::Settings, logs, 400, 660, 96,
                                              dir + L"\\settings-updates-install.png", L"«Только проверять»");
    updating.updateMode = sovereign::tray::UpdateMode::Off;
    updating.update = sovereign::tray::UiUpdate::Idle;
    sovereign::tray::RenderMainWindowSnapshot(updating, UiPage::Settings, logs, 400, 660, 96,
                                              dir + L"\\settings-updates-off.png");
    // A new version on the main screen: its pill with the number, and at
    // the narrowest window the arrow alone.
    updating.update = sovereign::tray::UiUpdate::Available;
    updating.updateVersion = L"0.5.52";
    sovereign::tray::RenderMainWindowSnapshot(updating, UiPage::Overview, logs, 420, 620, 96,
                                              dir + L"\\overview-update.png", L"Доступна версия");
    sovereign::tray::RenderMainWindowSnapshot(updating, UiPage::Overview, logs, 360, 620, 96,
                                              dir + L"\\overview-update-360.png");
  });

  // The states that look different: off with no subscription, and an error.
  UiContent empty;
  empty.display = sovereign::tray::Display::Off;
  empty.version = content.version;
  empty.boxVersion = content.boxVersion;
  sovereign::tray::RenderMainWindowSnapshot(empty, UiPage::Overview, {}, 400, 620, 96, dir + L"\\overview-empty.png");
  variant([&](UiContent& failed) {
    failed.display = sovereign::tray::Display::Error;
    failed.error = L"уже работает другой клиент sing-box с TUN (адаптер sing-tun) — выключи его, Sovereign подключится сам";
    failed.profiles[0].failed = true;
    failed.profiles[0].error = L"сервер ответил 403";
    sovereign::tray::RenderMainWindowSnapshot(failed, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-error.png");
    sovereign::tray::RenderMainWindowSnapshot(failed, UiPage::Profile, logs, 400, 620, 96,
                                              dir + L"\\profile-error.png");
  });
  // A drop with the kill switch on: the internet held closed, and the switch
  // saying so; in settings, both switches.
  variant([&](UiContent& held) {
    held.display = sovereign::tray::Display::Error;
    held.error = L"ядро остановилось";
    held.killSwitch = true;
    held.killSwitchActive = true;
    sovereign::tray::RenderMainWindowSnapshot(held, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-killswitch.png");
    held.killSwitchError = L"WFP: доступ запрещён";
    held.settingsStop = UiStop::Drop;
    sovereign::tray::RenderMainWindowSnapshot(held, UiPage::Settings, logs, 400, 620, 96,
                                              dir + L"\\settings-killswitch.png");
  });

  // A newer subscription over the user's edits: the choice; then, narrow,
  // the buttons stacked; and after a carry-over, where both sides met.
  variant([&](UiContent& waiting) {
    waiting.profiles[0].edited = true;
    waiting.profiles[0].waiting = true;
    sovereign::tray::RenderMainWindowSnapshot(waiting, UiPage::Profile, logs, 400, 620, 96,
                                              dir + L"\\profile-waiting.png");
    sovereign::tray::RenderMainWindowSnapshot(waiting, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-waiting.png");
    waiting.profiles[0].choiceError = L"после переноса правок конфиг не годится: в конфиге нет ни одного outbound";
    sovereign::tray::RenderMainWindowSnapshot(waiting, UiPage::Profile, logs, 360, 640, 96,
                                              dir + L"\\profile-waiting-narrow.png");
  });
  // Locked out by the kill switch: why, and the way out.
  variant([&](UiContent& locked) {
    locked.lockedOut = true;
    locked.lockoutReason = L"ни один сервер не отвечает";
    sovereign::tray::RenderMainWindowSnapshot(locked, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-lockout.png");
  });
  // The user's own network slow around the proxy too.
  variant([&](UiContent& slowNet) {
    slowNet.localNetwork =
        L"Тормозит твоя сеть, а не VPN: напрямую до интернета 190 мс (обычно 15). Проверь Wi-Fi или провайдера.";
    sovereign::tray::RenderMainWindowSnapshot(slowNet, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-slow-network.png");
  });
  // The servers' latency in full: the spread, the requests, the connection.
  variant([&](UiContent& detailed) {
    detailed.delaysDetailed = true;
    sovereign::tray::RenderMainWindowSnapshot(detailed, UiPage::Servers, logs, 400, 620, 96,
                                              dir + L"\\servers-detailed.png");
  });
  // His server (HisBox): the in-use head's tip, a column's, a key's; three widths.
  variant([&](UiContent& box) {
    HisBox(box);
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways.png");
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-head.png", L"Сейчас трафик идёт");
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-column.png", L"Открытие: сколько");
    // The key of the way that carried something in the hour: what it carried is only in its tip.
    sovereign::tray::RenderMainWindowSnapshot(
        box, UiPage::Servers, logs, 400, 760, 96, dir + L"\\servers-ways-carried.png",
        L"Замерить: 8 секунд загрузки через этот способ — около 100 МБ на каждые 100 Мбит/с\nЗа");
    // Wide and middle: the badge and the note beside the name, the columns at the right edge.
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 720, 760, 96,
                                              dir + L"\\servers-ways-720.png");
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 480, 760, 96,
                                              dir + L"\\servers-ways-480.png");
    // The narrowest window (his 05.12.2026 screenshot): the name whole, the facts and the line
    // without the VPN broken between their parts, not inside them.
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 360, 860, 96,
                                              dir + L"\\servers-ways-360.png");
    // "Подробно" off: the head with only the sites that don't open, the ways with the opening alone,
    // no line without the VPN.
    box.delaysDetailed = false;
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-compact.png");
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 360, 760, 96,
                                              dir + L"\\servers-ways-compact-360.png");
  });
  // The week's comparison (way_history.h): the best way under the servers, a way's own in its tip; none
  // clearly better.
  variant([&](UiContent& week) {
    HisBox(week);
    week.weeks.assign(week.protocols.size(), {.rounds = 84, .failed = 0, .openMs = 260, .loss = 0, .days = 7});
    week.weeks[0] = {};
    week.weeks[2] = {.rounds = 84, .failed = 0, .openMs = 185, .loss = 0, .days = 7};
    week.weeks[4] = {.rounds = 84, .failed = 3, .openMs = 412, .loss = 2, .days = 7};
    sovereign::tray::RenderMainWindowSnapshot(week, UiPage::Servers, logs, 400, 860, 96,
                                              dir + L"\\servers-week.png",
                                              L"Закрепить этот способ (Авто выключится)\n\nЗа неделю: открытие в среднем 410");
    sovereign::tray::RenderMainWindowSnapshot(week, UiPage::Servers, logs, 360, 900, 96,
                                              dir + L"\\servers-week-360.png");
    week.weeks[2].openMs = 255;
    sovereign::tray::RenderMainWindowSnapshot(week, UiPage::Servers, logs, 400, 860, 96,
                                              dir + L"\\servers-week-equal.png");
  });
  // Games by a stream (the UDP ways cut there): the note's end, that it stutters, still in the line.
  variant([&](UiContent& stream) {
    HisBox(stream);
    stream.delays[2].udpWay = false;
    stream.delays[4].udpWay = true;
    stream.delays[4].udpJitter = 24;  // news of its own (GamesNews): not said beside the note
    sovereign::tray::RenderMainWindowSnapshot(stream, UiPage::Servers, logs, 360, 860, 96,
                                              dir + L"\\servers-ways-stream-360.png");
  });
  // One way pinned: "закреплён" filled, Auto's tip says how to get it back.
  variant([&](UiContent& pinned) {
    HisBox(pinned);
    pinned.protocol = 4;
    sovereign::tray::RenderMainWindowSnapshot(pinned, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-pinned.png", L"Закреплён");
  });
  // Auto on one server (HostAutoOver): on Auto over all, a server of more ways than one is taken
  // with its way left to Auto, by its head or by ⚡; taken, the note says so and ⚡, unlit, what it
  // gives back. His box alone: ⚡ picks the way only, nothing to keep.
  variant([&](UiContent& own) {
    HisSubscription(own);
    HostAutoOver(own);
    const int hostAuto = static_cast<int>(own.protocols.size() - 1);
    const int autoAll = own.autoOption;
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-host-auto-take.png",
                                              L"Взять этот сервер: способ выберет Авто");
    ExpectClick(own, UiPage::Servers, L"Взять этот сервер: способ выберет Авто", hostAuto);
    HostAutoRunsOn(own, L"hy2");
    constexpr std::wstring_view kTaken = L"Сейчас трафик идёт через этот сервер, его выбрало Авто.\nЩелчок — остаться";
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-host-auto-head.png", kTaken);
    ExpectClick(own, UiPage::Servers, kTaken, hostAuto);
    constexpr std::wstring_view kKey = L"Авто выбирает сервер и способ — сейчас США, Hysteria 2.\nНажми — останешься на "
                                       L"этом сервере, способ по-прежнему выберет Авто";
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-host-auto-key.png", kKey);
    ExpectClick(own, UiPage::Servers, kKey, hostAuto);
    own.protocol = hostAuto;
    constexpr std::wstring_view kKept = L"Сейчас трафик идёт через этот сервер, он закреплён; способ";
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-host-auto.png", kKept);
    ExpectClick(own, UiPage::Servers, kKept, -1);  // taken already: its tip, no click
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-host-auto-off.png",
                                              L"Сервер выбрал ты, способ выбирает Авто");
    ExpectClick(own, UiPage::Servers, L"Сервер выбрал ты, способ выбирает Авто", autoAll);
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-host-auto.png");
    // Off: the overview's card names the server, not a way as if it ran.
    own.display = sovereign::tray::Display::Off;
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-host-auto-off.png",
                                              L"Выбрать сервер; на этом способ берёт Авто");
    own.display = sovereign::tray::Display::On;
    // A way of it pinned: its head gives the way back to Auto, the server kept. Auto runs on none then.
    own.protocol = 2;
    own.autoServer.clear();
    own.autoIsBest = true;
    constexpr std::wstring_view kPinned = L"Сейчас трафик идёт через этот сервер, способ закреплён.\nЩелчок";
    sovereign::tray::RenderMainWindowSnapshot(own, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-host-auto-pinned.png", kPinned);
    ExpectClick(own, UiPage::Servers, kPinned, hostAuto);
  });
  variant([&](UiContent& box) {
    HisBox(box);
    sovereign::tray::RenderMainWindowSnapshot(box, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-auto-key.png", L"Авто выбирает способ — сейчас");
  });
  // The VPN off: the last figures pale, nothing to measure by, no "сейчас".
  variant([&](UiContent& off) {
    HisBox(off);
    off.display = sovereign::tray::Display::Off;
    off.canTestDelays = false;
    sovereign::tray::RenderMainWindowSnapshot(off, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-off.png");
    // The banner (wf-spec 52) under the hand: the whole plate turns it on.
    sovereign::tray::RenderMainWindowSnapshot(off, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-off-banner.png", L"Включить VPN\n\nСерверы");
    // No configuration on: nothing to turn on - no verb, no click.
    off.hasConfig = false;
    sovereign::tray::RenderMainWindowSnapshot(off, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-off-noconfig.png");
  });
  // A new round running: the last one's figures stay, pale, the stopwatch lit.
  variant([&](UiContent& stale) {
    HisBox(stale);
    stale.delaysTesting = true;
    for (sovereign::tray::UiDelay& delay : stale.delays) {
      delay.stale = delay.state == sovereign::tray::UiDelay::State::Ok;
    }
    sovereign::tray::RenderMainWindowSnapshot(stale, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-stale.png");
  });
  // A fast line's figure (250 Мбит/с, the column's widest) and a run going: the figure so far, the
  // other keys waiting.
  variant([&](UiContent& fast) {
    HisBox(fast);
    fast.delays[3].measuredKbps = 250'000;
    fast.delays[1].measuring = true;
    fast.delays[1].measuredKbps = 120'000;
    sovereign::tray::RenderMainWindowSnapshot(fast, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ways-running.png", L"Идёт другой замер");
  });
  // His own server and a subscription (HisSubscription): a card each under its name; the
  // configuration's head's tip; the failing ways' row open; the subscription folded; "Подробно".
  variant([&](UiContent& groups) {
    HisSubscription(groups);
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-groups.png");
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 360, 1000, 96,
                                              dir + L"\\servers-groups-360.png");
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-groups-tip.png", L"Свернуть\nПравый клик — открыть конфигурацию, обновить");
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-groups-lone-tip.png", L"Сейчас трафик идёт через этот сервер, его выбрало");
    groups.serverFolds = {{L"sub\n#dead", true}};
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-groups-dead.png");
    // A failing way's tip ends with the core's own words: the note under it can't say whose fault.
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-groups-dead-tip.png",
                                              L"Закрепить этот способ (Авто выключится)\n\nЯдро: remote error");
    // Each failing way walked: what was found under its row; and one that couldn't be.
    groups.traces.assign(groups.protocols.size(), {});
    for (std::size_t i = 0, n = 0; i < groups.delays.size(); ++i) {
      if (groups.delays[i].state == sovereign::tray::UiDelay::State::Failed) {
        groups.traces[i] = n == 0 ? PortCutTrace() : n == 1 ? QuicCutTrace() : sovereign::tray::WayTrace{.error = "x"};
        ++n;
      }
    }
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 1200, 96,
                                              dir + L"\\servers-groups-trace.png");
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 342, 1200, 96,
                                              dir + L"\\servers-groups-trace-342.png");
    // His screen of 22.12.2026: the first walked, the next one pointed at - its tip under it, off the
    // answer; the last two failing on the server's certificate, one of them walked.
    {
      UiContent next = groups;
      next.traces.assign(next.protocols.size(), {});
      const std::size_t last = next.delays.size() - 1;
      next.delays[last - 1].error = L"Head \"https://www.gstatic.com/generate_204\": context deadline exceeded";
      next.delays[last].error = L"tls: failed to verify certificate: x509: certificate signed by unknown authority";
      next.traces[last - 2] = {.port = 443, .tls = true,
                               .steps = {{.id = "line", .ok = true}, {.id = "abroad", .ok = true},
                                         {.id = "tcp", .kind = "silent"}, {.id = "way", .kind = "silent"}},
                               .at = 1'797'332'940};
      next.traces[last] = {.port = 443, .tls = true,
                           .steps = {{.id = "line", .ok = true}, {.id = "abroad", .ok = true}, {.id = "tcp", .ok = true},
                                     {.id = "tls", .kind = "answered", .error = "x509: certificate signed by unknown authority"},
                                     {.id = "way", .kind = "error"}},
                           .at = 1'797'332'980};
      sovereign::tray::RenderMainWindowSnapshot(next, UiPage::Servers, logs, 400, 1200, 96,
                                                dir + L"\\servers-groups-trace-tip.png",
                                                L"Закрепить этот способ (Авто выключится)\n\nЯдро: Head");
    }
    groups.traces.clear();
    groups.serverFolds = {{L"config:sub", false}};
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 620, 96,
                                              dir + L"\\servers-groups-folded.png");
    groups.serverFolds.clear();
    groups.delaysDetailed = true;
    sovereign::tray::RenderMainWindowSnapshot(groups, UiPage::Servers, logs, 400, 1500, 96,
                                              dir + L"\\servers-groups-detailed.png");
  });
  // His own server's port cut on the way (HisPorts): one row for the three ways on 443, under the two
  // that work; the core's words in its tip; open, the guess, the ways, since when; the VPN off, past.
  variant([&](UiContent& ports) {
    HisPorts(ports);
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ports.png");
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ports-tip.png",
                                              L"Показать, какие способы и с каких пор\n\nЯдро: context deadline exceeded");
    ports.serverFolds = {{L"own\n203.0.113.7\n#port 443", true}};
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ports-open.png");
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 360, 760, 96,
                                              dir + L"\\servers-ports-open-360.png");
    // "проверить, где режут": the first way over TCP and the first over UDP walked - the one going, the
    // other found; then both found, at both widths.
    ports.traces.assign(ports.protocols.size(), {});
    ports.traces[3] = PortCutTrace();
    ports.traces[5] = {.pending = true, .udp = true, .port = 443, .tls = true,
                       .steps = {{.id = "line", .ok = true}, {.id = "abroad", .ok = true}}};
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 400, 860, 96,
                                              dir + L"\\servers-ports-trace-going.png");
    ports.traces[5] = QuicCutTrace();
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 400, 860, 96,
                                              dir + L"\\servers-ports-trace.png");
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 342, 960, 96,
                                              dir + L"\\servers-ports-trace-342.png");
    ports.traces.clear();
    ports.display = sovereign::tray::Display::Off;
    ports.canTestDelays = false;
    ports.nextCheckAt = 0;  // none planned with the VPN off (main.cpp: held)
    sovereign::tray::RenderMainWindowSnapshot(ports, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-ports-off.png");
  });
  // Pinned to a way that fails: "где режут?" by the reason, the pin's words under it; what was found below.
  variant([&](UiContent& pinned) {
    HisPorts(pinned);
    pinned.protocol = 4;
    pinned.delays[3] = pinned.delays[2];
    pinned.delays[5] = pinned.delays[1];
    pinned.serverFolds = {{L"own\n203.0.113.7", true}};
    sovereign::tray::RenderMainWindowSnapshot(pinned, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-trace-pinned.png");
    pinned.traces.assign(pinned.protocols.size(), {});
    pinned.traces[4] = PortCutTrace();
    sovereign::tray::RenderMainWindowSnapshot(pinned, UiPage::Servers, logs, 342, 760, 96,
                                              dir + L"\\servers-trace-pinned-342.png");
  });
  // The only server, of one way, dead: the word-button where its figure would be, the find under its head.
  variant([&](UiContent& lone) {
    HisPorts(lone);
    lone.protocols = {L"anytls"};
    lone.protocolTitles = {L"AnyTLS + REALITY"};
    lone.protocolSources = {L"own"};
    lone.protocolAddresses = {lone.protocolAddresses[3]};
    lone.locations = {lone.locations[1]};
    lone.delays = {lone.delays[3]};
    lone.sites.assign(1, {});
    lone.protocol = 0;
    lone.autoOption = -1;
    lone.autoServer.clear();
    sovereign::tray::RenderMainWindowSnapshot(lone, UiPage::Servers, logs, 400, 460, 96,
                                              dir + L"\\servers-trace-lone.png");
    lone.traces = {PortCutTrace()};
    sovereign::tray::RenderMainWindowSnapshot(lone, UiPage::Servers, logs, 342, 460, 96,
                                              dir + L"\\servers-trace-lone-342.png");
  });
  // The facts line's rare words; a server never placed; the pick on a folded card.
  variant([&](UiContent& rare) {
    TroubledServers(rare);
    sovereign::tray::RenderMainWindowSnapshot(rare, UiPage::Servers, logs, 400, 1000, 96,
                                              dir + L"\\servers-rare.png");
  });
  variant([&](UiContent& unplaced) {
    UnplacedServer(unplaced);
    sovereign::tray::RenderMainWindowSnapshot(unplaced, UiPage::Servers, logs, 400, 760, 96,
                                              dir + L"\\servers-unplaced.png");
  });
  for (const bool itsAuto : {true, false}) {
    variant([&](UiContent& folded) {
      FoldedPick(folded, itsAuto);
      sovereign::tray::RenderMainWindowSnapshot(
          folded, UiPage::Servers, logs, 400, 400, 96,
          dir + (itsAuto ? L"\\servers-folded-auto.png" : L"\\servers-folded-way.png"));
    });
  }
  // The window's own questions (MainWindow::Ask): the cross's over the
  // overview; a configuration's removal, narrow, its long name wrapped; a note.
  variant([&](UiContent& asked) {
    asked.question = UiQuestion{.title = L"Закрыть Sovereign?",
                                .text = L"Подключение останется: им управляет служба. Значок в трее исчезнет, окно "
                                        L"вернётся, когда запустишь клиент снова. Спрятать окно в трей можно "
                                        L"чёрточкой рядом с крестиком.",
                                .yes = L"Закрыть",
                                .tone = UiQuestion::Tone::Danger,
                                .glyph = L"\xE7E8"};
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\question-exit.png");
    asked.question = UiQuestion{.title = L"Удалить «packetlab.tech · 4G | Whitelist №2 · резерв»?",
                                .text = L"Подписка больше не будет обновляться. Её config.json останется в папке "
                                        L"history на всякий случай.",
                                .yes = L"Удалить",
                                .tone = UiQuestion::Tone::Danger,
                                .glyph = L"\xE74D"};
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Profile, logs, 360, 620, 96,
                                              dir + L"\\question-remove-narrow.png");
    asked.question = UiQuestion{.title = L"Не удалось записать файл",
                                .text = L"Может быть, папка только для чтения или файл открыт в другой программе.",
                                .yes = L"Понятно",
                                .no = L"",
                                .tone = UiQuestion::Tone::Warning};
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Logs, logs, 400, 620, 96, dir + L"\\question-note.png");
    // Three ways on: a subscription added with no connection and no relay.
    asked.question = UiQuestion{.title = L"Как скачать подписку?",
                                .text = L"Подключения нет. Напрямую сервер подписки увидит твой настоящий IP-адрес. Через "
                                        L"сервер Sovereign (Cloudflare) он увидит адрес Cloudflare, но ссылку на подписку "
                                        L"увидит тот, кто держит этот сервер, — автор Sovereign. Выбор запомнится: "
                                        L"Подписки → «Обновлять без VPN».",
                                .yes = L"Через сервер Sovereign",
                                .no = L"Не добавлять",
                                .other = L"Напрямую",
                                .tone = UiQuestion::Tone::Warning,
                                .glyph = L"\xE896"};
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\question-relay.png");
    // A date on a calendar, in the window's least height and width.
    asked.question = UiQuestion{.title = L"Оплачено до",
                                .text = {},
                                .yes = L"Готово",
                                .other = L"Не следить",
                                .calendar = UiCalendar{.year = 2026, .month = 2, .day = 28,
                                                       .todayYear = 2026, .todayMonth = 2, .todayDay = 9},
                                .glyph = L"\xE787"};
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Profile, logs, 360, 440, 96,
                                              dir + L"\\question-date.png");
    // The password of the settings' file: made up, twice; asked for, the last one wrong.
    asked.question = MadeUpPassword();
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 400, 620, 96,
                                              dir + L"\\question-password-new.png");
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 360, 440, 96,
                                              dir + L"\\question-password-narrow.png");
    asked.question = AskedPassword();
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 400, 620, 96,
                                              dir + L"\\question-password-wrong.png");
    asked.question = UiQuestion{.title = L"Восстановить настройки?",
                                .text = L"Файл от 24.12.2026. Внутри: 3 конфигурации, 12 правил, 8 приложений, 2 сервиса. "
                                        L"Замена сделает всё как в файле, а твои нынешние конфиги уйдут в папку history. "
                                        L"Добавление ничего твоего не тронет, только принесёт чего нет.",
                                .yes = L"Заменить всё",
                                .other = L"Добавить к моим",
                                .glyph = L"\xE777"};
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 400, 620, 96,
                                              dir + L"\\question-restore.png");
    asked.question = UiQuestion{.title = L"Переезд или второй ПК?",
                                .text = L"По номеру устройства подписки считают лимит, а WARP узнаёт свой аккаунт. При "
                                        L"переезде они остаются прежними, и лишнее место в лимите не займётся. Если тот "
                                        L"ПК продолжит работать, этому нужны новые: с одинаковыми они мешали бы друг другу.",
                                .yes = L"Переезд",
                                .other = L"Второй ПК",
                                .glyph = L"\xE977"};
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Settings, logs, 400, 620, 96,
                                              dir + L"\\question-which-pc.png");
    // The longest one in the least window: its words under the circle, its buttons in the window.
    asked.question = ClosingMidInstall();
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Overview, logs, 360, 440, 96,
                                              dir + L"\\question-exit-narrow.png");
    asked.question.reset();
    asked.sharedRelay = true;
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Subscription, logs, 400, 620, 96,
                                              dir + L"\\relay-shared.png");
    // A server of the user's own for it (relay.json dropped on the window): its two rows in the switch's place.
    asked.sharedRelay = false;
    asked.relayHost = L"fetch.example.workers.dev";
    asked.relaySet = true;
    sovereign::tray::RenderMainWindowSnapshot(asked, UiPage::Subscription, logs, 400, 620, 96,
                                              dir + L"\\relay-own.png");
  });
  // A subscription of many servers: a line each, and - with a name the protocol has no room beside - two.
  variant([&](UiContent& many) {
    auto& profile = many.profiles[0];
    profile.servers.clear();
    const std::vector<std::wstring> names = {
          L"\U0001F1F3\U0001F1F1 Нидерланды", L"\U0001F1E9\U0001F1EA Германия", L"\U0001F1EB\U0001F1EE Финляндия",
          L"\U0001F1F8\U0001F1EA Швеция", L"\U0001F1F5\U0001F1F1 Польша", L"\U0001F1EB\U0001F1F7 Франция",
          L"\U0001F1EC\U0001F1E7 Великобритания", L"\U0001F1FA\U0001F1F8 США", L"\U0001F1F9\U0001F1F7 Турция",
          L"\U0001F1F0\U0001F1FF Казахстан", L"\U0001F1EF\U0001F1F5 Япония", L"\U0001F1F8\U0001F1EC Сингапур",
          L"\U0001F1EA\U0001F1EA Эстония"};
    for (const std::wstring& name : names) {
      profile.servers.push_back(sovereign::tray::UiServer{name, L"VLESS · REALITY", true});
    }
    profile.serverCount = profile.servers.size();
    sovereign::tray::RenderMainWindowSnapshot(many, UiPage::Profile, logs, 400, 860, 96, dir + L"\\profile-many.png");
    profile.servers[3].name = L"\U0001F1F8\U0001F1EA Швеция, Стокгольм · для YouTube";
    sovereign::tray::RenderMainWindowSnapshot(many, UiPage::Profile, logs, 400, 860, 96,
                                              dir + L"\\profile-many-long.png");
  });
  // The exit's address hidden: the flag and the country.
  variant([&](UiContent& hidden) {
    hidden.hideExitIp = true;
    sovereign::tray::RenderMainWindowSnapshot(hidden, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\overview-ip-hidden.png");
  });
  // Tips pointed at: a title bar key's (under it, the window ends above),
  // the "+" on the card, the switch, the server, a "?"'s paragraphs, at 150 % too.
  // The new version's key, leftmost in the bar.
  const std::array<std::pair<const wchar_t*, const wchar_t*>, 5> tips = {{
      {L"Доступна версия", L"tip-update"},
      {L"Сообщить о проблеме", L"tip-report"},
      {L"Добавить конфигурацию:", L"tip-add"},
      {L"Отключить VPN", L"tip-switch"},
      {L"Выбрать сервер", L"tip-server"},
  }};
  for (const auto& [tip, name] : tips) {
    sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Overview, logs, 400, 620, 96,
                                              dir + L"\\" + name + L".png", tip);
  }
  sovereign::tray::RenderMainWindowSnapshot(content, UiPage::Overview, logs, 600, 930, 144, dir + L"\\tip-report-150.png",
                                            L"Сообщить о проблеме");
  // The "+" rolled out (18.11.2026): the four add keys right of it, each an icon and a word, its tip the full name;
  // in the narrowest window they lose their words; on their way (half out) the label fades.
  variant([&](UiContent& rolled) {
    rolled.addOpen = true;
    sovereign::tray::RenderMainWindowSnapshot(rolled, UiPage::Overview, logs, 400, 620, 96, dir + L"\\add-open.png");
    sovereign::tray::RenderMainWindowSnapshot(rolled, UiPage::Overview, logs, 400, 620, 96, dir + L"\\tip-add-key.png",
                                              L"Вставить из буфера:");
    sovereign::tray::RenderMainWindowSnapshot(rolled, UiPage::Overview, logs, 350, 620, 96, dir + L"\\add-open-narrow.png");
    rolled.addFold = 0.5f;
    sovereign::tray::RenderMainWindowSnapshot(rolled, UiPage::Overview, logs, 350, 620, 96, dir + L"\\add-folding.png");
  });
  // A refresh that failed: in the card's head, right (red, a dot), the name before the words where there's room.
  variant([&](UiContent& failed) {
    failed.profiles.front().failed = true;
    sovereign::tray::RenderMainWindowSnapshot(failed, UiPage::Overview, logs, 400, 620, 96, dir + L"\\failed-one.png");
    sovereign::tray::RenderMainWindowSnapshot(failed, UiPage::Overview, logs, 350, 620, 96, dir + L"\\failed-one-narrow.png");
    failed.profiles[1].failed = true;
    sovereign::tray::RenderMainWindowSnapshot(failed, UiPage::Overview, logs, 400, 620, 96, dir + L"\\failed-two.png");
  });
  variant([&](UiContent& routed) {
    routed.settingsStop = UiStop::Internet;
    routed.routing.warp = true;
    routed.routing.warpRegistered = true;
    routed.routing.warpState = L"не отвечает";
    routed.routing.warpTone = -1;
    routed.routing.board = SampleBoard();
    // A way's name pointed at: its paragraphs, its route lit and the others back; a chip: what it
    // does, its way lit.
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96, dir + L"\\tip-hint.png",
                                              L"Через Cloudflare WARP");
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96, dir + L"\\tip-chip.png",
                                              L"Steam — напрямую");
    // The rest's square "+" pointed at: in this mode an exception through the VPN.
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 400, 1140, 96, dir + L"\\tip-rest-add.png",
                                              L"Добавить исключение");
    // An empty way's "+" pointed at: its route lit, its tip.
    std::erase_if(routed.routing.board, [](const sovereign::tray::UiChip& chip) { return chip.bucket == 2; });
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1140, 96, dir + L"\\hover-block.png",
                                              L"Отрезать сайт");
    // The same typed over: a rounded plate in the way's colour, the "+" gone under it.
    sovereign::tray::RenderMainWindowSnapshot(routed, UiPage::Settings, logs, 350, 1140, 96, dir + L"\\edit-block.png",
                                              L"edit:Отрезать сайт");
  });

  variant([&](UiContent& merged) {
    merged.profiles[0].edited = true;
    merged.profiles[0].mergeNotes = {L"route.rules", L"outbounds[nl].server_port"};
    sovereign::tray::RenderMainWindowSnapshot(merged, UiPage::Profile, logs, 400, 620, 96,
                                              dir + L"\\profile-merged.png");
  });

  // The connect case mid-motion: struck, cracking, shattering, open, mending; red, dim.
  struct Moment {
    const wchar_t* name;
    sovereign::tray::Display display;
    const wchar_t* script;
  };
  using sovereign::tray::Display;
  static constexpr Moment kMoments[] = {
      {L"vitrine-off", Display::Off, L"off@0;3.2"},
      {L"vitrine-struck", Display::Starting, L"off@0,starting!@1;1.06"},
      {L"vitrine-cracked", Display::Starting, L"off@0,starting!@1;3"},
      {L"vitrine-shatter", Display::On, L"off@0,starting!@1,on@3;3.12"},
      {L"vitrine-flying", Display::On, L"off@0,starting!@1,on@3;3.45"},
      {L"vitrine-rising", Display::On, L"off@0,starting!@1,on@3;4.1"},
      {L"vitrine-emerging", Display::On, L"off@0,starting!@1,on@3;3.6"},
      {L"vitrine-grown", Display::On, L"off@0,starting!@1,on@3;3.9"},
      {L"vitrine-open", Display::On, L"off@0,starting!@1,on@3;12"},
      {L"vitrine-open-hover", Display::On, L"off@0,starting!@1,on@3,hover@11;12"},
      {L"vitrine-quiet", Display::On, L"off@0,starting!@1,on@3,traffic=0@4;12"},
      {L"vitrine-busy", Display::On, L"off@0,starting!@1,on@3,traffic=1@4;12"},
      {L"vitrine-download", Display::On, L"off@0,starting!@1,on@3,traffic=0.8@4,up=0@4;12"},
      {L"vitrine-upload", Display::On, L"off@0,starting!@1,on@3,traffic=0.8@4,up=1@4;12"},
      {L"vitrine-ad", Display::On, L"off@0,starting!@1,on@3,ads@11.2;12"},  // riding, flung, burning
      {L"vitrine-shaky", Display::On, L"off@0,starting!@1,on@3,traffic=0.6@4,shaky=1@4;12"},
      {L"vitrine-reconnect", Display::Starting, L"on@0,starting@5;7"},
      {L"vitrine-closing-start", Display::Off, L"off@0,starting!@1,on@3,off@12;12.05"},
      {L"vitrine-closing", Display::Off, L"off@0,starting!@1,on@3,off@12;12.2"},
      {L"vitrine-mending", Display::Off, L"off@0,starting!@1,on@3,off@12;12.35"},
      {L"vitrine-hover", Display::Off, L"off@0,hover@1;1.5"},
      {L"vitrine-press", Display::Off, L"off@0,hover@1,press@1.2;1.4"},
      {L"vitrine-mended", Display::Off, L"off@0,starting!@1,on@3,off@12;13.2"},
      {L"vitrine-error", Display::Error, L"off@0,starting!@1,error@3;7"},
      {L"vitrine-down", Display::ServiceDown, L"down@0;3"},
  };
  for (const Moment& moment : kMoments) {
    variant([&](UiContent& shown) {
      shown.display = moment.display;
      sovereign::tray::RenderMainWindowSnapshot(shown, UiPage::Overview, logs, 400, 620, 96,
                                                dir + L"\\" + moment.name + L".png",
                                                std::wstring(L"vitrine:") + moment.script);
    });
  }
  variant([&](UiContent& shown) {
    shown.display = Display::On;
    sovereign::tray::RenderMainWindowSnapshot(shown, UiPage::Overview, logs, 600, 930, 144,
                                              dir + L"\\vitrine-open-150.png", L"vitrine:on@0;12");
    sovereign::tray::RenderMainWindowSnapshot(shown, UiPage::Overview, logs, 600, 930, 144,
                                              dir + L"\\vitrine-shatter-150.png",
                                              L"vitrine:off@0,starting!@1,on@3;3.2");
  });

  // Every service's logo draws (assets/services: what Direct2D's SVG can't
  // draw comes out empty) - at the menus' 16 px and at 150 %.
  std::vector<std::string_view> logos = {"lan", "russia", "ads", "cookies", "trackers", "malware", "hysteria", "cloudflare", "quad9"};  // the board's, the settings'
  for (const auto& service : sovereign::tray::ServiceCatalog()) {
    logos.push_back(service.id);
  }
  for (const std::string_view id : logos) {
    for (const int size : {16, 24}) {
      const std::vector<std::uint32_t> logo = sovereign::tray::ServiceLogo(id, size);
      if (std::none_of(logo.begin(), logo.end(), [](std::uint32_t pixel) { return (pixel >> 24) > 128; })) {
        std::fprintf(stderr, "ui-snapshot: no logo for %.*s at %d px\n", static_cast<int>(id.size()), id.data(), size);
        return 1;
      }
    }
  }
  return unreadable ? 1 : 0;
}

int Window(HINSTANCE instance, std::wstring_view page) {
  // The cross asks as the client's does (main.cpp); its yes closes this.
  sovereign::tray::MainWindow* self = nullptr;
  sovereign::tray::MainWindow window(instance, [&self](sovereign::tray::UiCommand c, const sovereign::tray::UiArgs&) {
    if (c == sovereign::tray::UiCommand::Exit && self != nullptr) {
      self->Ask({.title = L"Закрыть Sovereign?",
                 .text = L"Подключение останется: им управляет служба.",
                 .yes = L"Закрыть",
                 .tone = UiQuestion::Tone::Danger,
                 .glyph = L"\xE7E8"},
                [&self] { self->Hide(); });
    }
  });
  self = &window;
  window.Update(SampleContent());
  window.SetLogs(SampleLogs());
  window.Show(page == L"servers"    ? UiPage::Servers
              : page == L"settings" ? UiPage::Settings
                                    : UiPage::Overview);
  MSG msg;
  while (GetMessageW(&msg, nullptr, 0, 0) > 0 && window.IsVisible()) {
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
  return 0;
}

// The tests in the real window need a desktop: ctest runs them in CI (CI is
// set) or with SOVEREIGN_DESKTOP_TESTS=1, else they say they're skipped. On a
// person's own desktop never over a film or a game: their windows took the
// screen from one (30.12.2026).
bool OnDesktop(const char* test) {
  std::array<wchar_t, 8> flag{};
  if (GetEnvironmentVariableW(L"CI", flag.data(), static_cast<DWORD>(flag.size())) != 0) {
    return true;
  }
  if (GetEnvironmentVariableW(L"SOVEREIGN_DESKTOP_TESTS", flag.data(), static_cast<DWORD>(flag.size())) == 0) {
    std::printf("%s: skipped (set SOVEREIGN_DESKTOP_TESTS=1; CI runs it)\n", test);
    return false;
  }
  QUERY_USER_NOTIFICATION_STATE shell = QUNS_ACCEPTS_NOTIFICATIONS;
  if (SUCCEEDED(SHQueryUserNotificationState(&shell)) &&
      (shell == QUNS_BUSY || shell == QUNS_RUNNING_D3D_FULL_SCREEN || shell == QUNS_PRESENTATION_MODE)) {
    std::printf("%s: skipped (something has the whole screen)\n", test);
    return false;
  }
  return true;
}

// This thread's own window - never FindWindowW: an installed Sovereign has
// a window of the same class, and the keys sent went to it (16.10.2026:
// a desktop run turned the user's connection off).
HWND OwnWindow() {
  HWND hwnd = nullptr;
  EnumThreadWindows(
      GetCurrentThreadId(),
      [](HWND candidate, LPARAM found) -> BOOL {
        std::array<wchar_t, 64> name{};
        GetClassNameW(candidate, name.data(), static_cast<int>(name.size()));
        if (std::wstring_view(name.data()) != L"SovereignMainWindow") {
          return TRUE;
        }
        *reinterpret_cast<HWND*>(found) = candidate;  // NOLINT(performance-no-int-to-ptr) - the API's context
        return FALSE;
      },
      reinterpret_cast<LPARAM>(&hwnd));
  return hwnd;
}

// A fifth of a second of the window's messages. Timed, not drained: on the
// main page the live traffic's WM_PAINT asks for the next frame (0.5.3 on)
// and waits for vsync, so the queue never runs dry - draining it after Esc
// led there never returned (CI failed from dc9e160 on, a desktop run hung).
void Pump() {
  const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
  while (std::chrono::steady_clock::now() < until) {
    MSG msg;
    if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
      TranslateMessage(&msg);
      DispatchMessageW(&msg);
    } else {
      Sleep(10);
    }
  }
}

// The window's pixel at `p` (client pixels) as its last frame put it there:
// DWM's copy of the window. Not the screen's: a dimmer over everything
// (PangoBright here, 23.10.2026) darkens that whatever the window drew.
std::optional<COLORREF> ShownPixel(HWND hwnd, POINT p) {
  RECT client{};
  GetClientRect(hwnd, &client);
  const wil::unique_hdc_window screen = wil::GetDC(hwnd);
  const wil::unique_hdc memory(CreateCompatibleDC(screen.get()));
  const wil::unique_hbitmap bitmap(CreateCompatibleBitmap(screen.get(), client.right, client.bottom));
  if (!memory || !bitmap) {
    return std::nullopt;
  }
  const auto selected = wil::SelectObject(memory.get(), bitmap.get());
  if (PrintWindow(hwnd, memory.get(), PW_CLIENTONLY | PW_RENDERFULLCONTENT) == FALSE) {
    return std::nullopt;
  }
  return GetPixel(memory.get(), p.x, p.y);
}

// The window's client area as its last frame put it there (ShownPixel's way: DWM's copy, a child window's
// drawing in it), as a 32-bit BMP at `path`.
bool SaveShown(HWND hwnd, const std::wstring& path) {
  RECT client{};
  GetClientRect(hwnd, &client);
  const wil::unique_hdc_window screen = wil::GetDC(hwnd);
  const wil::unique_hdc memory(CreateCompatibleDC(screen.get()));
  const wil::unique_hbitmap bitmap(CreateCompatibleBitmap(screen.get(), client.right, client.bottom));
  if (!memory || !bitmap || client.right <= 0 || client.bottom <= 0) {
    return false;
  }
  {
    const auto selected = wil::SelectObject(memory.get(), bitmap.get());
    if (PrintWindow(hwnd, memory.get(), PW_CLIENTONLY | PW_RENDERFULLCONTENT) == FALSE) {
      return false;
    }
  }  // GetDIBits: the bitmap no longer selected
  BITMAPINFOHEADER info{};
  info.biSize = sizeof info;
  info.biWidth = client.right;
  info.biHeight = client.bottom;
  info.biPlanes = 1;
  info.biBitCount = 32;
  info.biCompression = BI_RGB;
  std::vector<char> pixels(static_cast<std::size_t>(client.right) * static_cast<std::size_t>(client.bottom) * 4);
  if (GetDIBits(memory.get(), bitmap.get(), 0, static_cast<UINT>(client.bottom), pixels.data(),
                reinterpret_cast<BITMAPINFO*>(&info), DIB_RGB_COLORS) == 0) {
    return false;
  }
  BITMAPFILEHEADER file{};
  file.bfType = 0x4D42;  // "BM"
  file.bfOffBits = sizeof file + sizeof info;
  file.bfSize = static_cast<DWORD>(file.bfOffBits + pixels.size());
  std::ofstream out(path, std::ios::binary);
  out.write(reinterpret_cast<const char*>(&file), sizeof file);
  out.write(reinterpret_cast<const char*>(&info), sizeof info);
  out.write(pixels.data(), static_cast<std::streamsize>(pixels.size()));
  return out.good();
}

// --config-test: a configuration's "Конфиг" page in the real window (MainWindow::EditConfig): its text in the
// RichEdit over the card; Ctrl+S on broken JSON hands nothing over and puts the caret on the line that breaks,
// on a config hands the text over. With a folder after it, the window's frames there as BMPs - the editor as it
// looks (the snapshots draw a stand-in for the RichEdit). Needs a desktop.
int ConfigTest(HINSTANCE instance, const wchar_t* shots) {
  if (!OnDesktop("config editor")) {
    return 0;
  }
  sovereign::tray::UiCommand command{};
  sovereign::tray::UiArgs got;
  int commands = 0;
  sovereign::tray::MainWindow window(instance, [&](sovereign::tray::UiCommand c, const sovereign::tray::UiArgs& a) {
    command = c;
    got = a;
    ++commands;
  });
  window.Update(SampleContent());
  // Long and wide enough for both scroll bars: the window grows to its lines (Fit) up to two thirds of the
  // screen's width and its whole height, so past both on any screen.
  std::wstring config = L"{\n  \"log\": {\"level\": \"info\"},\n  \"outbounds\": [\n";
  const std::wstring path(480, L'a');
  for (int i = 1; i <= 160; ++i) {
    config += std::format(L"    {{\"type\": \"vless\", \"tag\": \"Сервер {0}\", \"server\": \"203.0.113.{0}\", "
                          L"\"server_port\": 443, \"uuid\": \"00000000-0000-4000-8000-{0:012}\", "
                          L"\"flow\": \"xtls-rprx-vision\", \"transport\": {{\"type\": \"ws\", \"path\": \"/{1}\"}}}},\n",
                          i, path);
  }
  config += L"    {\"type\": \"direct\", \"tag\": \"direct\"}\n  ]\n}";
  window.EditConfig(0, config, {}, /*asChange=*/false);
  Pump();
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("config editor: no window of this test's own\n", stderr);
    return 1;
  }
  if (shots != nullptr) {  // under the rest: looked at as frames, not on the screen
    SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    Pump();
  }
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "config editor: %s\n", what);
      ++failures;
    }
  };
  const HWND box = FindWindowExW(hwnd, nullptr, MSFTEDIT_CLASS, nullptr);
  check(box != nullptr && IsWindowVisible(box) != FALSE, "no editor over the page");
  if (box == nullptr) {
    window.Hide();
    return 1;
  }
  std::wstring shown(static_cast<std::size_t>(GetWindowTextLengthW(box)) + 1, L'\0');
  shown.resize(static_cast<std::size_t>(GetWindowTextW(box, shown.data(), static_cast<int>(shown.size()))));
  std::erase(shown, L'\r');
  while (!shown.empty() && shown.back() == L'\n') {
    shown.pop_back();
  }
  check(shown == config, "the editor doesn't hold the config's text");
  std::printf("config editor: focus in the text: %s\n", GetFocus() == box ? "yes" : "no");
  const auto save = [&](std::wstring_view text) {
    std::wstring lines(text);
    std::ranges::replace(lines, L'\n', L'\r');
    SendMessageW(box, EM_SETSEL, 0, -1);
    SendMessageW(box, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(lines.c_str()));
    Pump();
    // Ctrl as this thread's keyboard says it (CodeProc asks GetKeyState): no key goes to the desktop.
    std::array<BYTE, 256> keys{};
    check(GetKeyboardState(keys.data()) != FALSE, "no keyboard state");
    keys[VK_CONTROL] |= 0x80;
    SetKeyboardState(keys.data());
    SendMessageW(box, WM_KEYDOWN, 'S', 0);
    keys[VK_CONTROL] &= 0x7F;
    SetKeyboardState(keys.data());
    Pump();
  };
  if (shots != nullptr) {
    check(SaveShown(hwnd, std::wstring(shots) + L"\\config-live-open.bmp"), "no frame");
  }
  // Where the two scroll bars meet: dark as their track, not the theme's lighter square.
  SCROLLBARINFO across{};
  across.cbSize = sizeof across;
  SCROLLBARINFO down{};
  down.cbSize = sizeof down;
  if (GetScrollBarInfo(box, OBJID_HSCROLL, &across) != FALSE && GetScrollBarInfo(box, OBJID_VSCROLL, &down) != FALSE &&
      (across.rgstate[0] & STATE_SYSTEM_INVISIBLE) == 0 && (down.rgstate[0] & STATE_SYSTEM_INVISIBLE) == 0) {
    POINT middle{(down.rcScrollBar.left + down.rcScrollBar.right) / 2,
                 (across.rcScrollBar.top + across.rcScrollBar.bottom) / 2};
    ScreenToClient(hwnd, &middle);
    const std::optional<COLORREF> corner = ShownPixel(hwnd, middle);
    check(corner && GetRValue(*corner) < 40 && GetGValue(*corner) < 40 && GetBValue(*corner) < 40,
          "a light square between the scroll bars");
  } else {
    check(false, "not both scroll bars on a long and wide config");
  }
  // A comma before "}" on the third line.
  save(L"{\n  \"outbounds\": [\n    {\"type\": \"direct\",}\n  ]\n}");
  check(commands == 0, "broken JSON handed over");
  CHARRANGE caret{};
  SendMessageW(box, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&caret));
  check(SendMessageW(box, EM_EXLINEFROMCHAR, 0, caret.cpMin) == 2, "the caret not on the line that breaks");
  if (shots != nullptr) {
    check(SaveShown(hwnd, std::wstring(shots) + L"\\config-live-error.bmp"), "no frame");
  }
  const std::wstring fixed = L"{\n  \"outbounds\": [\n    {\"type\": \"direct\", \"tag\": \"direct\"}\n  ]\n}";
  save(fixed);
  check(commands == 1 && command == sovereign::tray::UiCommand::SaveConfigText && got.index == 0,
        "a config not handed over");
  std::wstring handed = got.text;
  while (!handed.empty() && handed.back() == L'\n') {
    handed.pop_back();
  }
  check(handed == fixed, "not the text typed handed over");
  window.Hide();
  std::printf("config editor: %d failed\n", failures);
  return failures == 0 ? 0 : 1;
}

// --edit-test: typing a configuration's name in place, in the real window,
// driven by keys as a user would - Tab to the first configuration, Enter
// opens it, Tab to its title, Enter starts the edit box over it; Enter keeps
// what was typed, Esc drops it, clicking away keeps it. Then the settings'
// well, a site typed in it. Needs a desktop.
// With a folder after it, the box over a short and a long name there as BMPs.
int EditTest(HINSTANCE instance, const wchar_t* shots) {
  if (!OnDesktop("edit in place")) {
    return 0;
  }
  sovereign::tray::UiCommand command{};
  sovereign::tray::UiArgs got;
  int commands = 0;
  sovereign::tray::MainWindow window(instance, [&](sovereign::tray::UiCommand c, const sovereign::tray::UiArgs& a) {
    command = c;
    got = a;
    ++commands;
  });
  window.Update(SampleContent());
  window.Show(UiPage::Subscription);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("edit in place: no window of this test's own\n", stderr);
    return 1;
  }
  const auto key = [&](WPARAM vk) {
    SendMessageW(hwnd, WM_KEYDOWN, vk, 0);
    Pump();
  };
  // Tab goes through the window's own caption first (0.4.97 on). Before, the
  // count left it out: Enter landed on "+" and its menu waited for a click (CI
  // failed from dc9e160 on, a desktop run hung). An inner page's caption opens
  // with back and the page's name (03.11.2026 on, MainWindow's Caption): the
  // configurations' list then has the new version's key (the sample has one
  // found), "report a problem", "hide" and the cross - five; its two tabs
  // (12.11.2026: the ways to add are the tabs' own, not the title's) make it
  // seven, the first configuration next; a configuration's page has its name,
  // the one to rename, second.
  constexpr int kListCaption = 7;
  constexpr int kProfileTitle = 2;
  const auto tabs = [&](int n) {
    for (int i = 0; i < n; ++i) {
      key(VK_TAB);
    }
  };
  const auto startEdit = [&] {
    key(VK_ESCAPE);  // to the list, if on the configuration's page
    window.Show(UiPage::Subscription);
    tabs(kListCaption + 1);  // past the caption: the first configuration
    key(VK_RETURN);
    tabs(kProfileTitle);  // back, then the title
    key(VK_RETURN);
    return FindWindowExW(hwnd, nullptr, L"EDIT", nullptr);
  };
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "edit in place: %s\n", what);
      ++failures;
    }
  };

  HWND box = startEdit();
  check(box != nullptr, "no edit box over the title");
  if (box != nullptr) {
    std::array<wchar_t, 64> text{};
    GetWindowTextW(box, text.data(), static_cast<int>(text.size()));
    check(std::wstring(text.data()) == L"packetlab", "the box doesn't hold the name");
    SetWindowTextW(box, L"  Мой NL  ");
    SendMessageW(box, WM_KEYDOWN, VK_RETURN, 0);
    Pump();
    check(commands == 1 && command == sovereign::tray::UiCommand::RenameProfile && got.index == 0 &&
              got.text == L"Мой NL",
          "Enter didn't send the name, trimmed");
    check(FindWindowExW(hwnd, nullptr, L"EDIT", nullptr) == nullptr, "the box stayed after Enter");
  }
  box = startEdit();
  if (box != nullptr) {
    SetWindowTextW(box, L"dropped");
    SendMessageW(box, WM_KEYDOWN, VK_ESCAPE, 0);
    Pump();
    check(commands == 1, "Esc sent something");
  }
  box = startEdit();
  if (box != nullptr) {
    SetWindowTextW(box, L"kept");
    SetFocus(hwnd);  // a click elsewhere in the window
    Pump();
    check(commands == 2 && got.text == L"kept", "leaving the box didn't keep the name");
  }
  // The whole name is seen in the box, all of it selected (22.12.2026: "ACE VPN" for "SPACE VPN").
  const auto shownWhole = [&](const std::wstring& name, const wchar_t* shot) {
    UiContent named = SampleContent();
    named.profiles[0].name = name;
    window.Update(named);
    box = startEdit();
    check(box != nullptr, "no edit box over a name");
    if (box == nullptr) {
      return;
    }
    RECT client{};
    GetClientRect(box, &client);
    const auto x = [&](std::size_t letter) {
      return static_cast<int>(static_cast<short>(LOWORD(SendMessageW(box, EM_POSFROMCHAR, letter, 0))));
    };
    check(x(0) >= 0, "the name's start is out of the box");
    check(x(name.size() - 1) + (x(1) - x(0)) <= client.right, "the name's end is out of the box");
    DWORD from = 0;
    DWORD to = 0;
    SendMessageW(box, EM_GETSEL, reinterpret_cast<WPARAM>(&from), reinterpret_cast<LPARAM>(&to));
    check(from == 0 && to == name.size(), "the name isn't selected");
    if (shots != nullptr) {
      check(SaveShown(hwnd, std::wstring(shots) + L"\\" + shot), "no frame");
    }
    SendMessageW(box, WM_KEYDOWN, VK_ESCAPE, 0);
    Pump();
  };
  shownWhole(L"SPACE VPN", L"edit-live-name.bmp");
  shownWhole(L"Моя подписка на год", L"edit-live-long.bmp");

  // The list changes while a name is typed: it goes to the configuration it was typed for, wherever that one stands
  // now, and nowhere once that one is gone.
  window.Update(SampleContent());
  box = startEdit();
  check(box != nullptr, "no edit box before the list changes");
  if (box != nullptr) {
    UiContent moved = SampleContent();
    std::rotate(moved.profiles.begin(), moved.profiles.begin() + 1, moved.profiles.end());  // p1 is the last now
    SetWindowTextW(box, L"Тот самый");
    window.Update(moved);
    Pump();
    const int before = commands;
    box = FindWindowExW(hwnd, nullptr, L"EDIT", nullptr);
    check(box != nullptr, "the list changed, and the box is gone");
    if (box != nullptr) {
      SendMessageW(box, WM_KEYDOWN, VK_RETURN, 0);
      Pump();
      check(commands == before + 1 && got.index == 2 && got.text == L"Тот самый",
            "a name typed while the list changed went to another configuration");
    }
  }
  window.Update(SampleContent());
  box = startEdit();
  if (box != nullptr) {
    UiContent without = SampleContent();
    without.profiles.erase(without.profiles.begin());
    SetWindowTextW(box, L"Ничей");
    const int before = commands;
    window.Update(without);
    Pump();
    box = FindWindowExW(hwnd, nullptr, L"EDIT", nullptr);
    if (box != nullptr) {
      SendMessageW(box, WM_KEYDOWN, VK_RETURN, 0);
      Pump();
    }
    check(commands == before, "the name of a configuration that is gone went to another one");
  }

  // The page changes under the box - a line comes over its row: the box goes down with the row, as far as one opened
  // there anew stands, and back.
  const auto drop = [&] {  // the box, not the page: Esc over the window goes back to the list
    if (const HWND typed = FindWindowExW(hwnd, nullptr, L"EDIT", nullptr); typed != nullptr) {
      SendMessageW(typed, WM_KEYDOWN, VK_ESCAPE, 0);
      Pump();
    }
  };
  window.Update(SampleContent());
  startEdit();  // the configuration's page
  drop();
  const auto top = [&]() -> std::optional<LONG> {
    const HWND typed = FindWindowExW(hwnd, nullptr, L"EDIT", nullptr);
    if (typed == nullptr) {
      return std::nullopt;
    }
    RECT at{};
    GetWindowRect(typed, &at);
    MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&at), 2);
    return at.top;
  };
  const auto hours = [&] {
    window.EditInPlace(sovereign::tray::UiCommand::ChooseRefreshPeriod, 0,
                       sovereign::tray::UiCommand::SetRefreshHours, L"12", true);
    Pump();
    return top();
  };
  UiContent failing = SampleContent();
  failing.profiles.front().error = L"Сервер подписки не ответил: истекло время ожидания.";
  const std::optional<LONG> rest = hours();
  window.Update(failing);
  Pump();
  const std::optional<LONG> lower = top();
  window.Update(SampleContent());
  Pump();
  const std::optional<LONG> back = top();
  drop();
  window.Update(failing);
  Pump();
  const std::optional<LONG> anew = hours();
  drop();
  check(rest && lower && back && anew, "no edit box over a configuration's hours");
  if (rest && lower && back && anew) {
    check(*anew > *rest, "the page's new line moved nothing: this checks nothing");
    check(*lower == *anew, "the page moved, and the box stayed over another row");
    check(*back == *rest, "the page moved back, and the box didn't");
  }

  // The settings' well with a site asked about (23.12.2026): its letters stay the page's when it's typed in, and a
  // press on the empty space, which drags the window, takes the caret out of it - asking nothing over again. Wiped
  // out, its answer goes.
  const auto face = [](HWND of) {
    const wil::unique_hdc_window dc = wil::GetDC(of);
    // NOLINTNEXTLINE(performance-no-int-to-ptr) - the message's answer
    const auto selected = wil::SelectObject(dc.get(), reinterpret_cast<HFONT>(SendMessageW(of, WM_GETFONT, 0, 0)));
    std::array<wchar_t, LF_FACESIZE> name{};
    GetTextFaceW(dc.get(), static_cast<int>(name.size()), name.data());
    return std::wstring(name.data());
  };
  box = startEdit();
  check(box != nullptr && face(box) == L"Geist SemiBold", "the name is typed in another font than it's shown in");
  key(VK_ESCAPE);
  UiContent content = SampleContent();
  CalmSettings(content);
  AskSite(content, L"telegram.org", sovereign::tray::UiCheck::End::Went, 1, L" пойдёт через VPN", L"По твоему правилу.");
  window.Update(content);
  window.Show(UiPage::Settings);
  for (int i = 0; i < 10; ++i) {
    Pump();  // the site is there
  }
  if (shots != nullptr) {
    check(SaveShown(hwnd, std::wstring(shots) + L"\\edit-live-well-rest.bmp"), "no frame");
  }
  using sovereign::tray::UiCommand;
  const auto type = [&] {
    window.EditInPlace(UiCommand::CheckRoute, 0, UiCommand::CheckRouteText, L"telegram.org", false);
    Pump();
    return FindWindowExW(hwnd, nullptr, L"EDIT", nullptr);
  };
  box = type();
  check(box != nullptr, "no edit box in the settings' well");
  if (box != nullptr) {
    check(face(box) == L"Geist", "a site is typed in another font than it's shown in");
    if (shots != nullptr) {
      SendMessageW(box, EM_SETSEL, 12, 12);
      HideCaret(box);
      Pump();
      check(SaveShown(hwnd, std::wstring(shots) + L"\\edit-live-well-typed.bmp"), "no frame");
    }
    RECT client{};
    GetClientRect(hwnd, &client);
    POINT empty{4, client.bottom / 2};
    ClientToScreen(hwnd, &empty);
    check(SendMessageW(hwnd, WM_NCHITTEST, 0, MAKELPARAM(empty.x, empty.y)) == HTCAPTION,
          "the empty space doesn't drag the window");
    const int before = commands;
    SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTNOWHERE, 0);  // HTCAPTION would drag it, and wait for the button
    Pump();
    check(FindWindowExW(hwnd, nullptr, L"EDIT", nullptr) == nullptr, "a press on the empty space left the box there");
    check(commands == before, "a site not touched was asked about again");
  }
  box = type();
  if (box != nullptr) {
    SetWindowTextW(box, L" ");
    SendMessageW(box, WM_KEYDOWN, VK_RETURN, 0);
    Pump();
    check(command == UiCommand::ForgetSite, "the site wiped out, its answer stayed");
  }

  // A device let into the closed local network is named over its row (25.12.2026); the name wiped out goes too.
  content = SampleContent();
  CalmSettings(content);
  window.Update(content);
  window.Show(sovereign::tray::UiPlace(UiStop::Network));
  for (int i = 0; i < 40; ++i) {
    Pump();  // its card is open
    Sleep(10);
  }
  const auto nameDevice = [&] {
    window.EditInPlace(UiCommand::LanChipMenu, 1, UiCommand::LanHostName, L"Принтер", false);
    Pump();
    return FindWindowExW(hwnd, nullptr, L"EDIT", nullptr);
  };
  if (shots != nullptr) {
    check(SaveShown(hwnd, std::wstring(shots) + L"\\edit-live-device-rest.bmp"), "no frame");
  }
  box = nameDevice();
  check(box != nullptr, "no edit box over a device's name");
  if (box != nullptr) {
    if (shots != nullptr) {
      SendMessageW(box, EM_SETSEL, 7, 7);
      HideCaret(box);
      Pump();
      check(SaveShown(hwnd, std::wstring(shots) + L"\\edit-live-device-typed.bmp"), "no frame");
    }
    SetWindowTextW(box, L" HP в коридоре ");
    SendMessageW(box, WM_KEYDOWN, VK_RETURN, 0);
    Pump();
    check(command == UiCommand::LanHostName && got.text == L"HP в коридоре", "the device's name wasn't sent");
  }
  box = nameDevice();
  if (box != nullptr) {
    const int before = commands;
    SetWindowTextW(box, L"");
    SendMessageW(box, WM_KEYDOWN, VK_RETURN, 0);
    Pump();
    check(commands == before + 1 && command == UiCommand::LanHostName && got.text.empty(),
          "the name wiped out stayed");
  }
  window.Hide();
  return failures == 0 ? 0 : 1;
}

// --tip-test: the pointer rests on the title bar's report key; after the wait
// its tip (a dark box under the key) is in the window's frame.
int TipTest(HINSTANCE instance) {
  if (!OnDesktop("tip")) {
    return 0;
  }
  sovereign::tray::MainWindow window(instance, [](sovereign::tray::UiCommand, const sovereign::tray::UiArgs&) {});
  const UiContent content = SampleContent();
  window.Update(content);
  window.Show(UiPage::Overview);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    return 1;
  }
  Pump();
  RECT client{};
  GetClientRect(hwnd, &client);
  const float scale = static_cast<float>(GetDpiForWindow(hwnd)) / 96.0f;
  const std::wstring text = sovereign::tray::DescribeMainWindowLayout(
      content, UiPage::Overview, static_cast<float>(client.right) / scale, static_cast<float>(client.bottom) / scale);
  const std::size_t found = text.find(L"Сообщить о проблеме");
  const std::size_t open = text.rfind(L'[', found);
  std::array<float, 4> r{};
  if (found == std::wstring::npos || swscanf_s(text.c_str() + open + 1, L"%f %f %f %f", &r[0], &r[1], &r[2], &r[3]) != 4) {
    std::fputs("tip: no report key in the layout\n", stderr);
    return 1;
  }
  const POINT centre{std::lround((r[0] + r[2]) / 2 * scale), std::lround((r[1] + r[3]) / 2 * scale)};
  // The cursor really there: else Windows says the mouse left (TrackMouseEvent) at once.
  POINT onScreen = centre;
  ClientToScreen(hwnd, &onScreen);
  SetCursorPos(onScreen.x, onScreen.y);
  SendMessageW(hwnd, WM_MOUSEMOVE, 0, MAKELPARAM(centre.x, centre.y));
  for (int i = 0; i < 4; ++i) {  // the wait is half a second; a second and the pointer is said to have left
    Pump();
  }
  int failures = 0;
  for (const int dy : {10, 16, 22}) {
    const POINT p{centre.x, std::lround(r[3] * scale) + std::lround(static_cast<float>(dy) * scale)};
    const std::optional<COLORREF> c = ShownPixel(hwnd, p);
    std::printf("tip: %d under the key: %d %d %d\n", dy, c ? GetRValue(*c) : -1, c ? GetGValue(*c) : -1,
                c ? GetBValue(*c) : -1);
    if (!c || GetRValue(*c) != 44 || GetBValue(*c) != 49) {
      ++failures;
    }
  }
  return failures == 0 ? 0 : 1;
}

// The window's whole client as DWM has it, pixel by pixel (BGRA).
std::vector<std::uint8_t> WindowFrame(HWND hwnd) {
  RECT client{};
  GetClientRect(hwnd, &client);
  const wil::unique_hdc_window screen = wil::GetDC(hwnd);
  const wil::unique_hdc memory(CreateCompatibleDC(screen.get()));
  const wil::unique_hbitmap bitmap(CreateCompatibleBitmap(screen.get(), client.right, client.bottom));
  if (!memory || !bitmap) {
    return {};
  }
  const auto selected = wil::SelectObject(memory.get(), bitmap.get());
  if (PrintWindow(hwnd, memory.get(), PW_CLIENTONLY | PW_RENDERFULLCONTENT) == FALSE) {
    return {};
  }
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(info.bmiHeader);
  info.bmiHeader.biWidth = client.right;
  info.bmiHeader.biHeight = -client.bottom;
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;
  std::vector<std::uint8_t> pixels(static_cast<std::size_t>(client.right) * static_cast<std::size_t>(client.bottom) * 4);
  if (GetDIBits(memory.get(), bitmap.get(), 0, static_cast<UINT>(client.bottom), pixels.data(), &info,
                DIB_RGB_COLORS) == 0) {
    return {};
  }
  return pixels;
}

// The last item of `kind` with `label` (any, if empty) on the `page` a window shows, in the window's
// pixels: a question's buttons come last.
std::optional<RECT> BoxOf(HWND hwnd, const UiContent& c, UiPage page, std::wstring_view kind, std::wstring_view label) {
  RECT client{};
  GetClientRect(hwnd, &client);
  const float scale = static_cast<float>(GetDpiForWindow(hwnd)) / 96.0f;
  const std::wstring text = sovereign::tray::DescribeMainWindowLayout(
      c, page, static_cast<float>(client.right) / scale, static_cast<float>(client.bottom) / scale);
  std::optional<RECT> found;
  for (std::size_t from = 0; from < text.size();) {
    const std::size_t end = std::min(text.find(L'\n', from), text.size());
    const std::wstring_view line(text.data() + from, end - from);
    from = end + 1;
    // "    Kind         [ left top right bottom] text  | detail" (four flags, a space)
    const std::size_t open = line.find(L'[');
    const std::size_t close = line.find(L"] ");
    if (open == std::wstring_view::npos || close == std::wstring_view::npos || line.size() < 5 + kind.size() ||
        line.substr(5, kind.size()) != kind || line[5 + kind.size()] != L' ') {
      continue;
    }
    const std::wstring_view rest = line.substr(close + 2);
    if (!label.empty() && rest != label && !rest.starts_with(std::wstring(label) + L"  |")) {
      continue;
    }
    std::array<float, 4> r{};
    if (swscanf_s(std::wstring(line.substr(open + 1, close - open - 1)).c_str(), L"%f %f %f %f", &r[0], &r[1], &r[2],
                  &r[3]) == 4) {
      found = RECT{std::lround(r[0] * scale), std::lround(r[1] * scale), std::lround(r[2] * scale),
                   std::lround(r[3] * scale)};
    }
  }
  return found;
}

// The frames a window draws, counted on the way to its own procedure.
WNDPROC countedWindow = nullptr;
int countedFrames = 0;
LRESULT CALLBACK CountFrames(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
  if (message == WM_PAINT) {
    ++countedFrames;
  }
  return CallWindowProcW(countedWindow, hwnd, message, wParam, lParam);
}

// `window` (this thread's) to the front, and whether it's there. A test started by a window that isn't in front may not
// take the front, but beside the thread that has it.
bool ToFront(HWND window) {
  const DWORD front = GetWindowThreadProcessId(GetForegroundWindow(), nullptr);
  const bool beside = front != 0 && AttachThreadInput(GetCurrentThreadId(), front, TRUE) != FALSE;
  SetForegroundWindow(window);
  if (beside) {
    AttachThreadInput(GetCurrentThreadId(), front, FALSE);
  }
  return window != nullptr && GetForegroundWindow() == window;
}

// --cover-test: the overview with the VPN on draws frame after frame; a window over all of it - none; that window
// gone - again. With Windows' animations off there are no frames to stop: CI's machine has them off, so there they're
// turned on for the test (not saved, and put back), a person's own setting isn't touched. Needs a desktop.
int CoverTest(HINSTANCE instance) {
  if (!OnDesktop("cover")) {
    return 0;
  }
  const auto animated = [] {
    BOOL on = TRUE;
    SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &on, 0);
    return on != FALSE;
  };
  struct Animations {
    bool turnedOn = false;
    Animations() = default;
    Animations(const Animations&) = delete;
    Animations& operator=(const Animations&) = delete;
    ~Animations() {
      if (turnedOn) {
        SystemParametersInfoW(SPI_SETCLIENTAREAANIMATION, 0, nullptr, 0);
      }
    }
  } animations;
  if (!animated() && GetEnvironmentVariableW(L"CI", nullptr, 0) != 0) {
    void* const on = reinterpret_cast<void*>(INT_PTR{TRUE});  // NOLINT(performance-no-int-to-ptr) - the API's shape
    animations.turnedOn = SystemParametersInfoW(SPI_SETCLIENTAREAANIMATION, 0, on, 0) != FALSE;
  }
  if (!animated()) {
    std::puts("cover: skipped (Windows' animations are off)");
    return 0;
  }
  sovereign::tray::MainWindow window(instance, [](sovereign::tray::UiCommand, const sovereign::tray::UiArgs&) {});
  window.Update(SampleContent());
  window.Show(UiPage::Overview);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("cover: no window of this test's own\n", stderr);
    return 1;
  }
  Pump();
  countedWindow = reinterpret_cast<WNDPROC>(  // NOLINT(performance-no-int-to-ptr) - the API's shape
      SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&CountFrames)));
  // The frames of two fifths of a second.
  const auto frames = [] {
    countedFrames = 0;
    Pump();
    Pump();
    return countedFrames;
  };
  const int open = frames();
  RECT over{};
  GetWindowRect(hwnd, &over);
  HWND cover = CreateWindowExW(WS_EX_TOOLWINDOW, L"STATIC", L"", WS_POPUP | WS_VISIBLE, over.left, over.top,
                               over.right - over.left, over.bottom - over.top, nullptr, nullptr, instance, nullptr);
  bool inFront = ToFront(cover);
  frames();  // the timer's last quick tick, and the frame asked for before it
  const int covered = frames();
  inFront = inFront && GetForegroundWindow() == cover;
  if (cover != nullptr) {
    DestroyWindow(cover);
  }
  // Whatever Windows brings in front now may cover the window as well.
  bool seen = ToFront(hwnd);
  frames();  // seen again at the next look
  const int again = frames();
  seen = seen && GetForegroundWindow() == hwnd;
  SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(countedWindow));
  std::printf("cover: frames open %d, covered %d, open again %d\n", open, covered, again);
  if (!inFront || !seen) {
    std::puts("cover: another program's window took the front; the covered window not checked");
    return open >= 4 ? 0 : 1;
  }
  return open >= 4 && covered <= 1 && again >= 4 ? 0 : 1;
}

// --rest-test: the window closed gives the video card back a minute later - that the timer is set is looked at, and
// its message sent at once - and opened again it draws the page as it was: a thing kept of the old device would cost
// the whole frame. Needs a desktop.
int RestTest(HINSTANCE instance) {
  if (!OnDesktop("rest")) {
    return 0;
  }
  constexpr UINT_PTR kRestTimer = 7;  // main_window.cpp's
  const auto megabytes = [] {
    PROCESS_MEMORY_COUNTERS_EX memory{};
    GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof memory);
    return static_cast<double>(memory.PrivateUsage) / 1048576;
  };
  sovereign::tray::MainWindow window(instance, [](sovereign::tray::UiCommand, const sovereign::tray::UiArgs&) {});
  window.Update(SampleContent());
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("rest: no window of this test's own\n", stderr);
    return 1;
  }
  int failures = 0;
  const auto expect = [&failures](bool held, const char* what) {
    if (!held) {
      std::fprintf(stderr, "rest: %s\n", what);
      ++failures;
    }
  };
  // The pixels that aren't the same in both, of pictures as large.
  const auto differing = [](const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) {
    std::size_t other = 0;
    for (std::size_t i = 0; i + 3 < std::min(a.size(), b.size()); i += 4) {
      const auto differs = [&](std::size_t at) { return std::abs(int{a[at]} - int{b[at]}) > 24; };
      other += differs(i) || differs(i + 1) || differs(i + 2) ? 1 : 0;
    }
    return other;
  };
  std::vector<std::uint8_t> last;
  expect(!window.HoldsDevice(), "the video card is held before the window was ever shown");
  for (const UiPage page : {UiPage::Settings, UiPage::Overview, UiPage::Servers}) {
    window.Show(page);
    Pump();
    Pump();
    const std::vector<std::uint8_t> before = WindowFrame(hwnd);
    // On a desktop that isn't the one on the screen every picture is white, and any two are the same.
    bool drawn = false;
    for (std::size_t i = 4; i < before.size() && !drawn; ++i) {
      drawn = std::abs(int{before[i]} - int{before[i % 4]}) > 64;
    }
    expect(drawn, "the window's picture is of one colour");
    // A frame that failed leaves the one before it: the same picture on every page.
    expect(last.empty() || differing(last, before) * 100 > before.size() / 4, "another page is the same picture");
    const double shown = megabytes();
    window.Hide();
    expect(window.HoldsDevice(), "the video card is given back at once");
    expect(KillTimer(hwnd, kRestTimer) != FALSE, "closed, no timer is set");
    SendMessageW(hwnd, WM_TIMER, kRestTimer, 0);
    expect(!window.HoldsDevice(), "the video card is still held");
    const double hidden = megabytes();
#ifndef __SANITIZE_ADDRESS__  // ASan keeps what was freed (its quarantine), the process is hardly smaller
    expect(hidden < shown, "given back, it frees no memory");
#endif
    const auto from = std::chrono::steady_clock::now();
    window.Show(page);
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - from);
    expect(window.HoldsDevice(), "shown before it's drawn");
    expect(KillTimer(hwnd, kRestTimer) == FALSE, "shown, the timer still runs");
    SendMessageW(hwnd, WM_TIMER, kRestTimer, 0);  // one already on its way as the window came
    expect(window.HoldsDevice(), "the video card is taken from a window that shows");
    Pump();
    Pump();
    const std::vector<std::uint8_t> after = WindowFrame(hwnd);
    // The traffic's dots and the case's glow move: a tenth of the pixels may differ.
    const std::size_t other = differing(before, after);
    std::printf("rest: page %d: %.1f MB shown, %.1f given back; opened again in %lld ms, %zu of %zu pixels differ\n",
                static_cast<int>(page), shown, hidden, static_cast<long long>(took.count()), other, before.size() / 4);
    expect(!before.empty() && before.size() == after.size() && other * 10 < before.size() / 4,
           "opened again it draws another picture");
    last = after;
    window.Hide();
  }
  return failures == 0 ? 0 : 1;
}

// --fold-test: a stop of the settings' road clicked in a window that shows it:
// the frame meanwhile is neither the shut one nor the open one, and a while
// later it is the open one and stays - the frames stopped; an arrow takes the
// light to the next stop the same way; Esc folds the card
// away and stays in the settings. With Windows' animations off it opens at
// once, and only the ends are checked. Needs a desktop.
int FoldTest(HINSTANCE instance) {
  if (!OnDesktop("fold")) {
    return 0;
  }
  sovereign::tray::MainWindow window(instance, [](sovereign::tray::UiCommand, const sovereign::tray::UiArgs&) {});
  UiContent content = SampleContent();
  window.Update(content);
  window.Show(UiPage::Settings);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("fold: no window of this test's own\n", stderr);
    return 1;
  }
  Pump();
  const std::optional<RECT> stop = BoxOf(hwnd, content, UiPage::Settings, L"Stop", L"Фильтры");
  if (!stop) {
    std::fputs("fold: no stop \"Фильтры\" on the settings' road\n", stderr);
    return 1;
  }
  const LPARAM where = MAKELPARAM((stop->left + stop->right) / 2, (stop->top + stop->bottom) / 2);
  SendMessageW(hwnd, WM_MOUSEMOVE, 0, where);
  Pump();
  const std::vector<std::uint8_t> folded = WindowFrame(hwnd);
  BOOL animations = TRUE;
  SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &animations, 0);

  SendMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, where);
  SendMessageW(hwnd, WM_LBUTTONUP, 0, where);
  const auto part = [] {  // of the 240 ms
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(60);
    while (std::chrono::steady_clock::now() < until) {
      MSG msg;
      if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
      } else {
        Sleep(5);
      }
    }
  };
  part();
  const std::vector<std::uint8_t> meanwhile = WindowFrame(hwnd);
  Pump();
  Pump();
  const std::vector<std::uint8_t> open = WindowFrame(hwnd);
  Pump();
  const std::vector<std::uint8_t> later = WindowFrame(hwnd);
  SendMessageW(hwnd, WM_KEYDOWN, VK_RIGHT, 0);
  part();
  const std::vector<std::uint8_t> between = WindowFrame(hwnd);
  Pump();
  Pump();
  const std::vector<std::uint8_t> next = WindowFrame(hwnd);
  Pump();
  const std::vector<std::uint8_t> nextLater = WindowFrame(hwnd);
  SendMessageW(hwnd, WM_KEYDOWN, VK_ESCAPE, 0);
  Pump();
  Pump();
  const std::vector<std::uint8_t> away = WindowFrame(hwnd);
  const bool stayed = IsWindowVisible(hwnd) != FALSE;

  std::printf("fold: animations %s, the frame meanwhile differs from the folded one: %s, from the open one: %s\n",
              animations != FALSE ? "on" : "off", meanwhile != folded ? "yes" : "no", meanwhile != open ? "yes" : "no");
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "fold: %s\n", what);
      ++failures;
    }
  };
  check(!folded.empty() && folded.size() == open.size(), "no frames of the window");
  check(open != folded, "the fold didn't open");
  check(open == later, "the frames didn't stop after the fold opened");
  check(next != open, "the arrow didn't open the next stop's card");
  check(next == nextLater, "the frames didn't stop after the light came to the next stop");
  check(away != open && away != next, "Esc didn't fold the card away");
  check(stayed, "Esc closed the window with a card open");
  if (animations != FALSE) {
    check(meanwhile != folded && meanwhile != open, "no frame between the folded and the open one");
    check(between != open && between != next, "no frame between the two stops");
  }
  return failures == 0 ? 0 : 1;
}

// --trip-test: "Куда пойдёт сайт или программа?" in a window that shows the settings: asked, the site waits on the road and the
// frames go on; the core's answer in, it rides on, and a while later the frames stop; sent another way, it goes
// there; Esc asks the host to take the answer away and stays, and without it the road is as it was. With Windows'
// animations off it's there at once, and only the ends are checked. Needs a desktop.
int TripTest(HINSTANCE instance) {
  using End = sovereign::tray::UiCheck::End;
  if (!OnDesktop("trip")) {
    return 0;
  }
  int forgotten = 0;
  sovereign::tray::MainWindow window(instance,
                                     [&](sovereign::tray::UiCommand command, const sovereign::tray::UiArgs&) {
                                       forgotten += command == sovereign::tray::UiCommand::ForgetSite ? 1 : 0;
                                     });
  UiContent content = SampleContent();
  CalmSettings(content);
  const UiContent quiet = content;
  window.Update(content);
  window.Show(UiPage::Settings);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("trip: no window of this test's own\n", stderr);
    return 1;
  }
  Pump();
  BOOL animations = TRUE;
  SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &animations, 0);
  const auto rest = [&] {  // the whole way, its tail too
    for (int i = 0; i < 10; ++i) {
      Pump();
    }
    return WindowFrame(hwnd);
  };

  AskSite(content, L"youtube.com", End::None, -1, L"", L"");
  window.Update(content);
  Pump();
  const std::vector<std::uint8_t> asked = WindowFrame(hwnd);
  rest();  // at the filters by now, the core still asked: its ring breathes
  const std::vector<std::uint8_t> waits = WindowFrame(hwnd);
  Pump();
  const std::vector<std::uint8_t> stillWaits = WindowFrame(hwnd);
  AskSite(content, L"youtube.com", End::Went, 1, L" пойдёт через VPN", L"По твоему правилу «youtube.com».");
  window.Update(content);
  Pump();
  const std::vector<std::uint8_t> rides = WindowFrame(hwnd);
  const std::vector<std::uint8_t> there = rest();
  Pump();
  const std::vector<std::uint8_t> later = WindowFrame(hwnd);
  AskSite(content, L"youtube.com", End::Blocked, 2, L" закрыт «Блоком»", L"По твоему правилу «youtube.com».");
  window.Update(content);
  const std::vector<std::uint8_t> blocked = rest();
  SendMessageW(hwnd, WM_KEYDOWN, VK_ESCAPE, 0);
  Pump();
  const bool stayed = IsWindowVisible(hwnd) != FALSE;
  window.Update(quiet);
  const std::vector<std::uint8_t> away = rest();

  std::printf("trip: animations %s\n", animations != FALSE ? "on" : "off");
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "trip: %s\n", what);
      ++failures;
    }
  };
  check(!there.empty() && asked.size() == there.size(), "no frames of the window");
  check(asked != there && waits != there, "the answer is shown before the site got there");
  check(there == later, "the frames didn't stop once the site was there");
  check(blocked != there, "sent another way, it stayed on the old one");
  check(forgotten == 1, "Esc didn't take the answer away");
  check(stayed, "Esc closed the window with an answer on the road");
  check(away != blocked, "the answer stayed after it was taken away");
  if (animations != FALSE) {
    check(waits != stillWaits, "the stop it waits at doesn't breathe");
    check(rides != waits && rides != there, "no frame between the question and its answer");
  }
  return failures == 0 ? 0 : 1;
}

// --drag-test [folder]: a chip of "Маршруты" dragged from its way to another in a window that shows it: in the hand
// it follows the pointer and the ways show themselves as places; let go, the host is asked once to send it there
// (UiCommand::ChipTo), and with the new routing it goes from the hand to its row, the rest of the scheme making
// room, then the frames stop. Let go over its own way, and Esc: home, nothing asked. A press without a move is a
// click still: its menu. Another mode: the scheme goes there, not jumps. With Windows' animations off all of it is
// at once. The VPN is off meanwhile, its traffic down the scheme would never let a frame stay; on at the end, it
// runs without "Подробно" too. The frames go to `shots` if it's given, to look at (the VPN on all along). Needs a
// desktop.
int DragTest(HINSTANCE instance, const wchar_t* shots) {
  using sovereign::tray::UiChip;
  using sovereign::tray::UiCommand;
  if (!OnDesktop("drag")) {
    return 0;
  }
  std::vector<sovereign::tray::UiArgs> sent;
  int menus = 0;
  std::vector<sovereign::tray::UiArgs> smart;  // what the client sends itself, dragged and pressed
  int smartMenus = 0;
  sovereign::tray::MainWindow window(instance, [&](UiCommand command, const sovereign::tray::UiArgs& args) {
    if (command == UiCommand::ChipTo) {
      sent.push_back(args);
    } else if (command == UiCommand::SmartTo) {
      smart.push_back(args);
    }
    menus += command == UiCommand::ChipMenu ? 1 : 0;
    smartMenus += command == UiCommand::SmartMenu ? 1 : 0;
  });
  UiContent content = SampleContent();
  CalmSettings(content);
  // Few enough of them for the whole scheme to be in sight.
  content.routing.board = {
      {.kind = UiChip::Kind::Russia, .index = 0, .bucket = 0, .text = L"Российские сайты", .detail = {}, .icon = {}, .logo = "russia"},
      {.kind = UiChip::Kind::Service, .index = 0, .bucket = 0, .text = L"Steam", .detail = {}, .icon = {}, .logo = "steam"},
      {.kind = UiChip::Kind::Rule, .index = 0, .bucket = 0, .text = L"qwen.ai", .detail = {}, .icon = {}, .logo = {}},
      {.kind = UiChip::Kind::Service, .index = 1, .bucket = 3, .text = L"ChatGPT", .detail = {}, .icon = {}, .logo = "chatgpt"},
      {.kind = UiChip::Kind::Rule, .index = 1, .bucket = 2, .text = L"dota2.exe", .detail = {}, .icon = {}, .logo = {}},
  };
  content.routeDetailed = false;
  content.on = shots != nullptr;
  const auto still = [&](const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) { return content.on || a == b; };
  window.Update(content);
  window.Show(UiPage::Settings);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("drag: no window of this test's own\n", stderr);
    return 1;
  }
  Pump();
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "drag: %s\n", what);
      ++failures;
    }
  };
  int frame = 0;
  const auto shot = [&](const wchar_t* name) {
    if (shots != nullptr) {
      check(SaveShown(hwnd, std::format(L"{}\\drag-{:02}-{}.bmp", shots, ++frame, name)), "no frame saved");
    }
  };
  const auto part = [](int ms) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < until) {
      MSG msg;
      if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
      } else {
        Sleep(3);
      }
    }
  };
  const auto centre = [](const RECT& r) { return POINT{(r.left + r.right) / 2, (r.top + r.bottom) / 2}; };
  const auto send = [&](UINT message, WPARAM keys, POINT at) { SendMessageW(hwnd, message, keys, MAKELPARAM(at.x, at.y)); };
  const std::optional<RECT> stop = BoxOf(hwnd, content, UiPage::Settings, L"Stop", L"Интернет");
  if (!stop) {
    std::fputs("drag: no last stop on the settings' road\n", stderr);
    return 1;
  }
  send(WM_MOUSEMOVE, 0, centre(*stop));
  send(WM_LBUTTONDOWN, MK_LBUTTON, centre(*stop));
  send(WM_LBUTTONUP, 0, centre(*stop));
  Pump();
  Pump();
  content.settingsStop = sovereign::tray::UiStop::Internet;  // what the boxes below are read off
  const POINT nowhere{4, 4};
  send(WM_MOUSEMOVE, 0, nowhere);
  Pump();
  shot(L"rest");
  const std::optional<RECT> chip = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"Steam");
  const std::optional<RECT> warp = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"ChatGPT");
  const std::optional<RECT> own = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"qwen.ai");
  if (!chip || !warp || !own) {
    std::fputs("drag: a chip of the scheme isn't there\n", stderr);
    return 1;
  }
  const POINT from = centre(*chip);
  const POINT to{warp->right + 90, centre(*warp).y + 3};
  const auto drag = [&](POINT where) {
    send(WM_MOUSEMOVE, 0, from);
    part(60);
    send(WM_LBUTTONDOWN, MK_LBUTTON, from);
    for (int i = 1; i <= 8; ++i) {
      send(WM_MOUSEMOVE, MK_LBUTTON, {from.x + (where.x - from.x) * i / 8, from.y + (where.y - from.y) * i / 8});
      part(24);
      if (i == 2 || i == 5) {
        shot(L"on-its-way");
      }
    }
  };

  // Pressed and let go where it was: the menu, as ever.
  send(WM_MOUSEMOVE, 0, from);
  send(WM_LBUTTONDOWN, MK_LBUTTON, from);
  send(WM_MOUSEMOVE, MK_LBUTTON, {from.x + 2, from.y + 1});
  send(WM_LBUTTONUP, 0, {from.x + 2, from.y + 1});
  check(menus == 1 && sent.empty(), "a press on a chip isn't a click any more");
  Pump();

  // Over its own way: home.
  drag(centre(*own));
  send(WM_LBUTTONUP, 0, centre(*own));
  part(80);
  shot(L"home-part");
  send(WM_MOUSEMOVE, 0, nowhere);
  Pump();
  Pump();
  check(sent.empty() && menus == 1, "let go over its own way it asked for something");
  // (its focus ring aside: the click above put the keys' focus on it - the frame is compared with one later.)
  const std::vector<std::uint8_t> home = WindowFrame(hwnd);
  shot(L"home");
  Pump();
  check(still(home, WindowFrame(hwnd)), "the frames didn't stop with the chip home");

  // Esc with it in the hand: home, the window stays.
  drag(to);
  send(WM_KEYDOWN, VK_ESCAPE, {0, 0});
  send(WM_LBUTTONUP, 0, to);
  send(WM_MOUSEMOVE, 0, nowhere);
  Pump();
  Pump();
  check(sent.empty() && menus == 1, "Esc didn't take it out of the hand");
  check(IsWindowVisible(hwnd) != FALSE, "Esc closed the window with a chip in the hand");
  check(still(home, WindowFrame(hwnd)), "after Esc the scheme isn't as it was");

  // To WARP's.
  drag(to);
  Pump();
  const std::vector<std::uint8_t> held = WindowFrame(hwnd);
  shot(L"held");
  send(WM_LBUTTONUP, 0, to);
  check(sent.size() == 1 && sent[0].index == 1 && sent[0].sub == 3 && sent[0].text == L"Steam",
        "let go over WARP's it isn't sent there");
  part(60);  // the service takes its time
  shot(L"let-go");
  content.routing.board[1].bucket = 3;
  window.Update(content);
  for (int i = 0; i < 4; ++i) {
    part(45);
    shot(L"lands");
  }
  send(WM_MOUSEMOVE, 0, nowhere);
  Pump();
  Pump();
  const std::vector<std::uint8_t> landed = WindowFrame(hwnd);
  shot(L"landed");
  Pump();
  check(!held.empty() && held != home && held != landed, "a chip in the hand isn't shown");
  check(landed != home, "the chip didn't come to its new way");
  check(still(landed, WindowFrame(hwnd)), "the frames didn't stop once the chip was there");

  // The other mode: the ways trade places.
  BOOL animations = TRUE;
  SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &animations, 0);
  content.routing.finalDirect = true;
  content.routing.smart = true;
  window.Update(content);
  part(20);
  std::vector<std::uint8_t> meanwhile;
  for (int i = 0; i < 4; ++i) {
    part(45);
    if (i == 1) {
      meanwhile = WindowFrame(hwnd);
    }
    shot(L"mode");
  }
  Pump();
  Pump();
  const std::vector<std::uint8_t> other = WindowFrame(hwnd);
  shot(L"mode-there");
  Pump();
  check(other != landed, "the other mode isn't shown");
  check(still(other, WindowFrame(hwnd)), "the frames didn't stop after the mode's change");
  if (animations != FALSE) {
    check(meanwhile != landed && meanwhile != other, "no frame between the two modes");
    content.on = true;
    window.Update(content);
    Pump();
    Pump();
    const std::vector<std::uint8_t> runs = WindowFrame(hwnd);
    Pump();
    check(runs != WindowFrame(hwnd), "the traffic doesn't run down the scheme");
  }

  // What the client sends itself: one chip, unfolded by a press; one of them pressed, one dragged; folded where it was.
  const std::size_t before = sent.size();
  const int pressed = menus;
  content.on = shots != nullptr;
  content.routing.smartVpn = {{"telegram", L"Telegram"}, {"youtube", L"YouTube"}, {"spotify", L"Spotify"}};
  window.Update(content);
  Pump();
  Pump();
  const auto click = [&](POINT at) {
    send(WM_MOUSEMOVE, 0, at);
    send(WM_LBUTTONDOWN, MK_LBUTTON, at);
    send(WM_LBUTTONUP, 0, at);
  };
  const std::optional<RECT> folded = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"Telegram, YouTube и ещё 1");
  if (!folded) {
    std::fputs("drag: the chip of what the client sends itself isn't there\n", stderr);
    return 1;
  }
  click(centre(*folded));
  for (int i = 0; i < 4; ++i) {
    part(45);
    shot(L"unfolds");
  }
  Pump();
  Pump();
  shot(L"unfolded");
  content.smartOpen = true;
  const std::optional<RECT> title = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"Клиент пускает сам");
  const std::optional<RECT> spotify = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"Spotify");
  const std::optional<RECT> other_way = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"ChatGPT");  // (in sight, WARP's)
  if (!title || !spotify || !other_way) {
    std::fputs("drag: unfolded it doesn't show each on its own\n", stderr);
    return 1;
  }
  check(title->left == folded->left && title->top == folded->top, "unfolded its head isn't where it was");
  click(centre(*spotify));
  check(smartMenus == 1 && smart.empty(), "a press on one the client sends itself opens no menu");
  Pump();
  const POINT hold = centre(*spotify);
  const POINT there{other_way->right + 60, other_way->top - 16};  // by its name: clear of the edge the page goes on at
  send(WM_MOUSEMOVE, 0, hold);
  send(WM_LBUTTONDOWN, MK_LBUTTON, hold);
  for (int i = 1; i <= 8; ++i) {
    send(WM_MOUSEMOVE, MK_LBUTTON, {hold.x + (there.x - hold.x) * i / 8, hold.y + (there.y - hold.y) * i / 8});
    part(24);
  }
  shot(L"own-held");
  send(WM_LBUTTONUP, 0, there);
  check(smart.size() == 1 && smart[0].index == 2 && smart[0].sub == 3 && smart[0].text == L"Spotify",
        "one the client sends itself let go over another way isn't sent there");
  content.routing.smartVpn.erase(content.routing.smartVpn.begin() + 2);
  content.routing.board.push_back({.kind = UiChip::Kind::Service, .index = 2, .bucket = 3, .text = L"Spotify", .detail = {},
                                   .icon = {}, .logo = "spotify"});
  window.Update(content);
  for (int i = 0; i < 4; ++i) {
    part(45);
    shot(L"own-lands");
  }
  Pump();
  Pump();
  shot(L"own-landed");
  const std::optional<RECT> head = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"Клиент пускает сам");
  if (!head) {
    std::fputs("drag: its head is gone with one of them\n", stderr);
    return 1;
  }
  const std::vector<std::uint8_t> unfolded = WindowFrame(hwnd);
  click(centre(*head));
  for (int i = 0; i < 4; ++i) {
    part(45);
    shot(L"folds");
  }
  Pump();
  Pump();
  shot(L"folded");
  check(unfolded != WindowFrame(hwnd), "a press on its head doesn't fold it");
  click(centre(*head));  // the hand where it was
  send(WM_MOUSEMOVE, 0, centre(*head));
  Pump();
  Pump();
  check(still(unfolded, WindowFrame(hwnd)), "pressed twice on the same spot it isn't as it was");
  check(sent.size() == before && menus == pressed && smart.size() == 1 && smartMenus == 1, "its fold asked for something");
  std::printf("drag: animations %s, %d failed\n", animations != FALSE ? "on" : "off", failures);
  return failures == 0 ? 0 : 1;
}

// What Explorer has in the hand when `file` is dragged from it.
wil::com_ptr<IDataObject> InHand(const std::filesystem::path& file) {
  wil::com_ptr<IShellItem> item;
  THROW_IF_FAILED(SHCreateItemFromParsingName(file.c_str(), nullptr, IID_PPV_ARGS(&item)));
  wil::com_ptr<IDataObject> data;
  THROW_IF_FAILED(item->BindToHandler(nullptr, BHID_DataObject, IID_PPV_ARGS(&data)));
  return data;
}

// --drop-test [shots]: a program brought from Explorer over the real window, as OLE brings it (the window's own drop
// target, the shell's own data). Over the settings a moment opens the routes; a way takes it once and its chip lands
// there; its own way, a file that's no program and the space between the ways take nothing; the well asks of it.
int DropTest(HINSTANCE instance, const wchar_t* shots) {
  using sovereign::tray::UiChip;
  using sovereign::tray::UiCommand;
  if (!OnDesktop("drop")) {
    return 0;
  }
  // canonical: the temp folder may be given by its short name (RUNNER~1), and the shell hands over the long one.
  const std::filesystem::path home = std::filesystem::canonical(std::filesystem::temp_directory_path()) /
                                     std::format("sovereign-drop-ui-{}", GetCurrentProcessId());
  std::filesystem::create_directories(home);
  const auto tidy = wil::scope_exit([&] {
    std::error_code none;
    std::filesystem::remove_all(home, none);
  });
  const std::filesystem::path game = home / L"Game Client.exe";
  const std::filesystem::path notes = home / L"notes.txt";
  std::ofstream(game) << "MZ";
  std::ofstream(notes) << "-";

  std::vector<sovereign::tray::UiArgs> sent;
  std::vector<std::wstring> asked;
  sovereign::tray::MainWindow window(instance, [&](UiCommand command, const sovereign::tray::UiArgs& args) {
    if (command == UiCommand::DropProgram) {
      sent.push_back(args);
    } else if (command == UiCommand::CheckRouteText) {
      asked.push_back(args.text);
    }
  });
  UiContent content = SampleContent();
  CalmSettings(content);
  content.routing.board = {
      {.kind = UiChip::Kind::Russia, .index = 0, .bucket = 0, .text = L"Российские сайты", .detail = {}, .icon = {}, .logo = "russia"},
      {.kind = UiChip::Kind::Service, .index = 0, .bucket = 0, .text = L"Steam", .detail = {}, .icon = {}, .logo = "steam"},
      {.kind = UiChip::Kind::Service, .index = 1, .bucket = 3, .text = L"ChatGPT", .detail = {}, .icon = {}, .logo = "chatgpt"},
      {.kind = UiChip::Kind::Rule, .index = 0, .bucket = 2, .text = L"dota2.exe", .detail = {}, .icon = {}, .logo = {}},
  };
  content.routeDetailed = false;
  content.on = shots != nullptr;
  const auto still = [&](const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) { return content.on || a == b; };
  window.Update(content);
  window.Show(UiPage::Settings);
  const HWND hwnd = OwnWindow();
  IDropTarget* const target = window.DropTarget();
  if (hwnd == nullptr || target == nullptr) {
    std::fputs("drop: no window of this test's own, or it takes nothing\n", stderr);
    return 1;
  }
  Pump();
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "drop: %s\n", what);
      ++failures;
    }
  };
  int frame = 0;
  const auto shot = [&](const wchar_t* name) {
    if (shots != nullptr) {
      check(SaveShown(hwnd, std::format(L"{}\\drop-{:02}-{}.bmp", shots, ++frame, name)), "no frame saved");
    }
  };
  const auto centre = [](const RECT& r) { return POINT{(r.left + r.right) / 2, (r.top + r.bottom) / 2}; };
  constexpr DWORD kAny = DROPEFFECT_COPY | DROPEFFECT_MOVE | DROPEFFECT_LINK;
  const auto onScreen = [&](POINT at) {
    ClientToScreen(hwnd, &at);
    return POINTL{at.x, at.y};
  };
  const auto enter = [&](IDataObject* data, POINT at) {
    DWORD effect = kAny;
    THROW_IF_FAILED(target->DragEnter(data, MK_LBUTTON, onScreen(at), &effect));
    return effect;
  };
  const auto over = [&](POINT at) {
    DWORD effect = kAny;
    THROW_IF_FAILED(target->DragOver(MK_LBUTTON, onScreen(at), &effect));
    return effect;
  };
  const auto drop = [&](IDataObject* data, POINT at) {
    DWORD effect = kAny;
    THROW_IF_FAILED(target->Drop(data, 0, onScreen(at), &effect));
    return effect;
  };
  const wil::com_ptr<IDataObject> program = InHand(game);
  const wil::com_ptr<IDataObject> text = InHand(notes);
  const POINT nowhere{4, 4};

  // The well over the settings' road: asked where it goes.
  const std::optional<RECT> well = BoxOf(hwnd, content, UiPage::Settings, L"Find", L"");
  if (!well) {
    std::fputs("drop: no search well on the settings\n", stderr);
    return 1;
  }
  check(enter(program.get(), centre(*well)) == DROPEFFECT_LINK, "the well doesn't take a program");
  Pump();
  shot(L"well");
  check(drop(program.get(), centre(*well)) == DROPEFFECT_LINK && asked.size() == 1 && asked[0] == game.wstring(),
        "the well didn't ask of the program let go over it");

  // No routes yet: a moment's wait opens them.
  const POINT road{centre(*well).x, well->bottom + 24};
  check(enter(program.get(), road) == DROPEFFECT_NONE, "taken with no way in sight");
  const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(900);
  while (std::chrono::steady_clock::now() < until) {
    over(road);
    Pump();
  }
  Pump();
  content.settingsStop = sovereign::tray::UiStop::Internet;  // what the boxes below are read off
  const std::optional<RECT> warp = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"ChatGPT");
  const std::optional<RECT> direct = BoxOf(hwnd, content, UiPage::Settings, L"Tag", L"Steam");
  if (!warp || !direct) {
    std::fputs("drop: a chip of the scheme isn't there\n", stderr);
    return 1;
  }
  const POINT to{warp->right + 90, centre(*warp).y + 3};
  shot(L"opened");

  // Out of the window again: all as it was.
  check(over(to) == DROPEFFECT_LINK, "WARP's way doesn't take a program");
  Pump();
  const std::vector<std::uint8_t> held = WindowFrame(hwnd);
  shot(L"over-warp");
  THROW_IF_FAILED(target->DragLeave());
  Pump();
  Pump();
  const std::vector<std::uint8_t> rest = WindowFrame(hwnd);
  shot(L"rest");
  Pump();
  check(!held.empty() && held != rest, "a program over a way lights nothing");
  check(still(rest, WindowFrame(hwnd)), "the frames didn't stop with the program gone");
  check(sent.empty(), "taken without being let go");

  // A file that's no program: nowhere, and nothing lights.
  check(enter(text.get(), to) == DROPEFFECT_NONE && over(centre(*direct)) == DROPEFFECT_NONE, "a text file is taken");
  Pump();
  check(still(rest, WindowFrame(hwnd)), "a text file lights the ways");
  THROW_IF_FAILED(target->DragLeave());

  // To WARP's; its chip comes there from under the pointer.
  check(enter(program.get(), nowhere) == DROPEFFECT_NONE, "taken over the title bar");
  check(over(to) == DROPEFFECT_LINK, "WARP's way doesn't take it the second time");
  Pump();
  check(drop(program.get(), to) == DROPEFFECT_LINK && sent.size() == 1 && sent[0].index == 3 && sent[0].text == game.wstring(),
        "let go over WARP's it isn't sent there");
  Pump();
  shot(L"let-go");
  content.routing.board.push_back({.kind = UiChip::Kind::Rule, .index = 1, .bucket = 3, .text = L"Game Client.exe", .detail = {},
                                   .icon = {}, .logo = {}, .programs = {L"Game Client.exe"}});
  window.Update(content);
  for (int i = 0; i < 4; ++i) {
    const auto next = std::chrono::steady_clock::now() + std::chrono::milliseconds(40);
    while (std::chrono::steady_clock::now() < next) {
      MSG msg;
      if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
      } else {
        Sleep(3);
      }
    }
    shot(L"lands");
  }
  Pump();
  Pump();
  const std::vector<std::uint8_t> landed = WindowFrame(hwnd);
  shot(L"landed");
  Pump();
  check(landed != rest, "its chip isn't there");
  check(still(landed, WindowFrame(hwnd)), "the frames didn't stop once its chip was there");

  // Its own way isn't a place for it, another is.
  check(enter(program.get(), to) == DROPEFFECT_NONE, "its own way takes it again");
  Pump();
  shot(L"its-own");
  check(over(centre(*direct)) == DROPEFFECT_LINK, "another way doesn't take it");
  Pump();
  shot(L"over-direct");
  THROW_IF_FAILED(target->DragLeave());
  check(sent.size() == 1, "sent more than once");
  std::printf("drop: %d failed\n", failures);
  return failures == 0 ? 0 : 1;
}

// --password-test: the settings file's password over the real window
// (MainWindow::AskPassword), typed into its boxes as a user would. A short
// one, a slip in the second and an empty one keep the card; Enter goes from
// the first box to the second and then answers; Esc, "Отмена" and hiding the
// window drop it, the boxes and what was typed with them. Needs a desktop.
int PasswordTest(HINSTANCE instance) {
  if (!OnDesktop("password")) {
    return 0;
  }
  sovereign::tray::MainWindow window(instance, [](sovereign::tray::UiCommand, const sovereign::tray::UiArgs&) {});
  window.Update(SampleContent());
  window.Show(UiPage::Settings);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("password: no window of this test's own\n", stderr);
    return 1;
  }
  Pump();
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "password: %s\n", what);
      ++failures;
    }
  };
  // The card's boxes, those with the password's style, in the order they stand.
  const auto boxes = [&] {
    std::vector<HWND> found;
    for (HWND box = FindWindowExW(hwnd, nullptr, L"EDIT", nullptr); box != nullptr;
         box = FindWindowExW(hwnd, box, L"EDIT", nullptr)) {
      if ((GetWindowLongPtrW(box, GWL_STYLE) & ES_PASSWORD) != 0) {
        found.push_back(box);
      }
    }
    std::sort(found.begin(), found.end(), [](HWND a, HWND b) {
      RECT ra{};
      RECT rb{};
      GetWindowRect(a, &ra);
      GetWindowRect(b, &rb);
      return ra.top < rb.top;
    });
    return found;
  };
  const auto type = [&](HWND box, const wchar_t* text) {
    SendMessageW(box, EM_SETSEL, 0, -1);
    SendMessageW(box, WM_CLEAR, 0, 0);
    for (const wchar_t* c = text; *c != L'\0'; ++c) {
      SendMessageW(box, WM_CHAR, static_cast<WPARAM>(*c), 1);
    }
    Pump();
  };
  const auto key = [&](HWND box, WPARAM vk) {
    SendMessageW(box, WM_KEYDOWN, vk, 0);
    Pump();
  };
  std::vector<std::wstring> answers;
  const auto ask = [&](const UiQuestion& question) {
    window.AskPassword(question, [&](const std::wstring& typed) { answers.push_back(typed); });
    // The card comes in first; the boxes are over it once it stands.
    for (int i = 0; i < 40 && (boxes().empty() || !IsWindowVisible(boxes().front())); ++i) {
      Sleep(20);
      Pump();
    }
    return boxes();
  };

  std::vector<HWND> two = ask(MadeUpPassword());
  check(two.size() == 2 && IsWindowVisible(two[0]) && IsWindowVisible(two[1]), "a new password hasn't its two boxes");
  if (two.size() == 2) {
    check(GetFocus() == two[0], "the first box isn't typed into at once");
    key(two[0], VK_RETURN);
    check(boxes().size() == 2 && answers.empty(), "an empty password was taken");
    type(two[0], L"short");
    type(two[1], L"short");
    key(two[1], VK_RETURN);
    check(boxes().size() == 2 && answers.empty(), "a short password was taken");
    type(two[0], L"длинный пароль");
    type(two[1], L"длинный пороль");
    key(two[1], VK_RETURN);
    check(boxes().size() == 2 && answers.empty(), "a slip in the second box was taken");
    check(GetFocus() == two[1], "the slip isn't there to correct");
    type(two[1], L"");
    SetFocus(two[0]);
    key(two[0], VK_RETURN);
    check(answers.empty() && GetFocus() == two[1], "Enter in the first box didn't go to the second");
    key(two[1], VK_TAB);
    check(GetFocus() != two[1], "Tab stayed in the box");
    type(two[1], L"длинный пароль");
    key(two[1], VK_RETURN);
    check(answers.size() == 1 && answers[0] == L"длинный пароль", "the password didn't come as typed");
    check(boxes().empty(), "the boxes stayed after the answer");
  }
  answers.clear();

  std::vector<HWND> one = ask(AskedPassword());
  check(one.size() == 1, "asked for a password: not one box");
  if (one.size() == 1) {
    type(one[0], L"x");  // no least length here: an old file's is what it is
    key(one[0], VK_ESCAPE);
    check(answers.empty() && boxes().empty(), "Esc took the password or left its box");
  }
  one = ask(AskedPassword());
  if (one.size() == 1) {
    type(one[0], L"x");
    window.Hide();
    Pump();
    window.Show(UiPage::Settings);
    Pump();
    check(answers.empty() && boxes().empty(), "hiding the window took the password or left its box");
  }
  one = ask(AskedPassword());
  check(one.size() == 1 && GetWindowTextLengthW(one[0]) == 0, "a password asked for again isn't an empty box");
  window.Ask(UiQuestion{.title = L"Другой вопрос", .yes = L"Да"}, [] {});
  Pump();
  check(boxes().empty(), "another question left the password's box");
  window.Hide();
  return failures == 0 ? 0 : 1;
}

// --ask-test: a question over the real window (MainWindow::Ask), answered as
// a user would. The page under it takes no click; Esc and "Отмена" drop it,
// Enter and its yes button answer it, Tab stays on its buttons; hiding the
// window drops it. The clicks are the window's mouse messages at the items'
// places in its layout (DescribeMainWindowLayout). Needs a desktop.
int AskTest(HINSTANCE instance) {
  if (!OnDesktop("ask")) {
    return 0;
  }
  int commands = 0;
  sovereign::tray::MainWindow window(instance,
                                     [&](sovereign::tray::UiCommand, const sovereign::tray::UiArgs&) { ++commands; });
  const UiContent content = SampleContent();
  window.Update(content);
  window.Show(UiPage::Overview);
  const HWND hwnd = OwnWindow();
  if (hwnd == nullptr) {
    std::fputs("ask: no window of this test's own\n", stderr);
    return 1;
  }
  Pump();
  const UiQuestion question{.title = L"Закрыть Sovereign?",
                            .text = L"Подключение останется: им управляет служба.",
                            .yes = L"Закрыть",
                            .tone = UiQuestion::Tone::Danger};
  UiContent asked = content;
  asked.question = question;
  RECT client{};
  GetClientRect(hwnd, &client);
  const float scale = static_cast<float>(GetDpiForWindow(hwnd)) / 96.0f;
  const auto boxOf = [&](const UiContent& c, std::wstring_view kind, std::wstring_view label) {
    return BoxOf(hwnd, c, UiPage::Overview, kind, label);
  };
  const auto at = [&](const UiContent& c, std::wstring_view kind, std::wstring_view label) -> std::optional<POINT> {
    const std::optional<RECT> r = boxOf(c, kind, label);
    return r ? std::optional(POINT{(r->left + r->right) / 2, (r->top + r->bottom) / 2}) : std::nullopt;
  };
  const auto click = [&](POINT p) {
    const LPARAM where = MAKELPARAM(p.x, p.y);
    SendMessageW(hwnd, WM_MOUSEMOVE, 0, where);
    SendMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, where);
    SendMessageW(hwnd, WM_LBUTTONUP, 0, where);
    Pump();
  };
  const auto key = [&](WPARAM vk) {
    SendMessageW(hwnd, WM_KEYDOWN, vk, 0);
    Pump();
  };
  int failures = 0;
  const auto check = [&](bool ok, const char* what) {
    if (!ok) {
      std::fprintf(stderr, "ask: %s\n", what);
      ++failures;
    }
  };
  const std::optional<POINT> power = at(content, L"Power", L"");
  const std::optional<POINT> yesButton = at(asked, L"Danger", question.yes);
  const std::optional<POINT> noButton = at(asked, L"Button", question.no);
  if (!power || !yesButton || !noButton) {
    std::fputs("ask: no power button or no question's buttons in the layout\n", stderr);
    return 1;
  }
  int yes = 0;
  const auto ask = [&] {
    window.Ask(question, [&] { ++yes; });
    Pump();
  };
  // The power button takes the click again: the question is gone.
  const auto gone = [&](const char* what) {
    const int before = commands;
    click(*power);
    check(commands == before + 1, what);
  };

  // Come in for good, its yes button as bright as on a still snapshot.
  for (const UiPage page : {UiPage::Servers, UiPage::Overview}) {
    window.Show(page);
    Pump();
    ask();
    Pump();
    if (const std::optional<RECT> r = boxOf(asked, L"Danger", question.yes)) {
      const std::optional<COLORREF> c =
          ShownPixel(hwnd, POINT{r->left + std::lround(6 * scale), (r->top + r->bottom) / 2});
      // The question's yes is the hand's, white (law.md, Button): kLit 226 229 235; the tone is the lamp in the head.
      check(c && std::abs(GetRValue(*c) - 226) <= 12 && std::abs(GetGValue(*c) - 229) <= 12 &&
                std::abs(GetBValue(*c) - 235) <= 12,
            "its yes button isn't kLit in the window's frame: the card came in dimmed");
    }
    key(VK_ESCAPE);
  }
  ask();
  click(*power);
  check(commands == 0, "the page under the question took a click");
  key(VK_ESCAPE);
  check(yes == 0, "Esc answered yes");
  gone("the question stayed after Esc");
  ask();
  SendMessageW(hwnd, WM_KEYDOWN, VK_RETURN, 1 << 30);  // held since before it came: the key that opened it
  Pump();
  check(yes == 0, "Enter still down from before answered yes");
  key(VK_ESCAPE);
  ask();
  key(VK_TAB);  // its yes, then
  key(VK_TAB);  // "Отмена" - its buttons only, left to right
  key(VK_TAB);  // and round to its yes...
  key(VK_TAB);  // ...and "Отмена" again, not the page's
  key(VK_RETURN);
  check(commands == 1 && yes == 0, "Tab went past the question's buttons or not in their order");
  gone("the question stayed after Enter on \"Отмена\"");
  ask();
  key(VK_RETURN);
  check(yes == 1, "Enter didn't answer yes");
  gone("the question stayed after Enter");
  ask();
  click(*noButton);
  check(yes == 1, "\"Отмена\" answered yes");
  gone("the question stayed after \"Отмена\"");
  ask();
  click(*yesButton);
  check(yes == 2, "its yes button didn't answer yes");
  gone("the question stayed after its yes button");
  ask();
  window.Hide();
  Pump();
  window.Show(UiPage::Overview);
  Pump();
  check(yes == 2, "hiding the window answered yes");
  gone("the question stayed over the window hidden and shown again");
  window.Hide();
  return failures == 0 ? 0 : 1;
}

// Every page laid out with the sample content at the default width and the
// narrowest, written as text into `dir` (DescribeMainWindowLayout): fails
// on clickable items that overlap or anything past the window's edge, and
// counts the lines whose text is cut.
int LayoutTest(const std::wstring& dir) {
  UiContent content = SampleContent();
  content.checks = SampleChecks();
  // The variants live on the heap: fifteen UiContents on the stack pass /analyze's 16 KB (C6262).
  std::vector<UiContent> variants(39, content);
  UiContent& routed = variants[0];
  // WARP on, with a site of its own: its card lists it, "Свои правила" doesn't.
  routed.routing.rules = {{L"qwen.ai, qwenlm.ai, alicdn.com, aliyun.com", L"напрямую"},
                          {L"chatgpt.com, openai.com", L"через WARP", true}};
  routed.routing.warp = true;
  routed.routing.warpRegistered = true;
  routed.routing.board = SampleBoard();
  routed.settingsStop = UiStop::Internet;
  routed.routing.remoteDns = L"авто · Cloudflare";
  routed.routing.localDns = L"свой · dns.adguard-dns.com";
  // A question open over the overview (MainWindow::Ask), its title long enough to wrap.
  UiContent& asked = variants[1];
  asked.question = UiQuestion{.title = L"Как скачать подписку?",
                              .text = L"Подключения нет. Напрямую сервер подписки увидит твой настоящий IP-адрес. Через сервер "
                                      L"Sovereign (Cloudflare) он увидит адрес Cloudflare, но ссылку на подписку увидит тот, "
                                      L"кто держит этот сервер, — автор Sovereign. Выбор запомнится: Подписки → "
                                      L"«Обновлять без VPN».",
                              .yes = L"Через сервер Sovereign",
                              .no = L"Не добавлять",
                              .other = L"Напрямую",
                              .tone = UiQuestion::Tone::Warning,
                              .glyph = L"\xE896"};
  // A date asked on a calendar (MainWindow::AskDate), a month of 31 days that
  // starts late in the week, the three buttons in one row.
  UiContent& dated = variants[2];
  dated.reportPending = true;  // and the report for support on its way, said under the page's buttons
  dated.question = UiQuestion{.title = L"Оплачено до",
                              .text = {},
                              .yes = L"Готово",
                              .other = L"Не следить",
                              .calendar = UiCalendar{.year = 2026, .month = 12, .day = 15,
                                                     .todayYear = 2026, .todayMonth = 12, .todayDay = 3},
                              .glyph = L"\xE787"};
  // Subscriptions with the VPN off through Sovereign's relay: the switch on.
  UiContent& relayShared = variants[3];
  relayShared.sharedRelay = true;
  // Updates installed unasked, the longest of the row's values, one waiting
  // for a quiet moment; and only by the button, the longest idle status.
  UiContent& installing = variants[4];
  installing.updateMode = sovereign::tray::UpdateMode::Install;
  installing.update = sovereign::tray::UiUpdate::Waiting;
  installing.updateVersion = L"0.12.41";
  installing.settingsStop = UiStop::Computer;
  UiContent& idle = variants[5];
  idle.updateMode = sovereign::tray::UpdateMode::Off;
  idle.update = sovereign::tray::UiUpdate::Idle;
  idle.boxIsLatest = true;
  idle.settingsStop = UiStop::Computer;
  // A new version in the bar with the longest number, and things wrong: the
  // main screen's one line, the log's red paragraphs.
  UiContent& troubled = variants[6];
  troubled = installing;
  troubled.update = sovereign::tray::UiUpdate::Available;
  troubled.display = sovereign::tray::Display::ServiceDown;
  troubled.pipeStranger = L"some-other-program.exe";
  troubled.killSwitch = true;
  troubled.killSwitchError = L"не удалось добавить фильтр WFP";
  troubled.localNetwork = L"Тормозит твоя сеть, а не VPN: напрямую до интернета 900 мс.";
  // A stop's card on its way, half open (the window eases it over 240 ms): the cut rows stay inside it.
  UiContent& foldingSettings = variants[7];
  foldingSettings.settingsStop = UiStop::Filters;
  foldingSettings.settingsFold = 0.5f;
  // A relay of one's own: its address and key in place of the switch.
  UiContent& relayOwn = variants[8];
  relayOwn.relayHost = L"fetch.example.workers.dev";
  relayOwn.relaySet = true;
  // The add keys rolled out (a failed refresh hides while they are), and half way.
  UiContent& addOpened = variants[11];
  addOpened.addOpen = true;
  UiContent& addFolding = variants[12];
  addFolding.addOpen = true;
  addFolding.addFold = 0.5f;
  // A refresh that failed: one subscription (its name before the words), then two (their number).
  UiContent& failedOne = variants[13];
  failedOne.profiles.front().failed = true;
  UiContent& failedTwo = variants[14];
  failedTwo.profiles[0].failed = true;
  failedTwo.profiles[1].failed = true;
  // The configurations' "Мои серверы" tab, a VPS of one's own first (its page too); and a
  // subscription from one's own server, its page with the look over ssh and no installer.
  UiContent& owned = variants[9];
  owned.profiles.insert(owned.profiles.begin(), OwnServerSample());
  owned.profileTab = 1;
  // Its "Поделиться": the links, the code shown; while they're read.
  UiContent& shared = variants[21];
  shared.profiles.insert(shared.profiles.begin(), OwnServerSample());
  shared.profiles.front().share = ShareSample();
  shared.shareShown = true;
  UiContent& shareReading = variants[22];
  shareReading.profiles.insert(shareReading.profiles.begin(), OwnServerSample());
  shareReading.profiles.front().share.busy = true;
  UiContent& shareFailed = variants[23];
  shareFailed.profiles.insert(shareFailed.profiles.begin(), OwnServerSample());
  shareFailed.profiles.front().share = ShareSample();
  shareFailed.profiles.front().share.error = L"Ссылку на подписку сервер не дал: packetlab sub ответил с ошибкой.";
  UiContent& ownedSubscription = variants[10];
  ownedSubscription.profiles.front().ownHost = L"packetlab.tech";
  ownedSubscription.profiles.front().own = OwnFlowAt(sovereign::tray::OwnStage::Look, true);
  // His narrow settings (20.11.2026): the router alone let in, ads blocked, three cut just now.
  UiContent& lanNarrow = variants[15];
  lanNarrow.lanHosts.resize(1);
  lanNarrow.lanHosts[0].allowed = true;
  lanNarrow.routing.blockAds = true;
  lanNarrow.blockedJustNow = 3;
  lanNarrow.blockedLately = {L"mobile.events.data.microsoft.com"};
  lanNarrow.settingsStop = UiStop::Network;
  // The routing scheme with the VPN off: the amber line and its key over it.
  UiContent& routedOff = variants[16];
  routedOff = routed;
  routedOff.on = false;
  routedOff.display = sovereign::tray::Display::Off;
  // His server's ways (HisBox): on Auto, one pinned, the VPN off.
  UiContent& box = variants[17];
  HisBox(box);
  UiContent& boxPinned = variants[18];
  HisBox(boxPinned);
  boxPinned.protocol = 4;
  UiContent& boxOff = variants[19];
  HisBox(boxOff);
  boxOff.display = sovereign::tray::Display::Off;
  boxOff.canTestDelays = false;
  // ...and with "Подробно" off.
  UiContent& boxCompact = variants[20];
  HisBox(boxCompact);
  boxCompact.delaysDetailed = false;
  // His own server and a subscription: a card each under its name; the failing ways open; "Подробно".
  UiContent& groups = variants[24];
  HisSubscription(groups);
  UiContent& groupsDead = variants[25];
  HisSubscription(groupsDead);
  groupsDead.serverFolds = {{L"sub\n#dead", true}};
  UiContent& groupsDetailed = variants[26];
  HisSubscription(groupsDetailed);
  groupsDetailed.delaysDetailed = true;
  // Auto on one server: its group's head offers it; taken, the note says so.
  UiContent& hostAuto = variants[27];
  HisSubscription(hostAuto);
  HostAutoOver(hostAuto);
  UiContent& hostAutoTaken = variants[28];
  HisSubscription(hostAutoTaken);
  HostAutoOver(hostAutoTaken);
  hostAutoTaken.protocol = static_cast<int>(hostAutoTaken.protocols.size() - 1);
  HostAutoRunsOn(hostAutoTaken, L"hy2");  // the way its auto runs on is of that server (main.cpp Wanted)
  UiContent& hostAutoOff = variants[29];
  hostAutoOff = hostAutoTaken;
  hostAutoOff.display = sovereign::tray::Display::Off;
  // His own server's port cut on the way (HisPorts): the diagnosis's row; open; with the VPN off, "не проходил".
  UiContent& ports = variants[30];
  HisPorts(ports);
  UiContent& portsOpen = variants[31];
  HisPorts(portsOpen);
  portsOpen.serverFolds = {{L"own\n203.0.113.7\n#port 443", true}};
  UiContent& portsOff = variants[32];
  portsOff = portsOpen;
  portsOff.display = sovereign::tray::Display::Off;
  portsOff.canTestDelays = false;
  portsOff.nextCheckAt = 0;
  // The facts line's rare words; a server never placed; the pick on a folded card.
  UiContent& rare = variants[33];
  TroubledServers(rare);
  UiContent& unplaced = variants[34];
  UnplacedServer(unplaced);
  UiContent& foldedAuto = variants[35];
  FoldedPick(foldedAuto, true);
  UiContent& foldedWay = variants[36];
  FoldedPick(foldedWay, false);
  UiContent& newPassword = variants[37];
  newPassword.question = MadeUpPassword();
  UiContent& wrongPassword = variants[38];
  wrongPassword.question = AskedPassword();
  struct Page {
    UiPage page;
    const wchar_t* name;
    const UiContent* content;
  };
  const std::array<Page, 50> pages = {{{UiPage::Overview, L"overview", &content},
                                      {UiPage::Share, L"share", &shared},
                                      {UiPage::Share, L"share-reading", &shareReading},
                                      {UiPage::Share, L"share-failed", &shareFailed},
                                      {UiPage::Overview, L"overview-troubled", &troubled},
                                      {UiPage::Logs, L"logs-troubled", &troubled},
                                      {UiPage::Servers, L"servers", &content},
                                      {UiPage::Subscription, L"subscription", &content},
                                      {UiPage::Logs, L"logs", &content},
                                      {UiPage::Settings, L"settings", &content},
                                      {UiPage::Profile, L"profile", &content},
                                      {UiPage::Settings, L"routing", &routed},
                                      {UiPage::Settings, L"routing-off", &routedOff},
                                      {UiPage::Overview, L"question", &asked},
                                      {UiPage::Profile, L"question-date", &dated},
                                      {UiPage::Settings, L"question-password-new", &newPassword},
                                      {UiPage::Settings, L"question-password-wrong", &wrongPassword},
                                      {UiPage::Subscription, L"relay-shared", &relayShared},
                                      {UiPage::Settings, L"settings-install", &installing},
                                      {UiPage::Settings, L"settings-idle", &idle},
                                      {UiPage::Settings, L"settings-folding", &foldingSettings},
                                      {UiPage::Subscription, L"relay-own", &relayOwn},
                                      {UiPage::Subscription, L"subscription-own", &owned},
                                      {UiPage::Profile, L"profile-own", &owned},
                                      {UiPage::Overview, L"overview-own", &owned},
                                      {UiPage::Profile, L"profile-own-subscription", &ownedSubscription},
                                      {UiPage::Overview, L"add-open", &addOpened},
                                      {UiPage::Overview, L"add-folding", &addFolding},
                                      {UiPage::Overview, L"failed-one", &failedOne},
                                      {UiPage::Overview, L"failed-two", &failedTwo},
                                      {UiPage::Settings, L"settings-lan-narrow", &lanNarrow},
                                      {UiPage::Servers, L"servers-box", &box},
                                      {UiPage::Servers, L"servers-box-pinned", &boxPinned},
                                      {UiPage::Servers, L"servers-box-off", &boxOff},
                                      {UiPage::Servers, L"servers-box-compact", &boxCompact},
                                      {UiPage::Servers, L"servers-groups", &groups},
                                      {UiPage::Servers, L"servers-groups-dead", &groupsDead},
                                      {UiPage::Servers, L"servers-groups-detailed", &groupsDetailed},
                                      {UiPage::Servers, L"servers-host-auto", &hostAuto},
                                      {UiPage::Servers, L"servers-host-auto-taken", &hostAutoTaken},
                                      {UiPage::Overview, L"overview-host-auto", &hostAutoTaken},
                                      {UiPage::Overview, L"overview-host-auto-off", &hostAutoOff},
                                      {UiPage::Servers, L"servers-host-auto-off", &hostAutoOff},
                                      {UiPage::Servers, L"servers-ports", &ports},
                                      {UiPage::Servers, L"servers-ports-open", &portsOpen},
                                      {UiPage::Servers, L"servers-ports-off", &portsOff},
                                       {UiPage::Servers, L"servers-rare", &rare},
                                       {UiPage::Servers, L"servers-unplaced", &unplaced},
                                       {UiPage::Servers, L"servers-folded-auto", &foldedAuto},
                                       {UiPage::Servers, L"servers-folded-way", &foldedWay}}};
  // The settings' road: each stop's card open, and what its first words can say.
  std::vector<Page> shown(pages.begin(), pages.end());
  std::vector<UiContent> stops(kStopNames.size(), lanNarrow);
  for (std::size_t i = 0; i < stops.size(); ++i) {
    stops[i].routing.remoteDns = routed.routing.remoteDns;
    stops[i].routing.localDns = routed.routing.localDns;
    stops[i].settingsStop = kStopNames.at(i).first;
    shown.push_back({UiPage::Settings, kStopNames.at(i).second, &stops[i]});
  }
  UiContent located = content;
  CalmSettings(located);
  located.location = sovereign::tray::LocationAccess::Everyone;
  shown.push_back({UiPage::Settings, L"road-location", &located});
  UiContent locatedOpen = located;
  locatedOpen.location = sovereign::tray::LocationAccess::StoreApps;
  locatedOpen.settingsStop = UiStop::Computer;
  shown.push_back({UiPage::Settings, L"road-location-open", &locatedOpen});
  std::vector<UiContent> roads(9, content);
  CalmSettings(roads[0]);
  shown.push_back({UiPage::Settings, L"road-calm", &roads[0]});
  roads[1] = roads[0];
  roads[1].routing.smart = true;
  roads[1].killSwitch = false;
  shown.push_back({UiPage::Settings, L"road-smart", &roads[1]});
  roads[2] = roads[0];
  roads[2].on = false;
  roads[2].killSwitchActive = false;
  roads[2].display = sovereign::tray::Display::Off;
  shown.push_back({UiPage::Settings, L"road-off", &roads[2]});
  roads[3] = roads[0];
  OpenFirewall(roads[3]);
  shown.push_back({UiPage::Settings, L"road-firewall", &roads[3]});
  HeldShut(roads[4]);
  roads[4].settingsStop = UiStop::Drop;
  shown.push_back({UiPage::Settings, L"road-locked", &roads[4]});
  roads[5] = roads[0];
  roads[5].update = sovereign::tray::UiUpdate::Available;
  roads[5].updateVersion = L"0.12.41";
  roads[5].updateError = L"сервер обновлений не отвечает";
  shown.push_back({UiPage::Settings, L"road-update-failed", &roads[5]});
  roads[6] = troubled;
  shown.push_back({UiPage::Settings, L"road-troubled", &roads[6]});
  // The DNS server in use silent, another answering; and a slow one, its stop open, under a worse trouble.
  roads[7] = roads[0];
  roads[7].routing.dnsAdvice = {.direct = false, .now = L"Cloudflare", .take = L"Google", .nowMs = 0, .takeMs = 31, .pick = 1};
  roads[7].settingsStop = UiStop::Dns;
  shown.push_back({UiPage::Settings, L"road-dns-silent", &roads[7]});
  roads[8] = roads[3];
  roads[8].routing.dnsAdvice = {.direct = true, .now = L"DNS Windows", .take = L"Cloudflare", .nowMs = 240, .takeMs = 42, .pick = 0};
  roads[8].settingsStop = UiStop::Dns;
  shown.push_back({UiPage::Settings, L"road-dns-slow", &roads[8]});
  const std::vector<std::pair<std::wstring, UiContent>> askedSites = AskedSites(roads[0]);
  for (const auto& [name, view] : askedSites) {
    shown.push_back({UiPage::Settings, name.c_str(), &view});
  }
  // The longest questions (main.cpp): the whole of the words and every button are in the least window too.
  std::vector<UiContent> questions(4, content);
  questions[0].question = ClosingMidInstall();
  shown.push_back({UiPage::Overview, L"question-exit", &questions[0]});
  questions[1].question = UiQuestion{
      .title = L"Восстановить настройки?",
      .text = L"Файл от 28.12.2026. Внутри: 12 конфигураций, 124 правила, 18 приложений, 14 сервисов. Замена сделает всё "
              L"как в файле, а твои нынешние конфиги уйдут в папку history. Добавление ничего твоего не тронет, только "
              L"принесёт чего нет.",
      .yes = L"Заменить всё",
      .other = L"Добавить к моим",
      .glyph = L"\xE777"};
  shown.push_back({UiPage::Settings, L"question-restore", &questions[1]});
  questions[2].question = UiQuestion{
      .title = L"Переезд или второй ПК?",
      .text = L"По номеру устройства подписки считают лимит, а WARP узнаёт свой аккаунт. При переезде они остаются "
              L"прежними, и лишнее место в лимите не займётся. Если тот ПК продолжит работать, этому нужны новые: с "
              L"одинаковыми они мешали бы друг другу.",
      .yes = L"Переезд",
      .other = L"Второй ПК",
      .glyph = L"\xE977"};
  shown.push_back({UiPage::Settings, L"question-pc", &questions[2]});
  questions[3].question = UiQuestion{
      .title = L"Обновлять подписки через этот сервер?",
      .text = L"Когда VPN выключен, подписки будут скачиваться через sovereign-relay.some-long-account.workers.dev. Тот, "
              L"кто его держит, увидит ссылки на них: соглашайся, только если сервер твой.",
      .yes = L"Сервер мой, обновлять",
      .tone = UiQuestion::Tone::Warning,
      .glyph = L"\xE896"};
  shown.push_back({UiPage::Subscription, L"question-relay", &questions[3]});
  // The protection's banners with the most to say, their ways out at the end: both failing at once, the kill switch
  // on and off; and off with nothing failing, in one line.
  std::vector<UiContent> banners(3, content);
  LeaksBothWays(banners[0], true);
  LeaksBothWays(banners[1], false);
  banners[2].checks.at(sovereign::tray::kCheckLeaks).status = sovereign::tray::UiCheck::Status::Ok;
  banners[2].killSwitch = false;
  shown.push_back({UiPage::Overview, L"overview-leaks", &banners[0]});
  shown.push_back({UiPage::Overview, L"overview-leaks-open", &banners[1]});
  shown.push_back({UiPage::Overview, L"overview-switch-off", &banners[2]});
  CreateDirectoryW(dir.c_str(), nullptr);
  int failures = 0;
  int cut = 0;
  // As it opens, and the least it's made (WM_GETMINMAXINFO).
  for (const auto& [width, height] : {std::pair(420.0f, 660.0f), std::pair(360.0f, 440.0f)}) {
    for (const auto& [page, name, sample] : shown) {
      const std::wstring text = sovereign::tray::DescribeMainWindowLayout(*sample, page, width, height);
      std::string utf8(static_cast<std::size_t>(WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                                                    static_cast<int>(text.size()), nullptr, 0,
                                                                    nullptr, nullptr)),
                       '\0');
      WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(),
                          static_cast<int>(utf8.size()), nullptr, nullptr);
      std::ofstream(dir + L"\\" + name + L"-" + std::to_wstring(static_cast<int>(width)) + L".txt",
                    std::ios::binary)
          << utf8;
      // A link is a key to the server: drawn as a code, never an item's words (which this very dump writes out).
      for (const wchar_t* secret : {L"not-a-real-token", L"SAMPLESAMPLE", L"obfs-password", L"secret=ee"}) {
        if (text.find(secret) != std::wstring::npos) {
          std::fwprintf(stderr, L"%ls @%d: a link's secret in the layout's words (%ls)\n", name,
                        static_cast<int>(width), secret);
          ++failures;
        }
      }
      for (std::size_t at = 0; at < text.size();) {
        const std::size_t end = std::min(text.find(L'\n', at), text.size());
        const std::wstring_view line(text.data() + at, end - at);
        // A banner says its way out last, a question what it does: neither is cut.
        const bool whole = line.size() > 5 && (line.substr(5).starts_with(L"Banner") || line.substr(5).starts_with(L"Question"));
        if (line.size() > 4 && (line[1] == L'x' || line[2] == L'>' || line[3] == L'e' || (whole && line[0] == L'!'))) {
          std::fwprintf(stderr, L"%ls @%d: %.*ls\n", name, static_cast<int>(width), static_cast<int>(line.size()),
                        line.data());
          ++failures;
        }
        cut += line.size() > 4 && line[0] == L'!' ? 1 : 0;
        at = end + 1;
      }
    }
  }
  std::fwprintf(stdout, L"layout: %d overlapping or outside, %d lines of text cut\n", failures, cut);
  return failures == 0 ? 0 : 1;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  const HRESULT com = OleInitialize(nullptr);  // COM, and the window's drop target
  if (FAILED(com)) {
    return 3;
  }
  int result = 2;
  try {
    const std::wstring arg = argc > 1 ? argv[1] : L"ui-snapshots";
    result = arg == L"--window"      ? Window(GetModuleHandleW(nullptr), argc > 2 ? argv[2] : L"")
             : arg == L"--edit-test" ? EditTest(GetModuleHandleW(nullptr), argc > 2 ? argv[2] : nullptr)
             : arg == L"--password-test" ? PasswordTest(GetModuleHandleW(nullptr))
             : arg == L"--ask-test"  ? AskTest(GetModuleHandleW(nullptr))
             : arg == L"--tip-test"  ? TipTest(GetModuleHandleW(nullptr))
             : arg == L"--cover-test" ? CoverTest(GetModuleHandleW(nullptr))
             : arg == L"--rest-test" ? RestTest(GetModuleHandleW(nullptr))
             : arg == L"--fold-test" ? FoldTest(GetModuleHandleW(nullptr))
             : arg == L"--trip-test" ? TripTest(GetModuleHandleW(nullptr))
             : arg == L"--drag-test" ? DragTest(GetModuleHandleW(nullptr), argc > 2 ? argv[2] : nullptr)
             : arg == L"--drop-test" ? DropTest(GetModuleHandleW(nullptr), argc > 2 ? argv[2] : nullptr)
             : arg == L"--config-test" ? ConfigTest(GetModuleHandleW(nullptr), argc > 2 ? argv[2] : nullptr)
             : arg == L"--layout-test" ? LayoutTest(argc > 2 ? argv[2] : L"ui-layout")
             : arg == L"--site" ? SitePictures(argc > 2 ? argv[2] : L"site-pictures")
                                     : Snapshots(arg);
  } catch (const wil::ResultException& e) {
    // what(): where it was thrown, the file and line.
    std::fprintf(stderr, "ui-snapshot: 0x%08lx %s\n", static_cast<unsigned long>(e.GetErrorCode()), e.what());
  } catch (const std::exception& e) {
    std::fprintf(stderr, "ui-snapshot: %s\n", e.what());
  }
  OleUninitialize();
  return result;
}
