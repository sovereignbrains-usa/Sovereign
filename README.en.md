# Sovereign

[Русский](README.md) · **English**

[![CI](https://github.com/sovereignbrains-usa/Sovereign/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sovereignbrains-usa/Sovereign/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sovereignbrains-usa/Sovereign)](https://github.com/sovereignbrains-usa/Sovereign/releases/latest)
[![sing-box](https://img.shields.io/badge/sing--box-1.14.13-blue)](https://github.com/SagerNet/sing-box/releases/tag/v1.14.13)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

> **Early version.** The client works and is in daily use, but the interface still changes from version to version. If something breaks, [open an issue](https://github.com/sovereignbrains-usa/Sovereign/issues/new/choose). The installer isn't Authenticode-signed yet, so Windows SmartScreen may warn; how the client verifies updates: [SECURITY.md](SECURITY.md#how-a-release-is-trusted).

> **New address.** Since 10.11.2026 the project lives here, with its whole history; the releases up to 0.5.130 stayed at [sovereignbrains/Sovereign](https://github.com/sovereignbrains/Sovereign/releases). A 0.5.x install looks for updates there and finds the bridge release 0.6.1, which then updates from here, as long as that release stays.

A native Windows client for [sing-box](https://github.com/SagerNet/sing-box), written in C++23 — and built so that its quality can be checked rather than claimed.

Third-party sing-box clients have a reputation for being thin, sloppy wrappers. Sovereign's answer is evidence in CI:

- **Servers are written from generated types, not by hand.** Every outbound and WireGuard endpoint the client writes (share links, subscriptions, WARP) is a C++ option struct generated from the pinned sing-box sources by `tools/codegen` (real Go type-checking, not regex; sing-box's discriminated unions read from its own schema). CI regenerates them and fails on any drift from upstream, and the import tests require our servers to come out of `sing-box format` unchanged — and to read back through the generated structs the same. The routing frame around them (DNS, rules, TUN) is still assembled by hand.
- **What goes on the wire is compared with the reference, byte for byte.** A conformance harness captures the TLS ClientHello Sovereign's core sends and the one the official sing-box release sends (over TCP, and for Hysteria 2 out of the QUIC Initial packets), and diffs them outside the fields that are random by design. For WARP it's WireGuard's first packet, and that it goes through the VPN.
- **Clean C++.** RAII only, no `new`/`delete`, warnings as errors, MSVC `/analyze`, clang-tidy, AddressSanitizer, ThreadSanitizer, fuzzing.

## Status

The client works and ships as early 0.x versions (the latest is on the Release badge above; what changed: [CHANGELOG](CHANGELOG.md)). The hybrid core and the conformance harness are done; now the work is the layers for the three kinds of users. Plan, gates and how each phase was accepted: [docs/roadmap.md](docs/roadmap.md).

| Phase | What | State |
|---|---|---|
| P0 | CMake + vcpkg, Windows service, named pipe, CI | done |
| P1 | Option structs generated from sing-box, golden tests | done (G1) |
| P2 | Hybrid MVP: sing-box as a DLL inside the service, TUN, tray | done: accepted on a clean Windows 11, 02.10.2026 |
| P2.5 | Per-UA subscription, ETW logging, system DNS left alone | done |
| P3 | Conformance harness against the pinned reference | done (G3): byte-identical ClientHello for AnyTLS + REALITY, AnyTLS + TLS, VLESS + REALITY, VLESS + TLS (a link's ALPN) and Hysteria 2 (QUIC Initial, with and without salamander) in CI, WARP's first packet; fuzzing and ThreadSanitizer in CI |
| P6 | Subscribers, the provider's support, self-hosted, a JSON editor in the client | done; God Mode cancelled for the editor |
| P4 | NativeCore (own TLS/transport), optional | not started |
| P5 | The harness offered upstream | not started |

## What it does today

The interface is in Russian. Paste a subscription, press the switch, forget about it — and everything past that is a click away when it's wanted.

**The main screen** — the switch is the sing-box box on a plinth under museum glass. Off, the glass is whole; switched on, it cracks; connected, it shatters, the box rises into a spotlight and opens, and a golden spiral of the VPN's traffic flows out of it: white comets going up are what you send, amber ones coming down what you receive, the spiral grows with the load and trembles on a bad line, and a blocked ad is a red packet thrown off it and burnt. An error tints the glass red, a stopped service dims it. A left click switches, a right click shows who asked for the blocked names. Under it, the server in use with its country's flag (a click opens the servers), and the «Конфигурации» card with a line per configuration: its name and till when it's paid, with "+" to add another (the clipboard, a QR code on the screen, a file, a server of your own). The title bar holds «Сообщить о проблеме» (a new GitHub issue with the version filled in, the client's report on the clipboard — nothing of where you go) and the log, whose lamp lights up on problems; on the right, the settings. While connected the client checks its protection by itself — after connecting, when the exit address changes and every half hour — and says nothing while it's fine; a problem stays on the main screen as a banner with its fix, and the kill switch off while connected is said there too. A click on the notification-area icon opens the window by it; a right click gives on/off, open, the log, quit.

**Configurations** — subscriptions, sets of keys and config files, as many as you add, every one that's on running together: their servers go into one list with `auto`. Anything a provider or another client hands out is taken: an `https://` link (bare or inside an app's deep link), a whole sing-box config, proxy keys (`vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `hysteria`, `tuic`, `anytls`, `socks`, `naive`, `wireguard`, `ssh`, `snell` — on lines, glued together, percent-encoded or base64), Clash/Mihomo YAML, Xray/v2rayN JSON, SIP008, a WireGuard `.conf`, or a picture of QR codes. Every config built that way passes the pinned sing-box's `check` in CI. A subscription server sees as little as can be: a `sing-box 1.x.y` User-Agent, an `x-hwid` that is random per configuration (never the machine's), and the VPN's address rather than yours; with no connection up, a relay fetches it instead: «Через сервер Sovereign», the author's Cloudflare Worker, or your own (`tools/relay`), so that only you see the links. A provider's "auto" balancer servers are hidden — the tray picks. Servers the core can't take (Xray's `xhttp`, which sing-box lacks) are said, not dropped silently: "Взято серверов: 3 из 5" and why. A server with a mistake in it (a wrong key, an unknown cipher) doesn't keep the others from starting: it is left out, and the configurations page says so. Our own extension of `hysteria2://` links pins the server's key (`pubkey-sha256`) and sets the port-hop pace. **A server of your own** («Добавить свой VPS» on the «Мои серверы» tab of «Подписки и серверы», or «Сервер» under the main screen's "+"): type its address (`[user@]host[:port]`) and the page walks it through five steps, nothing on the server changed before «Поставить». *Вход*, over the system's `ssh.exe`: a server seen for the first time shows its key's fingerprint and waits for «Доверяю, войти», and from then on only that key is taken; the keys tried are named, and if none fits, root's password once puts Sovereign's own key on the server (the password kept nowhere, the server's password login left as it was). *Осмотр*: root, Debian 12 or newer on x86_64, cores, memory and free disk, who holds port 443 and where SSH listens, whether sing-box, a firewall and packetlab are there already, how many updates wait; whatever stops an install is named. *Выбор*: the protocols one by one — VLESS + REALITY and AnyTLS + REALITY over TCP, Hysteria 2 with salamander and port hopping over UDP, Telegram MTProxy (a `tg://` link, outside the VPN) — and the machine's part apart: system updates, ufw closing all but SSH and the protocols' ports, TCP tuning (BBR, 32 MB buffers). *Установка*: [packetlab](https://github.com/sovereignbrains-usa/packetlab) from a pinned commit, each step with its time beside the server's last log lines, stoppable after a step. *Итог*: the protocols up and their ports, what changed on the server. A failed step says where and why; «Повторить» goes on from there, «Без …» leaves the failed protocol out. The installer's log stays in the configuration's folder with the keys cut out. When a subscription is in trouble (unpaid, out of traffic, its servers silent), the main screen says so and offers a report for the provider's support: only what concerns their service, nothing about you.

**Servers** — a machine is one card: its flag, its country and city, its ping; its ways (the protocols it serves) lie under it, each with a dot (works, in trouble, fails here, not known), «сейчас» or «закреплён», and **ОТКРЫТИЕ**: how long a new site waits for its first byte through it (the median of three fresh connections). The cards go by that — the ones not measured yet after them, the failed last, each card where its first way is — and the order holds still while you look at it: it is set after the first round of checks and again after a check you start. Beside a way, which of YouTube, Telegram, ChatGPT and Instagram don't open through it (ChatGPT's "unsupported country" counted as closed); a dead server says why in red under its name. «Подробно» in the title shows the rest: the address, the hoster and the provider, every site's mark, the ping's spread, and two more columns — **ИГРЫ**, UDP through the way as a game feels it (STUN round trips, the jitter and the loss said in words, or «нет UDP» when the protocol carries none), and **СКОРОСТЬ**, a run on «замерить» (an 8 s download through that way over three connections, the average after the first second; what it costs is said beforehand) — and the line «Без VPN, для сравнения» with its own ping and speed run. There too, the way that did best over the week: with the VPN on, the client keeps each one's opening, losses and failures every two hours (the averages are in a way's tip) and names the best only when it is clearly so. The ping itself is measured so that it means something: one connection, then requests over it until the round trips settle, shown as the median ± half their spread with losses (sing-box's own URL test is one cold request). A folded card says it in a line — «2 способа, оба работают · открытие от 350 мс». With the VPN off the last figures stay, grey, with their time. The window narrows to 360 pixels with nothing cut off: a name gives up its city first.

**`auto` runs in the core.** The tray picks the server from its measurements and moves only once another has been clearly better twice in a row (on one machine, to another protocol only for a clear win); the core's `sov-auto` does what a tray polling every few seconds can't: a connection the pick doesn't open goes on to the next way at once (the same machine's next protocol first, then the other machines), the next one is started when the first takes twice its usual time (whichever opens first carries the connection), a way that failed goes last for a while — per network (a way dead on the phone's hotspot is tried first again at home), and kept on disk once it failed twice in a row, so a restart doesn't send the first connection into a way known dead — and UDP has a choice of its own. Switching never restarts the connection.

**Routing and DNS are the client's** — a configuration gives servers; the TUN, the DNS and the rules are Sovereign's. The routing — the settings' «Интернет» stop — is a metro scheme: on a spine of four ways — through the VPN, directly, through WARP, blocked — sit services (31 of them: Netflix, YouTube, ChatGPT, Groq, Telegram — its desktop app by its IP ranges too —, GitHub, Microsoft, Apple, Yandex, Steam and Epic games, torrent clients by their programs…; a service can also go through a country — the fastest server whose exit is there), programs, sites and the Russian sites; the block is yours alone — the filters (ads, trackers…) have a line under it with their count and a link to the «Фильтры» stop; the routing's own «Подробно» adds what goes each way right now. Two modes, one switch: everything through the VPN but the exceptions, or **«в обход блокировок»** — everything directly, and what is cut there through the VPN, the core deciding per site. That second one is an outbound of the core's own, `sov-smart`: it sends a connection's TLS hello down both ways, keeps the first that answers and remembers the verdict per site and per network (on disk, never the sites that opened directly); it catches the cut after the first 16 KB and slowed connections too (one cut on a Cloudflare address sends all of Cloudflare through the VPN: the country cuts it whole), sends what a race can't see (Telegram, TikTok, the AI services) through the VPN by itself — the scheme shows them as one quiet chip —, and lists what the client decided on its own; its «сейчас:» lines come from the core's connection tracker, so the client's own probes aren't in them.

**Settings** — the road your traffic takes: one line that says whether all is well (with a button if it isn't), and under it six stops from this computer to the internet — «Компьютер» (the version, updates, autostart, the data folder), «Сеть» (who nearby can connect in), «Фильтры», «DNS» (with QUIC and IPv6), «Обрыв» (the kill switch), «Интернет» (the routing itself). Each says its own state; a click opens that one stop's card under the road.

**Filters** — the settings' «Фильтры» stop, the one place they are turned: a catalog of categories (Реклама, Трекеры, Окна cookie, Опасные), counting what they refused. The core's own DNS guard follows CNAME chains, so a tracker hiding behind a site's own name is refused too, and it tells which program asked for a blocked name («Кто обращается к закрытому»; a click shows the file). While the filters are on, browsers' own DNS over HTTPS/TLS/QUIC to the public resolvers is closed, so they fall back to the system's DNS, which is ours. A site broke? In the same card «Сайт сломался только что?» shows what was closed in the last two minutes, to let one name or all of them through, and «Недавно» lists the names just refused — a click lets one through; «Не закрывать» lists what is let through — a click closes one again, and what was let through in the last minutes goes back in one go. WARP is a Cloudflare WireGuard endpoint the client registers itself, over the VPN or directly. The settings' «DNS» stop: QUIC (blocked automatically when the servers can't carry it as UDP), IPv4 only, the DNS for sites through the VPN and for direct ones (encrypted, auto by default, or your own: plain, TLS, HTTPS, QUIC); Hysteria 2's bandwidth — found by itself (BBR) or a fixed Brutal rate — is on a Hysteria 2 way's right-click menu on the servers page. The lists are SagerNet's `sing-geosite`/`sing-geoip` and AdGuard's, fetched by the tray, refreshed daily and given to the core as local files; every combination is checked against the pinned sing-box in CI. The config stays yours to edit: over your edits a new version of the subscription waits, and you take it, keep yours or carry your edits over (a three-way merge). The configuration's «Конфиг» opens its JSON in the client itself, in a monospaced editor: «Сохранить» (Ctrl+S) checks it (JSON, an object, `outbounds` not empty) and puts the caret on the line of an error; «Прошлые версии» opens what it was before saves and updates, «Сохранить копию…» writes it to a file of your choice. The plain text never lands on disk in the configuration's folder.

**Protection** — a kill switch (on by default): while the connection is meant to be on nothing leaves the machine but through the VPN, and if the service falls over or the machine reboots, the internet stays shut until it's back. Shut both ways: while it's on, nobody on the internet gets to a program that listens on the PC at your real address either — remote desktop, a game's server; the local network does, unless it's closed. One thing is out of its reach: WSL 2, Hyper-V virtual machines and phones on the PC's hotspot go past the filters programs are held by, Windows just forwards their traffic. With the tunnel up they go through it; with none, directly, kill switch or not. While Sovereign updates itself with the VPN on, the kill switch holds the internet shut even when it's off, till the new version's VPN is up (or three minutes). The same when the client reconnects the VPN itself or the computer wakes up: the internet is shut till the tunnel is up, for 30 seconds at most. If the connection can't come up while the kill switch holds the internet shut, the tray looks once for another VPN in the way — a VPN program running, or its adapter up — and names it, so you turn it off instead of blaming the provider; it never fights one (a work VPN is wanted). The local network can be closed both ways (the shared 100.64.0.0/10 range too), the router included, with the devices you choose let through: IPv4 addresses only (the local network over IPv6 stays shut whole), and only past Sovereign's filters — what Windows' own firewall refuses in, a connection nothing on the PC asked for, it still refuses. Closed, the router's DNS is shut for the core as well (WFP's hard block holds over sing-tun's hard permit for it, tried), so a "system" local DNS gives way to an encrypted one. «Держать и без VPN» (off by default) keeps the network closed with the VPN off too: sites open as usual, the router's DNS included, while the devices nearby and the router's own page don't. That lock lives as long as the client does: closed, crashed or killed in Task Manager, the service takes the filters down; the service dead, Windows does — so there's no getting stuck shut. «Открыть» is on the main screen and in the icon's menu. The window's edge takes the colour of the main way: blue for the VPN, orange when WARP carries more, red while the kill switch holds. With "start and connect" the service brings the tunnel up at boot, before anyone signs in — no browser in the Startup folder gets there first.

**Checks** (no page of their own: they run by themselves, see the main screen) — the tray's own requests go through the TUN and the rules like any program's, so they meet what your programs meet: the VPN's exit, a DNS leak test (bash.ws), WebRTC (a STUN request, as a browser's), IPv6, and what the computer shows to the local network (the firewall's profiles, sharing services, listening ports). What they see is held against your own address, which the core learns past the VPN, and against every exit the server has. They know the mode: with only chosen things through the VPN, a site going directly is as meant, not a leak; nor is it one when the VPN is switched off while they run. A failed one offers its way out on the main screen — turn the kill switch on, reconnect, open the routing or the DNS. Where an address goes is a line under the routing (the core's own connection tracker says where, your rules say why: which one matched, or why yours isn't in force yet), what the computer shows to the network a line in the settings. The speed is measured per server on the servers page, and for the line itself without the VPN («Без VPN, для сравнения»). `diagnose-probe` runs the same checks from a console.

**Log** — the core's lines in Russian and in colour: sites by name (the core's TLS or QUIC sniffing names a connection to an IP), the «в обход блокировок» and «Авто» decisions told as what happened («youtube.com — напрямую: обрыв после рукопожатия — теперь через VPN · TUIC»), the core's chatter (each DNS question, redirects, ordinary ends of connections) left out. Exact repeats fold into one line with a count, and numbered sites of a kind (`cache*-iad*.steamcontent.com`) into one row. Filters (all, problems, servers, sites), search (Ctrl+F, F3), the next problem (F8), pause, save; the list stands still while you read above its end. A line's card says what happened, with what, how many times and since when, with the core's own line under «Подробнее»; a site's «Направить…» sends it directly, through the VPN, through WARP or into the block with one rule in «Маршруты». Copying a folded line copies all its lines; with a filter or a search, copy and save take what's shown.

**Updates and uninstalling** — the tray checks for a new release and updates in place (from 0.6.3 the installer is checked against the signed description, `update.json`; a version older than that still checks the release's `.sha256`), with percent and time left while it downloads; unasked, it installs only after the computer has been quiet for a while you choose (2 minutes by default), and a version that failed to install it doesn't try again by itself till its next start; the installer the service runs leaves its log in `Update\setup.log`. The installer tries the new files first and stops the old ones only then; if an update fails all the same, it starts the service and the tray again, and the tray says that the version is still the old one. Uninstalling leaves nothing behind: the service, the filters, the logs, the cache, the boot config and the downloaded updates always go; the subscriptions and settings (your servers' keys) too, unless you say keep them.

Drawn with Direct2D, keyboard-navigable (Tab, Enter, Esc, Ctrl+1..5 for the main screen, servers, configurations, log and settings). Started by hand the tray opens the window; from the Run key (`--background`) it stays in the notification area. The dash in the title hides the window to the notification area; the cross closes the client, while the service keeps the VPN as it was. There is one tray per computer: started in another user's session it says so, and leaves the first one's connection, kill switch and boot config alone.

**Service** (`sovereign-core.exe`, runs as SYSTEM):

- hosts sing-box (`sovereign-gocore.dll`, the pinned version built with upstream's Windows release tags) behind an `ICore` interface, with the core's own parts beside it: the `sov-auto` and `sov-smart` outbounds, the DNS guard and the block's counters, the latency, UDP, throughput and speed measurements, the per-server check of sites; the config sing-box sees stays standard, the Go side adds its parts before parsing;
- a panic on the Go side ends that one call (logged with its stack), not the SYSTEM service and the connection with it; a DLL that fails to load at the start is tried up to five times in all, two seconds apart;
- TUN through wintun; system DNS settings are never touched — DNS is hijacked inside the route;
- enforces the kill switch and the closed local network with Windows Filtering Platform filters of its own (persistent, in their own sublayer, on connections both ways), and the local network closed with the VPN off by a dynamic session's filters, gone with the client that asked for them;
- starts the config kept for boot by itself (DPAPI-encrypted, readable by SYSTEM and Administrators only), restarts the box after sleep, keeps a cache file so remote rule sets don't block a start without network;
- answers the checks from the core's traffic manager — where the newest connection to an address went, by which rule;
- logs through ETW (TraceLogging provider `Sovereign.Core`) with an always-on flight recorder.

## How it fits together

```
sovereign-tray.exe  (user session)                sovereign-core.exe  (Windows service, SYSTEM)
  window, configurations, routing,
  builds the effective config         ──JSON over \\.\pipe\sovereign-control──►  ControlHandler
                                                                                   │ ICore
                                                                                   ▼
                                                                          GoCore → sovereign-gocore.dll
                                                                                   (sing-box, c-shared)
                                                                                   │
                                                                          TUN (wintun) → outbounds
```

The tray owns the state (settings, configurations, routing) and sends the service a complete config; the service keeps only the one it's asked to start at boot. The pipe is the only link between them, and there is no pipe into the core — `ICore` is an in-process interface, so a native core (P4) can replace the Go one without changing anything around it.

## Repository layout

```
src/service/      the service: pipe server, control protocol, GoCore bridge, kill switch (WFP), boot config, ETW
src/tray/         the tray: its window (Direct2D), worker, configurations, routing, checks
src/common/       shared headers and the handwritten JSON adapters (Duration, Listable, ...)
src/generated/    C++ option structs generated from sing-box — do not edit, regenerate
src/conformance/  ClientHello parser and canonical form for the harness
gocore/           the Go side: sing-box built as a c-shared DLL with a C ABI
installer/        Inno Setup script and its build and smoke scripts
assets/           icon, fonts, flags and service logos the window draws
tools/codegen/    Go -> C++ option-struct generator; pinned versions (sing-box, wintun)
tools/goldengen/  emits golden JSON through sing-box's own marshaler
tools/relay/      the subscription relay: a Cloudflare Worker
tools/trace/      sovtrace.ps1 — start/stop/dump the ETW recording
tools/fuzz/       run.ps1 — the fuzz targets locally, with the corpora and the dictionary
tools/boxrun/, gencert/, httptarget/   local sing-box, certificate and target for manual checks
tools/ci/         CI's scripts, runnable locally: vcpkg bootstrap, the pinned sing-box fetch, the Go tests
tools/release/    sign-update.ps1 — signs update.json
tools/mirror/     the update mirror (updates.packetlab.tech): its sync script, timer and nginx config
tools/conformance/  the sha256 of the reference sing-box release
tools/font/, icon/, vcpkg-triplets/   the font's fixes, the icon's build, vcpkg triplets
tools/bump-singbox.ps1   moves the pinned sing-box to a new tag (checked daily by CI)
extension/        Sovereign helper, a browser extension: YouTube's ads out of the page, which a VPN can't do
tests/unit/       unit tests (control protocol, tray logic, adapters)
tests/golden/     generated structs and adapters against golden JSON
tests/conformance/  the harness, golden ClientHellos, captured fixtures
tests/fuzz/       libFuzzer targets, seed corpora, the JSON dictionary (run with tools/fuzz/run.ps1)
tests/tsan/       the control plane's and the tray's threads raced under ThreadSanitizer
tests/ui/         ui-snapshot: the window's pages drawn into PNGs and laid out as text, no desktop needed
tests/smoke/      service smoke tests run by CI (GoCore, ETW, flight recorder)
bench/            comparison with other clients: the scripts, the server setup, the results
site/             the client's website: one page, nothing loaded from elsewhere; ui-snapshot.exe --site site/img draws its pictures of the window
docs/             roadmap.md (phases, gates, decisions), design/ (window and server notes)
CHANGELOG.md      what changed per release; the release notes are taken from it
SECURITY.md       how to report a vulnerability privately
```

## How quality is checked

Every push (and a nightly run) goes through nine jobs:

- **build** — Debug build with warnings as errors, all tests, the real GoCore smoke test, the ETW flight-recorder test under the real SCM, the conformance harness against the official sing-box release (downloaded and sha256-pinned), the window's pages drawn to PNG (the `ui-snapshots` artifact) and laid out as text (clickable things overlapping or past the edge fail), and typing in the real window driven by keys;
- **analyze** — the whole tree under MSVC `/analyze`;
- **asan** — everything under AddressSanitizer (the Go runtime can't share an ASan process, so GoCore's C++ side is exercised against a stub DLL with the same C ABI — [why](docs/roadmap.md#why-the-asan-job-runs-a-stub-core));
- **gocore-test** — the core's Go side (`gocore`): `go vet`, then its tests, built with the pinned sing-box's tags; they start real sing-box boxes on loopback — the direct-or-VPN race of the bypass mode, the automatic server choice, the DNS guard that unmasks trackers hidden behind CNAMEs, the connections tracker (`tools/ci/go-test.ps1` runs the same locally);
- **tsan** — the service's control plane and the tray's logic, built on Linux with clang, raced by threads under ThreadSanitizer;
- **clang-tidy** — with the clang-tidy bundled with the runner's Visual Studio;
- **fuzz** — four libFuzzer targets (MSVC `/fsanitize=fuzzer` with ASan), a minute each per push and twenty minutes each nightly: the ClientHello parser, the generated config structs and adapters, everything the tray reads that it didn't write (subscriptions, service answers), and the service's control protocol — what any local user can send a SYSTEM service. Besides "no crash" each checks properties: exact round trips, exactly one JSON answer per request. Seeds live in `tests/fuzz/corpus`, every past finding among them;
- **codegen-drift** — the option structs regenerated from the pinned sing-box: any difference from what's committed fails;
- **installer** — the installer built, then installed, updated and uninstalled on the runner.

The conformance harness in short: five connections of the same client differ on the wire (randoms, GREASE, key shares, Chrome's extension order, ECH GREASE), so the harness first proves that the reference agrees with itself after masking exactly those fields — a mutation test checks that every other byte is compared — and only then compares Sovereign's core with it. Details: the plan and measurements in [the roadmap](docs/roadmap.md#p3--conformance-harness).

Stubs are allowed only with a name, a reason and a destination: generated fields that still need a handwritten adapter say so in `src/generated/*.gen.h`.

## Compared with other clients

A first, rough run (17.10.2026, one measurement per client, details and scripts in [bench/](bench/README.md)): Sovereign 0.5.22 against Hiddify 4.1.1, v2rayN 7.25.6, Happ 4.5.4 and INCY 3.8.10, all in TUN mode on the same VLESS + REALITY server.

| | Sovereign | Hiddify | v2rayN | Happ |
|---|---|---|---|---|
| Memory while connected, MB | **186** | 240 | 274 | 231 |
| Idle CPU, % of one core | **0.73** | 0.86 | 1.51 | 1.09 |
| Core killed: requests past the VPN | **0 of 27** | 50 of 50 | 77 of 77 | 76 of 76 |
| Core killed: came back by itself | **yes, in 7 s** | no | no | no |
| Server gone: requests past the VPN | 0 | 0 | 0 | 0 |

The killed core is the difference that matters: Sovereign's kill switch keeps traffic shut until the service brings the core back, while the others send everything straight from the home address within two seconds and stay in the tray as if connected. Speed and latency from a single run on a noisy line are not compared; INCY didn't open sites in TUN mode (a `fakedns` pool in class E addresses), see the bench notes.

## Building

Needs Windows 10/11 x64, and:

- Visual Studio 2022 Build Tools (C++ workload; the Clang tools component for clang-tidy), CMake ≥ 3.28, Ninja;
- vcpkg at `C:\vcpkg`;
- Go (see `gocore/go.mod`) and a MinGW-w64 `gcc` on `PATH` — cgo needs it for the DLL;
- the pinned sources: `git clone --depth 1 --branch v1.14.13 https://github.com/SagerNet/sing-box vendor/sing-box` (tag from `tools/codegen/sing-box.version`), and `vendor/wintun/amd64/wintun.dll` from the zip pinned in `tools/codegen/wintun.version`.

From a Developer Command Prompt:

```
cmake --preset ci
cmake --build --preset ci
ctest --test-dir build/ci --output-on-failure
```

Presets: `ci` (Debug), `ci-asan`, `ci-analyze`, `ci-fuzz` (then `pwsh tools/fuzz/run.ps1`), `release`. To also run the conformance reference locally, configure with `-DSOVEREIGN_REFERENCE_SINGBOX=<path to the official sing-box.exe of the pinned version>`. The desktop test (typing in the real window) runs in CI by itself; locally set `SOVEREIGN_DESKTOP_TESTS=1`.

## Installing

Download `Sovereign-Setup-<version>.exe` from [Releases](https://github.com/sovereignbrains-usa/Sovereign/releases/latest) and run it (a 0.5.x install finds the bridge release 0.6.1 at the old address and updates from here, as long as that release stays). It installs into Program Files (pick another folder that has files of yours in it, and it makes its own there, `Sovereign`; only administrators can change its files), registers the service (starts with Windows, restarts itself after a crash), adds Sovereign to the Start menu and starts it; uninstall from Settings → Apps. The tray checks for a newer release a minute after start and every 12 hours, after a check that failed again in 5 minutes, 15, an hour and three, and updates in place when asked. From 0.6.3 it asks GitHub and `updates.packetlab.tech` for a signed description (`update.json`) and trusts the signature, not the address; a release names the places of the next one, so a lost account or domain loses no client. It downloads the installer from those places in order and checks its size and sha256 against what was signed. The `.sha256` in each release is for a check by hand; only versions before 0.6.3 read it themselves. Windows asks for administrator rights when the tray starts the installer itself. Your settings in `%LOCALAPPDATA%\Sovereign` survive updates; uninstalling asks whether to keep them.

**SmartScreen.** The installer isn't Authenticode-signed yet, and every new release starts with no reputation at Microsoft, so on a file downloaded by a browser Windows may say "Windows protected your PC". Click "More info" → "Run anyway". Before that you can check the file: `Get-FileHash .\Sovereign-Setup-<version>.exe` in PowerShell should give the same number as `Sovereign-Setup-<version>.exe.sha256` of the same release. Updates don't bring this up: the client downloads the installer itself and checks it against the signed `update.json`.

Releases are built by `.github/workflows/release.yml`: push a tag `vX.Y.Z` (or run the workflow with the version), and it checks that the version is newer than every one released and that the commit is on main and passed CI, builds the installer (`installer/build.ps1`: Release, the CRT linked in, Inno Setup), installs, updates and uninstalls it on the runner (`installer/smoke.ps1`), signs `update.json` and publishes it with the installer and its checksum.

## Running from a build

```
sovereign-core.exe --install     (admin) register and start the service and its ETW recorder
sovereign-core.exe --uninstall   (admin) remove both, the kill switch and the boot config
sovereign-core.exe --unblock     (admin) lift the kill switch by hand, if the service can't
sovereign-core.exe --run         run in a console instead, for debugging
sovereign-tray.exe               the tray and its window; copy a subscription link and use "+"
```

Settings and the configurations live in `%LOCALAPPDATA%\Sovereign`, the configs, subscription links and history sealed there by the service (SYSTEM's DPAPI, bound to your Windows account: a program running as you can't open them, another account or machine neither — keep a copy with «Сохранить копию…», not by copying the folder); beside `tray.json` is its copy, `tray.bak.json`, which the settings are read from if the file is damaged or gone; the week's comparison of the ways (`way-history.json`: the servers' names and averages, no sites) lies open; the service's logs, cache, rule sets and boot config in `%ProgramData%\Sovereign`, a folder only administrators can open. `tools/trace/sovtrace.ps1 dump` decodes the flight recorder.

## License

MIT — see [LICENSE](LICENSE).
