#include "own_flow.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <utility>

#include "sni_scan.h"
#include "ssh_probe.h"

namespace sovereign::tray {

namespace {

// packetlab (github.com/sovereignbrains-usa/packetlab) from one commit: install.sh with PL_REF, so its
// modules come from the same one, and its `packetlab state` (62f9410 has it) the look reads.
constexpr std::string_view kRef = "4212b032703a8dfab250876c7abe78af19692f1b";

// The server's sing-box is brought up to the client's own (tools/codegen/sing-box.version): one core
// on both ends. packetlab's install.sh puts GitHub's latest on a server without one and never touches
// one that's there, so an old server stays old - since 15.12.2026 the client offers the update.
#ifndef SOVEREIGN_SINGBOX_VERSION
#error "SOVEREIGN_SINGBOX_VERSION: src/tray/CMakeLists.txt sets it from tools/codegen/sing-box.version"
#endif
constexpr std::string_view kCore = SOVEREIGN_SINGBOX_VERSION;

// The packetlab modules the page offers. REALITY, Hysteria2 and AnyTLS + REALITY are what the client
// takes (one UDP way, TCP ones beside it for a network that filters UDP); MTProxy is a link for
// Telegram, outside the VPN. ShadowTLS isn't offered: "Серверы" can't hold its detour. The port is
// the module's own (haproxy takes 443/TCP and hands the TCP ones over by SNI). packetlab from 4212b03
// has haproxy on a spare TCP port too (2053, install.sh), and a link per port: since 14.12.2026 a home
// provider drops 443 to the server's address while 2053 goes through.
struct ModuleInfo {
  std::string_view id;
  std::string_view name;
  std::string_view proto;
  int port;
  bool on;
  std::string_view detail;
  std::string_view ports;  // for the Done rows
};
constexpr std::array<ModuleInfo, 4> kModules{{
    {"reality", "VLESS + REALITY", "tcp", 8443, true, "443/TCP и 2053/TCP · основной, выглядит как чужой сайт",
     "443/TCP и 2053/TCP"},
    {"hy2", "Hysteria2", "udp", 9445, true, "9445/UDP и 20000–20100/UDP · быстрый, если UDP не режут",
     "9445/UDP · с перескоком 20000–20100/UDP"},
    {"anytls-reality", "AnyTLS + REALITY", "tcp", 8448, true, "443/TCP и 2053/TCP · запасной, если режут первый",
     "443/TCP и 2053/TCP"},
    {"telemt", "Telegram MTProxy", "tcp", 8450, false,
     "443/TCP и 2053/TCP · ссылки tg:// для Telegram, в VPN не входят", "443/TCP и 2053/TCP · ссылки tg://"},
}};

const ModuleInfo* FindModule(std::string_view id) {
  for (const ModuleInfo& module : kModules) {
    if (module.id == id) {
      return &module;
    }
  }
  return nullptr;
}

bool ClientModule(std::string_view id) { return id == "reality" || id == "hy2" || id == "anytls-reality"; }

std::string_view TrimRight(std::string_view text) {
  while (!text.empty() && (text.back() == '\r' || text.back() == '\n' || text.back() == ' ' || text.back() == '\t')) {
    text.remove_suffix(1);
  }
  return text;
}

std::string_view Trim(std::string_view text) {
  text = TrimRight(text);
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  return text;
}

template <typename T>
bool ToNumber(std::string_view text, T& out) {
  const auto [at, error] = std::from_chars(text.data(), text.data() + text.size(), out);
  return error == std::errc() && at == text.data() + text.size();
}

std::string_view NextWord(std::string_view& rest, char separator = ' ') {
  const std::size_t at = rest.find(separator);
  const std::string_view word = rest.substr(0, at);
  rest = at == std::string_view::npos ? std::string_view() : rest.substr(at + 1);
  return word;
}

// "1.14.9", "1.15.0-beta.1": the three numbers and whether it's a pre-release; `ok` false otherwise.
struct CoreNumber {
  std::array<int, 3> part{};
  bool pre = false;
  bool ok = false;
};

CoreNumber ParseCore(std::string_view text) {
  CoreNumber number;
  const std::size_t tail = text.find_first_of("-+");
  std::string_view rest = text.substr(0, tail);
  number.pre = tail != std::string_view::npos && text[tail] == '-';
  for (int& part : number.part) {
    if (rest.empty() || !ToNumber(NextWord(rest, '.'), part)) {
      return number;
    }
  }
  number.ok = rest.empty();
  return number;
}

template <typename Each>
void EachLine(std::string_view text, const Each& each) {
  while (!text.empty()) {
    const std::size_t end = text.find('\n');
    each(TrimRight(text.substr(0, end)));
    if (end == std::string_view::npos) {
      break;
    }
    text = text.substr(end + 1);
  }
}

bool Contains(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

// After `head`, up to `tail` (or the end).
std::string_view Between(std::string_view text, std::string_view head, std::string_view tail) {
  const std::size_t from = text.find(head);
  if (from == std::string_view::npos) {
    return {};
  }
  text = text.substr(from + head.size());
  return text.substr(0, text.find(tail));
}

// The last part of a path, Windows' or ssh's (no rfind: MSVC's with a position walks the wrong way).
std::string_view BaseName(std::string_view path) {
  std::size_t at = path.size();
  while (at > 0 && path[at - 1] != '/' && path[at - 1] != '\\') {
    --at;
  }
  return path.substr(at);
}

std::string_view Plural(std::int64_t n, std::string_view one, std::string_view few, std::string_view many) {
  const std::int64_t tens = n % 100;
  const std::int64_t units = n % 10;
  if (tens >= 11 && tens <= 14) {
    return many;
  }
  if (units == 1) {
    return one;
  }
  if (units >= 2 && units <= 4) {
    return few;
  }
  return many;
}

// "1,9 ГБ", "17 ГБ", "512 МБ".
std::string Size(std::int64_t mb) {
  if (mb < 1024) {
    return std::format("{} МБ", mb);
  }
  const std::int64_t tenths = (mb * 10 + 512) / 1024;
  if (tenths >= 100 || tenths % 10 == 0) {
    return std::format("{} ГБ", (mb + 512) / 1024);
  }
  return std::format("{},{} ГБ", tenths / 10, tenths % 10);
}

// "3 с", "2 мин".
std::string Ago(std::int64_t seconds) {
  seconds = std::max<std::int64_t>(seconds, 0);
  return seconds < 120 ? std::format("{} с", seconds) : std::format("{} мин", seconds / 60);
}

std::string Join(const std::vector<std::string>& parts, std::string_view between) {
  std::string out;
  for (const std::string& part : parts) {
    if (!out.empty()) {
      out += between;
    }
    out += part;
  }
  return out;
}

std::string Upper(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c; });
  return out;
}

bool Base64(std::string_view text) {
  return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' ||
           c == '=';
  });
}

std::string WithoutCr(std::string_view text) {
  std::string out(text);
  std::erase(out, '\r');
  return out;
}

const ServerLook::Module* ModuleOf(const ServerLook& look, std::string_view id) {
  for (const ServerLook::Module& module : look.modules) {
    if (module.id == id) {
      return &module;
    }
  }
  return nullptr;
}

bool Installed(const ServerLook& look, std::string_view id) {
  const ServerLook::Module* module = ModuleOf(look, id);
  return module != nullptr && module->status != "off";
}

// packetlab is there with a domain: its installer isn't run again (it would take the domain away),
// only its protocols are asked for.
bool KeepMode(const ServerLook& look) { return look.packetlab && !look.packetlabDomain.empty(); }

std::string NameOf(const ServerLook& look, std::string_view id) {
  if (const ModuleInfo* info = FindModule(id)) {
    return std::string(info->name);
  }
  if (const ServerLook::Module* module = ModuleOf(look, id); module != nullptr && !module->name.empty()) {
    return module->name;
  }
  return std::string(id);
}

// "shadowsocks:8080" -> "shadowsocks на 8080".
std::string ForeignText(const std::vector<std::string>& foreign) {
  std::vector<std::string> parts;
  for (const std::string& inbound : foreign) {
    const std::size_t colon = inbound.find(':');
    if (colon == std::string::npos || inbound.substr(colon + 1) == "None") {
      parts.push_back(inbound.substr(0, colon));
    } else {
      parts.push_back(inbound.substr(0, colon) + " на " + inbound.substr(colon + 1));
    }
  }
  return Join(parts, ", ");
}

// The port is sing-box's because of an inbound the installer drops: it'll be free.
bool FreedByInstall(const ServerLook& look, std::string_view holder, int port) {
  if (holder != "sing-box" || KeepMode(look)) {
    return false;
  }
  const std::string tail = ":" + std::to_string(port);
  return std::any_of(look.foreign.begin(), look.foreign.end(),
                     [&tail](const std::string& inbound) { return inbound.ends_with(tail); });
}

const OwnChoice* ChoiceOf(const std::vector<OwnChoice>& choices, std::string_view key) {
  for (const OwnChoice& choice : choices) {
    if (choice.key == key) {
      return &choice;
    }
  }
  return nullptr;
}

bool ChoiceOn(const std::vector<OwnChoice>& choices, std::string_view key) {
  const OwnChoice* choice = ChoiceOf(choices, key);
  return choice != nullptr && choice->on && choice->can;
}

bool RealityModule(std::string_view id) { return id == "reality" || id == "anytls-reality"; }

const ServerLook::Site* SiteOf(const ServerLook& look, std::string_view module) {
  for (const ServerLook::Site& site : look.sites) {
    if (site.module == module) {
      return &site;
    }
  }
  return nullptr;
}

// The REALITY protocols to give another site to, each with the one it has ("reality:www.bing.com"):
// none unless asked for ("sites"), and not of a protocol that is to go.
std::vector<std::string> SitesToChange(const std::vector<OwnChoice>& choices) {
  std::vector<std::string> out;
  if (!ChoiceOn(choices, "sites")) {
    return out;
  }
  std::string_view rest = ChoiceOf(choices, "sites")->value;
  while (!rest.empty()) {
    const std::string_view pair = NextWord(rest, ',');
    if (ChoiceOn(choices, pair.substr(0, pair.find(':')))) {
      out.emplace_back(pair);
    }
  }
  return out;
}

OwnStep* StepOf(OwnFlow& flow, std::string_view key) {
  for (OwnStep& step : flow.steps) {
    if (step.key == key) {
      return &step;
    }
  }
  return nullptr;
}

void CloseRunning(OwnFlow& flow, OwnMark mark, std::int64_t now) {
  for (OwnStep& step : flow.steps) {
    if (step.mark == OwnMark::Running) {
      step.mark = mark;
      step.ended = now;
    }
  }
}

// What the server says while the look runs (nothing is changed but apt's package lists): key=value
// lines between "@@look 1" and "@@look end". stderr goes nowhere - a missing tool is a missing line.
constexpr std::string_view kLook = R"sh(#!/bin/sh
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export LC_ALL=C
exec 2>/dev/null

look() {
  echo "@@look 1"
  if [ -r /etc/os-release ]; then
    . /etc/os-release
    echo "os=${ID:-}"
    echo "ver=${VERSION_ID:-}"
    echo "pretty=${PRETTY_NAME:-}"
  fi
  echo "arch=$(uname -m)"
  echo "uid=$(id -u)"
  echo "kernel=$(uname -r)"
  echo "cpus=$(nproc)"
  echo "mem=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)"
  echo "disk=$(df -Pm / | awk 'NR == 2 {print $4}')"
  for p in t u; do
    ss -H "-l${p}np" | awk -v p="$p" '{n = split($4, a, ":"); u = $0; sub(/.*users:\(\("/, "", u); sub(/".*/, "", u); if (u == $0) u = "?"; print "listen=" p " " a[n] " " u}'
  done
  echo "sshports=$( { sshd -T | awk '$1 == "port" {print $2}'; ss -H -ltnp | awk '/"sshd"/ {n = split($4, a, ":"); print a[n]}'; systemctl show -p Listen ssh.socket | grep -o '[0-9]* (Stream)' | cut -d' ' -f1; } | grep -E '^[0-9]+$' | sort -un | tr '\n' ' ')"
  if command -v sing-box >/dev/null; then
    echo "singbox=$(sing-box version | awk 'NR == 1 {print $3}')"
    # Not the official package's: a build with Mieru (it knows the inbound, the official one doesn't),
    # or one put by hand - the client won't swap either for the package.
    t="$(mktemp)"
    printf '%s' '{"inbounds":[{"type":"mieru","tag":"t","listen":"127.0.0.1","listen_port":1,"transport":"TCP","users":[{"name":"t","password":"t"}]}]}' >"$t"
    if sing-box check -c "$t" >/dev/null; then
      echo "sbcustom=mieru"
    elif [ "$(command -v sing-box)" != /usr/bin/sing-box ] || ! dpkg -s sing-box >/dev/null; then
      echo "sbcustom=nodeb"
    fi
    rm -f "$t"
    # "?": a config that couldn't be read (no python3, comments in it) is not one with nothing foreign in it.
    if [ -e /etc/sing-box/config.json ]; then
      python3 -c 'import json; d = json.load(open("/etc/sing-box/config.json")); print("foreign=" + " ".join("%s:%s" % (i.get("type"), i.get("listen_port")) for i in d.get("inbounds", []) if not i.get("tag")))' || echo "foreign=?"
    fi
  fi
  if ! command -v ufw >/dev/null; then
    echo "ufw=none"
  elif ufw status | grep -q '^Status: active'; then
    echo "ufw=active"
    echo "ufwrules=$(ufw status | sed '1,/^--/d' | grep -v '(v6)' | grep -c .)"
  else
    echo "ufw=inactive"
  fi
  echo "cc=$(sysctl -n net.ipv4.tcp_congestion_control)"
  k="$(ls -1 /boot/vmlinuz-* | sed 's|.*/vmlinuz-||' | sort -V | tail -n1)"
  [ -z "$k" ] || [ "$k" = "$(uname -r)" ] || echo "reboot=1"
  if [ -f /etc/packetlab/meta.json ]; then
    echo "packetlab=1"
    python3 -c 'import json; m = json.load(open("/etc/packetlab/meta.json")); print("plref=" + str(m.get("ref") or "")); print("pldomain=" + str(m.get("domain") or ""))'
    command -v packetlab >/dev/null && packetlab state | sed 's/^/pl=/'
    # What REALITY looks like now: "near" - its site leads into this server's network (/22), "far" - into
    # another's, "gone" - it isn't there or has no TLS 1.3 (REALITY borrows its handshake: none without it).
    timeout 30 python3 - <<'PY'
import ipaddress, json, socket, ssl
m = json.load(open("/etc/packetlab/meta.json"))
own = ipaddress.ip_interface(str(m.get("ip")) + "/22")
def where(name):
    try:
        ips = {a[4][0] for a in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)}
        tls = ssl.create_default_context()
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((sorted(ips)[0], 443), 5) as s, tls.wrap_socket(s, server_hostname=name):
            pass
    except (OSError, ValueError):
        return "gone"
    return "near" if all(ipaddress.ip_address(i) in own.network and ipaddress.ip_address(i) != own.ip for i in ips) else "far"
for k in ("reality", "anytls-reality"):
    if m.get(k + "_sni"):
        print("site=%s %s %s" % (k, m[k + "_sni"], where(m[k + "_sni"])), flush=True)
PY
  fi
  if command -v apt-get >/dev/null; then
    timeout 60 apt-get update -qq >/dev/null
    s="$(apt-get -s upgrade)"
    echo "upgrades=$(printf '%s\n' "$s" | grep -c '^Inst ')"
    printf '%s\n' "$s" | grep -q '^Inst linux-image' && echo "kernelup=1"
  fi
  echo "@@look end"
}

look </dev/null
)sh";

// The client's key into root's authorized_keys, before the look - the password goes once.
constexpr std::string_view kAddKey = R"sh(
addkey() {
  umask 077
  mkdir -p "$HOME/.ssh" || return 1
  f="$HOME/.ssh/authorized_keys"
  if [ -f "$f" ] && grep -qxF "$KEY" "$f"; then
    echo "@@key had"
    return 0
  fi
  if [ -s "$f" ] && [ -n "$(tail -c1 "$f")" ]; then echo >>"$f"; fi
  echo "$KEY" >>"$f" || return 1
  echo "@@key added"
}
addkey </dev/null || echo "@@key failed"
)sh";

// The install, version 3: packetlab from one commit (install.sh with PL_REF, no domain, no
// questions - there is no terminal over ssh), sing-box up to the client's own when asked (core), then
// each protocol the user picked, one by one, then
// its own `packetlab outbounds` - the client's side, the server field made the address the client
// dials. Every step says itself ("@@sov step <key>"), and between two steps the script looks for
// the client's stop (a file a second ssh puts). packetlab with a domain already there is left as
// it is: only its protocols. The whole of it is one function read before it runs, its stdin on
// /dev/null: apt or dpkg reading stdin would eat the script's own text.
constexpr std::string_view kInstall = R"sh(#!/bin/sh
set -u
exec 2>&1
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
REF=4212b032703a8dfab250876c7abe78af19692f1b
ADDR="${ADDR:?}"
MODS="${SOV_MODS:-}"
DROP="${SOV_DROP:-}"
SNI="${SOV_SNI:-}"
SNI_NET="${SOV_SNI_NET:-}"
SITES="${SOV_SITES:-}"
HA=/etc/haproxy/haproxy.cfg
CORE="${SOV_CORE:-}"
CORE_DIR=/var/lib/sovereign/core
RAW="https://raw.githubusercontent.com/sovereignbrains-usa/packetlab/$REF"
STOP=/run/sovereign-install.stop
key=check
said=0
work=

say() { echo "@@sov $*"; }

# A step begins - unless the client asked to stop: then it stops between two steps. The stop names its
# run (own_flow.h StopLine): one put before this script began counts, one left by another run doesn't.
go() {
  if [ -n "${SOV_RUN:-}" ] && [ "$(cat "$STOP" 2>/dev/null)" = "$SOV_RUN" ]; then
    rm -f "$STOP"
    said=1
    say stopped "$1"
    exit 3
  fi
  key=$1
  say step "$1"
}
stop() { said=1; say fail "$key"; exit 1; }
fail() { say why "$1"; stop; }

finish() {
  code=$?
  [ -z "$work" ] || rm -rf "$work"
  if [ "$code" != 0 ] && [ "$said" = 0 ]; then say fail "$key"; fi
  exit "$code"
}

# A module's line from packetlab state: id, status, can, port/proto, name - tabs between.
state() { packetlab state </dev/null 2>/dev/null | awk -F '\t' -v m="$1" '$1 == m' | head -n1; }
field() { printf '%s\n' "$1" | cut -f "$2"; }
# packetlab's "blocked" is up with ufw not allowing its port - with ufw off nothing is closed.
status() {
  v="$(field "$1" 2)"
  if [ "$v" = blocked ] && ! ufw status 2>/dev/null | grep -q '^Status: active'; then v=up; fi
  printf '%s\n' "$v"
}

# Does the name lead, from this server, into its network (SOV_SNI_NET: the address the client
# dials, /22) and only there, not to the server itself? REALITY dials its site from here, and the
# client's own resolver may have been its VPN's (fake addresses) or another country's.
near() {
  [ -n "$SNI_NET" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$1" "$SNI_NET" <<'PY'
import ipaddress, socket, sys
name, net = sys.argv[1:3]
own = ipaddress.ip_interface(net)
try:
    ips = {a[4][0] for a in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)}
except OSError:
    sys.exit(1)
far = [ip for ip in ips if ipaddress.ip_address(ip) not in own.network or ipaddress.ip_address(ip) == own.ip]
print(name + ": " + ", ".join(sorted(ips)), file=sys.stderr)
sys.exit(1 if not ips or far else 0)
PY
}

# REALITY's site: the first of the client's picks (SOV_SNI: sites next to this server on its network,
# best first) no other protocol on 443 has already, that leads into this server's network from here
# and answers this server with TLS 1.3 and a certificate good for its name. None: packetlab's own
# default stays.
target() {
  for d in $(printf '%s' "$SNI" | tr ',' ' '); do
    if grep -qF "req.ssl_sni -i $d " "$HA" 2>/dev/null; then
      echo "$d: another protocol on 443 has it" >&2
      continue
    fi
    if ! near "$d"; then
      echo "$d: not in $SNI_NET from here" >&2
      continue
    fi
    if command -v openssl >/dev/null 2>&1 &&
      ! timeout 8 openssl s_client -connect "$d:443" -servername "$d" -tls1_3 -verify_return_error \
        -verify_hostname "$d" </dev/null >/dev/null 2>&1; then
      echo "$d: no TLS 1.3 with a good certificate from here" >&2
      continue
    fi
    printf '%s\n' "$d"
    return 0
  done
  return 1
}

# A key into packetlab's meta.json, as its own pl_meta_set writes it.
meta() {
  python3 - "$1" "$2" <<'PY'
import json, sys
path = "/etc/packetlab/meta.json"
key, value = sys.argv[1:3]
with open(path, encoding="utf-8") as f:
    d = json.load(f)
d[key] = value
with open(path, "w", encoding="utf-8") as f:
    json.dump(d, f, indent=2, ensure_ascii=False)
PY
}
)sh"
                                    // MSVC takes one literal up to 16 KB (C2026): the script goes on in the next.
                                    R"sh(
sbver() { "${1:-sing-box}" version 2>/dev/null | awk 'NR == 1 {print $3}'; }

# sing-box itself up to the client's version (SOV_CORE): the official .deb from GitHub, held to the
# sha256 GitHub gives for it, the server's config checked by the new binary before anything changes.
# The swap and the restart run apart from this ssh (systemd-run): the restart cuts the VPN through
# this server for a few seconds, this ssh too if it goes that way, and the swap must end either way -
# a new one that doesn't come up as the old one did (active, the same ports) is put back. "Повторить"
# finds it done ("from" and "result" stay) or still going, and waits. Only the official package is
# swapped: a build with Mieru or one put by hand is left as it is.
core() {
  if systemctl is-active -q sovereign-core 2>/dev/null; then
    echo "sing-box: the update begun before still goes"
  else
    have="$(sbver)"
    if [ -z "$have" ]; then
      say skip core "sing-box не стоит"
      return 0
    fi
    if [ "$have" = "$CORE" ]; then
      if [ "$(cat "$CORE_DIR/result" 2>/dev/null)" = ok ] && [ -n "$(find "$CORE_DIR/result" -mmin -60 2>/dev/null)" ]; then
        say ok core "$(cat "$CORE_DIR/from" 2>/dev/null) → $CORE"
      else
        say skip core "уже $CORE"
      fi
      return 0
    fi
    if dpkg --compare-versions "$have" gt "$CORE" 2>/dev/null; then
      say skip core "на сервере новее: $have"
      return 0
    fi
    printf '%s' '{"inbounds":[{"type":"mieru","tag":"t","listen":"127.0.0.1","listen_port":1,"transport":"TCP","users":[{"name":"t","password":"t"}]}]}' >"$work/mieru.json"
    if sing-box check -c "$work/mieru.json" >/dev/null 2>&1; then
      say skip core "sing-box $have собран с Mieru — не трогаю"
      return 0
    fi
    if [ "$(command -v sing-box)" != /usr/bin/sing-box ] || ! dpkg -s sing-box >/dev/null 2>&1; then
      say skip core "sing-box $have поставлен не пакетом — не трогаю"
      return 0
    fi
    command -v curl >/dev/null 2>&1 || { say warn core "нет curl, нечем скачать"; return 0; }
    free="$(df -Pm /var/lib | awk 'NR == 2 {print $4}')"
    [ "${free:-0}" -ge 400 ] 2>/dev/null || { say warn core "на диске меньше 400 МБ"; return 0; }
    rm -rf "$CORE_DIR"
    mkdir -p "$CORE_DIR" && chmod 700 "$CORE_DIR" || { say warn core "не создать $CORE_DIR"; return 0; }
    printf '%s\n' "$have" >"$CORE_DIR/from"
    name="sing-box_${CORE}_linux_amd64.deb"
    echo "sing-box $have -> $CORE: $name"
    curl -fsSL --retry 3 -o "$CORE_DIR/sing-box.deb" "https://github.com/SagerNet/sing-box/releases/download/v$CORE/$name" ||
      { say warn core "$name не скачался с GitHub"; return 0; }
    want="$(curl -fsSL "https://api.github.com/repos/SagerNet/sing-box/releases/tags/v$CORE" 2>/dev/null |
      python3 -c 'import json, sys; print(next((a.get("digest") or "" for a in json.load(sys.stdin).get("assets", []) if a.get("name") == sys.argv[1]), ""))' "$name" 2>/dev/null)"
    got="sha256:$(sha256sum "$CORE_DIR/sing-box.deb" | cut -d' ' -f1)"
    case "$want" in
      sha256:*) [ "$want" = "$got" ] || { say warn core "$name не совпал с суммой на GitHub"; return 0; } ;;
      *) echo "no sha256 for $name from GitHub's API: HTTPS alone" ;;
    esac
    mkdir "$CORE_DIR/x" && dpkg-deb -x "$CORE_DIR/sing-box.deb" "$CORE_DIR/x" ||
      { say warn core "$name не распаковался"; return 0; }
    [ "$(sbver "$CORE_DIR/x/usr/bin/sing-box")" = "$CORE" ] || { say warn core "в $name не sing-box $CORE"; return 0; }
    if ! "$CORE_DIR/x/usr/bin/sing-box" -D /var/lib/sing-box -C /etc/sing-box check >"$CORE_DIR/check" 2>&1; then
      say warn core "новый не принимает конфиг сервера: $(head -n2 "$CORE_DIR/check" | tr '\n' ' ' | cut -c1-200)"
      return 0
    fi
    rm -rf "$CORE_DIR/x"
    cp -p /usr/bin/sing-box "$CORE_DIR/sing-box.old" || { say warn core "копию прежнего не сделать"; return 0; }
    cat >"$CORE_DIR/swap.sh" <<'SWAP'
#!/bin/sh
# Sovereign, apart from its install's ssh: sing-box's package in, the service restarted, the old
# binary back if the new one doesn't come up as the old one did. The end goes into "result".
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
d="$(dirname "$0")"
exec >>"$d/log" 2>&1 </dev/null
# "As the old one did": active, listening on its inbounds' ports. Only those: ss -l shows sing-box's
# own UDP sockets out too, on ports of the moment (10240-65535 after packetlab's tuning).
want="$(python3 -c 'import glob, json
p = set()
for f in glob.glob("/etc/sing-box/*.json"):
    try:
        p.update(str(i["listen_port"]) for i in json.load(open(f)).get("inbounds") or [] if isinstance(i.get("listen_port"), int))
    except Exception:
        pass
print(" ".join(sorted(p)))' 2>/dev/null)"
ports() {
  ss -H -lntup | awk -v w=" $want " '/"sing-box"/ {p = $5; sub(/.*:/, "", p); if (index(w, " " p " ")) print $1, $5}' |
    sort -u
}
before="$(ports)"
echo "listening before: $(echo $before)"
said() { journalctl -u sing-box -n 2 --no-pager -o cat 2>/dev/null | tr '\n' ' ' | cut -c1-200; }
end() {
  rm -f "$d/sing-box.deb"
  case "$*" in lost*) ;; *) rm -f "$d/sing-box.old" ;; esac  # lost: the old binary kept for a hand
  printf '%s\n' "$*" >"$d/result.new"
  mv -f "$d/result.new" "$d/result"
  exit 0
}
up() {
  i=0
  while [ "$i" -lt 20 ]; do
    sleep 1
    i=$((i + 1))
    systemctl is-active -q sing-box && { [ -z "$before" ] || [ "$(ports)" = "$before" ]; } && return 0
  done
  return 1
}
back() {
  echo "the old sing-box back: $1"
  { cp -p "$d/sing-box.old" /usr/bin/sing-box.sovereign && mv -f /usr/bin/sing-box.sovereign /usr/bin/sing-box; } ||
    end "lost $1, и прежний sing-box не вернуть"
  systemctl restart sing-box
  up || end "lost $1; прежний вернул, но и он не поднялся: $(said)"
  end "back $1"
}
ver() { /usr/bin/sing-box version 2>/dev/null | awk 'NR == 1 {print $3}'; }
echo "installing $(basename "$1")"
# dpkg may hold this version for installed already (an earlier try put the old binary back by hand):
# apt left to itself would touch nothing, and the old one restarted would pass for the new.
DEBIAN_FRONTEND=noninteractive apt-get install --reinstall -y -qq -o DPkg::Lock::Timeout=120 \
  -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$1" || back "пакет не встал"
[ "$(ver)" = "$2" ] || DEBIAN_FRONTEND=noninteractive dpkg -i --force-confdef --force-confold "$1" ||
  back "пакет не встал"
[ "$(ver)" = "$2" ] || back "пакет встал, а sing-box прежний"
systemctl restart sing-box || back "sing-box не перезапустился: $(said)"
up || back "новый не поднялся как прежний: $(said)"
echo "sing-box $(ver) is up"
end ok
SWAP
    systemctl reset-failed sovereign-core >/dev/null 2>&1
    systemd-run --quiet --unit=sovereign-core --collect /bin/sh "$CORE_DIR/swap.sh" "$CORE_DIR/sing-box.deb" "$CORE" ||
      { say warn core "systemd-run не запустил обновление"; return 0; }
    echo "sing-box restarts in a moment: the VPN through this server drops for a few seconds"
  fi
  n=0
  i=0
  while [ ! -f "$CORE_DIR/result" ] && [ "$i" -lt 180 ]; do
    sleep 1
    i=$((i + 1))
    if [ -f "$CORE_DIR/log" ]; then
      m="$(wc -l <"$CORE_DIR/log")"
      [ "$m" -le "$n" ] || sed -n "$((n + 1)),${m}p" "$CORE_DIR/log"
      n=$m
    fi
  done
  [ ! -f "$CORE_DIR/log" ] || sed -n "$((n + 1)),\$p" "$CORE_DIR/log"
  [ -f "$CORE_DIR/result" ] || fail "sing-box обновляется дольше трёх минут: смотри journalctl -u sovereign-core"
  r="$(cat "$CORE_DIR/result")"
  from="$(cat "$CORE_DIR/from" 2>/dev/null)"
  case "$r" in
    ok) say ok core "$from → $CORE" ;;
    back\ *) say warn core "вернул $from — ${r#back }" ;;
    *) fail "sing-box не работает: ${r#lost }" ;;
  esac
}
)sh"
                                    R"sh(
# packetlab's outbounds ($1) as the client's config ($2), the server field made the address the client
# dials; REALITY's names changed on the way (old=new ...). Says its Hysteria2 port, its TCP ports, how many.
client() {
  python3 - "$ADDR" "$@" <<'PY'
import json, sys
addr, src, dst = sys.argv[1:4]
names = dict(pair.split("=", 1) for pair in sys.argv[4:])
keep = []
with open(src, encoding="utf-8") as f:
    every = json.load(f).get("outbounds", [])
for o in every:
    kind = o.get("type")
    if kind not in ("hysteria2", "vless", "anytls") or o.get("detour"):
        continue
    if kind == "hysteria2" and (o.get("obfs") or {}).get("type") != "salamander":
        print("left out %s: its obfs is not salamander" % o.get("tag"), file=sys.stderr)
        continue
    tls = o.get("tls") or {}
    if tls.get("reality") and tls.get("server_name") in names:
        tls["server_name"] = names[tls["server_name"]]
    o["server"] = addr
    keep.append(o)
with open(dst, "w", encoding="utf-8") as f:
    json.dump({"outbounds": keep}, f, ensure_ascii=False, indent=2)
udp = [o["server_port"] for o in keep if o["type"] == "hysteria2" and o.get("server_port")]
tcp = sorted({int(o["server_port"]) for o in keep if o["type"] != "hysteria2" and o.get("server_port")})
print(udp[0] if udp else 0, ",".join(map(str, tcp)) or "-", len(keep))
PY
}

# The client's config out: twice when REALITY's site changes (sites), the last one counts.
give() {
  say config
  cat "$1"
  echo
  say end
}

# One REALITY's site changed in the copies in $1: its inbound, its names for haproxy, packetlab's meta.
# The keys, the ports and the users stay. Not what it should be there: nothing written, not 0.
resite() {
  python3 - "$@" <<'PY'
import json, sys
d, m, old, new = sys.argv[1:5]
def load(name):
    with open(d + "/" + name, encoding="utf-8") as f:
        return json.load(f)
def save(name, value):
    with open(d + "/" + name, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=False)
config, meta = load("config.json"), load("meta.json")
mine = [i for i in config["inbounds"] if i.get("tag") == m + "-in"]
if len(mine) != 1 or mine[0]["tls"].get("server_name") != old:
    sys.exit("%s: no inbound that looks like %s" % (m, old))
mine[0]["tls"]["server_name"] = new
mine[0]["tls"]["reality"]["handshake"]["server"] = new
with open(d + "/haproxy.cfg", encoding="utf-8") as f:
    lines = f.read().split("\n")
was, now, hits = "req.ssl_sni -i %s " % old, "req.ssl_sni -i %s " % new, 0
for n, line in enumerate(lines):
    if line.rstrip().endswith("# packetlab:" + m) and was in line:
        lines[n] = line.replace(was, now)
        hits += 1
if not hits:
    sys.exit("%s: haproxy has no rule for %s" % (m, old))
meta[m + "_sni"] = meta[m + "_target"] = new
with open(d + "/haproxy.cfg", "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
save("config.json", config)
save("meta.json", meta)
PY
}

# The three files from $1 in their places, each by a rename, and both services with them.
place() {
  for f in sing-box/config.json haproxy/haproxy.cfg packetlab/meta.json; do
    cp -p "$1/${f#*/}" "/etc/$f.sovereign" && mv -f "/etc/$f.sovereign" "/etc/$f" || return 1
  done
  systemctl reload haproxy </dev/null && systemctl restart sing-box </dev/null
}

# Does REALITY let a client in by the site it has now, and out to the internet? A real connection from
# here to haproxy, as the client's: probe makes its config ($2) of the client's ($1), through dials by
# one of the two ($1: vless or anytls).
probe() {
  python3 - "$@" <<'PY'
import json, sys
out = {}
for o in json.load(open(sys.argv[1], encoding="utf-8"))["outbounds"]:
    if (o.get("tls") or {}).get("reality") and o.get("server_port") == 443:
        out[o["type"]] = dict(o, tag=o["type"], server="127.0.0.1")
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump({"log": {"level": "error"}, "outbounds": list(out.values())}, f)
PY
}
through() {
  i=0
  while [ "$i" -lt 4 ]; do
    i=$((i + 1))
    sleep 1
    for u in https://www.gstatic.com/generate_204 http://cp.cloudflare.com/; do
      timeout 6 sing-box tools fetch -D "$w" -c "$w/probe.json" -o "$1" "$u" >/dev/null 2>"$w/err" </dev/null && return 0
    done
  done
  echo "$1: $(tr '\n' ' ' <"$w/err" | cut -c1-200)"
  return 1
}

# REALITY that is up already given a site next to this server (SOV_SITES: module:the site it has). One
# that has another by now ("Повторить") is left. All of it is made in copies and checked first; the
# client's new config goes out before the change: its ssh may come through this very REALITY, and with
# the old name it wouldn't get back in. Then the files, the services, a connection by each new name -
# and all of it put back when one doesn't go through. The files as they were stay in $w/old.
sites() {
  w=/var/lib/sovereign/sites
  rm -rf "$w"
  mkdir -p "$w/old" && chmod 700 "$w" &&
    cp -p /etc/sing-box/config.json /etc/haproxy/haproxy.cfg /etc/packetlab/meta.json "$w/old/" &&
    cp -p "$w/old/config.json" "$w/old/haproxy.cfg" "$w/old/meta.json" "$w/" ||
    { say warn sites "копии конфигов не сделать, сайт прежний"; return 0; }
  names=
  kinds=
  told=
  had=
  none=
  for p in $(printf '%s' "$SITES" | tr ',' ' '); do
    m="${p%%:*}"
    old="${p#*:}"
    now="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get(sys.argv[2] + "_sni") or "")' "$w/meta.json" "$m")"
    if [ "$now" != "$old" ]; then
      echo "$m: looks like $now, not $old"
      had="$had${had:+, }$now"
      continue
    fi
    if ! t="$(HA="$w/haproxy.cfg" && target)"; then
      none="$none${none:+, }$old"
      continue
    fi
    resite "$w" "$m" "$old" "$t" || { say warn sites "конфиг сервера не такой, как у packetlab: не трогаю"; return 0; }
    echo "$m: $old -> $t"
    names="$names $old=$t"
    told="$told${told:+, }$old → $t"
    case "$m" in reality) kinds="$kinds vless" ;; *) kinds="$kinds anytls" ;; esac
  done
  if [ -z "$names" ]; then
    if [ -n "$none" ]; then
      say warn sites "подходящего соседа не нашлось, сайт прежний: $none"
    else
      say skip sites "уже сменён: ${had:-нечего менять}"
    fi
    return 0
  fi
  sing-box -D /var/lib/sing-box check -c "$w/config.json" </dev/null && haproxy -c -f "$w/haproxy.cfg" </dev/null ||
    { say warn sites "новые конфиги не прошли проверку, сайт прежний"; return 0; }
  packetlab outbounds >"$w/all.json" </dev/null && client "$w/all.json" "$w/client.json" $names >/dev/null &&
    probe "$w/client.json" "$w/probe.json" ||
    { say warn sites "новую конфигурацию для клиента не собрать, сайт прежний"; return 0; }
  give "$w/client.json"
  echo "sing-box restarts in a moment: the VPN through this server drops for a few seconds"
  sleep 4
  bad=
  if place "$w"; then
    for k in $kinds; do
      through "$k" || bad="$bad${bad:+, }$k"
    done
  else
    bad=services
  fi
  # The copies hold the keys: only the ones as they were are kept.
  rm -f "$w"/*.json "$w/haproxy.cfg" "$w/err"
  if [ -z "$bad" ]; then
    systemctl try-restart packetlab-sub </dev/null >/dev/null 2>&1
    say ok sites "$told${none:+; соседа не нашлось вместо $none}"
    return 0
  fi
  echo "not through ($bad): the old site back"
  place "$w/old" || fail "сайт не сменился, и прежние конфиги не вернуть: они лежат в $w/old"
  sleep 2
  systemctl is-active -q sing-box && systemctl is-active -q haproxy || fail "сайт не сменился, а sing-box с прежним не поднялся"
  say warn sites "с новым сайтом REALITY не пропускает, вернул прежний"
}
)sh"
                                    R"sh(
main() {
  go check
  [ "$(id -u)" = 0 ] || fail "Нужен вход под root"
  [ -r /etc/os-release ] || fail "Не понять, что за система: нет /etc/os-release"
  . /etc/os-release
  [ "${ID:-}" = debian ] || fail "Система ${PRETTY_NAME:-неизвестная}: packetlab ставится только на Debian (лучше 13)"
  [ "${VERSION_ID:-0}" -ge 12 ] 2>/dev/null || fail "Debian ${VERSION_ID:-без номера}: нужен 12 или новее, лучше 13"
  [ "$(uname -m)" = x86_64 ] || fail "Процессор $(uname -m): packetlab ставится только на x86_64"
  command -v systemctl >/dev/null 2>&1 || fail "Нет systemd"
  command -v ss >/dev/null 2>&1 || fail "Нет ss (пакет iproute2)"
  case "$MODS,$DROP" in *[!a-z0-9,-]*) fail "Список протоколов не разобрать" ;; esac
  case "$SNI$SNI_NET" in *[!a-z0-9./,-]*) fail "Список сайтов для REALITY не разобрать" ;; esac
  case "$SITES" in *[!a-z0-9.:,-]*) fail "Прежние сайты REALITY не разобрать" ;; esac
  case "$CORE" in *[!a-z0-9.-]*) fail "Версию sing-box не разобрать" ;; esac
  [ -n "$MODS" ] || fail "Не выбран ни один протокол"
  t="$(ss -H -ltnp 'sport = :443' 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | grep -vx haproxy | head -n1)"
  [ -z "$t" ] || fail "Порт 443/TCP занят программой $t: на нём будет haproxy packetlab — освободи порт"
  mode=fresh
  domain=
  if [ -f /etc/packetlab/meta.json ]; then
    mode=again
    domain="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("domain") or "")' /etc/packetlab/meta.json 2>/dev/null)"
    [ -z "$domain" ] || mode=keep
  fi
  echo "packetlab on the server: $mode"
  work="$(mktemp -d)" || fail "Не создать временную папку"

  if [ "$mode" != keep ]; then
    go fetch
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --retry 3 -o "$work/install.sh" "$RAW/install.sh"
    elif command -v wget >/dev/null 2>&1; then
      wget -q -O "$work/install.sh" "$RAW/install.sh"
    else
      fail "Нет ни curl, ни wget: нечем скачать packetlab"
    fi || fail "packetlab не скачался: сервер не достаёт до raw.githubusercontent.com"
    head -n1 "$work/install.sh" | grep -q '^#!/usr/bin/env bash' || fail "Вместо установщика packetlab пришло что-то другое"
    command -v bash >/dev/null 2>&1 || fail "Нет bash"

    go base
    # Its own last line ("✗ ...") is the reason the page shows.
    PL_REF="$REF" PL_NO_DOMAIN=1 PL_YES=1 PL_UPGRADE="${SOV_UPGRADE:-0}" PL_UFW="${SOV_UFW:-keep}" \
      PL_TUNE="${SOV_TUNE:-1}" bash "$work/install.sh" </dev/null || stop
  else
    echo "packetlab is set up with the domain $domain: left as it is"
  fi
  command -v packetlab >/dev/null 2>&1 || fail "packetlab не встал: команды packetlab нет"
  packetlab state >/dev/null 2>&1 </dev/null ||
    fail "packetlab на сервере старый, без команды state: обнови его (install.sh) и повтори"

  if [ -n "$CORE" ]; then
    go core
    core
  fi

  for m in $(printf '%s' "$DROP" | tr ',' ' '); do
    go "drop:$m"
    s="$(state "$m")"
    if [ -z "$s" ] || [ "$(field "$s" 2)" = off ]; then
      say skip "drop:$m" "и так не стоит"
      continue
    fi
    packetlab remove "$m" </dev/null || fail "$(field "$s" 5) не убрался"
    say ok "drop:$m"
  done

  for m in $(printf '%s' "$MODS" | tr ',' ' '); do
    go "$m"
    s="$(state "$m")"
    [ -n "$s" ] || fail "В packetlab нет протокола $m"
    st="$(status "$s")"
    if [ "$st" = up ]; then
      say skip "$m" "уже стоит и работает"
      continue
    fi
    if [ "$st" != off ]; then
      echo "$m: $st, putting it again"
      packetlab remove "$m" </dev/null || fail "$(field "$s" 5): состояние $st, и убрать его не вышло"
      s="$(state "$m")"
    fi
    [ "$(field "$s" 3)" = 1 ] ||
      fail "$(field "$s" 5) на этом сервере не поставить: нужен домен или занят порт $(field "$s" 4)"
    t=
    case "$m" in
      reality | anytls-reality)
        if [ -n "$SNI" ]; then
          if t="$(target)"; then
            meta "${m}_target" "$t" || fail "Сайт для $(field "$s" 5) не записать в /etc/packetlab/meta.json"
            echo "$m: looks like $t"
          else
            t=
            echo "$m: none of $SNI will do, packetlab's own site"
          fi
        fi
        ;;
    esac
    packetlab install "$m" </dev/null || stop
    s="$(state "$m")"
    st="$(status "$s")"
    case "$st" in
      up) if [ -n "$t" ]; then say ok "$m" "выглядит как $t"; else say ok "$m"; fi ;;
      blocked) say warn "$m" "стоит, но firewall закрывает его порт $(field "$s" 4)" ;;
      *) fail "$(field "$s" 5) поставлен, но не работает (состояние ${st:-неизвестно})" ;;
    esac
  done

  if [ -n "$SITES" ]; then
    go sites
    sites
  fi

  go verify
  systemctl is-active -q sing-box ||
    fail "sing-box не запущен: $(journalctl -u sing-box -n 3 --no-pager -o cat 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
  packetlab outbounds >"$work/all.json" </dev/null || fail "packetlab не выдал ни одного протокола для клиента"
  got="$(client "$work/all.json" "$work/client.json")" || fail "Ответ packetlab не разобрать"
  set -- $got
  [ "$#" = 3 ] || fail "Ответ packetlab не разобрать"
  [ "$3" -gt 0 ] || fail "На сервере не встал ни один протокол, который понимает клиент"
  if [ "$1" != 0 ]; then
    ss -H -lunp "sport = :$1" | grep -q '"sing-box"' || fail "Hysteria2 в конфиге, но sing-box не слушает $1/UDP"
  fi
  # Every TCP port the client will dial: 443 is haproxy's, and so is the spare one (2053); any
  # other a module's own.
  for p in $(printf '%s' "$2" | tr ',' ' '); do
    [ "$p" != - ] || continue
    if [ "$p" = 443 ]; then
      ss -H -ltnp "sport = :443" | grep -q '"haproxy"' || fail "haproxy не слушает 443/TCP: REALITY и AnyTLS не дойдут"
    else
      ss -H -ltn "sport = :$p" | grep -q . || fail "В конфиге порт $p/TCP, но на сервере его никто не слушает"
    fi
  done
  go config
  give "$work/client.json"
  say done
}

trap finish EXIT
main </dev/null
)sh";

// The launch around it (InstallInput): the script written with its line's values (export -p quotes
// them) as run.sh and started as systemd's sovereign-install, its output into a file; then the
// follow. One at a time: one begun before (its ssh cut, the client gave up) is waited for. HOME
// isn't set for a service; nothing in packetlab reads the ssh session (its ssh ports: ss, sshd -T).
// KillMode=process: what the run starts outlives it, as under ssh.
constexpr std::string_view kLaunchHead = R"sh(set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
D=/var/lib/sovereign/install
nope() { echo "@@sov step check"; echo "@@sov why $1"; echo "@@sov fail check"; exit 1; }
[ "$(id -u)" = 0 ] || nope "Нужен вход под root"
command -v systemd-run >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1 || nope "Нет systemd"
case "${SOV_RUN:-}" in "" | *[!a-z0-9]*) nope "У установки нет имени" ;; esac
umask 077
mkdir -p "$D" && chmod 700 "$D" || nope "Не создать папку $D"
# Asked thrice before it's over: systemd re-executing itself (its package in an upgrade) or a bus
# restarted answers nothing for a moment.
running() {
  for t in 1 2 3; do
    systemctl is-active -q sovereign-install </dev/null && return 0
    [ "$t" = 3 ] || sleep 1
  done
  return 1
}
i=0
while running; do
  [ "$i" != 0 ] || echo "an install begun before is still going: waiting for its end"
  i=$((i + 1))
  [ "$i" -le 600 ] || nope "Прежняя установка на сервере идёт уже больше 20 минут: дождись её конца"
  if [ "$(cat /run/sovereign-install.stop 2>/dev/null)" = "$SOV_RUN" ]; then
    rm -f /run/sovereign-install.stop
    echo "@@sov stopped check"
    exit 3
  fi
  sleep 2
done
{
  echo "exec >>$D/out 2>&1 </dev/null"
  echo 'export HOME="${HOME:-/root}"'
  export -p | grep -E '^export (ADDR|SOV_[A-Z_]+)='
  cat <<'SOVEREIGN_INSTALL_END'
)sh";
constexpr std::string_view kLaunchTail = R"sh(SOVEREIGN_INSTALL_END
} >"$D/run.sh" || nope "Не записать $D/run.sh"
: >"$D/out" || nope "Не записать $D/out"
printf '%s\n' "$SOV_RUN" >"$D/id"
systemd-run --quiet --unit=sovereign-install --collect -p KillMode=process sh "$D/run.sh" </dev/null ||
  nope "systemd-run не запустил установку"
)sh";

// The follow (FollowInput; the launch's end): the run's file from the line after SOV_FROM, whole
// lines only (one still being written waits for its end), until the run is over. A later ssh finds
// the run by its name. The file stays (root's, 0600, in a 0700 folder; nothing in it the server
// doesn't hold anyway) until the next install empties it: a follow whose ssh is gone lives on until
// it writes (15.12.2026: one removed the file before the new one had read the run's last lines).
constexpr std::string_view kFollow = R"sh(set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
D=/var/lib/sovereign/install
RUN="${SOV_RUN:-}"
n="${SOV_FROM:-0}"
case "$RUN" in "" | *[!a-z0-9]*) RUN=- ;; esac
case "$n" in "" | *[!0-9]*) n=0 ;; esac
if [ "$(cat "$D/id" 2>/dev/null)" != "$RUN" ] || [ ! -f "$D/out" ]; then
  echo "@@sov lost"
  exit 0
fi
# Asked thrice before it's over: systemd re-executing itself (its package in an upgrade) or a bus
# restarted answers nothing for a moment, and the install read as cut off went on by itself.
running() {
  for t in 1 2 3; do
    systemctl is-active -q sovereign-install </dev/null && return 0
    [ "$t" = 3 ] || sleep 1
  done
  return 1
}
echo "@@sov run $RUN"
while :; do
  running
  alive=$?
  total="$(wc -l 2>/dev/null <"$D/out")" || total=$n
  if [ "$total" -gt "$n" ] 2>/dev/null; then
    tail -n "+$((n + 1))" "$D/out" | head -n "$((total - n))" || exit 0
    n=$total
  fi
  [ "$alive" = 0 ] || break
  sleep 1
done
)sh";

UiOwnRow Row(OwnMark mark, std::string_view title, std::string_view detail = {}, std::string_view value = {}) {
  return {static_cast<int>(mark), WidenUtf8(title), WidenUtf8(detail), WidenUtf8(value)};
}

std::string Login(const OwnServer& server) { return server.sshUser + "@" + server.host; }

std::string PortText(const OwnServer& server) { return std::format("порт {}", server.sshPort); }

// The install's steps as rows: a dot, the name, what the server said last under the one that runs, the time.
void StepRows(const OwnFlow& flow, std::int64_t now, UiOwnFlow& ui) {
  for (const OwnStep& step : flow.steps) {
    std::string detail = step.detail;
    if (step.mark == OwnMark::Running && detail.empty() && !flow.tail.empty()) {
      detail = flow.tail.back().substr(0, 160);
    }
    if (step.mark == OwnMark::Fail && step.key == flow.failedKey && !flow.why.empty()) {
      detail = flow.why;
    }
    std::string value;
    if (step.started > 0) {
      value = Clock((step.ended > 0 ? step.ended : now) - step.started);
    }
    ui.rows.push_back(Row(step.mark, step.name, detail, value));
  }
}

void LogOf(const OwnFlow& flow, std::int64_t now, UiOwnFlow& ui) {
  ui.logHead = flow.lines == 0 ? std::wstring(L"Журнал сервера · строк ещё нет")
                               : WidenUtf8(std::format("Журнал сервера · {} {}, последняя {} назад", flow.lines,
                                                       Plural(flow.lines, "строка", "строки", "строк"),
                                                       Ago(now - flow.lastLineAt)));
  ui.log = WidenUtf8(Join(flow.tail, "\n"));
}

}  // namespace

std::string Holder(const ServerLook& look, std::string_view proto, int port) {
  for (const ServerLook::Listener& listener : look.listening) {
    if (listener.proto == proto && listener.port == port) {
      return listener.program;
    }
  }
  return {};
}

std::vector<std::string> InstalledProtocols() { return {"packetlab", std::format("script-{}", kOwnScriptVersion)}; }

std::string ServerNames(std::string_view outbounds) {
  const nlohmann::json json = nlohmann::json::parse(outbounds, nullptr, /*allow_exceptions=*/false);
  std::string names;
  if (!json.is_object() || !json.contains("outbounds") || !json["outbounds"].is_array()) {
    return names;
  }
  for (const auto& outbound : json["outbounds"]) {
    if (outbound.is_object() && outbound.contains("tag") && outbound["tag"].is_string()) {
      names += (names.empty() ? "" : ", ") + outbound["tag"].get<std::string>();
    }
  }
  return names;
}

std::string_view PacketlabRef() { return kRef; }

std::string_view CoreVersion() { return kCore; }

bool CoreOlder(std::string_view server, std::string_view client) {
  const CoreNumber have = ParseCore(server);
  const CoreNumber want = ParseCore(client);
  if (!have.ok || !want.ok) {
    return false;
  }
  return have.part != want.part ? have.part < want.part : have.pre && !want.pre;
}

// A checkout with CRLF (git's autocrlf on Windows) would put a CR at the end of every line of the
// raw strings - and sh reads "fi\r" as a word, not "fi". The scripts go out with LF whatever the checkout.
std::string_view LookScript() {
  static const std::string script = WithoutCr(kLook);
  return script;
}

namespace {

// The client's key's line as it goes into the script between quotes: "<type> <base64> sovereign"
// and nothing else, so nothing in it can end the quotes. "": it isn't one.
std::string_view KeyLine(std::string_view publicKey) {
  const std::string_view key = TrimRight(publicKey);
  constexpr std::string_view kTail = " sovereign";
  for (const std::string_view head : {std::string_view("ecdsa-sha2-nistp256 "), std::string_view("ssh-ed25519 ")}) {
    if (key.starts_with(head) && key.ends_with(kTail) && key.size() > head.size() + kTail.size() &&
        Base64(key.substr(head.size(), key.size() - head.size() - kTail.size()))) {
      return key;
    }
  }
  return {};
}

}  // namespace

std::string AddKeyScript(std::string_view publicKey) {
  const std::string_view key = KeyLine(publicKey);
  if (key.empty()) {
    return {};
  }
  return "#!/bin/sh\nKEY='" + std::string(key) + "'" + WithoutCr(kAddKey);
}

std::string KeyThenLookScript(std::string_view publicKey) {
  const std::string_view key = KeyLine(publicKey);
  if (key.empty()) {
    return {};
  }
  const std::string_view look = LookScript();
  const std::size_t body = look.find('\n') + 1;  // after the shebang
  std::string script(look.substr(0, body));
  script += "KEY='" + std::string(key) + "'";
  script += WithoutCr(kAddKey);
  script += look.substr(body);
  return script;
}

ServerLook ParseLook(std::string_view output) {
  ServerLook look;
  bool begun = false;
  EachLine(output, [&look, &begun](std::string_view line) {
    if (line == "@@key added" || line == "@@key had" || line == "@@key failed") {
      look.authorizedKey = std::string(line.substr(6));
      return;
    }
    if (line == "@@look 1") {
      begun = true;
      return;
    }
    if (!begun || look.read) {
      return;
    }
    if (line == "@@look end") {
      look.read = true;
      return;
    }
    const std::size_t eq = line.find('=');
    if (eq == std::string_view::npos) {
      return;
    }
    const std::string_view key = line.substr(0, eq);
    std::string_view value = line.substr(eq + 1);
    if (key == "os") {
      look.os = std::string(value.substr(0, 32));
    } else if (key == "ver") {
      look.version = std::string(value.substr(0, 16));
    } else if (key == "pretty") {
      look.pretty = std::string(value.substr(0, 80));
    } else if (key == "arch") {
      look.arch = std::string(value.substr(0, 16));
    } else if (key == "uid") {
      ToNumber(value, look.uid);
    } else if (key == "kernel") {
      look.kernel = std::string(value.substr(0, 80));
    } else if (key == "cpus") {
      ToNumber(value, look.cpus);
    } else if (key == "mem") {
      ToNumber(value, look.memoryMb);
    } else if (key == "disk") {
      ToNumber(value, look.diskMb);
    } else if (key == "listen") {
      ServerLook::Listener listener;
      const std::string_view proto = NextWord(value);
      listener.proto = proto == "t" ? "tcp" : proto == "u" ? "udp" : "";
      if (ToNumber(NextWord(value), listener.port) && !listener.proto.empty() && look.listening.size() < 400) {
        listener.program = value.empty() ? std::string("?") : std::string(value.substr(0, 40));
        look.listening.push_back(std::move(listener));
      }
    } else if (key == "sshports") {
      while (!value.empty()) {
        int port = 0;
        if (ToNumber(NextWord(value), port) && port > 0 &&
            std::find(look.sshPorts.begin(), look.sshPorts.end(), port) == look.sshPorts.end()) {
          look.sshPorts.push_back(port);
        }
      }
    } else if (key == "singbox") {
      look.singbox = std::string(value.substr(0, 32));
    } else if (key == "sbcustom") {
      look.singboxCustom = std::string(value.substr(0, 16));
    } else if (key == "foreign" && value == "?") {
      look.foreignUnread = true;
    } else if (key == "foreign") {
      while (!value.empty()) {
        const std::string_view inbound = NextWord(value);
        if (!inbound.empty() && look.foreign.size() < 32) {
          look.foreign.emplace_back(inbound.substr(0, 60));
        }
      }
    } else if (key == "ufw") {
      look.ufw = std::string(value.substr(0, 16));
    } else if (key == "ufwrules") {
      ToNumber(value, look.ufwRules);
    } else if (key == "cc") {
      look.congestion = std::string(value.substr(0, 16));
    } else if (key == "reboot") {
      look.rebootPending = value == "1";
    } else if (key == "packetlab") {
      look.packetlab = value == "1";
    } else if (key == "plref") {
      look.packetlabRef = std::string(value.substr(0, 64));
    } else if (key == "pldomain") {
      look.packetlabDomain = std::string(value.substr(0, 253));
    } else if (key == "pl") {
      ServerLook::Module module;
      module.id = std::string(NextWord(value, '\t'));
      module.status = std::string(NextWord(value, '\t'));
      module.can = NextWord(value, '\t') == "1";
      module.port = std::string(NextWord(value, '\t'));
      module.name = std::string(value.substr(0, 60));
      if (!module.id.empty() && look.modules.size() < 32) {
        look.modules.push_back(std::move(module));
      }
    } else if (key == "site") {
      ServerLook::Site site;
      site.module = std::string(NextWord(value));
      site.name = std::string(NextWord(value));
      site.where = std::string(value);
      // The name goes back into a command line (InstallLine): only one that is a name.
      if (RealityModule(site.module) && UsableName(site.name) && SiteOf(look, site.module) == nullptr &&
          (site.where == "near" || site.where == "far" || site.where == "gone")) {
        look.sites.push_back(std::move(site));
      }
    } else if (key == "upgrades") {
      ToNumber(value, look.upgrades);
    } else if (key == "kernelup") {
      look.kernelUpgrade = value == "1";
    }
  });
  // packetlab's "blocked" is up with ufw not allowing the port: with ufw off nothing is closed.
  if (look.ufw != "active") {
    for (ServerLook::Module& module : look.modules) {
      if (module.status == "blocked") {
        module.status = "up";
      }
    }
  }
  return look;
}

std::vector<OwnFact> LookFacts(const ServerLook& look, const OwnFlow& login, bool& blocked) {
  blocked = false;
  std::vector<OwnFact> facts;
  const auto add = [&facts, &blocked](OwnMark mark, std::string title, std::string detail = {}) {
    if (mark == OwnMark::Fail) {
      blocked = true;
    }
    facts.push_back({mark, std::move(title), std::move(detail), {}});
  };
  if (!look.read) {
    add(OwnMark::Fail, "Сервер не ответил на осмотр", "ответ оборвался на полпути: повтори");
    return facts;
  }

  // How it got in, plainly: whose key, from where - a key of the user's own let in without a word.
  // "Ключом Sovereign" alone said nothing (08.12.2026: "вошел каким не знаю зашло просто и все"): where it is.
  std::string how =
      login.byPassword && look.authorizedKey == "added"
          ? std::string("по паролю; ключ Sovereign теперь на сервере — дальше вход им, без пароля")
      : login.byPassword             ? std::string("по паролю")
      : login.keyUsed.empty()        ? std::string("ключом из ssh-agent, пароль не понадобился")
      : login.keyUsed == "Sovereign"
          ? std::string("ключом Sovereign из хранилища ключей Windows этого ПК, пароль не понадобился")
      // A key of ssh-agent's (KeePassXC, 1Password, ssh-add) is named by its comment, not a file in .ssh.
      : login.keyFromAgent
          ? "твоим ключом " + login.keyUsed + " из ssh-agent, пароль не понадобился"
          : "твоим ключом " + login.keyUsed + " из папки .ssh: ssh берёт его сам, пароль не понадобился";
  how += " · ключ сервера совпал";
  if (look.uid != 0) {
    add(OwnMark::Fail, "Вошёл не под root", "packetlab ставится только под root: войди как root");
  } else if (login.byPassword && look.authorizedKey == "failed") {
    add(OwnMark::Fail, "Вошёл как root, но ключ не лёг",
        "записать ключ Sovereign в /root/.ssh/authorized_keys не вышло, а установка идёт по ключу: проверь, что "
        "файл не защищён от записи (lsattr) и на диске есть место");
  } else if (login.byPassword && look.authorizedKey == "refused") {
    add(OwnMark::Fail, "Вошёл как root, но по ключу сервер не пускает",
        "ключ Sovereign на сервере лежит, а установка идёт по нему: проверь в sshd_config PubkeyAuthentication и "
        "AuthorizedKeysFile, права на /root и /root/.ssh");
  } else {
    add(OwnMark::Ok, "Вошёл как root", how);
  }

  // The system.
  int version = 0;
  const bool numbered = ToNumber(look.version, version);
  const std::string system = look.os == "debian" && numbered ? "Debian " + look.version
                             : !look.pretty.empty()          ? look.pretty
                                                             : std::string("Система не назвалась");
  std::string machine = look.cpus > 0 ? std::format("{} {}", look.cpus, Plural(look.cpus, "ядро", "ядра", "ядер"))
                                      : std::string();
  if (look.memoryMb > 0) {
    machine += (machine.empty() ? "" : " · ") + Size(look.memoryMb) + " памяти";
  }
  if (look.diskMb > 0) {
    machine += std::string(machine.empty() ? "" : " · ") + "свободно " + Size(look.diskMb);
  }
  const std::string title = system + " · " + (look.arch.empty() ? std::string("?") : look.arch);
  if (look.os != "debian") {
    add(OwnMark::Fail, title, "packetlab ставится только на Debian (лучше 13)");
  } else if (!numbered || version < 12) {
    add(OwnMark::Fail, title, "нужен Debian 12 или новее, лучше 13");
  } else if (look.arch != "x86_64") {
    add(OwnMark::Fail, title, "packetlab ставится только на x86_64");
  } else if (look.diskMb > 0 && look.diskMb < 1024) {
    add(OwnMark::Warn, title, machine + " · места мало, пакетам может не хватить");
  } else if (version == 12) {
    add(OwnMark::Warn, title, machine + " · packetlab писался под 13, на 12 обычно встаёт");
  } else {
    add(OwnMark::Ok, title, machine);
  }

  // 443/TCP: haproxy's.
  std::vector<std::string> ssh;
  ssh.reserve(look.sshPorts.size());
  for (const int port : look.sshPorts) {
    ssh.push_back(std::to_string(port));
  }
  const std::string sshLine = ssh.empty() ? std::string("SSH-порт не назвался") : "SSH слушает " + Join(ssh, ", ");
  const std::string holder = Holder(look, "tcp", 443);
  if (holder.empty()) {
    add(OwnMark::Ok, "Порт 443/TCP свободен", sshLine);
  } else if (holder == "haproxy") {
    add(OwnMark::Ok, "Порт 443/TCP держит haproxy", sshLine);
  } else {
    add(OwnMark::Fail, "Порт 443/TCP занят: " + holder,
        "на нём будет haproxy packetlab — освободи порт и войди снова · " + sshLine);
  }

  // sing-box and what's in it that isn't packetlab's; older than the client's: it can be brought up.
  const std::string core = look.singboxCustom == "mieru" ? std::string(" · сборка с Mieru")
                           : CoreOlder(look.singbox, kCore) && look.singboxCustom.empty()
                               ? " · в клиенте новее, " + std::string(kCore) + ": можно обновить"
                               : std::string();
  if (look.singbox.empty()) {
    add(OwnMark::Info, "sing-box не стоит", "поставлю свежий с GitHub SagerNet");
  } else if (!look.foreign.empty()) {
    add(OwnMark::Warn, "Уже стоит sing-box " + look.singbox,
        ForeignText(look.foreign) +
            (KeepMode(look) ? std::string(": packetlab с доменом, не трогаю")
                            : std::string(": установщик уберёт из конфига, копия останется рядом")) +
            core);
  } else if (look.foreignUnread && !look.packetlab) {
    add(OwnMark::Warn, "Уже стоит sing-box " + look.singbox,
        "его конфиг не разобрать: если в нём есть чужие инбаунды, установка может их убрать" + core);
  } else {
    add(OwnMark::Info, "Уже стоит sing-box " + look.singbox,
        (look.packetlab ? std::string("его ставил packetlab") : std::string("чужих инбаундов нет, конфиг оставлю как есть")) +
            core);
  }

  // The firewall.
  if (look.ufw == "active") {
    add(OwnMark::Info, "Firewall включён",
        look.ufwRules > 0 ? std::format("ufw, {} {}", look.ufwRules, Plural(look.ufwRules, "правило", "правила", "правил"))
                          : std::string("ufw, правил нет"));
  } else if (look.ufw == "inactive") {
    add(OwnMark::Info, "Firewall выключен", "ufw стоит, не работает");
  } else {
    add(OwnMark::Info, "Firewall не стоит", "packetlab поставит ufw");
  }

  // Updates, the kernel.
  if (look.upgrades < 0) {
    add(OwnMark::Info, "Обновления не узнать", "apt не ответил за минуту");
  } else if (look.upgrades == 0) {
    add(OwnMark::Ok, "Система обновлена", "обновлений нет");
  } else {
    add(OwnMark::Info, std::format("Обновлений системы: {}", look.upgrades),
        look.kernelUpgrade ? "в том числе ядро: новое заработает после перезагрузки" : "");
  }
  if (look.rebootPending) {
    add(OwnMark::Warn, "Сервер ждёт перезагрузки",
        "работает ядро " + look.kernel + ", стоит новее: перезагрузи, когда удобно");
  }

  // packetlab.
  const std::string ref7(kRef.substr(0, 7));
  if (!look.packetlab) {
    add(OwnMark::Info, "packetlab не стоит", "поставлю версию " + ref7);
  } else {
    std::vector<std::string> up;
    for (const ServerLook::Module& module : look.modules) {
      if (module.status != "off") {
        up.push_back(module.name + (module.status == "up" ? "" : " (" + module.status + ")"));
      }
    }
    const std::string has = up.empty() ? std::string("протоколов нет") : "стоят: " + Join(up, ", ");
    const std::string at = look.packetlabRef.size() >= 7 ? "версия " + look.packetlabRef.substr(0, 7) : "версия ?";
    if (look.modules.empty() && KeepMode(look)) {
      add(OwnMark::Fail, "packetlab с доменом, но старый",
          at + ": нет команды state — обнови его на сервере (install.sh) и войди снова");
    } else if (KeepMode(look)) {
      add(OwnMark::Info, "packetlab стоит, с доменом " + look.packetlabDomain, at + " · не трогаю, только протоколы · " + has);
    } else {
      add(OwnMark::Info, "packetlab стоит", at + (look.packetlabRef.starts_with(ref7) ? "" : " → обновлю до " + ref7) +
                                                 " · " + has);
    }
    // What REALITY looks like from outside: a site of its own network is the likely one there.
    std::vector<std::string> neighbours;
    std::vector<std::string> others;
    std::vector<std::string> gone;
    for (const ServerLook::Site& site : look.sites) {
      if (const ServerLook::Module* module = ModuleOf(look, site.module); module == nullptr || module->status != "up") {
        continue;
      }
      (site.where == "near" ? neighbours : site.where == "far" ? others : gone).push_back(site.name);
    }
    if (!gone.empty()) {
      add(OwnMark::Warn, "Сайт REALITY не отвечает: " + Join(gone, ", "),
          "без него REALITY не подключится: смени его на следующем шаге");
    }
    if (!others.empty()) {
      add(OwnMark::Info, "REALITY выглядит как " + Join(others, ", "),
          "сайт не из сети сервера: сменить на соседний — на следующем шаге");
    }
    if (!neighbours.empty()) {
      add(OwnMark::Ok, "REALITY выглядит как " + Join(neighbours, ", "), "сайт из сети сервера");
    }
  }

  // Something to install at all.
  if (!blocked) {
    const std::vector<OwnChoice> choices = PlanChoices(look);
    const bool any = std::any_of(choices.begin(), choices.end(), [](const OwnChoice& choice) {
      return ClientModule(choice.key) && (choice.can || choice.installed);
    });
    if (!any) {
      add(OwnMark::Fail, "Ни один протокол для клиента не встанет", "их порты заняты или packetlab не может их поставить");
    }
  }
  return facts;
}

std::vector<OwnChoice> PlanChoices(const ServerLook& look) {
  std::vector<OwnChoice> choices;
  const bool anyInstalled = std::any_of(kModules.begin(), kModules.end(),
                                        [&look](const ModuleInfo& info) { return Installed(look, info.id); });
  for (const ModuleInfo& info : kModules) {
    OwnChoice choice;
    choice.key = std::string(info.id);
    choice.name = std::string(info.name);
    choice.detail = std::string(info.detail);
    choice.installed = Installed(look, info.id);
    if (!choice.installed) {
      const ServerLook::Module* module = ModuleOf(look, info.id);
      const std::string holder = Holder(look, info.proto, info.port);
      if (module != nullptr && !module->can) {
        choice.can = false;
        choice.why = "packetlab не может поставить его на этом сервере";
      } else if (!holder.empty() && !FreedByInstall(look, holder, info.port)) {
        choice.can = false;
        choice.why = std::format("{}/{} занят программой {}", info.port, Upper(info.proto), holder);
      }
    }
    choice.on = choice.can && (anyInstalled ? choice.installed : info.on);
    choices.push_back(std::move(choice));
  }

  const bool keep = KeepMode(look);
  // sing-box itself up to the client's: only the official package, never down. Even with packetlab's
  // domain - its config stays as it is, and the new binary checks it before the swap.
  if (!look.singbox.empty()) {
    OwnChoice core;
    core.key = "core";
    core.name = "Обновить sing-box до " + std::string(kCore);
    core.server = true;
    core.detail = "сейчас " + look.singbox + " · новый сперва проверит конфиг сервера, не поднимется — вернётся прежний";
    core.can = look.singboxCustom.empty() && CoreOlder(look.singbox, kCore);
    core.why = look.singboxCustom == "mieru"   ? "sing-box " + look.singbox + " собран с Mieru: не трогаю"
               : !look.singboxCustom.empty() ? "sing-box " + look.singbox + " поставлен не пакетом: не трогаю"
               : look.singbox == kCore       ? "на сервере " + look.singbox + ", как в клиенте"
                                             : "на сервере " + look.singbox + ", не старше клиентского " + std::string(kCore);
    core.on = core.can;
    choices.push_back(std::move(core));
  }

  // REALITY put before the client looked for sites (0.6.66), or whose neighbour is gone. Asked for, not
  // by default: the other devices' links stop working with it - unless the site is gone, and they have.
  OwnChoice sites;
  sites.key = "sites";
  sites.name = "Сменить сайт REALITY на соседний";
  sites.server = true;
  std::vector<std::string> now;
  std::vector<std::string> pairs;
  for (const ServerLook::Site& site : look.sites) {
    const ServerLook::Module* module = ModuleOf(look, site.module);
    if (site.where == "near" || module == nullptr || module->status != "up") {
      continue;
    }
    now.push_back(site.name + (site.where == "gone" ? " (не отвечает)" : ""));
    pairs.push_back(site.module + ":" + site.name);
    sites.on = sites.on || site.where == "gone";
  }
  if (!pairs.empty()) {
    sites.detail = "сейчас " + Join(now, ", ") + " · ключи прежние, другим устройствам нужны новые ссылки";
    sites.value = Join(pairs, ",");
    choices.push_back(std::move(sites));
  }

  OwnChoice upgrade;
  upgrade.key = "upgrade";
  upgrade.name = "Обновить систему";
  upgrade.server = true;
  if (look.upgrades > 0) {
    upgrade.detail = std::format("{} {} · без перезагрузки сервера", look.upgrades,
                                 Plural(look.upgrades, "пакет", "пакета", "пакетов"));
    if (look.kernelUpgrade) {
      upgrade.detail += " · новое ядро после перезагрузки";
    }
  } else if (look.upgrades == 0) {
    upgrade.detail = "обновлять нечего";
  } else {
    upgrade.detail = "сколько обновлений, не узнать";
  }
  upgrade.can = !keep && look.upgrades != 0;
  upgrade.why = keep ? "packetlab с доменом: систему не трогаю" : "обновлять нечего";
  upgrade.on = upgrade.can && !look.packetlab;
  choices.push_back(std::move(upgrade));

  OwnChoice firewall;
  firewall.key = "firewall";
  firewall.name = "Закрыть лишние порты";
  firewall.server = true;
  std::vector<std::string> ssh;
  ssh.reserve(look.sshPorts.size());
  for (const int port : look.sshPorts) {
    ssh.push_back(std::to_string(port));
  }
  firewall.detail = "ufw: открыты только SSH " + (ssh.empty() ? std::string("22") : Join(ssh, ", ")) +
                    " и порты выбранных протоколов";
  if (look.ufw == "active" && look.ufwRules > 0) {
    firewall.detail += std::format(" · сейчас {} {}, они пропадут", look.ufwRules,
                                   Plural(look.ufwRules, "правило", "правила", "правил"));
  }
  firewall.can = !keep;
  firewall.why = "packetlab с доменом: firewall не трогаю";
  firewall.on = !keep && !(look.ufw == "active" && look.ufwRules > 0 && !look.packetlab);
  choices.push_back(std::move(firewall));

  OwnChoice tune;
  tune.key = "tune";
  tune.name = "Ускорить TCP";
  tune.server = true;
  tune.detail = "BBR и буферы 32 МБ";
  if (!look.congestion.empty() && look.congestion != "bbr") {
    tune.detail += " · сейчас " + look.congestion;
  }
  tune.can = !keep;
  tune.why = "packetlab с доменом: ядро не трогаю";
  tune.on = !keep;
  choices.push_back(std::move(tune));
  return choices;
}

std::string PlanNote(const std::vector<OwnChoice>& choices, const ServerLook& look) {
  std::vector<std::string> parts;
  const bool keep = KeepMode(look);
  if (!keep && !look.foreign.empty()) {
    parts.push_back(ForeignText(look.foreign) + " будет убран из sing-box, копия конфига останется на сервере.");
  } else if (!keep && !look.packetlab && look.foreignUnread) {
    parts.push_back("Конфиг sing-box на сервере не разобрать: чужие инбаунды в нём установка может убрать.");
  }
  std::vector<std::string> drops;
  for (const OwnChoice& choice : choices) {
    if (!choice.server && choice.installed && !choice.on) {
      drops.push_back(choice.name);
    }
  }
  if (!drops.empty()) {
    parts.push_back(Join(drops, ", ") + (drops.size() == 1 ? " будет убран с сервера." : " будут убраны с сервера."));
  }
  if (ChoiceOn(choices, "firewall") && look.ufw == "active" && look.ufwRules > 0) {
    parts.push_back("Правила ufw сбросятся.");
  }
  if (ChoiceOn(choices, "core")) {
    parts.push_back("sing-box перезапустится: VPN через этот сервер прервётся на несколько секунд.");
  }
  const bool resite = !SitesToChange(choices).empty();
  if (resite) {
    parts.push_back("Сайт REALITY сменится: VPN прервётся на несколько секунд, а другим устройствам понадобятся новые "
                    "ссылки со страницы «Поделиться».");
  }
  if (!ChoiceOn(choices, "firewall") && !keep) {
    parts.push_back(look.ufw == "active" ? "В ufw добавятся SSH, 443/TCP и порты протоколов, остальное как есть."
                                         : "Firewall останется выключенным.");
  }
  std::int64_t seconds = keep ? 0 : look.packetlab ? 60 : 150;
  if (ChoiceOn(choices, "core")) {
    seconds += 40;
  }
  if (resite) {
    seconds += 30;
  }
  if (ChoiceOn(choices, "upgrade")) {
    seconds += look.upgrades > 0 ? std::min<std::int64_t>(600, 30 + 3 * static_cast<std::int64_t>(look.upgrades)) : 120;
  }
  for (const OwnChoice& choice : choices) {
    if (!choice.server && choice.on && choice.can) {
      seconds += 20;
    }
  }
  seconds += 10 * static_cast<std::int64_t>(drops.size()) + 15;
  const std::int64_t minutes = (seconds + 30) / 60;
  parts.push_back(minutes < 1 ? std::string("Займёт меньше минуты.")
                              : std::format("Займёт около {} {}.", minutes, Plural(minutes, "минуты", "минут", "минут")));
  return Join(parts, " ");
}

std::size_t NeedsSni(const std::vector<OwnChoice>& choices, const ServerLook& look) {
  const auto fresh = std::count_if(choices.begin(), choices.end(), [&look](const OwnChoice& choice) {
    const ServerLook::Module* module = ModuleOf(look, choice.key);
    return RealityModule(choice.key) && !choice.server && choice.on && choice.can &&
           (module == nullptr || module->status != "up");
  });
  return static_cast<std::size_t>(fresh) + SitesToChange(choices).size();
}

std::string WithSni(std::string_view line, const std::vector<std::string>& domains, std::string_view net) {
  std::vector<std::string> usable;
  for (const std::string& domain : domains) {
    if (UsableName(domain) && std::find(usable.begin(), usable.end(), domain) == usable.end()) {
      usable.push_back(domain);
    }
  }
  if (line.empty() || usable.empty()) {
    return std::string(line);
  }
  std::string out = "SOV_SNI=" + Join(usable, ",") + " ";
  const std::size_t slash = net.find('/');
  if (slash != std::string_view::npos && ParseIpv4(net.substr(0, slash)) && net.substr(slash) == "/22") {
    out += "SOV_SNI_NET=" + std::string(net) + " ";
  }
  return out + std::string(line);
}

std::vector<OwnStep> PlanSteps(const std::vector<OwnChoice>& choices, const ServerLook& look) {
  std::vector<OwnStep> steps;
  const auto add = [&steps](std::string key, std::string name) {
    OwnStep step;
    step.key = std::move(key);
    step.name = std::move(name);
    steps.push_back(std::move(step));
  };
  if (NeedsSni(choices, look)) {
    add("sni", "Ищу сайт-соседа для REALITY");
  }
  add("check", "Проверяю сервер");
  if (!KeepMode(look)) {
    add("fetch", "Скачиваю packetlab " + std::string(kRef.substr(0, 7)));
    add("base", ChoiceOn(choices, "upgrade") ? "Система, sing-box, haproxy, firewall" : "sing-box, haproxy, firewall");
  }
  if (ChoiceOn(choices, "core")) {
    add("core", "sing-box " + look.singbox + " → " + std::string(kCore));
  }
  for (const OwnChoice& choice : choices) {
    if (!choice.server && choice.installed && !choice.on) {
      add("drop:" + choice.key, "Убираю " + choice.name);
    }
  }
  for (const OwnChoice& choice : choices) {
    if (!choice.server && choice.on && choice.can) {
      add(choice.key, choice.name);
    }
  }
  if (!SitesToChange(choices).empty()) {
    add("sites", "Меняю сайт REALITY");
  }
  add("verify", "Проверка: порты слушаются");
  add("config", "Конфигурация в клиент");
  return steps;
}

std::string_view InstallScriptV3() {
  static const std::string script = WithoutCr(kInstall);
  return script;
}

std::string InstallLine(const OwnServer& server, const std::vector<OwnChoice>& choices) {
  if (!IsOwnHost(server.host)) {
    return {};
  }
  std::vector<std::string> mods;
  std::vector<std::string> drop;
  for (const OwnChoice& choice : choices) {
    if (choice.server || FindModule(choice.key) == nullptr) {
      continue;
    }
    if (choice.on && choice.can) {
      mods.push_back(choice.key);
    } else if (choice.installed) {
      drop.push_back(choice.key);
    }
  }
  if (std::none_of(mods.begin(), mods.end(), [](const std::string& id) { return ClientModule(id); })) {
    return {};
  }
  const std::vector<std::string> sites = SitesToChange(choices);
  return std::format("ADDR={} SOV_MODS={} SOV_DROP={} SOV_UPGRADE={} SOV_UFW={} SOV_TUNE={} SOV_CORE={} {}sh -s",
                     server.host, Join(mods, ","), Join(drop, ","), ChoiceOn(choices, "upgrade") ? 1 : 0,
                     ChoiceOn(choices, "firewall") ? "reset" : "keep", ChoiceOn(choices, "tune") ? 1 : 0,
                     ChoiceOn(choices, "core") ? kCore : std::string_view(),
                     sites.empty() ? std::string() : "SOV_SITES=" + Join(sites, ",") + " ");
}

std::string_view InstallInput() {
  static const std::string input = [] {
    std::string script(InstallScriptV3());
    if (!script.ends_with('\n')) {
      script.push_back('\n');
    }
    return WithoutCr(kLaunchHead) + script + WithoutCr(kLaunchTail) + WithoutCr(kFollow);
  }();
  return input;
}

std::string_view FollowInput() {
  static const std::string input = WithoutCr(kFollow);
  return input;
}

namespace {

bool RunName(std::string_view run) {
  return !run.empty() && run.size() <= 32 &&
         std::all_of(run.begin(), run.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z'); });
}

}  // namespace

std::string RunLine(std::string_view line, std::string_view run) {
  if (line.empty() || !RunName(run)) {
    return {};
  }
  return "SOV_RUN=" + std::string(run) + " " + std::string(line);
}

std::string FollowLine(std::string_view run, int had) {
  if (!RunName(run)) {
    return {};
  }
  return std::format("SOV_RUN={} SOV_FROM={} sh -s", run, std::max(had, 0));
}

std::string StopLine(std::string_view run) {
  if (!RunName(run)) {
    return {};
  }
  return std::format("echo {} >/run/sovereign-install.stop", run);
}

bool ReadFollowLine(InstallFollow& follow, std::string_view line) {
  if (follow.reached) {
    ++follow.had;
    return true;
  }
  const std::string_view clean = TrimRight(line);
  if (clean == "@@sov run " + follow.run) {
    follow.reached = true;
    follow.ever = true;
    return false;
  }
  if (clean == "@@sov lost") {
    follow.lost = true;
    return false;
  }
  return true;
}

void NoteCut(OwnFlow& flow, int misses, std::int64_t now, WayBack way) {
  flow.lastLineAt = now;
  flow.tail.emplace_back(way == WayBack::New   ? std::string("· не подключиться: пробую с новой конфигурацией, сайт REALITY уже другой")
                         : way == WayBack::Old ? std::string("· не подключиться и с новой: возвращаю прежнюю конфигурацию")
                         : misses == 0 ? "· связь с сервером прервалась (VPN через него же?): установка идёт там сама, "
                                       "подключаюсь снова"
                                     : std::format("· не подключиться ({}-я попытка), ещё раз через 5 с", misses));
  if (flow.tail.size() > 4) {
    flow.tail.erase(flow.tail.begin());
  }
}

void NoteBack(OwnFlow& flow, std::int64_t now) {
  flow.lastLineAt = now;
  flow.tail.emplace_back("· снова на связи: читаю, что сервер сделал без меня");
  if (flow.tail.size() > 4) {
    flow.tail.erase(flow.tail.begin());
  }
}

WayBack NextWay(const InstallReader& reader, int misses) {
  if (reader.done || !reader.configEnded || reader.config.empty()) {
    return WayBack::Same;
  }
  // The server is through with the change, or has put it back, within a minute or so; a miss is 5 to 15 s.
  // Neither gets there: the last tries, and what stays, are with the new one - the server hardly ever
  // puts the old site back.
  switch (misses) {
    case 3:
    case 10:
      return WayBack::New;
    case 7:
      return WayBack::Old;
    default:
      return WayBack::Same;
  }
}

std::string ReadInstallLine(InstallReader& reader, OwnFlow& flow, std::string_view raw, std::int64_t now) {
  const std::string clean = StripAnsi(TrimRight(raw));
  const std::string_view line = clean;
  if (reader.inConfig) {
    if (line == "@@sov end") {
      reader.inConfig = false;
      reader.configEnded = true;
      return "@@sov end";
    }
    if (reader.config.size() < std::size_t{1024} * 1024) {
      reader.config.append(line).push_back('\n');
    }
    return {};
  }
  constexpr std::string_view kMark = "@@sov ";
  if (!line.starts_with(kMark)) {
    const std::string_view text = Trim(line);
    if (text.empty()) {
      return {};
    }
    ++flow.lines;
    flow.lastLineAt = now;
    reader.lastNoise = std::string(text.substr(0, 300));
    flow.tail.emplace_back(text.substr(0, 300));
    if (flow.tail.size() > 4) {
      flow.tail.erase(flow.tail.begin());
    }
    if (const OwnStep* base = StepOf(flow, "base"); base != nullptr && base->mark == OwnMark::Running) {
      std::string change = ChangeFromBaseLine(text);
      if (!change.empty() && std::find(flow.changes.begin(), flow.changes.end(), change) == flow.changes.end()) {
        flow.changes.push_back(std::move(change));
      }
    }
    return std::string(line);
  }
  flow.lastLineAt = now;
  std::string_view rest = line.substr(kMark.size());
  const std::string_view word = NextWord(rest);
  if (word == "step") {
    CloseRunning(flow, OwnMark::Ok, now);
    OwnStep* step = StepOf(flow, rest);
    if (step == nullptr) {  // one the plan didn't have: shown anyway
      OwnStep extra;
      extra.key = std::string(rest.substr(0, 40));
      extra.name = extra.key;
      flow.steps.push_back(std::move(extra));
      step = &flow.steps.back();
    }
    step->mark = OwnMark::Running;
    step->started = now;
    step->ended = 0;
    step->detail.clear();
    flow.tail.clear();
  } else if (word == "ok" || word == "skip" || word == "warn") {
    const std::string_view key = NextWord(rest);
    if (OwnStep* step = StepOf(flow, key)) {
      step->mark = word == "ok" ? OwnMark::Ok : word == "skip" ? OwnMark::Info : OwnMark::Warn;
      step->detail = std::string(rest.substr(0, 300));
      step->ended = now;
    }
  } else if (word == "fail") {
    reader.failed = true;
    flow.failedKey = std::string(rest.substr(0, 40));
    if (OwnStep* step = StepOf(flow, rest)) {
      step->mark = OwnMark::Fail;
      step->ended = now;
    }
  } else if (word == "why") {
    flow.why = std::string(rest.substr(0, 400));
  } else if (word == "stopped") {
    reader.stopped = true;
  } else if (word == "tg") {
    // Up to 0.6.64 the install said the tg:// link; the Share page reads the server's links now
    // (10.12.2026). Still never into the log: it holds the secret.
    return "(a tg:// link: not kept here, it holds the secret)";
  } else if (word == "config") {
    reader.inConfig = true;
    reader.configEnded = false;  // a second one (after REALITY's site changed) counts once it's whole
    reader.config.clear();
    return "(the client's config: not kept here, it holds the keys)";
  } else if (word == "done") {
    reader.done = true;
    CloseRunning(flow, OwnMark::Ok, now);
  }
  return std::string(line);
}

void FailInstall(OwnFlow& flow, const InstallReader& reader, std::string_view sshProblem, std::int64_t now) {
  flow.stage = OwnStage::Failed;
  flow.entering = false;
  flow.busy = false;
  flow.endedAt = now;
  std::string running;
  for (const OwnStep& step : flow.steps) {
    if (step.mark == OwnMark::Running) {
      running = step.name;
      if (flow.failedKey.empty() && !reader.stopped) {
        flow.failedKey = step.key;
      }
    }
  }
  if (reader.stopped) {
    CloseRunning(flow, OwnMark::Ok, now);
    flow.failedKey.clear();
    flow.message = "Остановлено, как ты просил: что успело встать, осталось. «Повторить» продолжит с того же места.";
    return;
  }
  CloseRunning(flow, OwnMark::Fail, now);
  const bool begun = std::any_of(flow.steps.begin(), flow.steps.end(), [](const OwnStep& step) { return step.started > 0; });
  if (reader.failed) {
    std::string why = flow.why.empty() ? reader.lastNoise : flow.why;
    if (why.empty()) {
      why = "Сервер не сказал почему: смотри журнал";
    }
    flow.why = why;
    // "…хостер режет UDP?" ends a sentence itself: no ". " after it.
    const bool ended = why.ends_with('.') || why.ends_with('?') || why.ends_with('!') || why.ends_with("…");
    const std::string after = ended ? " " : ". ";
    std::string whose;  // "Hysteria2: порт…": the step said first, its "why" starting small
    for (const OwnStep& step : flow.steps) {
      if (step.key == flow.failedKey && flow.failedKey != "check") {
        whose = step.name + ": ";
      }
    }
    flow.message = flow.failedKey == "check" ? why + after + "На сервере ничего не менялось."
                                             : whose + why + after + "Что успело встать, осталось: «Повторить» продолжит.";
  } else if (!begun) {
    flow.message = sshProblem.empty() ? std::string("Сервер не начал установку") : std::string(sshProblem);
  } else {
    flow.message = "Связь оборвалась" + (running.empty() ? std::string() : " на шаге «" + running + "»") +
                   ": что успело встать, осталось. «Повторить» продолжит.";
    if (!sshProblem.empty()) {
      flow.why = std::string(sshProblem);
    }
  }
}

void FinishInstall(OwnFlow& flow, std::int64_t now) {
  flow.stage = OwnStage::Done;
  flow.busy = false;
  flow.endedAt = now;
  CloseRunning(flow, OwnMark::Ok, now);
  for (const OwnStep& step : flow.steps) {
    if (step.key == "core") {
      // "1.14.8 → 1.14.9"; a warned one: what kept it, the old one running.
      if (step.mark == OwnMark::Ok) {
        flow.changes.push_back("sing-box обновлён" + (step.detail.empty() ? std::string() : ": " + step.detail));
      } else if (step.mark == OwnMark::Warn) {
        flow.changes.push_back("! sing-box не обновлён" + (step.detail.empty() ? std::string() : ": " + step.detail));
      }
    } else if (step.key == "sites") {
      if (step.mark == OwnMark::Ok) {
        flow.changes.push_back("сайт REALITY: " + step.detail);
        flow.changes.emplace_back("! другим устройствам нужны новые ссылки: страница «Поделиться»");
      } else if (step.mark == OwnMark::Warn) {
        flow.changes.push_back("! сайт REALITY не сменён: " + step.detail);
      }
    } else if (step.key.starts_with("drop:")) {
      if (step.mark == OwnMark::Ok) {
        flow.changes.push_back("убран " + NameOf(flow.look, step.key.substr(5)));
      }
    } else if (FindModule(step.key) != nullptr) {
      if (step.mark == OwnMark::Ok) {
        // "поставлен VLESS + REALITY, выглядит как shop.example.com".
        flow.changes.push_back("поставлен " + step.name + (step.detail.empty() ? "" : ", " + step.detail));
      } else if (step.mark == OwnMark::Warn) {
        flow.changes.push_back("! " + step.name + ": " + step.detail);
      }
    }
  }
  if (flow.byPassword && flow.look.authorizedKey == "added") {
    flow.changes.emplace_back("в authorized_keys root добавлен ключ Sovereign");
  }
}

std::string ChangeFromBaseLine(std::string_view line) {
  line = Trim(line);
  constexpr std::array<std::string_view, 4> kMarks = {"✓ ", "! ", "· ", "✗ "};
  std::string_view mark;
  for (const std::string_view candidate : kMarks) {
    if (line.starts_with(candidate)) {
      mark = candidate;
      line.remove_prefix(candidate.size());
      break;
    }
  }
  if (mark.empty()) {
    return {};
  }
  const bool good = mark == "✓ ";
  if (good && line == "система обновлена") {
    return "обновлены пакеты системы";
  }
  if (line.starts_with("часть пакетов не обновилась")) {
    return "! часть пакетов системы не обновилась";
  }
  if (good && line == "базовые пакеты") {
    return "пакеты packetlab: haproxy, ufw, nftables, python3, jq, qrencode";
  }
  if (good && line.starts_with("sing-box ") && !Contains(line, "уже стоит") && !Contains(line, "запущен") &&
      !Contains(line, "работает") && !Contains(line, "перезапущен")) {
    return "поставлен " + std::string(line);
  }
  if (good && line.starts_with("удалён ")) {
    return std::string(line);
  }
  if (good && line.starts_with("bbr + fq")) {
    return "BBR, буферы 32 МБ, очереди и таймауты ядра";
  }
  if (line.starts_with("наш 99-packetlab.conf убран")) {
    return "настройки ядра packetlab убраны, прежние вернутся после перезагрузки";
  }
  if (good && line.starts_with("открыты: SSH (")) {
    return "ufw сброшен и включён: открыты SSH " + std::string(Between(line, "SSH (", ")")) +
           " и 443/TCP, порты протоколов — при их установке";
  }
  if (good && line.starts_with("firewall не сбрасываю")) {
    return "в ufw добавлены SSH и 443/TCP, прежние правила целы";
  }
  if (good && line == "haproxy поднят") {
    return "haproxy на 443/TCP";
  }
  // "✓ запасной порт 2053/tcp: тот же haproxy, …", "! запасной порт 2053/tcp не поставлен: <why>. Другой: …".
  if (line.starts_with("запасной порт ")) {
    const std::string port(Between(line, "запасной порт ", "/tcp"));
    if (good) {
      return "haproxy и на запасном " + port + "/TCP: REALITY и AnyTLS и через него, в ufw открыт";
    }
    if (mark == "! ") {
      const std::string_view why = Between(line, "не поставлен", ". Другой");
      return "! запасной порт " + port + "/TCP не поставлен" + std::string(why);
    }
  }
  if (good && line.starts_with("убраны чужие инбаунды: ")) {
    return "из sing-box убраны " + std::string(Between(line, ": ", " (")) + " · копия /etc/sing-box/config.json.bak-*";
  }
  if (good && line == "конфиг создан") {
    return "создан конфиг sing-box";
  }
  if (good && line.starts_with("сервер подписок")) {
    return "сервер подписок packetlab (:9999)";
  }
  if (good && line.starts_with("фильтр рекламы собран")) {
    return "фильтр рекламы packetlab, обновляется раз в сутки";
  }
  if (line.starts_with("ядро обновлено")) {
    return "! новое ядро " + std::string(Between(line, "установлено ", " ")) + " заработает после перезагрузки";
  }
  if (mark == "! ") {
    return "! " + std::string(line.substr(0, 200));
  }
  return {};
}

std::string StripAnsi(std::string_view line) {
  std::string out;
  out.reserve(line.size());
  std::size_t i = 0;
  while (i < line.size()) {
    const char c = line[i];
    if (c == '\x1b') {
      ++i;
      if (i < line.size() && line[i] == '[') {
        ++i;
        while (i < line.size() && !(line[i] >= 0x40 && line[i] <= 0x7e)) {
          ++i;
        }
      }
      ++i;  // the final byte, or the one after a bare ESC
      continue;
    }
    if (c != '\r') {
      out.push_back(c);
    }
    ++i;
  }
  return out;
}

AuthLog ParseAuthLog(std::string_view error) {
  AuthLog log;
  EachLine(error, [&log](std::string_view line) {
    constexpr std::string_view kOffering = "Offering public key: ";
    constexpr std::string_view kAccepts = "Server accepts key: ";
    constexpr std::string_view kCan = "Authentications that can continue: ";
    // "<path> <TYPE> SHA256:..." -> the path (it may hold spaces).
    const auto keyPath = [](std::string_view text) {
      const std::size_t sha = text.find(" SHA256:");
      std::string_view head = TrimRight(text.substr(0, sha));
      std::size_t at = head.size();
      while (at > 0 && head[at - 1] != ' ') {
        --at;
      }
      return at > 0 ? TrimRight(head.substr(0, at)) : head;
    };
    if (const std::size_t at = line.find(kOffering); at != std::string_view::npos) {
      std::string name(BaseName(keyPath(line.substr(at + kOffering.size()))));
      if (!name.empty() && std::find(log.offered.begin(), log.offered.end(), name) == log.offered.end()) {
        log.offered.push_back(std::move(name));
      }
    } else if (const std::size_t at2 = line.find(kAccepts); at2 != std::string_view::npos) {
      // "... SHA256:... agent" (or "explicit agent"): the key was the agent's, whatever its comment says.
      const std::string_view rest = line.substr(at2 + kAccepts.size());
      log.accepted = std::string(keyPath(rest));
      log.acceptedAgent = rest.ends_with(" agent");
    } else if (const std::size_t at3 = line.find(kCan); at3 != std::string_view::npos) {
      const std::string_view methods = line.substr(at3 + kCan.size());
      log.passwordAllowed = log.passwordAllowed || Contains(methods, "password") || Contains(methods, "keyboard-interactive");
    } else if (line.starts_with("Authenticated to ")) {
      log.authenticated = true;
      log.byPassword = Contains(line, "\"password\"") || Contains(line, "\"keyboard-interactive\"");
    } else if (Contains(line, "Permission denied")) {
      log.denied = true;
    }
  });
  return log;
}

std::string WithoutDebug(std::string_view error) {
  std::string out;
  EachLine(error, [&out](std::string_view line) {
    if (line.empty() || line.starts_with("debug") || line.starts_with("OpenSSH_") ||
        line.starts_with("Authenticated to ") || line.starts_with("Transferred: ") ||
        line.starts_with("Bytes per second")) {
      return;
    }
    out.append(line).push_back('\n');
  });
  return out;
}

std::string PickHostKey(std::string_view keyscan) {
  std::string best;
  int bestRank = 0;
  EachLine(keyscan, [&best, &bestRank](std::string_view line) {
    line = Trim(line);
    if (line.empty() || line.front() == '#' || line.front() == '@') {
      return;
    }
    std::string_view rest = line;
    const std::string_view host = NextWord(rest);
    const std::string_view alg = NextWord(rest);
    const std::string_view blob = NextWord(rest);
    if (host.empty() || !Base64(blob)) {
      return;
    }
    const int rank = alg == "ssh-ed25519" ? 3 : alg.starts_with("ecdsa-sha2-") ? 2 : alg == "ssh-rsa" ? 1 : 0;
    if (rank > bestRank) {
      bestRank = rank;
      best = std::string(host) + " " + std::string(alg) + " " + std::string(blob);
    }
  });
  return best;
}

std::string HostKeyAlgorithms(std::string_view hostLine) {
  std::string_view rest = hostLine;
  NextWord(rest);
  const std::string_view alg = NextWord(rest);
  if (alg == "ssh-ed25519" || alg.starts_with("ecdsa-sha2-")) {
    return std::string(alg);
  }
  if (alg == "ssh-rsa") {
    return "rsa-sha2-512,rsa-sha2-256";
  }
  return {};
}

std::string KnownHostName(const OwnServer& server) {
  return server.sshPort == 22 ? server.host : std::format("[{}]:{}", server.host, server.sshPort);
}

namespace {

// Does a known_hosts line's first field (names, by commas) have `name`?
bool NamesHave(std::string_view names, std::string_view name) {
  while (!names.empty()) {
    if (NextWord(names, ',') == name) {
      return true;
    }
  }
  return false;
}

}  // namespace

int KnownHostState(std::string_view knownHosts, std::string_view hostLine) {
  std::string_view want = hostLine;
  const std::string_view name = NextWord(want);
  const std::string_view alg = NextWord(want);
  const std::string_view blob = NextWord(want);
  int state = 0;
  EachLine(knownHosts, [&](std::string_view line) {
    line = Trim(line);
    if (state == 1 || line.empty() || line.front() == '#' || line.front() == '@') {
      return;
    }
    std::string_view rest = line;
    if (!NamesHave(NextWord(rest), name)) {
      return;
    }
    const std::string_view lineAlg = NextWord(rest);
    const std::string_view lineBlob = NextWord(rest);
    state = lineAlg == alg && lineBlob == blob ? 1 : 2;
  });
  return state;
}

std::string WithHostKey(std::string_view knownHosts, std::string_view hostLine) {
  std::string_view want = hostLine;
  const std::string_view name = NextWord(want);
  std::string out;
  EachLine(knownHosts, [&out, name](std::string_view line) {
    std::string_view rest = Trim(line);
    if (rest.empty()) {
      return;
    }
    if (rest.front() != '#' && rest.front() != '@' && NamesHave(NextWord(rest), name)) {
      return;
    }
    out.append(line).push_back('\n');
  });
  out.append(TrimRight(hostLine)).push_back('\n');
  return out;
}

std::string FingerprintFrom(std::string_view keygen) {
  std::string_view line = Trim(keygen.substr(0, keygen.find('\n')));
  std::string fingerprint;
  std::string type;
  while (!line.empty()) {
    const std::string_view word = NextWord(line);
    if (word.starts_with("SHA256:")) {
      fingerprint = std::string(word);
    } else if (word.size() > 2 && word.front() == '(' && word.back() == ')') {
      type = std::string(word.substr(1, word.size() - 2));
    }
  }
  if (fingerprint.empty()) {
    return {};
  }
  return type.empty() ? fingerprint : type + " " + fingerprint;
}

UiOwnFlow ScreenOf(const OwnFlow& flow, const OwnServer& server, bool subscription, bool installed, bool vpnOn,
                   std::int64_t now) {
  UiOwnFlow ui;
  ui.stage = static_cast<int>(flow.stage);
  ui.busy = flow.busy;
  ui.entering = flow.entering;
  ui.hostChanged = flow.hostChanged;
  ui.stopAsked = flow.stopAsked;
  ui.vpnOn = vpnOn;
  ui.subscription = subscription;
  ui.installed = installed;
  const std::string login = Login(server);
  ui.login = WidenUtf8(server.sshPort == 22 ? login : login + " · " + PortText(server));
  const std::string tried = flow.keysTried.empty() ? std::string("ключей нет") : Join(flow.keysTried, ", ");

  switch (flow.stage) {
    case OwnStage::Idle:
      ui.strip = 0;
      ui.rows.push_back(Row(OwnMark::Info, login, PortText(server) + " · войду твоим ключом из папки .ssh или ключом Sovereign; не подойдёт — пароль один раз"));
      if (installed) {
        ui.rows.push_back(Row(OwnMark::Ok, "VPN на сервер уже ставили",
                              "войди — посмотреть, что там сейчас, и поменять протоколы или поставить заново"));
      }
      break;
    case OwnStage::Entering:
      ui.strip = 0;
      ui.rows.push_back(Row(OwnMark::Running, flow.message.empty() ? std::string("Вхожу…") : flow.message,
                            login + " · " + PortText(server)));
      if (!flow.keysTried.empty()) {
        ui.rows.push_back(Row(OwnMark::Info, "Ключи", tried));
      }
      break;
    case OwnStage::Trust:
      ui.strip = 0;
      ui.rows.push_back(Row(OwnMark::Info, login, PortText(server)));
      ui.rows.push_back(Row(flow.hostChanged ? OwnMark::Fail : OwnMark::Warn,
                            flow.hostChanged ? "Ключ сервера сменился" : "Сервер видим впервые", flow.fingerprint));
      ui.message = flow.hostChanged
                       ? L"Клиент знал этот сервер с другим ключом. Так бывает после переустановки системы на "
                         L"сервере — или кто-то встал между тобой и им. Не переставлял сервер — не входи."
                       : L"Если хостер показывает отпечаток в панели, сверь. Дальше клиент примет только этот.";
      break;
    case OwnStage::Password:
      ui.strip = 0;
      ui.rows.push_back(Row(OwnMark::Info, login, PortText(server) + " · ключ сервера совпал"));
      ui.rows.push_back(Row(OwnMark::Warn, "Ключи не подошли", tried));
      if (!flow.message.empty()) {
        ui.rows.push_back(Row(OwnMark::Fail, flow.message,
                              "или сервер не пускает root по паролю, даже верному: у Debian так из коробки. Тогда "
                              "положи свой открытый ключ в /root/.ssh/authorized_keys через панель хостера"));
      }
      ui.message = L"Клиент зайдёт с паролем, положит на сервер ключ Sovereign и дальше будет входить по нему. "
                   L"Пароль никуда не записывается, вход по паролю на сервере остаётся как был.";
      break;
    case OwnStage::Look:
      ui.strip = 1;
      for (const OwnFact& fact : flow.facts) {
        ui.rows.push_back(Row(fact.mark, fact.title, fact.detail, fact.value));
      }
      ui.canNext = !flow.blocked && !flow.busy && !subscription;
      if (flow.blocked) {
        ui.message = L"Поставить VPN на этот сервер нельзя: что мешает, отмечено красным.";
      } else if (subscription) {
        ui.message = L"Это подписка: ставить VPN — из конфигурации «Свой сервер».";
      }
      break;
    case OwnStage::Choose: {
      ui.strip = 2;
      for (const OwnChoice& choice : flow.choices) {
        UiOwnSwitch item;
        item.title = WidenUtf8(choice.name);
        item.detail = WidenUtf8(!choice.can          ? choice.why
                                : choice.installed ? "стоит · " + choice.detail
                                                   : choice.detail);
        item.on = choice.on && choice.can;
        item.enabled = choice.can && !flow.busy;
        item.server = choice.server;
        ui.choices.push_back(std::move(item));
      }
      ui.note = WidenUtf8(PlanNote(flow.choices, flow.look));
      ui.canInstall = !flow.busy && std::any_of(flow.choices.begin(), flow.choices.end(), [](const OwnChoice& choice) {
                        return ClientModule(choice.key) && choice.on && choice.can;
                      });
      ui.message = WidenUtf8(flow.message);
      break;
    }
    case OwnStage::Installing:
      ui.strip = 3;
      StepRows(flow, now, ui);
      LogOf(flow, now, ui);
      if (flow.stopAsked) {
        ui.message = L"Остановится после текущего шага.";
      } else {
        ui.message = WidenUtf8(flow.message);  // the stop that didn't get there
      }
      break;
    case OwnStage::Done: {
      ui.strip = 4;
      ui.banner = WidenUtf8(std::format("VPN на сервере работает · за {}", Clock(flow.endedAt - flow.startedAt)));
      for (const OwnStep& step : flow.steps) {
        if (const ModuleInfo* info = FindModule(step.key)) {
          // A warned one's detail is among the changes already.
          ui.rows.push_back(Row(step.mark == OwnMark::Info ? OwnMark::Ok : step.mark, step.name,
                                step.mark != OwnMark::Warn && !step.detail.empty()
                                    ? std::string(info->ports) + " · " + step.detail
                                    : std::string(info->ports)));
        }
      }
      for (const std::string& change : flow.changes) {
        ui.changes.push_back(change.starts_with("! ") ? Row(OwnMark::Warn, change.substr(2)) : Row(OwnMark::Info, change));
      }
      LogOf(flow, now, ui);
      break;
    }
    case OwnStage::Failed:
      ui.stripFailed = true;
      if (flow.entering) {
        ui.strip = 0;
        ui.rows.push_back(Row(OwnMark::Info, login, PortText(server)));
        if (!flow.keysTried.empty()) {
          ui.rows.push_back(Row(OwnMark::Info, "Ключи", tried));
        }
        ui.rows.push_back(Row(OwnMark::Fail, "Не вошёл", flow.message));
      } else {
        ui.strip = 3;
        StepRows(flow, now, ui);
        LogOf(flow, now, ui);
        ui.message = WidenUtf8(flow.message);
        if (const ModuleInfo* failed = FindModule(flow.failedKey)) {
          const bool others = std::any_of(flow.choices.begin(), flow.choices.end(), [&failed](const OwnChoice& choice) {
            return ClientModule(choice.key) && choice.key != failed->id && choice.on && choice.can;
          });
          if (others) {
            ui.without = WidenUtf8("Без " + std::string(failed->name));
          }
        }
      }
      break;
  }
  return ui;
}

std::string Clock(std::int64_t seconds) {
  seconds = std::max<std::int64_t>(seconds, 0);
  const std::int64_t hours = seconds / 3600;
  const std::int64_t minutes = seconds % 3600 / 60;
  const std::int64_t rest = seconds % 60;
  return hours > 0 ? std::format("{}:{:02}:{:02}", hours, minutes, rest) : std::format("{}:{:02}", minutes, rest);
}

}  // namespace sovereign::tray
