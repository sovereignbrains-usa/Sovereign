#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "profiles.h"
#include "ui_content.h"

// "Свой сервер" step by step (docs/design/self-hosted-concept.html): the client gets in over ssh and
// says how (the server's key the first time, the keys it tried, a password once), looks at the
// server and says what's there, lets the user pick what goes on it, puts it there step by step,
// and says what changed. Before "Поставить" nothing on the server changes.
//
// The pure part: the scripts, what their output means, the plan, the page's rows. main.cpp keeps a
// flow per configuration (OwnFlow) and runs ssh on threads; tests/unit/own_flow_test.cpp.

namespace sovereign::tray {

enum class OwnStage : std::uint8_t {
  Idle,        // nothing on its way: "Войти"
  Entering,    // a thread gets in (keyscan, ssh) and looks
  Trust,       // the server's key seen the first time (or changed): trust it?
  Password,    // no key got in: a password, once
  Look,        // in: what's on the server
  Choose,      // what goes on it
  Installing,  // the script runs
  Done,        // it went
  Failed       // getting in or the install stopped (OwnFlow::entering says which)
};

// A row's dot (UiOwnRow::mark).
enum class OwnMark : std::uint8_t { Wait, Info, Running, Ok, Warn, Fail };

struct OwnFact {
  OwnMark mark = OwnMark::Info;
  std::string title;
  std::string detail;
  std::string value;
};

// A thing to put on the server or a way to set it up (Choose).
struct OwnChoice {
  std::string key;     // a packetlab module ("reality", "hy2", "anytls-reality", "telemt") or "core", "sites", "upgrade", "firewall", "tune"
  std::string name;
  std::string detail;
  bool server = false;     // a setting of the server's, not a protocol
  bool installed = false;  // on the server already
  bool can = true;         // the server can take it
  bool on = false;
  std::string why;         // why it can't
  std::string value;       // "sites": the protocols to change and the site each has, "reality:www.bing.com,..."
};

struct OwnStep {
  // "sni" (the client's), "check", "fetch", "base", "core", "drop:<module>", a module, "sites", "verify", "config"
  std::string key;
  std::string name;
  std::string detail;  // a skipped one's reason
  OwnMark mark = OwnMark::Wait;
  std::int64_t started = 0;  // unix seconds; 0: not begun
  std::int64_t ended = 0;
};

// What the look script found (LookScript, ParseLook).
struct ServerLook {
  bool read = false;  // its last line came: the rest is to be believed
  std::string os;     // os-release ID: "debian"
  std::string version;  // VERSION_ID: "13"
  std::string pretty;
  std::string arch;
  int uid = -1;
  int cpus = 0;
  std::int64_t memoryMb = 0;
  std::int64_t diskMb = 0;  // free on /
  std::string kernel;       // uname -r
  bool rebootPending = false;  // a newer kernel in /boot than the one running
  struct Listener {
    std::string proto;    // "tcp", "udp"
    int port = 0;
    std::string program;  // "?" when ss didn't say
  };
  std::vector<Listener> listening;
  std::vector<int> sshPorts;
  std::string singbox;      // its version; empty: none
  std::string singboxCustom;  // "mieru": a build with Mieru; "nodeb": not the package's; empty: the official package
  std::vector<std::string> foreign;  // sing-box inbounds not packetlab's: "shadowsocks:8080"
  bool foreignUnread = false;        // its config is there and couldn't be read: whether there are any isn't known
  std::string ufw;          // "none", "inactive", "active"
  int ufwRules = 0;
  int upgrades = -1;        // -1: not known
  bool kernelUpgrade = false;
  std::string congestion;   // "bbr", "cubic"
  bool packetlab = false;
  std::string packetlabRef;
  std::string packetlabDomain;
  struct Module {
    std::string id;
    std::string status;  // off, up, down, blocked, broken
    bool can = true;
    std::string port;    // "443/tcp"
    std::string name;
  };
  std::vector<Module> modules;
  struct Site {  // what a REALITY protocol looks like
    std::string module;  // "reality", "anytls-reality"
    std::string name;    // "www.bing.com"
    std::string where;   // "near": in the server's network (/22), "far": in another's, "gone": it doesn't answer
  };
  std::vector<Site> sites;
  // KeyThenLookScript: "added", "had", "failed"; empty: not asked. "refused": there, and the client,
  // trying it at once, wasn't let in by it.
  std::string authorizedKey;
};

struct OwnFlow {
  std::uint64_t run = 0;  // a new run each time it starts over: a thread of an old one writes nothing
  OwnStage stage = OwnStage::Idle;
  bool busy = false;      // a thread is on it
  bool entering = false;  // Failed: while getting in, not installing
  std::string message;    // what's going on or what went wrong
  // Getting in.
  std::string hostLine;    // the server's key as ssh-keyscan said it: "host alg blob"
  std::string hostAlgorithms;  // for -o HostKeyAlgorithms
  std::string fingerprint;     // "ED25519 SHA256:..."
  bool hostChanged = false;    // Trust: it isn't the key it was
  std::vector<std::string> keysTried;  // what ssh offered: "id_ed25519", "ключ Sovereign"
  std::string keyUsed;     // the key that got in: a file's name, "Sovereign" (the client's), empty by password
  bool keyFromAgent = false;  // keyUsed came from an ssh-agent (the user's, through the client's), not a file
  bool byPassword = false;
  bool passwordAllowed = true;  // the server offered "password"
  // The look.
  ServerLook look;
  std::vector<OwnFact> facts;
  std::vector<OwnChoice> choices;
  bool blocked = false;  // a Fail among the facts: nothing to install
  // The install.
  std::string serverRun;  // its name on the server (InstallFollow::run), a new one each time
  std::vector<OwnStep> steps;
  std::vector<std::string> tail;  // the server's last lines
  int lines = 0;
  std::int64_t lastLineAt = 0;
  std::int64_t startedAt = 0;
  std::int64_t endedAt = 0;
  bool stopAsked = false;
  std::vector<std::string> changes;  // what changed on the server
  std::string why;
  std::string failedKey;
};

inline constexpr int kLookTimeoutSeconds = 120;      // apt-get update on a slow mirror
inline constexpr int kInstallTimeoutSeconds = 1800;  // a fresh system's apt upgrade on a slow VPS, then packetlab

// What holds `port` on the server ("tcp"/"udp"); "" free.
std::string Holder(const ServerLook& look, std::string_view proto, int port);

// What's on the server after it went, for OwnServer::protocols ("script-N" is the script's version).
std::vector<std::string> InstalledProtocols();

// "Hysteria2, REALITY": the tags of the client's outbounds; "" when none are read.
std::string ServerNames(std::string_view outbounds);

// The packetlab commit the install puts on the server (and its first 7 for the page).
std::string_view PacketlabRef();

// The sing-box version the client has, the one the install brings the server's up to ("1.14.9").
std::string_view CoreVersion();
// Is the server's sing-box `server` older than `client`? "1.14.8" < "1.14.9", "1.15.0-beta.1" < "1.15.0";
// one that isn't a version: no (left as it is).
bool CoreOlder(std::string_view server, std::string_view client);

// The script that looks (nothing changed but apt's lists): "key=value" lines, "@@look end" last.
std::string_view LookScript();

// The look after the password: the client's key added to root's authorized_keys first.
// Empty when `publicKey` isn't one line "ecdsa-sha2-nistp256 <base64> sovereign" (or "ssh-ed25519 ...").
std::string KeyThenLookScript(std::string_view publicKey);

// The client's key added to authorized_keys and nothing else ("@@key added/had/failed", ParseLook):
// the key in the key storage put where the old key file got in, so that file can go. Empty as above.
std::string AddKeyScript(std::string_view publicKey);

ServerLook ParseLook(std::string_view output);

// The look's rows; `blocked` is set when the server can't take packetlab at all.
std::vector<OwnFact> LookFacts(const ServerLook& look, const OwnFlow& login, bool& blocked);

// What can go on it and what's on by default.
std::vector<OwnChoice> PlanChoices(const ServerLook& look);

// A line about the plan: what goes away, about how long.
std::string PlanNote(const std::vector<OwnChoice>& choices, const ServerLook& look);

// How many REALITY protocols the install will put, or give another site to (the choice "sites", for ones
// up already): each wants a site to look like, found next to the server first (sni_scan.h) - the
// client's own step "sni", before the script.
std::size_t NeedsSni(const std::vector<OwnChoice>& choices, const ServerLook& look);

// The steps the install script will say, in order ("sni" first, the client's, when NeedsSni).
std::vector<OwnStep> PlanSteps(const std::vector<OwnChoice>& choices, const ServerLook& look);

// The install script (version 3) and the line ssh runs it with. Empty when the host won't do.
std::string_view InstallScriptV3();
std::string InstallLine(const OwnServer& server, const std::vector<OwnChoice>& choices);
inline constexpr int kOwnScriptVersion = 3;

// The install line with REALITY's sites for the script (SOV_SNI=a,b, best first; only usable names)
// and the network they must lead into from the server (SOV_SNI_NET=ip/22, left out unless it is one):
// it takes the first one no other protocol has that answers the server. None: the line as it is.
std::string WithSni(std::string_view line, const std::vector<std::string>& domains, std::string_view net);

// The install runs on the server by itself (systemd's sovereign-install, its output into a file) and
// ssh follows that file: sing-box restarted under it (the core, a protocol put) drops the VPN, and an
// ssh that came through this very server with it (15.12.2026). InstallInput is the first ssh's stdin
// (the script inside it), with RunLine's line: the install line and the run's name. Cut off, a later
// ssh follows the run on: FollowInput with FollowLine (`had`: the run's lines read).
std::string_view InstallInput();
std::string_view FollowInput();
// "SOV_RUN=<run> <line>"; "" when `run` isn't [0-9a-z] (1 to 32) or the line is empty.
std::string RunLine(std::string_view line, std::string_view run);
std::string FollowLine(std::string_view run, int had);
// The stop a second ssh leaves for the script to find between two steps: the run's name in a file, so
// one asked for before the script began holds, and one left behind stops nobody else. "" as above.
std::string StopLine(std::string_view run);

// An ssh to the run, as its lines come: "@@sov run <name>" opens the run's own lines (counted, for a
// later ssh to go on from), "@@sov lost" says the server has no run by that name; the lines before
// the first are the launch's own (a reason it couldn't start, say) - all but those two the reader's.
struct InstallFollow {
  std::string run;       // its name on the server
  int had = 0;           // the run's lines read so far
  int cuts = 0;          // ssh got cut and came back
  bool reached = false;  // this ssh got to it: reset before each
  bool ever = false;     // one did: it runs on the server
  bool lost = false;
};
// True: the line is for ReadInstallLine.
bool ReadFollowLine(InstallFollow& follow, std::string_view line);

// Which config to try to get back to the run with (NextWay).
enum class WayBack : std::uint8_t { Same, New, Old };
// Cut off from the run, about to go back to it (`misses`: tries in a row that didn't get there): a line
// of the client's own under the running step.
void NoteCut(OwnFlow& flow, int misses, std::int64_t now, WayBack way = WayBack::Same);
// Back to the run after a cut: that line taken back.
void NoteBack(OwnFlow& flow, std::int64_t now);

// The script's output, line by line, into the flow. The client's config (keys) and the tg link stay
// in `reader`, never in the flow's lines or the log.
struct InstallReader {
  bool inConfig = false;
  bool configEnded = false;
  bool done = false;
  bool stopped = false;
  bool failed = false;
  std::string config;
  std::string lastNoise;
};
// Cut off, which config to try to get back to the run with (`misses`: tries in a row that didn't get
// there). REALITY's site changed on the server, the config here may let nobody in: the script gives the
// new one before the change, so after a few misses that one goes in (New) - if it doesn't get there
// either (the server put the old site back), the one from before (Old), then the new one for good.
// Same: the one there is.
WayBack NextWay(const InstallReader& reader, int misses);
// Returns the line for install.log ("" none).
std::string ReadInstallLine(InstallReader& reader, OwnFlow& flow, std::string_view line, std::int64_t now);

// The end of an install that didn't say "done": the flow failed, with a reason.
void FailInstall(OwnFlow& flow, const InstallReader& reader, std::string_view sshProblem, std::int64_t now);

// After a done one: what changed, in words (from the steps and packetlab's own lines).
void FinishInstall(OwnFlow& flow, std::int64_t now);

// packetlab's line from install.sh (its markers and colours cut) -> what it changed, or "".
std::string ChangeFromBaseLine(std::string_view line);

// ANSI colours out; packetlab's markers ("  ✓ ") kept.
std::string StripAnsi(std::string_view line);

// ssh -v: the keys it offered, the one that got in, whether a password is worth asking.
struct AuthLog {
  std::vector<std::string> offered;  // as said: a file's name, an agent key's comment
  std::string accepted;              // the path of the one that got in
  bool acceptedAgent = false;        // it came from an agent: ssh -v ends its line with "agent"
  bool authenticated = false;
  bool byPassword = false;
  bool passwordAllowed = false;      // "Authentications that can continue" had password or keyboard-interactive
  bool denied = false;               // Permission denied
};
AuthLog ParseAuthLog(std::string_view error);

// ssh's stderr without its debug lines: for SshFailure.
std::string WithoutDebug(std::string_view error);

// ssh-keyscan's lines: the best key (ed25519, then ecdsa, then rsa) as "host alg blob"; "" none.
std::string PickHostKey(std::string_view keyscan);
// The algorithms to ask for with that key.
std::string HostKeyAlgorithms(std::string_view hostLine);
// The name a known_hosts line has for this server: host, or [host]:port.
std::string KnownHostName(const OwnServer& server);
// known_hosts against what keyscan saw: 0 not there, 1 the same key, 2 another key for it - one of
// another kind too: whoever stands between can choose the kind it shows, and "seen the first time"
// would hide that the server was known by another.
int KnownHostState(std::string_view knownHosts, std::string_view hostLine);
// known_hosts with the server's lines replaced by `hostLine`.
std::string WithHostKey(std::string_view knownHosts, std::string_view hostLine);
// ssh-keygen -lf -: "256 SHA256:x host (ED25519)" -> "ED25519 SHA256:x".
std::string FingerprintFrom(std::string_view keygen);

// The page's picture of the flow. `name` is the server's "user@host"; `port` its ssh port.
UiOwnFlow ScreenOf(const OwnFlow& flow, const OwnServer& server, bool subscription, bool installed, bool vpnOn,
                   std::int64_t now);

// "3:07".
std::string Clock(std::int64_t seconds);

}  // namespace sovereign::tray
