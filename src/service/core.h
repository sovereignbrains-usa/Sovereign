#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sovereign::service {

// Numbering matches sing-box's log.Level (log/level.go) on purpose: GoCore
// passes the value straight through, and a future NativeCore has to speak
// the same scale for the tray to treat both cores alike.
enum class LogLevel : std::uint8_t { Panic = 0, Fatal, Error, Warn, Info, Debug, Trace };

constexpr std::string_view LogLevelName(LogLevel level) {
  switch (level) {
    case LogLevel::Panic: return "panic";
    case LogLevel::Fatal: return "fatal";
    case LogLevel::Error: return "error";
    case LogLevel::Warn: return "warn";
    case LogLevel::Info: return "info";
    case LogLevel::Debug: return "debug";
    case LogLevel::Trace: return "trace";
  }
  return "unknown";
}

// One stats snapshot. Counters belong to one Start(): they begin at zero on
// every start, and `generation` increments on every successful Start() so a
// consumer computing rates from deltas can tell a reset from idle traffic.
struct CoreStats {
  bool running = false;
  std::int64_t uplinkBytes = 0;
  std::int64_t downlinkBytes = 0;
  std::int64_t activeConnections = 0;
  std::int64_t generation = 0;
};

// Bytes up and down that went out through `tag`, the outbound a rule picked
// ("direct", the WARP endpoint, a proxy selector) - totals of one Start(),
// the consumer takes rates from differences (a total may drop: the oldest
// closed connections fall out of the engine's count).
struct FlowTotal {
  std::string tag;
  std::int64_t upBytes = 0;
  std::int64_t downBytes = 0;
};

// A name a connection went to lately and the outbound it left by (as in
// FlowTotal; the smart one resolved to its real way). Only the engine's
// routed connections: the client's own probes are not among them.
struct RecentSite {
  std::string host;
  std::string tag;
  std::string program;  // its file name, where a rule of programs sent it so; else empty
};

// One read of the engine's tracker: the totals by outbound and the sites
// of the last minutes, newest first, one per name and way. And the network
// the PC is on, a key to tell it from another by; empty: none, or not known.
struct FlowReport {
  std::vector<FlowTotal> totals;
  std::vector<RecentSite> recent;
  std::string network;
};

// Where the newest connection to an address went: the outbound it left by
// (a server, "direct"), that outbound's type, the outbounds from it back to
// the rule's one, and the rule (empty: none matched - the route's final).
struct BlockedApp {
  std::string app;   // the program's file name
  std::string path;  // and where it is
  std::uint64_t count = 0;
  std::vector<std::string> names = {};  // what it was refused lately, newest first
};
struct BlockedWho {
  std::uint64_t cloaked = 0;  // refusals that were a name behind a CNAME
  std::vector<BlockedApp> apps;  // the programs that asked most, most first
  std::vector<std::string> recent;  // the names refused in the last two minutes, newest first
  std::vector<std::string> recentRussia;  // the same for the Russian sites' block ("recent_ru")
};

struct RouteSeen {
  std::string outbound;
  std::string type;
  std::vector<std::string> chain;
  std::string rule;
  std::string blocked{};  // the block category that refused the name instead ("ads"): no way then
  // A program was asked about ("Telegram.exe"): its open connections by the outbound their rule picked;
  // the rest is empty then.
  std::vector<std::pair<std::string, int>> program{};
};

// What the engine's smart outbound decided itself (gocore/smart.go): a site
// (or "ip:<address>", a whole address) whose preferred way failed, the way
// it goes by now, why ("reset", "silent", "cut"), when (unix seconds).
struct SmartVerdict {
  std::string name;
  std::string way;
  std::string why;
  std::int64_t at = 0;
};

// A latency test of outbounds through each of `tags` (the config's outbound
// tags): a connection, then requests to `url` over it until the round trips
// settle; each request abandoned after `timeout`.
struct UrlTestRequest {
  std::vector<std::string> tags;
  std::string url;
  std::chrono::milliseconds timeout{5000};
};

// Where one outbound's latency test is.
struct DelayResult {
  enum class State : std::uint8_t { Pending, Ok, Failed };
  std::string tag{};
  State state = State::Pending;
  int delayMs = 0;      // Ok: the median round trip through the outbound
  int jitterMs = 0;     // Ok: half the interquartile range of the round trips
  int lossPercent = 0;  // Ok: requests lost
  int samples = 0;      // Ok: requests that came back
  int connectMs = 0;    // a connection through the outbound, TLS and a first request (median); 0 if none was made
  std::string error{};  // Failed: why
  // UDP through the outbound (gocore/udpprobe.go), when the TCP test got through:
  // a round trip and its spread, or why not ("no udp": the protocol carries none).
  int udpMs = 0;
  int udpJitterMs = 0;
  int udpLossPercent = 0;
  std::string udpError{};
  // What it carried for real, the peak of the last hour (gocore/seen.go); 0: nothing worth saying.
  int seenDownKbps = 0;
  int seenUpKbps = 0;
  // sov-auto (gocore/auto.go): when (unix s) and why it last failed to open a connection, so another way took over; and the autos (tags) whose UDP goes through it.
  std::int64_t failedAt = 0;
  std::string failedWhy{};
  std::vector<std::string> udpAutos{};
  bool udpInTcp = false;  // its UDP goes inside a stream: a lost segment holds back what's behind it
};

// The address the internet sees through an outbound, its country and its
// network's owner.
struct ExitIp {
  std::string tag;
  bool pending = false;  // a lookup runs
  std::string ip;        // empty until known
  std::string country;   // ISO 3166-1 alpha-2, as the lookup says; may stay empty
  std::string isp;       // the address's AS organization ("Hetzner Online GmbH"); may stay empty
  std::string city;      // "Frankfurt am Main"; may stay empty
  std::string host;      // the address's reverse name ("210.100.51.198.hostbrr.com"): the hoster's; may stay empty
  std::string error;     // why the last lookup failed
};

// Which of a few sites open through an outbound: "youtube", "telegram",
// "chatgpt", "instagram" (gocore/sites.go owns the list).
struct SiteResult {
  std::string site;
  std::string state;  // "ok", "blocked" (it answered, but not this exit) or "fail" (no answer)
  std::string error;  // fail: why, short
};
// The speed of a download through an outbound, on the user's click (gocore/speed.go).
struct SpeedResult {
  std::string tag;
  bool pending = false;   // a run goes
  std::int64_t kbps = 0;  // the run's average after its first second, kbit/s; 0 with no error: nothing yet
  std::string error;      // why there is none
};

// Where a way that doesn't connect is cut, on the user's click (gocore/trace.go):
// one thing tried on the road to its server.
struct TraceStep {
  std::string id;          // "line", "abroad", "dns", "tcp", "tls", "sni", "version", "quic", "quicany", "udp", "port", "through", "way"
  bool ok = false;
  std::string kind;        // how it failed: "silent", "refused", "reset", "closed", "unreachable", "answered", "stalled", "error"
  std::int64_t ms = 0;
  int port = 0;            // "port": which
  std::int64_t bytes = 0;  // "way": the data that came
  int tries = 0;           // over one: the first failed
  std::string error;
};
struct TraceResult {
  std::string tag;
  bool pending = false;  // the walk goes; `steps` are what's been seen so far
  std::string network;   // what the line sees to the server: "tcp" or "udp"; empty: not walked
  int port = 0;
  bool tls = false;      // a TLS or QUIC hello is part of it
  bool hidden = false;   // obfuscated: a plain hello gets no answer by design
  std::vector<TraceStep> steps;
  std::string error;     // why there is nothing
};

// How long the DNS servers the user can pick take to answer, each by the way
// its pick would take (gocore/dnsping.go).
struct DnsTime {
  std::string id;       // the caller's
  std::int64_t ms = 0;  // the middle answer's; 0: none
  std::string error;    // why there is none
};
struct DnsTimes {
  bool pending = false;  // a run goes; `results` are the ones done so far
  std::vector<DnsTime> results;
  std::string error;     // why there is nothing
};

struct SiteResults {
  std::string tag;
  bool pending = false;  // a check runs; `results` may be partial
  std::vector<SiteResult> results;
  std::string error;  // why there is nothing (box not running, no such outbound...)
};

// Called for every log line the core emits (already filtered by the config's
// log level). May be invoked from any thread, concurrently, for as long as
// it is installed — implementations of the sink must be thread-safe.
using LogSink = std::function<void(LogLevel level, std::string_view message)>;

// The proxy engine behind the service, swapped in-process (architecture
// decision in issue #8): GoCore hosts sing-box as a c-shared DLL today; the
// optional NativeCore (P4) implements the same interface. The service and
// its control pipe only ever talk to this, never to a concrete core.
class ICore {
 public:
  ICore() = default;
  virtual ~ICore() = default;

  // A core is a process-wide engine with registered callbacks pointing back
  // at it — copying or moving one is never meaningful.
  ICore(const ICore&) = delete;
  ICore& operator=(const ICore&) = delete;
  ICore(ICore&&) = delete;
  ICore& operator=(ICore&&) = delete;

  // A short liveness/identity string (e.g. which engine and version).
  [[nodiscard]] virtual std::string Ping() = 0;

  // Starts the engine from a full sing-box config document. Returns an empty
  // string on success or an error message. Fails if already running.
  [[nodiscard]] virtual std::string Start(const std::string& configJson) = 0;

  // Stops the engine. Empty string on success, including when not running.
  [[nodiscard]] virtual std::string Stop() = 0;

  virtual CoreStats Stats() = 0;

  // The traffic by where it went (FlowReport), for the tray's live streams
  // and the "Маршруты" page's "сейчас:" lines; empty while nothing runs, or
  // from an engine that can't tell.
  virtual FlowReport Flows() { return {}; }

  // The way of the newest connection the engine keeps to one of `targets` (a
  // name and its addresses): the checks page's "where an address goes".
  // nullopt - none kept, nothing runs, or an engine that can't tell.
  virtual std::optional<RouteSeen> RouteOf(const std::vector<std::string>& /*targets*/) { return std::nullopt; }

  // What the smart outbound decided itself, newest first; empty from an
  // engine without one (or an older DLL).
  virtual std::vector<SmartVerdict> SmartLearned() { return {}; }

  // What each block category (ads, trackers, cookies, malware) has refused since the
  // engine loaded; empty from an engine without it (or an older DLL).
  virtual std::map<std::string, std::uint64_t> BlockedCounts() { return {}; }

  // Who the refusals were for: the programs that asked most (the program's file name, its path,
  // how many times), and how many of all refusals were a name behind a CNAME. The engine's own
  // block (gocore/guard.go) says it; empty from an engine without it.
  virtual BlockedWho BlockedByWho() { return {}; }

  // Starts a latency test in the background and returns at once: empty
  // string once it runs, otherwise why not (e.g. the engine isn't running).
  // A test takes seconds, and the service answers its pipe clients one at a
  // time - so the results come from Delays(), polled.
  [[nodiscard]] virtual std::string StartUrlTest(const UrlTestRequest& request) = 0;
  // Every tag tested since the last Start(), in the order first tested; a
  // retest replaces the tag's result.
  virtual std::vector<DelayResult> Delays() = 0;

  // The exit IP through the outbound `tag`: what's known, and a lookup
  // started in the background (a second or more: a request through the
  // outbound) when there's none for `tag` yet or `refresh` asks - so it's
  // polled like the delays. Everything is forgotten on Start().
  virtual ExitIp LookupExitIp(const std::string& tag, bool refresh) = 0;

  // Which sites open through the outbound `tag`: polled like LookupExitIp (a
  // check starts when there's none for `tag` yet or `refresh` asks, and runs
  // in the background). An engine that can't tell - or an older DLL - says so
  // in `error`.
  virtual SiteResults LookupSites(const std::string& tag, bool /*refresh*/) {
    return {.tag = tag, .pending = false, .results = {}, .error = "not supported by this engine"};
  }

  // The speed of a download through the outbound `tag`: with `start` (the user's
  // click) a run (about 8 s) starts when none goes; without, only what's known -
  // a poll never starts one. An engine that can't - or an older DLL - says so in
  // `error`.
  virtual SpeedResult LookupSpeed(const std::string& tag, bool /*start*/) {
    return {.tag = tag, .pending = false, .kbps = 0, .error = "not supported by this engine"};
  }

  // Where the way `tag` is cut: with `start` (the user's click) a walk along its
  // road (up to 40 s) starts when none goes; without, only what's known. `via`:
  // a way that works, to ask the server by; empty: none.
  virtual TraceResult LookupTrace(const std::string& tag, const std::string& /*via*/, bool /*start*/) {
    TraceResult result;
    result.tag = tag;
    result.error = "not supported by this engine";
    return result;
  }

  // The DNS servers' times: with `start` a run over `servers` - a JSON array of
  // {"id", "server"}, the server as sing-box's config has it - starts when none
  // goes (up to 20 s); without, only what's known.
  virtual DnsTimes LookupDns(const std::string& /*servers*/, bool /*start*/) {
    return {.pending = false, .results = {}, .error = "not supported by this engine"};
  }

  // Switches the selector outbound `selector` to its option `outbound`, for
  // new connections, without a restart. Empty string, or why not.
  [[nodiscard]] virtual std::string Select(const std::string& selector, const std::string& outbound) = 0;

  // Installs (or, with an empty sink, removes) the log sink. After this
  // returns, the previous sink is never called again.
  virtual void SetLogSink(LogSink sink) = 0;
};

}  // namespace sovereign::service
