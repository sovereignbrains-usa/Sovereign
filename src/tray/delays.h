#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sovereign::tray {

// One server's latency as the service's box_delays reports it.
struct Delay {
  enum class State : std::uint8_t { Pending, Ok, Failed };
  State state = State::Pending;
  int ms = 0;           // Ok: the median round trip
  int jitter = 0;       // Ok: half the spread of the round trips
  int loss = 0;         // Ok: percent of requests lost
  int samples = 0;      // Ok: round trips measured
  int connect = 0;      // a connection, TLS and a first request; 0 if unknown
  std::string error{};  // Failed
  // Ok: UDP through it (STUN round trips, gocore/udpprobe.go) - the median,
  // the mean step between consecutive ones (what a game feels), percent lost;
  // or why there's none ("no udp": the protocol carries none). 0/empty: not measured.
  int udpMs = 0;
  int udpJitter = 0;
  int udpLoss = 0;
  std::string udpError{};
  // What it carried for real, the peak of the last hour, kbit/s; 0: too little to say.
  int seenDownKbps = 0;
  int seenUpKbps = 0;
  // sov-auto: when (unix s) and why it last failed to open a connection and another way took over; the
  // autos (tags) whose UDP goes through it - every one the core runs, in use or not (UdpGoesBy).
  std::int64_t failedAt = 0;
  std::string failedWhy{};
  std::vector<std::string> udpAutos{};
  bool udpInTcp = false;  // its UDP goes inside a stream: a lost segment holds back what's behind it
  int failedInRow = 0;  // the tray's count, not the service's: tests in a row this server failed
  std::int64_t measuredAt = 0;  // the tray's: when the result came (unix s); 0 while pending
  // The tray's: Failed - when the first test of this run of failures came (unix s), "не отвечает с 09:47".
  std::int64_t failedSince = 0;
  bool stale = false;  // the tray's: the last round's result, shown while a new one runs
};

// Whether the UDP of `option`, the one in use, goes by this way: an auto left for another, or for a
// way pinned, still says the way it had last.
bool UdpGoesBy(const Delay& way, const std::string& option);

// Results by outbound tag; nullopt if `response` isn't a box_delays answer
// (an error, or garbage). Entries that aren't a result are skipped.
std::optional<std::map<std::string, Delay>> ParseDelaysResponse(std::string_view response);

// Which sites open through a server, as the service's box_sites reports it
// (gocore/sites.go): one verdict per site id ("youtube", "telegram", ...).
struct SiteCheck {
  enum class State : std::uint8_t { Ok, Blocked, Fail };  // Blocked: it answered, but not to this exit
  std::string site;
  State state = State::Fail;
};
struct SiteChecks {
  bool pending = false;  // a check runs; `sites` may be partial
  std::string error;     // why there is nothing (an older core, box not running...)
  std::vector<SiteCheck> sites;
};

// nullopt unless it's a box_sites answer. Entries whose id isn't a short
// lowercase word are dropped; an unknown state reads as a failure.
std::optional<SiteChecks> ParseSitesResponse(std::string_view response);

// The lookups of one thing about a server - its place, its sites - in one box: a few in a row till
// one is answered, then a rest. The client runs for weeks in one box: what wasn't known by the
// first minute stayed unknown till the VPN was switched off, and what was known was never looked
// at again (audit #19, 01.01.2027).
class LookupTries {
 public:
  using Clock = std::chrono::steady_clock;
  static constexpr std::chrono::hours kKnownRest{24};  // a server rarely moves
  static constexpr std::chrono::hours kUnknownRest{1};

  void Started(Clock::time_point now);
  void Answered();  // the one started last: what was asked is known
  void GivenUp() { givenUp_ = true; }  // it can't be: no more in a row

  bool Any() const { return started_ > 0; }
  // Answered before: what's shown is that, till this one is over.
  bool Again() const { return answeredOnce_; }
  // No new one now: `most` in a row were made, or one was answered - till the rest is over, and
  // then only through a server that `answers`: one that's down says nothing of where it is.
  bool Resting(int most, bool answers, Clock::time_point now) const;

 private:
  int started_ = 0;
  Clock::time_point last_;
  bool answered_ = false;
  bool answeredOnce_ = false;
  bool givenUp_ = false;
};

// A speed run through one way, by the user's click, as the service's box_speed reports it
// (gocore/speed.go): running, done with a figure, or why not.
struct SpeedRun {
  bool pending = false;
  int kbps = 0;       // kbit/s; 0: no figure (yet)
  std::string error;  // "another run is going", "box not running"...
};

// nullopt unless it's a box_speed answer.
std::optional<SpeedRun> ParseSpeedResponse(std::string_view response);

// What a measured server costs, in milliseconds: the median, plus its spread
// and its losses - a jumpy or lossy server is worse than its median says.
// Only for State::Ok.
int DelayScore(const Delay& delay);

// The measured server of `members` with the lowest DelayScore; empty when none
// answered.
std::string BestServer(const std::vector<std::string>& members, const std::map<std::string, Delay>& delays);

// The server auto runs on, and the one about to take over from it.
struct AutoPick {
  std::string server{};     // empty: none picked yet
  std::string candidate{};  // better than `server` in the last test
  int wins = 0;             // tests in a row the candidate has won
};

// Auto's pick after a latency test: the best of `members` by DelayScore when
// there is none yet or the one in use failed; otherwise a better one only
// once it has won two tests in a row by a clear margin (a fifth, and 20 ms) -
// the measurements of two servers a few milliseconds apart swap places from
// test to test, and switching between them would only drop connections.
// Servers not measured in this test keep the pick as it is.
// A server is a host with protocols on it (`hosts`: tag -> where it connects;
// a tag without one is a host of its own): the host is judged as above by its
// best protocol, and on the host in use the protocol is the best of the
// host's once it's ten milliseconds better - several protocols of one machine
// differ by their handshakes, not by the machine, and aren't a reason to
// leave it.
AutoPick JudgeAuto(AutoPick pick, const std::vector<std::string>& members,
                   const std::map<std::string, Delay>& delays,
                   const std::map<std::string, std::string>& hosts = {});

// From the start of a latency test that took `took` to the start of the next one by itself: `least`, and
// for one of over a minute (dozens of servers and more, tens of requests to each) long enough for the tests
// to run a fifth of the time at most - a subscription of hundreds would be measured without end.
std::chrono::steady_clock::duration TestPeriod(std::chrono::steady_clock::duration least,
                                               std::chrono::steady_clock::duration took);

// The user's own network, judged by the way around the proxy - the config's
// direct outbound, measured with the servers to the same site: slow or lossy
// there and the servers' numbers are the Wi-Fi's or the ISP's, not theirs.
// Slow: 100 ms or more, and (when there's a best seen) 2.5 times it and 60 ms
// over it; lossy: 30% or more lost; down: it failed and so did every server.
struct LocalNetwork {
  enum class State : std::uint8_t { Fine, Slow, Lossy, Down };
  State state = State::Fine;
  std::string forUser;     // a sentence for the main screen; empty when fine
  std::string forSupport;  // a phrase for the support report: "not your servers"
};
LocalNetwork JudgeLocalNetwork(const Delay& direct, int failedInRow, std::optional<int> bestMs, bool serversDown);

// The server WARP goes through next, its present one not getting it to
// Cloudflare: of `servers` the ones not `tried` yet - those that answered
// the last test first, best by DelayScore, then the ones not measured, the
// ones that failed last. Empty when every one was tried.
std::string NextWarpServer(const std::vector<std::string>& servers, const std::vector<std::string>& tried,
                           const std::map<std::string, Delay>& delays);

}  // namespace sovereign::tray
