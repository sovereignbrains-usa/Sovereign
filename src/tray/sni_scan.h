#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// REALITY's site to look like, found next to the server: "Свой сервер" (own_flow.h) scans the
// server's /24 itself, with Windows' own TLS (Schannel), before it installs a REALITY protocol. A
// site there is one the server's traffic looks like it belongs to: the same network, a few hops
// from it, unlike www.bing.com from a VPS. What REALITY needs of it, each seen, not assumed:
//   - TLS 1.3 with X25519: the client offers nothing else (no TLS 1.2, no P-256), and the server's
//     own ServerHello is read to see it chose them;
//   - h2 by ALPN;
//   - a certificate chain Windows trusts, with every intermediate sent by the site itself (the
//     server checks it again with openssl, which fetches nothing), not expired.
// Two passes:
//   1. the addresses, without a name: which of them are such sites, and the names their
//      certificates are for (subjectAltName);
//   2. those names, by name (SNI), at an address the name points to: the certificate is good for
//      that very name, and every address of the name is in the server's network (a big site's name
//      met on a neighbour, a CDN's, points elsewhere), not the server itself.
// Few in the /24: the rest of its /22 too. The names go to the install script best first (SOV_SNI);
// it takes the first one no other protocol on 443 has and that answers the server itself.
//
// The pure part (the hellos, the ranges, the pick, the words) is tested in
// tests/unit/sni_scan_test.cpp; the scan itself is sni_scan_win.cpp's.

namespace sovereign::tray {

inline constexpr std::uint16_t kTls13 = 0x0304;
inline constexpr std::uint16_t kX25519 = 0x001d;

// The server's first message, from the bytes it sent first (TLS records, as they come).
struct ServerHello {
  enum class State : std::uint8_t {
    Incomplete,  // not all of it yet
    Ok,
    NotHello,    // an alert, or not TLS at all
  };
  State state = State::Incomplete;
  std::uint16_t version = 0;  // supported_versions' choice, else the legacy field
  std::uint16_t group = 0;    // key_share's group: 0 without one
  bool retry = false;         // a HelloRetryRequest
};
ServerHello ReadServerHello(std::span<const std::uint8_t> bytes);

// What a ClientHello offers: the scanner's own, checked before it's sent anywhere.
struct ClientOffer {
  bool ok = false;  // a whole ClientHello
  std::vector<std::uint16_t> versions;  // supported_versions
  std::vector<std::uint16_t> groups;    // supported_groups
  std::vector<std::uint16_t> shares;    // key_share's groups
  std::vector<std::string> alpn;
  bool sni = false;
};
ClientOffer ReadClientHello(std::span<const std::uint8_t> bytes);

// Only TLS 1.3, only X25519 (a share of it), h2 among the protocols: what REALITY's site has to
// agree to. GREASE values aside.
bool OffersOnlyTls13X25519(const ClientOffer& offer);

std::optional<std::uint32_t> ParseIpv4(std::string_view text);
std::string Ipv4Text(std::uint32_t ip);

// A public unicast IPv4: not a LAN, loopback, CGNAT, link-local, multicast, a VPN's fake address
// (198.18.0.0/15) or a documentation one. Only around such an address is there anything to find.
bool PublicIpv4(std::uint32_t ip);

// A VPN's fake address (198.18.0.0/15: sing-box's fakeip, Clash's): the name went through a DNS
// that hands them out, so where it really points isn't known here.
bool FakeIpv4(std::uint32_t ip);

// The ranges to scan: the server's /24; `wide`: the other three /24 of its /22.
std::vector<std::string> ScanRanges(std::uint32_t server, bool wide);

// The addresses of a range of ScanRanges: "203.0.113.0/24" -> 203.0.113.0 .. 203.0.113.255.
std::vector<std::uint32_t> RangeAddresses(std::string_view range);

// "203.0.113.0/24".
std::string RangeText(std::uint32_t server, int prefix);

// A name REALITY can look like: a lowercase host name with a dot, no wildcard, not an address.
bool UsableName(std::string_view name);

// The certificate's name is for `name`: the same, or a wildcard one level up.
bool CertCovers(std::string_view cert, std::string_view name);

// Names that don't look like a site: a proxy's ("vpn", "xray", "reality"...), or an address spelt as
// a name ("203-0-113-7.sslip.io"). Kept, after the others.
bool LooksOdd(std::string_view name);

// How far a site got.
enum class Reached : std::uint8_t {
  Nothing,   // no TCP on 443 (or, by name: the name didn't lead there)
  Tcp,       // TCP, but no TLS 1.3 with X25519 (an alert, TLS 1.2, a broken hello)
  Tls13,     // TLS 1.3 with X25519, no h2
  H2,        // and h2, but a certificate Windows doesn't trust (for the name, when asked by one)
  Trusted,   // all of it: such a site
};

// One site asked.
struct Probe {
  std::string origin;  // what was asked: the address, or the name
  std::string ip;      // the address it was asked at ("" when there was none to ask)
  std::vector<std::string> resolved;  // by name: all the name's IPv4 addresses
  Reached reached = Reached::Nothing;
  std::vector<std::string> names;  // the certificate's (subjectAltName's DNS names), lowercase
  std::string why;                 // what it lacked, for the log
};

// The address to ask a name at, from all its addresses: none when one of them is out of the
// server's /22 or is the server (the install script turns such a name down too). A fake address
// (a VPN's DNS) says nothing of where the name points: asked there, and PickSni marks it not sure.
// `found`: where the first pass met it, taken when the name points there too.
std::optional<std::uint32_t> AddressToAsk(const std::vector<std::uint32_t>& resolved, std::uint32_t server,
                                          std::uint32_t found);

// The first pass's finds worth asking by name: from each such site (not the server) its
// certificate's usable names, at most a few per site, once each, at most 64; with where each was met.
struct NameToAsk {
  std::string name;
  std::uint32_t found = 0;
};
std::vector<NameToAsk> NamesToCheck(const std::vector<Probe>& found, std::uint32_t server);

// The second pass's answers, best first, at most `most`: such a site, the certificate covers the
// name and every address of the name is in the server's /`prefix` (not the server). A VPN's fake
// address can't say where it points: after the ones that can. Then the odd names last, the
// server's own /24 before the rest, fewer labels, nearer; one name of each site (its address)
// before any second one.
struct SniPick {
  std::string name;
  std::string ip;     // where it was asked
  bool sure = false;  // seen to point into the network, not through a fake address
  bool odd = false;   // LooksOdd
};
std::vector<SniPick> PickSni(const std::vector<Probe>& checked, std::uint32_t server, int prefix, std::size_t most);

// What a scan found, for the step's line and the install (SOV_SNI).
struct SniScan {
  bool stopped = false;     // the user stopped the install meanwhile
  std::string problem;      // why there's nothing to go by: "" when it ran
  std::string range;        // the last range looked at: "203.0.113.0/24"
  std::string net;          // the server and its /22 for the script's own check: "203.0.113.7/22"
  int seen = 0;             // such sites met there
  std::vector<std::string> domains;  // best first
  std::vector<std::string> log;      // for install.log
};

// How far it got, as the step says it.
struct SniProgress {
  int checked = 0;
  int total = 0;
  int seen = 0;
  bool byName = false;  // the second pass
};
std::string ProgressText(const SniProgress& progress);

// The step's line when it's done.
std::string ScanSummary(const SniScan& scan);

// The scan: the names for SOV_SNI, at least `want` if it can (else what there is). `progress`
// hears how it goes; false from it stops the scan (SniScan::stopped). Blocks: a thread's of its own.
SniScan ScanNeighbours(std::string_view host, std::size_t want, const std::function<bool(const SniProgress&)>& progress);

// One site, as the scan asks it: at `address` (an IPv4, or a name to resolve), with `name` as SNI
// and the name the certificate has to be good for ("": none, as the first pass asks). For a hand
// check (sni-probe --one).
Probe ProbeSite(std::string_view address, std::string_view name);

}  // namespace sovereign::tray
