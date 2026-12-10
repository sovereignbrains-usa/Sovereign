#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// REALITY's site to look like, found next to the server: "Свой сервер" (own_flow.h) runs XTLS's own
// RealiTLScanner (github.com/XTLS/RealiTLScanner, shipped beside the tray as realitlscanner.exe) over
// the server's /24 before it installs a REALITY protocol. A site there with TLS 1.3, h2 and a real
// certificate is one the server's traffic looks like it belongs to: the same network, a few hops
// from it, unlike www.bing.com from a VPS. Two passes, the way its README says to:
//   1. the addresses: which of them answer TLS 1.3 + h2 with a certificate, and for what name;
//   2. those names, by name (SNI): the certificate is that name's, and the name points back into
//      the server's network (a big site's name met on a neighbour, a CDN's, points elsewhere).
// Few in the /24: the rest of its /22 too. The names go to the install script best first (SOV_SNI);
// it takes the first one no other protocol on 443 has and that answers the server itself.
//
// The pure part (the scanner's lines, the ranges, the pick) is tested in tests/unit/sni_scan_test.cpp;
// running it is sni_scan_win.cpp's.

namespace sovereign::tray {

// One line of the scanner's log (-v: Go's slog text, on stdout).
struct ScanLine {
  bool target = false;    // about one target: it was checked (dialled, shaken hands with, or not resolved)
  bool feasible = false;  // TLS 1.3, h2, a name and an issuer: the scanner's own test
  std::string ip;         // where it connected: the address, or what the name resolved to
  std::string origin;     // what it was given: "203.0.113.0/24", a name
  std::string domain;     // the certificate's name (its subject's CN)
};
ScanLine ReadScanLine(std::string_view line);

std::optional<std::uint32_t> ParseIpv4(std::string_view text);
std::string Ipv4Text(std::uint32_t ip);

// A public unicast IPv4: not a LAN, loopback, CGNAT, link-local, multicast, a VPN's fake address
// (198.18.0.0/15) or a documentation one. Only around such an address is there anything to find.
bool PublicIpv4(std::uint32_t ip);

// The ranges to scan: the server's /24; `wide`: the other three /24 of its /22.
std::vector<std::string> ScanRanges(std::uint32_t server, bool wide);

// "203.0.113.0/24".
std::string RangeText(std::uint32_t server, int prefix);

// A name REALITY can look like: a lowercase host name with a dot, no wildcard, not an address.
bool UsableName(std::string_view name);

// The certificate's name is for `name`: the same, or a wildcard one level up.
bool CertCovers(std::string_view cert, std::string_view name);

// Names that don't look like a site: a proxy's ("vpn", "xray", "reality"...), or an address spelt as
// a name ("203-0-113-7.sslip.io"). Kept, after the others.
bool LooksOdd(std::string_view name);

// The first pass's finds worth asking by name: feasible, usable, not on the server itself, once each.
std::vector<std::string> NamesToCheck(const std::vector<ScanLine>& found, std::uint32_t server);

// The second pass's answers, best first, at most `most`: the certificate is the name's and the name
// points into the server's /`prefix` (not at the server). A VPN's fake address (198.18.0.0/15, the
// name resolved through a fakeip DNS) can't say where it points: after the ones that can. Then the
// odd names last, the server's own /24 before the rest, fewer labels, nearer.
struct SniPick {
  std::string name;
  std::string ip;     // what it resolved to
  bool sure = false;  // seen to point into the network, not through a fake address
  bool odd = false;   // LooksOdd
};
std::vector<SniPick> PickSni(const std::vector<ScanLine>& checked, std::uint32_t server, int prefix,
                             std::size_t most);

// What a scan found, for the step's line and the install (SOV_SNI).
struct SniScan {
  bool stopped = false;     // the user stopped the install meanwhile
  std::string problem;      // why there's nothing to go by: "" when it ran
  std::string range;        // the last range looked at: "203.0.113.0/24"
  std::string net;          // the server and its /22 for the script's own check: "203.0.113.7/22"
  int seen = 0;             // names with TLS 1.3 + h2 met there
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

// The scanner beside the tray: the names for SOV_SNI, at least `want` if it can (else what there
// is). `progress` hears how it goes; false from it stops the scan (SniScan::stopped). Blocks: a
// thread's of its own.
SniScan ScanNeighbours(std::string_view host, std::size_t want, const std::function<bool(const SniProgress&)>& progress);

}  // namespace sovereign::tray
