// The kill switch's rules (src/service/kill_switch.h): address prefixes, the
// tunnel's addresses from a config, and the filters for the settings.

#include <algorithm>
#include <exception>
#include <iostream>
#include <string>

#include "check.h"
#include "kill_switch.h"

namespace {

using sovereign::service::BuildKillSwitchRules;
using sovereign::service::KillSwitchRule;
using sovereign::service::KillSwitchSettings;
using sovereign::service::IsLanPrefix;
using sovereign::service::ParsePrefix;
using sovereign::service::Prefix;
using sovereign::service::TunPrefixes;

void TestPrefixes() {
  const auto v4 = ParsePrefix("172.19.0.1/30");
  CHECK(v4 && !v4->v6 && v4->bits == 30 && v4->bytes[0] == 172 && v4->bytes[1] == 19 && v4->bytes[3] == 1);
  const auto bare = ParsePrefix("8.8.8.8");
  CHECK(bare && bare->bits == 32);
  const auto v6 = ParsePrefix("fdfe:dcba:9876::1/126");
  CHECK(v6 && v6->v6 && v6->bits == 126 && v6->bytes[0] == 0xFD && v6->bytes[1] == 0xFE && v6->bytes[5] == 0x76 &&
        v6->bytes[15] == 1 && v6->bytes[14] == 0);
  const auto full = ParsePrefix("2001:db8:0:0:0:0:0:1");
  CHECK(full && full->bits == 128 && full->bytes[3] == 0xB8 && full->bytes[15] == 1);
  const auto any = ParsePrefix("::/0");
  CHECK(any && any->v6 && any->bits == 0);
  for (const char* bad : {"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1.2.3.4/33", "1.2.3.4/", "::1::2",
                          "fe80::/129", "12345::", "1:2:3:4:5:6:7:8:9", "a:", "x.y.z.w", "1.2.3.4/-1"}) {
    CHECK(!ParsePrefix(bad));
  }
}

void TestTunPrefixes() {
  const auto modern = TunPrefixes(
      R"({"inbounds":[{"type":"mixed","listen":"127.0.0.1"},)"
      R"({"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"auto_route":true}]})");
  CHECK(modern.size() == 2 && !modern[0].v6 && modern[1].v6);
  const auto legacy = TunPrefixes(R"({"inbounds":[{"type":"tun","inet4_address":"172.19.0.1/30",)"
                                  R"("inet6_address":["fdfe::1/126","junk"]}]})");
  CHECK(legacy.size() == 2);
  CHECK(TunPrefixes(R"({"inbounds":[{"type":"mixed"}]})").empty());
  CHECK(TunPrefixes("not json").empty());
  CHECK(TunPrefixes(R"({"inbounds":"x"})").empty());
}

std::size_t Count(const std::vector<KillSwitchRule>& rules, bool v6) {
  return static_cast<std::size_t>(std::count_if(rules.begin(), rules.end(), [&](const auto& r) { return r.v6 == v6; }));
}

// Whether `prefix` takes in `address` (both of one family).
bool Covers(const Prefix& prefix, const Prefix& address) {
  if (prefix.v6 != address.v6) {
    return false;
  }
  for (int bit = 0; bit < prefix.bits; ++bit) {
    const auto byte = static_cast<std::size_t>(bit / 8);
    const int mask = 0x80 >> (bit % 8);
    if ((prefix.bytes[byte] & mask) != (address.bytes[byte] & mask)) {
      return false;
    }
  }
  return true;
}

bool AnyCovers(const std::vector<Prefix>& prefixes, const char* address) {
  const auto parsed = ParsePrefix(address);
  return parsed && std::any_of(prefixes.begin(), prefixes.end(), [&](const Prefix& p) { return Covers(p, *parsed); });
}

// Every DHCP permit: UDP between the client's port and the server's, in the
// local network only - unscoped, port 67 of any host was a way out around the
// tunnel; in without the server's port, any host's any port got to the client's.
// The kill switch's own way in is from any address: a provider's server
// answers from its public one.
void CheckDhcpScoped(const std::vector<KillSwitchRule>& rules, std::size_t expected) {
  std::size_t seen = 0;
  for (const auto& r : rules) {
    if (!r.name.ends_with("DHCP")) {
      continue;
    }
    ++seen;
    CHECK(r.permit && r.protocol == 17);
    CHECK(r.localPorts.size() == 1 && r.localPorts[0] == (r.v6 ? 546 : 68));
    CHECK(r.remotePort == (r.v6 ? 547 : 67));  // out and in alike
    if (r.inbound && r.name == "DHCP") {
      CHECK(r.remotePrefixes.empty());
      continue;
    }
    CHECK(!r.remotePrefixes.empty());
    if (r.v6) {
      CHECK(AnyCovers(r.remotePrefixes, "ff02::1:2") && AnyCovers(r.remotePrefixes, "fe80::1"));
      CHECK(!AnyCovers(r.remotePrefixes, "2001:db8::1") && !AnyCovers(r.remotePrefixes, "2a00:1450::1"));
    } else {
      CHECK(AnyCovers(r.remotePrefixes, "255.255.255.255") && AnyCovers(r.remotePrefixes, "192.168.1.1") &&
            AnyCovers(r.remotePrefixes, "10.0.0.1"));
      CHECK(!AnyCovers(r.remotePrefixes, "8.8.8.8") && !AnyCovers(r.remotePrefixes, "203.0.113.7"));
    }
  }
  CHECK(seen == expected);
}

bool HasNeighbourDiscovery(const std::vector<KillSwitchRule>& rules) {
  return std::any_of(rules.begin(), rules.end(), [](const auto& r) {
    return r.v6 && !r.inbound && r.permit && r.protocol == 58 && r.name == "neighbour discovery" &&
           r.localPorts.size() == 5;
  });
}

void TestRules() {
  CHECK(BuildKillSwitchRules({.enabled = false, .allowLan = true, .lanClosed = false, .lanAllowed = {}}, {}).empty());

  const auto tun = TunPrefixes(R"({"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]})");
  const auto rules = BuildKillSwitchRules({.enabled = true, .allowLan = true, .lanClosed = false, .lanAllowed = {}}, tun);
  // IPv4 out: core, loopback, tunnel, DHCP, LAN name blocks (DNS, DoT), LAN, block all; in: ICMP's
  // errors in the name blocks' place. IPv6 has no tunnel address here, and neighbour discovery and
  // its groups besides.
  CHECK(Count(rules, false) == 8 + 7);
  CHECK(Count(rules, true) == 9 + 8);
  CheckDhcpScoped(rules, 4);
  CHECK(HasNeighbourDiscovery(rules));
  CHECK(std::all_of(rules.begin(), rules.end(), [](const auto& r) { return r.weight <= 15; }));
  for (const int way : {0, 1, 2, 3}) {
    const bool v6 = (way & 1) != 0;
    const bool inbound = (way & 2) != 0;
    // The block-all is the lowest, the core's permit the highest.
    std::uint8_t lowest = 255;
    std::uint8_t highest = 0;
    const KillSwitchRule* blockAll = nullptr;
    for (const auto& r : rules) {
      if (r.v6 != v6 || r.inbound != inbound) {
        continue;
      }
      lowest = std::min(lowest, r.weight);
      highest = std::max(highest, r.weight);
      if (!r.permit && r.remotePrefixes.empty() && !r.remotePort) {
        blockAll = &r;
      }
    }
    CHECK(blockAll != nullptr && blockAll->weight == lowest);
    const auto core = std::find_if(rules.begin(), rules.end(),
                                   [&](const auto& r) { return r.v6 == v6 && r.inbound == inbound && r.coreApp; });
    CHECK(core != rules.end() && core->permit && core->weight == highest);
  }
  // DNS in the local network is blocked above the local network's permit.
  const auto dns = std::find_if(rules.begin(), rules.end(), [](const auto& r) { return !r.v6 && r.remotePort == 53; });
  const auto lan = std::find_if(rules.begin(), rules.end(),
                                [](const auto& r) { return !r.v6 && r.name == "the local network"; });
  CHECK(lan != rules.end() && lan->permit && !lan->remotePrefixes.empty());
  // DHCP's scope is the local network's own.
  const auto dhcp = std::find_if(rules.begin(), rules.end(), [](const auto& r) { return !r.v6 && r.name == "DHCP"; });
  CHECK(dhcp != rules.end() && lan != rules.end() && dhcp->remotePrefixes == lan->remotePrefixes);
  CHECK(dns != rules.end() && !dns->permit && lan != rules.end() && dns->weight > lan->weight);
  const auto tunnel = std::find_if(rules.begin(), rules.end(), [](const auto& r) { return !r.localPrefixes.empty(); });
  CHECK(tunnel != rules.end() && tunnel->permit && tunnel->localPrefixes.size() == 1);

  // Without the local network: no LAN rules - nothing reaches into it but
  // DHCP. IPv6 still finds its router: neighbour discovery doesn't lean on
  // the local network's permit.
  const auto strict =
      BuildKillSwitchRules({.enabled = true, .allowLan = false, .lanClosed = false, .lanAllowed = {}}, tun);
  CHECK(std::none_of(strict.begin(), strict.end(),
                     [](const auto& r) { return !r.remotePrefixes.empty() && r.name != "DHCP"; }));
  CHECK(Count(strict, false) == 5 + 6);
  CHECK(Count(strict, true) == 6 + 7);
  CheckDhcpScoped(strict, 4);
  CHECK(HasNeighbourDiscovery(strict));
}

// A rule of the closed local network's, by direction and name's end.
const KillSwitchRule* LanRule(const std::vector<KillSwitchRule>& rules, bool v6, bool inbound, const std::string& name) {
  const auto it = std::find_if(rules.begin(), rules.end(), [&](const auto& r) {
    return r.v6 == v6 && r.inbound == inbound && r.name.starts_with("LAN") && r.name.ends_with(name);
  });
  return it == rules.end() ? nullptr : &*it;
}

void TestLanClosed() {
  const auto tun = TunPrefixes(R"({"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"]}]})");
  // Closed without the kill switch: only the local network's rules, both ways.
  const auto rules =
      BuildKillSwitchRules({.enabled = false,
                            .allowLan = true,
                            .lanClosed = true,
                            .lanAllowed = {"192.168.31.1", "nope", "fe80::1"}},
                           tun);
  CHECK(!rules.empty());
  CHECK(std::none_of(rules.begin(), rules.end(), [](const auto& r) { return r.coreApp; }));
  for (const bool v6 : {false, true}) {
    for (const bool inbound : {false, true}) {
      const KillSwitchRule* closed = LanRule(rules, v6, inbound, "closed");
      const KillSwitchRule* let = LanRule(rules, v6, inbound, "let in");
      const KillSwitchRule* tunnel = LanRule(rules, v6, inbound, "the tunnel");
      const KillSwitchRule* dhcp = LanRule(rules, v6, inbound, "DHCP");
      CHECK(closed != nullptr && let != nullptr && tunnel != nullptr && dhcp != nullptr);
      if (closed == nullptr || let == nullptr || tunnel == nullptr || dhcp == nullptr) {
        continue;
      }
      CHECK(!closed->permit && !closed->remotePrefixes.empty() && closed->coreApp == false);
      // The shared range (100.64/10: provider routers, hotspots, Tailscale) is the local network too.
      CHECK(v6 || std::any_of(closed->remotePrefixes.begin(), closed->remotePrefixes.end(), [](const Prefix& p) {
              return p.bytes[0] == 100 && p.bytes[1] == 64 && p.bits == 10;
            }));
      // What's let in, the tunnel (in a private range itself) and DHCP win over the block.
      CHECK(let->permit && let->remotePrefixes.size() == 1 && let->weight > closed->weight);
      CHECK(tunnel->permit && tunnel->weight > closed->weight);
      CHECK(dhcp->permit && dhcp->weight > closed->weight);
      CHECK(dhcp->remotePrefixes == closed->remotePrefixes);

      // Not even an address let in answers names.
      const KillSwitchRule* dns = LanRule(rules, v6, inbound, "no DNS");
      CHECK(inbound ? dns == nullptr : (dns != nullptr && !dns->permit && dns->weight > let->weight));
      CHECK((LanRule(rules, v6, inbound, "neighbour discovery") != nullptr) == v6);
    }
  }
  CheckDhcpScoped(rules, 4);  // both families, both ways

  // With the kill switch too: its rules under the closed network's, and its
  // LAN permit gone even with allowLan.
  const auto both =
      BuildKillSwitchRules({.enabled = true, .allowLan = true, .lanClosed = true, .lanAllowed = {}}, tun);
  const auto core = std::find_if(both.begin(), both.end(), [](const auto& r) { return r.coreApp; });
  const KillSwitchRule* bothClosed = LanRule(both, false, false, "closed");
  CHECK(core != both.end() && bothClosed != nullptr && core->weight < bothClosed->weight);
  CHECK(std::none_of(both.begin(), both.end(), [](const auto& r) { return r.name == "the local network"; }));
  CHECK(LanRule(both, false, false, "let in") == nullptr);  // nothing let in: no such rule
  CHECK(both.size() <= 64);
  CheckDhcpScoped(both, 8);
  // Above every rule of the kill switch's (the core gets no way around it),
  // and within what WFP takes for a weight: 0..15.
  std::uint8_t lowestLan = 255;
  std::uint8_t highestKill = 0;
  for (const auto& r : both) {
    CHECK(r.weight <= 15);
    if (r.name.starts_with("LAN")) {
      lowestLan = std::min(lowestLan, r.weight);
    } else {
      highestKill = std::max(highestKill, r.weight);
    }
  }
  CHECK(lowestLan > highestKill);
}

// The same with the VPN off: shut are the neighbours, open what the internet
// comes through in this very network - the router's names, what it says of a
// packet too big, IPv6's groups. Nothing of a tunnel or of the core.
void TestLanGuard() {
  using sovereign::service::BuildLanGuardRules;
  const auto rules = BuildLanGuardRules({"192.168.31.1", "8.8.8.8", "0.0.0.0/0", "nope"});
  CHECK(!rules.empty() && rules.size() <= 64);
  for (const auto& r : rules) {
    CHECK(!r.coreApp && r.localPrefixes.empty() && r.weight <= 15);
    // Filters for the local network only: the internet's traffic matches no block.
    CHECK(r.permit || !r.remotePrefixes.empty());
    CHECK(r.permit || (!AnyCovers(r.remotePrefixes, "1.1.1.1") && !AnyCovers(r.remotePrefixes, "2606:4700:4700::1111")));
  }
  for (const bool v6 : {false, true}) {
    for (const bool inbound : {false, true}) {
      const KillSwitchRule* closed = LanRule(rules, v6, inbound, "closed");
      const KillSwitchRule* loopback = LanRule(rules, v6, inbound, "loopback");
      const KillSwitchRule* dhcp = LanRule(rules, v6, inbound, "DHCP");
      CHECK(closed != nullptr && loopback != nullptr && dhcp != nullptr);
      if (closed == nullptr || loopback == nullptr || dhcp == nullptr) {
        continue;
      }
      CHECK(!closed->permit && !closed->remotePort && !closed->protocol);
      CHECK(AnyCovers(closed->remotePrefixes, v6 ? "fe80::1" : "192.168.1.7"));
      CHECK(loopback->permit && loopback->weight > closed->weight);
      CHECK(dhcp->permit && dhcp->weight > closed->weight);
      CHECK(LanRule(rules, v6, inbound, "the tunnel") == nullptr);

      // Names: asked of the network's router, never answered to the network.
      for (const char* name : {"DNS", "DNS over TLS"}) {
        const KillSwitchRule* dns = LanRule(rules, v6, inbound, name);
        CHECK((dns != nullptr) == !inbound);
        if (dns != nullptr) {
          CHECK(dns->permit && dns->weight > closed->weight && dns->remotePrefixes == closed->remotePrefixes);
          CHECK(dns->remotePort == (std::string_view(name) == "DNS" ? 53 : 853));
        }
      }
      // The neighbours' ones (mDNS, LLMNR) have no rule of their own: "closed" has them.
      CHECK(std::none_of(rules.begin(), rules.end(), [](const auto& r) {
        return r.remotePort && (*r.remotePort == 5353 || *r.remotePort == 5355);
      }));

      // Only what is in the local network is let in.
      const KillSwitchRule* let = LanRule(rules, v6, inbound, "let in");
      CHECK((let != nullptr) == !v6);
      if (let != nullptr) {
        CHECK(let->permit && let->weight > closed->weight && let->remotePrefixes.size() == 1 &&
              AnyCovers(let->remotePrefixes, "192.168.31.1"));
      }

      const KillSwitchRule* path = LanRule(rules, v6, inbound, "path errors");
      CHECK((path != nullptr) == inbound);
      if (path != nullptr) {
        CHECK(path->permit && path->weight > closed->weight && path->protocol == (v6 ? 58 : 1));
        // "Fragmentation needed" and no other of IPv4's; a ping (8, 128) in neither.
        CHECK(v6 ? path->localPorts == std::vector<std::uint16_t>({1, 2, 3, 4})
                 : (path->localPorts == std::vector<std::uint16_t>({3}) && path->remotePort == 4));
      }
      CHECK((LanRule(rules, v6, inbound, "neighbour discovery") != nullptr) == v6);
      CHECK((LanRule(rules, v6, inbound, "multicast listeners") != nullptr) == v6);
    }
  }
  CheckDhcpScoped(rules, 4);
  // Nothing let in: no such rule, the lock the same.
  const auto alone = BuildLanGuardRules({});
  CHECK(LanRule(alone, false, false, "let in") == nullptr && LanRule(alone, false, true, "closed") != nullptr);

  // With the VPN on the names aren't let out.
  const auto withVpn = BuildKillSwitchRules({.enabled = true, .allowLan = true, .lanClosed = true, .lanAllowed = {}}, {});
  CHECK(std::none_of(withVpn.begin(), withVpn.end(), [](const auto& r) {
    return r.permit && (r.name.ends_with("DNS") || r.name.ends_with("DNS over TLS"));
  }));
}

// A connection as Windows asks about it.
struct Asked {
  bool inbound = false;
  const char* local = "";
  const char* remote = "";
  std::uint8_t protocol = 6;
  std::uint16_t localPort = 50000;  // for ICMP, its type
  std::uint16_t remotePort = 443;   // for ICMP, its code
  bool core = false;
  bool loopback = false;
};

bool Matches(const KillSwitchRule& r, const Asked& asked, bool v6) {
  const auto oneOf = [](const auto& alternatives, const auto& test) {
    return alternatives.empty() || std::any_of(alternatives.begin(), alternatives.end(), test);
  };
  return r.v6 == v6 && r.inbound == asked.inbound && (!r.coreApp || asked.core) && (!r.loopback || asked.loopback) &&
         (r.localPrefixes.empty() || AnyCovers(r.localPrefixes, asked.local)) &&
         (r.remotePrefixes.empty() || AnyCovers(r.remotePrefixes, asked.remote)) &&
         (!r.remotePort || *r.remotePort == asked.remotePort) &&
         oneOf(r.localPorts, [&](std::uint16_t port) { return port == asked.localPort; }) &&
         (!r.protocol || *r.protocol == asked.protocol);
}

// What the set says of it: the heaviest of the filters it matches decides;
// none of them - it isn't the set's to stop.
bool Passes(const std::vector<KillSwitchRule>& rules, const Asked& asked) {
  const bool v6 = std::string_view(asked.remote).find(':') != std::string_view::npos;
  const KillSwitchRule* decides = nullptr;
  for (const auto& r : rules) {
    if (Matches(r, asked, v6) && (decides == nullptr || r.weight > decides->weight)) {
      decides = &r;
    }
  }
  return decides == nullptr || decides->permit;
}

constexpr const char* kPc = "192.168.1.5";
constexpr const char* kPc6 = "2001:db8::5";
constexpr const char* kHost = "203.0.113.7";  // somebody of the internet's
constexpr const char* kHost6 = "2001:db8:1::7";
constexpr const char* kRouter = "192.168.1.1";

// The kill switch, both ways: till 0.6.110 only what the PC sends was asked
// about, and a program that listens answered the internet around the tunnel.
void TestBothWays() {
  const auto tun = TunPrefixes(R"({"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"]}]})");
  const auto on = [&](bool allowLan, bool lanClosed) {
    return BuildKillSwitchRules({.enabled = true, .allowLan = allowLan, .lanClosed = lanClosed, .lanAllowed = {}}, tun);
  };
  for (const auto& rules : {on(true, false), on(false, false), on(true, true)}) {
    // Remote desktop, a game's server: nobody of the internet's gets to them
    // at the real address, IPv4 or IPv6, and nothing goes out from it either.
    CHECK(!Passes(rules, {.inbound = true, .local = kPc, .remote = kHost, .localPort = 3389}));
    CHECK(!Passes(rules, {.inbound = true, .local = kPc, .remote = kHost, .protocol = 17, .localPort = 27015}));
    CHECK(!Passes(rules, {.inbound = true, .local = kPc6, .remote = kHost6, .localPort = 3389}));
    CHECK(!Passes(rules, {.local = kPc, .remote = kHost}));
    CHECK(!Passes(rules, {.local = kPc6, .remote = kHost6}));
    // A ping from outside isn't an error of the way.
    CHECK(!Passes(rules, {.inbound = true, .local = kPc, .remote = kHost, .protocol = 1, .localPort = 8, .remotePort = 0}));
    CHECK(!Passes(rules,
                  {.inbound = true, .local = kPc6, .remote = kHost6, .protocol = 58, .localPort = 128, .remotePort = 0}));
    for (const bool inbound : {false, true}) {
      // The tunnel, the core (its server's packet after a silence comes in as
      // a new flow), the PC to itself.
      CHECK(Passes(rules, {.inbound = inbound, .local = "172.19.0.1", .remote = kHost}));
      CHECK(Passes(rules, {.inbound = inbound, .local = "fdfe:dcba:9876::1", .remote = kHost6}));
      CHECK(Passes(rules, {.inbound = inbound, .local = kPc, .remote = kHost, .protocol = 17, .core = true}));
      CHECK(Passes(rules, {.inbound = inbound, .local = kPc6, .remote = kHost6, .protocol = 17, .core = true}));
      CHECK(Passes(rules, {.inbound = inbound, .local = "127.0.0.1", .remote = "127.0.0.1", .loopback = true}));
      // What the network can't work without: an address, a router, the neighbours, the groups.
      CHECK(Passes(rules, {.inbound = inbound,
                           .local = "0.0.0.0",
                           .remote = inbound ? kRouter : "255.255.255.255",
                           .protocol = 17,
                           .localPort = 68,
                           .remotePort = 67}));
      CHECK(Passes(rules, {.inbound = inbound,
                           .local = "fe80::5",
                           .remote = inbound ? "fe80::1" : "ff02::1:2",
                           .protocol = 17,
                           .localPort = 546,
                           .remotePort = 547}));
      for (const int type : {130, 131, 132, 133, 134, 135, 136, 137, 143}) {
        CHECK(Passes(rules, {.inbound = inbound,
                             .local = "fe80::5",
                             .remote = "fe80::1",
                             .protocol = 58,
                             .localPort = static_cast<std::uint16_t>(type),
                             .remotePort = 0}));
      }
    }
    // "Packet too big", from a router of the way.
    CHECK(Passes(rules, {.inbound = true, .local = kPc, .remote = kHost, .protocol = 1, .localPort = 3, .remotePort = 4}));
    CHECK(Passes(rules, {.inbound = true, .local = kPc6, .remote = kHost6, .protocol = 58, .localPort = 2, .remotePort = 0}));
    // The router's names are nobody's.
    CHECK(!Passes(rules, {.local = kPc, .remote = kRouter, .protocol = 17, .remotePort = 53}));
  }

  // The provider's own DHCP server, of a public address: it answers what was
  // asked of the network, and from its own port; it isn't asked at that address.
  Asked lease = {.inbound = true, .local = "0.0.0.0", .remote = kHost, .protocol = 17, .localPort = 68, .remotePort = 67};
  CHECK(Passes(on(true, false), lease) && Passes(on(false, false), lease));
  lease.remotePort = 40000;
  CHECK(!Passes(on(true, false), lease));
  CHECK(!Passes(on(true, false), {.local = kPc, .remote = kHost, .protocol = 17, .localPort = 68, .remotePort = 67}));

  // The local network, by allowLan: the PC's shared folder, and a phone on its
  // hotspot that has no address yet and asks for one.
  const Asked share = {.inbound = true, .local = kPc, .remote = "192.168.1.7", .localPort = 445, .remotePort = 50000};
  const Asked phone = {
      .inbound = true, .local = "255.255.255.255", .remote = "0.0.0.0", .protocol = 17, .localPort = 67, .remotePort = 68};
  for (const Asked& asked : {share, phone}) {
    CHECK(Passes(on(true, false), asked) && !Passes(on(false, false), asked) && !Passes(on(true, true), asked));
  }
}

// The tunnel is its own address, not the subnet it came in: a config's
// 10.0.0.1/8 let out whatever left by the adapter's own 10.x address.
void TestTunnelIsItsAddress() {
  const auto tun = TunPrefixes(R"({"inbounds":[{"type":"tun","address":["10.0.0.1/8","fd00::1/8"]}]})");
  for (const bool lanClosed : {false, true}) {
    const auto rules =
        BuildKillSwitchRules({.enabled = true, .allowLan = true, .lanClosed = lanClosed, .lanAllowed = {}}, tun);
    CHECK(Passes(rules, {.local = "10.0.0.1", .remote = kHost}));
    CHECK(!Passes(rules, {.local = "10.20.30.40", .remote = kHost}));
    CHECK(Passes(rules, {.local = "fd00::1", .remote = kHost6}));
    CHECK(!Passes(rules, {.local = "fd12::40", .remote = kHost6}));
  }
}

// The most filters there can be: everything on, both families in the tunnel,
// an address of each let in. WfpKillSwitch has keys for 64 and refuses more.
void TestFitsTheKeys() {
  const auto tun = TunPrefixes(R"({"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"]}]})");
  const auto most = BuildKillSwitchRules(
      {.enabled = true, .allowLan = true, .lanClosed = true, .lanAllowed = {"192.168.31.1", "fe80::1"}}, tun);
  CHECK(most.size() == 60);
}

// What the filters keep of the settings, back as it went in; anything else
// isn't taken.
bool InLan(const char* text) {
  const auto prefix = ParsePrefix(text);
  return prefix && IsLanPrefix(*prefix);
}

// lan_allowed holds only what lies wholly inside the local network: `0.0.0.0/0`
// there opened the "closed" network to the whole internet.
void TestLanAllowedStaysLocal() {
  for (const char* ok : {"192.168.31.1", "192.168.0.0/16", "10.0.0.0/8", "10.1.2.3/24", "172.16.0.0/12", "172.31.255.1",
                         "100.64.0.1", "169.254.1.1", "224.0.0.251", "fe80::1", "fe80::/10", "fd00::1/64", "ff02::fb"}) {
    CHECK(InLan(ok));
  }
  for (const char* bad : {"0.0.0.0/0", "0.0.0.0", "8.8.8.8", "1.1.1.1/32", "192.168.0.0/15", "192.0.0.0/8", "10.0.0.0/7",
                          "172.32.0.1", "172.0.0.0/8", "100.128.0.1", "::/0", "::", "2001:db8::1", "2a00:1450::/32",
                          "fe00::/8", "fc00::/6", "::1"}) {
    CHECK(!InLan(bad));
  }

  // However it got in, the rules carry none of it: a "let in" rule with the
  // internet in it would outrank the block.
  const auto rules = BuildKillSwitchRules({.enabled = false,
                                           .allowLan = true,
                                           .lanClosed = true,
                                           .lanAllowed = {"0.0.0.0/0", "8.8.8.8", "::/0", "2001:db8::1", "192.168.31.1"}},
                                          {});
  for (const bool v6 : {false, true}) {
    for (const bool inbound : {false, true}) {
      const KillSwitchRule* let = LanRule(rules, v6, inbound, "let in");
      if (v6) {
        CHECK(let == nullptr);
        continue;
      }
      CHECK(let != nullptr);
      if (let != nullptr) {
        CHECK(let->remotePrefixes.size() == 1 && AnyCovers(let->remotePrefixes, "192.168.31.1") &&
              !AnyCovers(let->remotePrefixes, "8.8.8.8") && !AnyCovers(let->remotePrefixes, "1.1.1.1"));
      }
    }
  }
}

// What answers names in the local network is shut by more than port 53: DoT/DoQ
// (853) always, and with the network closed mDNS (5353) and LLMNR (5355) too.
// Every one of them outranks the permit it would otherwise slip through.
void TestNamesStayOut() {
  const auto ports = [](const std::vector<KillSwitchRule>& rules, bool v6, bool inbound, std::uint8_t below, bool lan) {
    std::vector<std::uint16_t> found;
    for (const auto& r : rules) {
      if (r.v6 == v6 && r.inbound == inbound && !r.permit && r.remotePort && !r.remotePrefixes.empty() &&
          r.weight > below && r.name.starts_with(lan ? "LAN" : "no")) {
        found.push_back(*r.remotePort);
      }
    }
    std::sort(found.begin(), found.end());
    return found;
  };
  const std::vector<std::uint16_t> open = {53, 853};
  const std::vector<std::uint16_t> closed = {53, 853, 5353, 5355};

  // The kill switch with the local network open: the permit sits at 4.
  const auto plain = BuildKillSwitchRules({.enabled = true, .allowLan = true, .lanClosed = false, .lanAllowed = {}}, {});
  for (const bool v6 : {false, true}) {
    CHECK(ports(plain, v6, false, 4, false) == open);
    CHECK(ports(plain, v6, true, 4, false).empty());
  }

  // The network closed: what is let in is at 12, the names are shut above it.
  const auto tun = TunPrefixes(R"({"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]})");
  KillSwitchSettings lan{.enabled = false, .allowLan = true, .lanClosed = true, .lanAllowed = {"192.168.31.1", "fe80::1"}};
  const auto shut = BuildKillSwitchRules(lan, tun);
  for (const bool v6 : {false, true}) {
    CHECK(ports(shut, v6, false, 12, true) == closed);
    CHECK(ports(shut, v6, true, 12, true).empty());
  }

  // The filters found after a reboot, no tunnel up yet and the kill switch
  // off: the router's names are the only ones there, and without them nothing
  // opened till the VPN came up. The network itself stays shut.
  const Asked name = {.local = kPc, .remote = kRouter, .protocol = 17, .remotePort = 53};
  const Asked page = {.local = kPc, .remote = kRouter, .remotePort = 80};
  CHECK(!Passes(shut, name) && !Passes(shut, page));
  const auto bare = BuildKillSwitchRules(lan, {});
  CHECK(Passes(bare, name) && !Passes(bare, page));
  // With the kill switch on they stay shut, tunnel or not.
  lan.enabled = true;
  CHECK(!Passes(BuildKillSwitchRules(lan, {}), name) && !Passes(BuildKillSwitchRules(lan, tun), name));
}

void TestKeptSettings() {
  using sovereign::service::KillSwitchSettingsText;
  using sovereign::service::ParseKillSwitchSettings;
  const KillSwitchSettings settings{
      .enabled = false, .allowLan = true, .lanClosed = true, .lanAllowed = {"192.168.31.1", "fe80::1/64"}};
  CHECK(ParseKillSwitchSettings(KillSwitchSettingsText(settings)) == settings);
  const KillSwitchSettings plain{.enabled = true, .allowLan = false, .lanClosed = false, .lanAllowed = {}};
  CHECK(ParseKillSwitchSettings(KillSwitchSettingsText(plain)) == plain);
  for (const char* bad :
       {"", "not json", "[]", R"({"enabled":true})", R"({"enabled":1,"allow_lan":true,"lan_closed":false,"lan_allowed":[]})",
        R"({"enabled":true,"allow_lan":true,"lan_closed":true,"lan_allowed":["nope"]})",
        R"({"enabled":true,"allow_lan":true,"lan_closed":true,"lan_allowed":["0.0.0.0/0"]})",
        R"({"enabled":true,"allow_lan":true,"lan_closed":true,"lan_allowed":["192.168.1.1","8.8.8.8"]})",
        R"({"enabled":true,"allow_lan":true,"lan_closed":true,"lan_allowed":"192.168.1.1"})",
        R"({"enabled":true,"allow_lan":true,"lan_closed":true,"lan_allowed":["10.0.0.1","10.0.0.2","10.0.0.3","10.0.0.4","10.0.0.5","10.0.0.6","10.0.0.7","10.0.0.8","10.0.0.9","10.0.0.10","10.0.0.11","10.0.0.12","10.0.0.13"]})"}) {
    CHECK(!ParseKillSwitchSettings(bad));
  }
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestPrefixes();
    TestTunPrefixes();
    TestRules();
    TestLanClosed();
    TestLanGuard();
    TestBothWays();
    TestTunnelIsItsAddress();
    TestFitsTheKeys();
    TestLanAllowedStaysLocal();
    TestNamesStayOut();
    TestKeptSettings();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
