#include "kill_switch.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <initializer_list>
#include <cstddef>
#include <utility>

namespace sovereign::service {

namespace {

std::optional<int> Number(std::string_view text, int base, int max) {
  if (text.empty() || text.size() > 5) {
    return std::nullopt;
  }
  int value = 0;
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, base);
  if (error != std::errc{} || end != text.data() + text.size() || value < 0 || value > max) {
    return std::nullopt;
  }
  return value;
}

bool ParseV4(std::string_view text, std::uint8_t* out) {
  for (int i = 0; i < 4; ++i) {
    const std::size_t dot = i < 3 ? text.find('.') : text.size();
    if (dot == std::string_view::npos) {
      return false;
    }
    const auto octet = Number(text.substr(0, dot), 10, 255);
    if (!octet || (dot > 1 && text[0] == '0')) {
      return false;
    }
    out[i] = static_cast<std::uint8_t>(*octet);
    text = i < 3 ? text.substr(dot + 1) : std::string_view();
  }
  return true;
}

// Hex groups with at most one "::"; no embedded IPv4 (TUN addresses don't use it).
bool ParseV6(std::string_view text, std::uint8_t* out) {
  std::array<std::uint16_t, 8> head{};
  std::array<std::uint16_t, 8> tail{};
  int heads = 0;
  int tails = 0;
  const std::size_t split = text.find("::");
  const auto groups = [](std::string_view part, std::array<std::uint16_t, 8>& into, int& count) {
    while (!part.empty()) {
      const std::size_t colon = part.find(':');
      const std::string_view group = part.substr(0, colon);
      const auto value = Number(group, 16, 0xFFFF);
      if (!value || group.size() > 4 || count == 8) {
        return false;
      }
      into[static_cast<std::size_t>(count++)] = static_cast<std::uint16_t>(*value);
      if (colon == std::string_view::npos) {
        break;
      }
      part = part.substr(colon + 1);
      if (part.empty()) {
        return false;  // a trailing single colon
      }
    }
    return true;
  };
  if (split != std::string_view::npos) {
    if (text.find("::", split + 1) != std::string_view::npos) {
      return false;
    }
    if (!groups(text.substr(0, split), head, heads) || !groups(text.substr(split + 2), tail, tails)) {
      return false;
    }
    if (heads + tails > 7) {
      return false;
    }
  } else if (!groups(text, head, heads) || heads != 8) {
    return false;
  }
  std::array<std::uint16_t, 8> all{};
  for (int i = 0; i < heads; ++i) {
    all[static_cast<std::size_t>(i)] = head[static_cast<std::size_t>(i)];
  }
  for (int i = 0; i < tails; ++i) {
    const int at = 8 - tails + i;
    all[static_cast<std::size_t>(at)] = tail[static_cast<std::size_t>(i)];
  }
  for (std::size_t i = 0; i < 8; ++i) {
    out[2 * i] = static_cast<std::uint8_t>(all[i] >> 8);
    out[2 * i + 1] = static_cast<std::uint8_t>(all[i] & 0xFF);
  }
  return true;
}

Prefix Make(bool v6, std::initializer_list<std::uint8_t> bytes, int bits) {
  Prefix p;
  p.v6 = v6;
  std::size_t i = 0;
  for (const std::uint8_t b : bytes) {
    p.bytes[i++] = b;
  }
  p.bits = bits;
  return p;
}

// What the local network answers names over: DNS (53), and DNS over TLS/QUIC
// (853) - a router answering those is the same leak. Strict (the network
// closed) adds the multicast name services, mDNS (5353) and LLMNR (5355): an
// open network keeps them, printers and NAS are found by them. DoH rides 443,
// the router's own page's port as well: not shut.
struct NameService {
  std::uint16_t port;
  const char* name;
};

std::vector<NameService> NameServices(bool strict) {
  std::vector<NameService> services = {{53, "DNS"}, {853, "DNS over TLS"}};
  if (strict) {
    services.push_back({5353, "mDNS"});
    services.push_back({5355, "LLMNR"});
  }
  return services;
}

// Private, shared (100.64/10: the provider's routers, hotspots, Tailscale),
// link-local and multicast destinations: the local network.
std::vector<Prefix> LanPrefixes(bool v6) {
  if (v6) {
    return {Make(true, {0xFE, 0x80}, 10), Make(true, {0xFC}, 7), Make(true, {0xFF}, 8)};
  }
  return {Make(false, {10}, 8),        Make(false, {172, 16}, 12), Make(false, {192, 168}, 16),
          Make(false, {100, 64}, 10),  Make(false, {169, 254}, 16), Make(false, {224}, 4),
          Make(false, {255, 255, 255, 255}, 32)};
}

// DHCP: the client's port to the server's out, the server's to the client's
// back in - and only in the local network: a DHCP server is on-link (a relay
// is), the client asks it at 255.255.255.255 or ff02::1:2 and renews at its
// address. Unscoped, UDP to port 67 of any host was a way out around the
// tunnel for any program, the core down or a socket bound to the adapter.
// (A server of a public address - a provider's, over IPoE - misses the
// unicast renewal; the lease is renewed by the broadcast that follows.)
// In as well as out the server's port: in without it, any host of the
// network got to the client's port from any of its own (11.11.2026, review).
// The kill switch's own takes that server's answer in from any address: what
// was asked at 255.255.255.255 is answered from the public one, and without
// the answer there's no lease and no network at all.
KillSwitchRule Dhcp(bool v6) {
  KillSwitchRule r;
  r.v6 = v6;
  r.permit = true;
  r.protocol = 17;
  r.remotePrefixes = LanPrefixes(v6);
  r.localPorts = {static_cast<std::uint16_t>(v6 ? 546 : 68)};  // the client's, either way
  r.remotePort = static_cast<std::uint16_t>(v6 ? 547 : 67);    // the server's (a relay's)
  r.name = "DHCP";
  return r;
}

// IPv6 finds its router and neighbours over ICMPv6 (router
// solicitation/advertisement, neighbour solicitation/advertisement,
// redirect: types 133-137). Unscoped: a neighbour may be asked at its global
// address, and no program but the system's stack sends these types (that
// takes a raw socket, an administrator's).
KillSwitchRule NeighbourDiscovery() {
  KillSwitchRule r;
  r.v6 = true;
  r.permit = true;
  r.protocol = 58;
  r.localPorts = {133, 134, 135, 136, 137};
  r.name = "neighbour discovery";
  return r;
}

// Which multicast groups the PC listens to (MLD: query, report, done, report
// v2): a switch that snoops them hands neighbour discovery only to who said
// so, and unsaid the IPv6 internet goes with it.
KillSwitchRule MulticastListeners() {
  KillSwitchRule r;
  r.v6 = true;
  r.permit = true;
  r.protocol = 58;
  r.localPorts = {130, 131, 132, 143};
  r.name = "multicast listeners";
  return r;
}

// What the router says of a packet it couldn't carry, in: IPv4's
// "fragmentation needed" (type 3, code 4), IPv6's errors (types 1-4, "packet
// too big" among them). Shut, a path of a smaller MTU (PPPoE) eats big
// packets in silence: pages that open and never load. Windows' own firewall
// lets the same in on any profile (Core Networking).
KillSwitchRule PathErrors(bool v6) {
  KillSwitchRule r;
  r.v6 = v6;
  r.permit = true;
  r.inbound = true;
  r.protocol = static_cast<std::uint8_t>(v6 ? 58 : 1);
  if (v6) {
    r.localPorts = {1, 2, 3, 4};
  } else {
    r.localPorts = {3};
    r.remotePort = 4;  // for ICMP, its code
  }
  r.name = "path errors";
  return r;
}

// The same for the kill switch's own set, where nothing else of the internet's
// is let in: every error of IPv4's (unreachable, time exceeded, a bad
// parameter) and of IPv6's. A server that can't be reached is told of at once,
// not after a timeout.
KillSwitchRule InternetErrors(bool v6) {
  KillSwitchRule r = PathErrors(v6);
  if (!v6) {
    r.localPorts = {3, 11, 12};
    r.remotePort.reset();
  }
  r.name = "errors of the way";
  return r;
}

// The local network closed, one family's filters both ways. With a tunnel up
// (`direct` off) the names of the local network are shut; with none they're
// the internet's own, let out. What a path through this network needs is let
// through either way: with a tunnel up it's the core's own path to the server.
void AddLanRules(std::vector<KillSwitchRule>& rules, bool v6, const std::vector<std::string>& lanAllowed,
                 const std::vector<Prefix>& tunnelPrefixes, bool direct) {
  std::vector<Prefix> allowed;
  for (const std::string& text : lanAllowed) {
    if (const auto p = ParsePrefix(text); p && p->v6 == v6 && IsLanPrefix(*p) && allowed.size() < kMaxLanAllowed) {
      allowed.push_back(*p);
    }
  }
  for (const bool inbound : {false, true}) {
    const auto add = [&](KillSwitchRule r, std::uint8_t weight) {
      r.v6 = v6;
      r.inbound = inbound;
      r.weight = weight;
      r.name = std::string(inbound ? "LAN in: " : "LAN out: ") + r.name;
      rules.push_back(std::move(r));
    };
    const auto rule = [](bool permit, std::string name) {
      KillSwitchRule r;
      r.permit = permit;
      r.name = std::move(name);
      return r;
    };
    KillSwitchRule loopback = rule(true, "loopback");
    loopback.loopback = true;
    add(std::move(loopback), 15);

    if (!tunnelPrefixes.empty()) {
      KillSwitchRule tunnel = rule(true, "the tunnel");
      tunnel.localPrefixes = tunnelPrefixes;
      add(std::move(tunnel), 14);
    }

    if (!inbound) {
      // Direct, the multicast ones stay shut by "closed" below.
      for (const NameService& service : NameServices(/*strict=*/!direct)) {
        KillSwitchRule dns = rule(direct, direct ? service.name : std::string("no ") + service.name);
        dns.remotePrefixes = LanPrefixes(v6);
        dns.remotePort = service.port;
        add(std::move(dns), 13);
      }
    }

    if (!allowed.empty()) {
      KillSwitchRule let = rule(true, "let in");
      let.remotePrefixes = allowed;
      add(std::move(let), 12);
    }

    // What the network can't work without.
    add(Dhcp(v6), 11);
    if (v6) {
      add(NeighbourDiscovery(), 11);
      add(MulticastListeners(), 11);
    }
    if (inbound) {
      add(PathErrors(v6), 11);
    }

    KillSwitchRule closed = rule(false, "closed");
    closed.remotePrefixes = LanPrefixes(v6);
    add(std::move(closed), 10);
  }
}

// The kill switch's own filters, one family's, one way. The way in as well as
// out: a program that listens was reached at the real address past the tunnel,
// and its answers went out by it - a connection taken in isn't asked about at
// the layer that lets connections out.
void AddSwitchRules(std::vector<KillSwitchRule>& rules, bool v6, bool inbound, bool lan,
                    const std::vector<Prefix>& tunnelAddresses) {
  const auto add = [&](KillSwitchRule r, std::uint8_t weight) {
    r.v6 = v6;
    r.inbound = inbound;
    r.weight = weight;
    rules.push_back(std::move(r));
  };
  const auto rule = [](bool permit, std::string name) {
    KillSwitchRule r;
    r.permit = permit;
    r.name = std::move(name);
    return r;
  };

  // In too: the server's packet after a silence is a new flow to Windows.
  KillSwitchRule core = rule(true, "the core");
  core.coreApp = true;
  add(std::move(core), 9);

  KillSwitchRule loopback = rule(true, "loopback");
  loopback.loopback = true;
  add(std::move(loopback), 8);

  if (!tunnelAddresses.empty()) {
    KillSwitchRule tunnel = rule(true, "the tunnel");
    tunnel.localPrefixes = tunnelAddresses;
    add(std::move(tunnel), 7);
  }

  // What the network can't work without. Neighbour discovery as well as with
  // the closed network's: allowLan's permit would carry it, but not without
  // allowLan, nor to a router's global address.
  KillSwitchRule dhcp = Dhcp(v6);
  if (inbound) {
    dhcp.remotePrefixes.clear();
  }
  add(std::move(dhcp), 6);
  if (v6) {
    add(NeighbourDiscovery(), 6);
    add(MulticastListeners(), 6);
  }
  if (inbound) {
    add(InternetErrors(v6), 6);
  }

  if (lan) {
    if (!inbound) {
      for (const NameService& service : NameServices(/*strict=*/false)) {
        KillSwitchRule names = rule(false, std::string("no ") + service.name + " in the local network");
        names.remotePrefixes = LanPrefixes(v6);
        names.remotePort = service.port;
        add(std::move(names), 5);
      }
    }
    KillSwitchRule local = rule(true, "the local network");
    local.remotePrefixes = LanPrefixes(v6);
    if (inbound && !v6) {
      // One that has no address yet asks for it from 0.0.0.0: the phones of
      // the PC's own hotspot, the machines of its virtual switch.
      local.remotePrefixes.push_back(Make(false, {0, 0, 0, 0}, 32));
    }
    add(std::move(local), 4);
  }

  add(rule(false, "everything else"), 0);
}

void AddAddresses(const nlohmann::json& value, std::vector<Prefix>& out) {
  const auto add = [&](const nlohmann::json& item) {
    if (item.is_string()) {
      if (auto prefix = ParsePrefix(item.get<std::string>())) {
        out.push_back(*prefix);
      }
    }
  };
  if (value.is_array()) {
    for (const auto& item : value) {
      add(item);
    }
  } else {
    add(value);
  }
}

}  // namespace

std::optional<Prefix> ParsePrefix(std::string_view text) {
  const std::size_t slash = text.find('/');
  const std::string_view address = text.substr(0, slash);
  Prefix prefix;
  prefix.v6 = address.find(':') != std::string_view::npos;
  if (prefix.v6 ? !ParseV6(address, prefix.bytes.data()) : !ParseV4(address, prefix.bytes.data())) {
    return std::nullopt;
  }
  const int max = prefix.v6 ? 128 : 32;
  prefix.bits = max;
  if (slash != std::string_view::npos) {
    const auto bits = Number(text.substr(slash + 1), 10, max);
    if (!bits) {
      return std::nullopt;
    }
    prefix.bits = *bits;
  }
  return prefix;
}

bool IsLanPrefix(const Prefix& prefix) {
  const auto ranges = LanPrefixes(prefix.v6);
  return std::any_of(ranges.begin(), ranges.end(), [&](const Prefix& range) {
    if (prefix.bits < range.bits) {
      return false;
    }
    for (int bit = 0; bit < range.bits; ++bit) {
      const auto byte = static_cast<std::size_t>(bit / 8);
      const int mask = 0x80 >> (bit % 8);
      if ((prefix.bytes[byte] & mask) != (range.bytes[byte] & mask)) {
        return false;
      }
    }
    return true;
  });
}

std::vector<Prefix> TunPrefixes(std::string_view config) {
  std::vector<Prefix> prefixes;
  const auto json = nlohmann::json::parse(config, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object() || !json.contains("inbounds") || !json["inbounds"].is_array()) {
    return prefixes;
  }
  for (const auto& inbound : json["inbounds"]) {
    if (!inbound.is_object() || inbound.value("type", nlohmann::json()) != "tun") {
      continue;
    }
    for (const char* key : {"address", "inet4_address", "inet6_address"}) {
      if (const auto it = inbound.find(key); it != inbound.end()) {
        AddAddresses(*it, prefixes);
      }
    }
  }
  return prefixes;
}

std::vector<KillSwitchRule> BuildKillSwitchRules(const KillSwitchSettings& settings, const std::vector<Prefix>& tun) {
  std::vector<KillSwitchRule> rules;
  if (!settings.enabled && !settings.lanClosed) {
    return rules;
  }
  // The closed network left in force with no tunnel (the machine restarted,
  // the VPN not up yet): its router's names are the internet's own, and shut
  // nothing opens by name. With the kill switch on nothing opens anyway.
  const bool direct = tun.empty() && !settings.enabled;
  for (const bool v6 : {false, true}) {
    // The tunnel's own addresses, not the subnets they come in: a config's
    // 10.0.0.1/8 let out whatever left by the adapter's own 10.x address.
    std::vector<Prefix> tunnelAddresses;
    for (Prefix p : tun) {
      if (p.v6 == v6) {
        p.bits = v6 ? 128 : 32;
        tunnelAddresses.push_back(p);
      }
    }

    // The local network closed: above everything of the kill switch's, the
    // core's permit included - 10..15 here, the kill switch 0..9. WFP takes
    // no more than 0..15 for a filter's FWP_UINT8 weight (FWP_E_INVALID_WEIGHT,
    // 0x80320025, past it).
    if (settings.lanClosed) {
      AddLanRules(rules, v6, settings.lanAllowed, tunnelAddresses, direct);
    }
    if (settings.enabled) {
      for (const bool inbound : {false, true}) {
        AddSwitchRules(rules, v6, inbound, settings.allowLan && !settings.lanClosed, tunnelAddresses);
      }
    }
  }
  return rules;
}
std::vector<KillSwitchRule> BuildLanGuardRules(const std::vector<std::string>& lanAllowed) {
  std::vector<KillSwitchRule> rules;
  for (const bool v6 : {false, true}) {
    AddLanRules(rules, v6, lanAllowed, /*tunnelPrefixes=*/{}, /*direct=*/true);
  }
  return rules;
}

std::string KillSwitchSettingsText(const KillSwitchSettings& settings) {
  return nlohmann::json{{"enabled", settings.enabled},
                        {"allow_lan", settings.allowLan},
                        {"lan_closed", settings.lanClosed},
                        {"lan_allowed", settings.lanAllowed}}
      .dump();
}

std::optional<KillSwitchSettings> ParseKillSwitchSettings(std::string_view text) {
  const auto json = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
  if (!json.is_object()) {
    return std::nullopt;
  }
  const auto flag = [&](const char* key) -> std::optional<bool> {
    const auto it = json.find(key);
    if (it == json.end() || !it->is_boolean()) {
      return std::nullopt;
    }
    return it->get<bool>();
  };
  const auto enabled = flag("enabled");
  const auto allowLan = flag("allow_lan");
  const auto lanClosed = flag("lan_closed");
  const auto allowed = json.find("lan_allowed");
  if (!enabled || !allowLan || !lanClosed || allowed == json.end() || !allowed->is_array() ||
      allowed->size() > kMaxLanAllowed) {
    return std::nullopt;
  }
  KillSwitchSettings settings{.enabled = *enabled, .allowLan = *allowLan, .lanClosed = *lanClosed, .lanAllowed = {}};
  for (const auto& address : *allowed) {
    const auto prefix = address.is_string() ? ParsePrefix(address.get<std::string>()) : std::nullopt;
    if (!prefix || !IsLanPrefix(*prefix)) {
      return std::nullopt;
    }
    settings.lanAllowed.push_back(address.get<std::string>());
  }
  return settings;
}

}  // namespace sovereign::service
