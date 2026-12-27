#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The kill switch: while it's on, the machine's traffic goes through the
// tunnel or nowhere. It's the Windows Filtering Platform's to enforce
// (kill_switch_wfp.h) - persistent filters, so a crashed core, a crashed
// service or a reboot mid-session doesn't let traffic out around the proxy
// either; they're lifted when the user turns the connection off, turns the
// switch off, or uninstalls (and by sovereign-core.exe --unblock).
//
// What gets through, and nothing else (connections the PC makes and ones made
// to it, IPv4 and IPv6):
//   - sovereign-core.exe itself - the core dials the proxies directly, and
//     the apps routed "direct" go out through it too. Trusted whole: the
//     DNS block below isn't the core's; that the core asks no name of the
//     router is its config's to say (the closed local network, above all
//     of this, shuts it out of the router too);
//   - loopback; DHCP, between the client's port and the server's - asked of
//     the local network only (a server is on-link: UDP to port 67 of any
//     host would be a way out); IPv6's neighbour discovery and its groups;
//     in, what ICMP says of a packet that couldn't be carried;
//   - anything whose local address is the tunnel's own (the TUN inbound's
//     addresses, from the running config);
//   - with allowLan, private and link-local addresses (printers, NAS) -
//     but not DNS there: the router answering names would be a leak.
//
// So a program that listens (remote desktop, a game's server) isn't reached
// from the internet at the PC's real address while it's on: till 0.6.110 only
// the way out was shut, and such a program answered around the tunnel. Not
// seen here at all is what Windows forwards for others - a mobile hotspot's
// clients, WSL 2, virtual machines behind its NAT: that is nobody's
// connection on this PC, and with no tunnel up it goes out as it always did.
//
// The local network closed (lanClosed) is the same filters' other job, with
// the kill switch or without: nothing of the local network gets to the PC
// and the PC gets to nothing of it - the core included, inbound too - but
// for the addresses the user let in (lanAllowed), and what the network can't
// work without: DHCP, IPv6's neighbour discovery and its groups, the router's
// word of a packet too big for the way (the core's own way to the server is
// through that router). The tunnel's own addresses sit in a private range
// (172.19.0.1/30) and stay open. DNS to the local network stays shut even to
// an address let in: the router answering names would be a leak (the core's
// too, whatever sing-tun's strict_route permits it: kill_switch_wfp.cpp; the
// tray gives the core no system resolver then, routing.h lanClosed) - but for
// the filters found with no tunnel over them and the kill switch off (the
// machine restarted): the router's names are the only ones there then. The
// tray lets in IPv4 addresses only (lan.cpp LanAddress): IPv6's local network
// stays shut whole. And a permit here
// opens only this sublayer - what Windows' own firewall refuses in (a
// connection nothing on the PC asked for, by the network's profile) it
// still refuses.
//
// The same lock with the VPN off (BuildLanGuardRules, ILanGuard) is a set of
// its own, and the other way round: nothing of it is persistent. It holds
// while the client that asked for it lives - an exit, a crash, the service
// gone, a reboot, and Windows takes the filters away with them: whoever wants
// the network back as it was needs no switch to find, closing the client is
// enough. The kill switch's set can't be that: it's there for the crash.
//
// A second one of the same kind stands over a restart of the client's own with
// the kill switch off (control.h, kRestartHold): the tunnel is gone for the
// second or two between the old box and the new one, and what the machine sent
// then went out by the real address - a user who changed a list or pressed
// "Переподключить" has turned nothing off.
//
// This header is the part that isn't Windows': the rules as data, built from
// the settings and the config - unit-tested in tests/unit/kill_switch_test.cpp.

namespace sovereign::service {

struct KillSwitchSettings {
  bool enabled = false;
  bool allowLan = true;
  bool lanClosed = false;
  std::vector<std::string> lanAllowed;  // addresses or subnets ("192.168.31.1"), each ParsePrefix's
  friend bool operator==(const KillSwitchSettings&, const KillSwitchSettings&) = default;
};

// At most this many addresses are let into a closed local network (a filter
// holds that many alternatives).
inline constexpr std::size_t kMaxLanAllowed = 12;

// An address prefix: 4 or 16 bytes, network byte order.
struct Prefix {
  bool v6 = false;
  std::array<std::uint8_t, 16> bytes{};
  int bits = 0;
  friend bool operator==(const Prefix&, const Prefix&) = default;
};

// "172.19.0.1/30", "fdfe:dcba:9876::1/126"; a bare address is a /32 (/128).
std::optional<Prefix> ParsePrefix(std::string_view text);

// Whether `prefix` lies wholly inside the local network's ranges (private,
// shared 100.64/10, link-local, multicast; fc00::/7, fe80::/10, ff00::/8).
// A lan_allowed entry must: `0.0.0.0/0` there would open a "closed" network to
// the whole internet.
bool IsLanPrefix(const Prefix& prefix);

// The addresses of the config's TUN inbounds: "address" (sing-box 1.10+),
// and the older "inet4_address"/"inet6_address"; strings or lists of them.
// What doesn't parse is skipped.
std::vector<Prefix> TunPrefixes(std::string_view config);

// One filter: what it matches (every condition kind present must match; the
// prefixes of one kind are alternatives) and what it does.
struct KillSwitchRule {
  bool v6 = false;
  bool permit = false;
  std::uint8_t weight = 0;     // higher wins within the kill switch; 0..15, all WFP takes
  bool inbound = false;        // a connection to the PC (else one it makes)
  bool coreApp = false;        // the connection is sovereign-core.exe's
  bool loopback = false;
  std::vector<Prefix> localPrefixes;
  std::vector<Prefix> remotePrefixes;
  std::optional<std::uint16_t> remotePort;
  std::vector<std::uint16_t> localPorts;  // alternatives; for ICMP, its types
  std::optional<std::uint8_t> protocol;  // IPPROTO_*: 6 TCP, 17 UDP, 58 ICMPv6
  std::string name;            // for the filter's display name
};

// The filters for `settings` over a tunnel with `tun`'s addresses (empty: no
// tunnel up); none when the switch is off and the local network open.
std::vector<KillSwitchRule> BuildKillSwitchRules(const KillSwitchSettings& settings, const std::vector<Prefix>& tun);

// The local network's lock with no tunnel up: the closed network's filters,
// but the internet comes through that very network here, the router's names
// included. So DNS to the local network (53, and 853) is let out instead of
// shut: there's no tunnel for it to leak around. `lanAllowed` as in
// KillSwitchSettings.
std::vector<KillSwitchRule> BuildLanGuardRules(const std::vector<std::string>& lanAllowed);

// The settings as the filters keep them (IKillSwitch::Apply's `kept`), and
// back: nullopt for what isn't such a text - a field missing or of another
// type, a lan_allowed entry that isn't ParsePrefix's and IsLanPrefix's or more than
// kMaxLanAllowed of them.
std::string KillSwitchSettingsText(const KillSwitchSettings& settings);
std::optional<KillSwitchSettings> ParseKillSwitchSettings(std::string_view text);

// What enforces the rules - WfpKillSwitch in the service, a fake in tests.
class IKillSwitch {
 public:
  IKillSwitch() = default;
  virtual ~IKillSwitch() = default;
  IKillSwitch(const IKillSwitch&) = delete;
  IKillSwitch& operator=(const IKillSwitch&) = delete;
  IKillSwitch(IKillSwitch&&) = delete;
  IKillSwitch& operator=(IKillSwitch&&) = delete;

  // Replaces whatever is in force with `rules` (none: lifts it), `kept`
  // stored with them in the same go (KillSwitchSettingsText). Empty on
  // success, otherwise why not - the old rules stay then.
  [[nodiscard]] virtual std::string Apply(const std::vector<KillSwitchRule>& rules, const std::string& kept) = 0;
  // Whether filters of the kill switch are in place (a service restart
  // finds them there: they're persistent). None: Windows can't be asked - its
  // filtering engine isn't up, or doesn't answer.
  virtual std::optional<bool> Active() = 0;
  // What the filters in place keep: a restarted service learns from it what
  // they are - the closed network with the kill switch or without, what's
  // let in. They live and go together, the boot config on or off. None:
  // no filters, or filters of a version that kept nothing.
  virtual std::optional<std::string> Kept() = 0;
};

// A process someone's lock is tied to: its handle (to wait on), closed with
// the last copy. A shared_ptr<void>, so that this header stays not Windows'.
using ProcessRef = std::shared_ptr<void>;

// What holds filters for as long as a process runs: the local network's lock
// with the VPN off, and the internet's over a restart of the box - WfpLanGuard
// in the service, a fake in tests. One call at a time (the control handler's lock).
class ILanGuard {
 public:
  ILanGuard() = default;
  virtual ~ILanGuard() = default;
  ILanGuard(const ILanGuard&) = delete;
  ILanGuard& operator=(const ILanGuard&) = delete;
  ILanGuard(ILanGuard&&) = delete;
  ILanGuard& operator=(ILanGuard&&) = delete;

  // Puts `rules` in force, in place of the ones held, for as long as
  // `holder` runs - and with a `limit` no longer than that. Empty on success,
  // otherwise why not - what was held stays held then.
  [[nodiscard]] virtual std::string Hold(const std::vector<KillSwitchRule>& rules, ProcessRef holder,
                                         std::optional<std::chrono::milliseconds> limit) = 0;
  virtual void Release() = 0;
  // Whether it holds now: false once the holder is gone or the limit is out.
  virtual bool Holding() = 0;
};

}  // namespace sovereign::service
