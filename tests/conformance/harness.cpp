// The conformance harness (P3, issue #5): the ClientHello a client sends for
// one outbound, captured from several connections and compared - after
// canonicalization (src/conformance/client_hello.h) - with a golden ClientHello
// recorded from the pinned reference sing-box.
//
//   conformance-harness <case> --gocore <sovereign-gocore.dll> --golden <file> [--runs N]
//   conformance-harness <case> --binary <sing-box.exe>         --golden <file> [--runs N]
//   conformance-harness <case> --binary <sing-box.exe> --record <golden file> [--save <dir>] [--runs N]
//
// Both sides get a mixed inbound on loopback and the outbound under test
// pointed at this harness's listener, which records the first TLS record of
// every connection and closes it - nothing leaves the machine. Behind a
// "proxy" selector, as in a subscription.
//
// --binary is the reference: an executable run the way a user would
// (`sing-box run -c`), given the outbound as one would write it by hand.
//
// --gocore is Sovereign, the whole way a config travels in it, in this
// process (the service's pipe name is fixed, so a second service can't run
// next to an installed one - only the pipe transport itself is skipped):
//   - the outbound as Sovereign gets it: a share link through the tray's
//     importer (share_links.h) for cases that have one, else JSON as a
//     subscription delivers it - for AnyTLS also round-tripped through our
//     generated AnyTLSOutbound type (its `tls` object is OutboundTLSOptions,
//     OutboundUTLSOptions, OutboundRealityOptions), which checks the codegen;
//     the tray itself doesn't use the generated types yet;
//   - the tray's additions (effective_config.h: a protocol pick, a per-app
//     rule, a log level, the cache file) - what it sends to box_start;
//   - a box_start request through the service's ControlHandler, which
//     re-serializes the config, into GoCore and the DLL the service ships.
// A slip anywhere on that way that reshapes the TLS options shows up on the
// wire while the connection would still work.
//
// Hysteria 2 runs over QUIC: its ClientHello travels in the CRYPTO frames of
// the first flight's Initial packets (RFC 9001), behind salamander when the
// case has obfs. The listener is then a UDP socket that never answers; the
// harness takes the salamander off, opens the Initial packets with the keys
// anyone can derive from their connection ID (quic_initial.h), reassembles
// the ClientHello and compares it like a TCP one - and also the flight's
// shape: datagram and packet sizes, header fields, which frames carry it.
// A QUIC client keeps one connection and retransmits into the silence, so
// each run starts the core afresh for one connection. TUIC runs over QUIC
// too, but plain quic-go: Go's crypto/tls hello, no Chrome parrot.
//
// Port hopping (Hysteria 2's server_ports) gets a range of listeners: every
// connection dials a port drawn from the range, and one flight goes to one
// port. The link's own port is a listener of its own, outside the range - a
// client that lost the range would dial it. Across the runs more than one
// port has to come up (a client stuck on one: 16^-4 to show by chance).
// Not the hop itself: a port changes on a timer, 5 s at the shortest, while
// a handshake into silence gives up after 5 s.
//
// WARP is a WireGuard endpoint over the VPN, not a server of its own: what's
// compared is its handshake initiation (wireguard_initiation.h) - its size,
// the bytes Cloudflare knows the device by, the peer's key it's built for. On
// our side it starts from Cloudflare's answer to a registration, goes through
// tray.json's form and into the config by ApplyRouting, as in the tray. The
// VPN's server is a SOCKS5 one of the harness's: the packet has to come
// through it, and one that comes to WARP's address by itself is a failure -
// that way the provider would see WARP, and Cloudflare the user.
//
// --record writes one raw capture as the golden file (after checking that all
// captures agree with each other): a TLS record, a QUIC flight's datagrams
// one per line, or WARP's packet. --save also writes every capture's ClientHello record as
// <dir>/<case>.<n>.hex - the fixtures of conformance-client-hello.
//
// Not under ASan: the Go runtime and ASan's interceptors can't share a process
// (issue #9).

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <nlohmann/json.hpp>
#include <wil/resource.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "adapters/outbound_envelope.h"
#include "outbounds.gen.h"
#include "client_hello.h"
#include "control.h"
#include "core.h"
#include "drawn.h"
#include "effective_config.h"
#include "go_core.h"
#include "log_ring.h"
#include "quic_initial.h"
#include "routing.h"
#include "share_links.h"
#include "warp.h"
#include "wireguard_initiation.h"
#include "x25519.h"

namespace {

namespace fs = std::filesystem;
using sovereign::conformance::Canonical;
using sovereign::conformance::CanonicalOptions;
using sovereign::conformance::Canonicalize;
using sovereign::conformance::ClientHello;
using sovereign::conformance::Diff;
using sovereign::conformance::DrawnField;
using sovereign::conformance::DrawnFields;
using sovereign::conformance::FlightOptions;
using sovereign::conformance::ParseClientHello;
using sovereign::conformance::ReadFirstFlight;
using sovereign::conformance::OpenClientInitials;
using sovereign::conformance::ReadWireGuardInitiation;
using sovereign::conformance::RemoveSalamander;
using sovereign::conformance::Repeated;
using AnyTLSOutbound = sovereign::adapters::Outbound<sovereign::codegen::option::AnyTLSOutboundOptions>;
using Bytes = std::vector<std::uint8_t>;
using Json = nlohmann::json;

// A fixed throwaway REALITY public key: the client only needs a valid x25519
// point, and a fixed one keeps the config the same between runs.
constexpr std::string_view kRealityPublicKey = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
constexpr int kDefaultRuns = 5;
constexpr int kWaitMs = 10000;
constexpr std::uint8_t kHandshakeRecord = 22;

constexpr std::string_view kServerName = "www.ebay.com";
constexpr std::string_view kShortId = "0123abcd";
constexpr std::string_view kVlessUuid = "b831381d-6324-4d53-ad4f-8cda48b30811";

enum class Protocol : std::uint8_t { AnyTLS, Vless, Hysteria2, Tuic, Warp };

struct Case {
  std::string_view name;
  Protocol protocol = Protocol::AnyTLS;
  bool reality = false;
  std::string_view fingerprint{};
  CanonicalOptions canonical{};
  FlightOptions flight{};
  // The link's alpn; empty leaves uTLS's own.
  std::string_view alpn{};
  // Hysteria 2's salamander password; empty: no obfuscation.
  std::string_view obfs{};
  // Hysteria 2 over a port range (server_ports), from a link's mport.
  bool hopping = false;
  // WARP with its selector on "direct": the packet passes the VPN by.
  bool pastVpn = false;
};

bool OverQuic(const Case& c) { return c.protocol == Protocol::Hysteria2 || c.protocol == Protocol::Tuic; }

// The hopping case's range: the ports after the link's own one.
constexpr std::uint16_t kHopPorts = 16;
// A run count that tells hopping from a client stuck on one port.
constexpr std::size_t kRunsToSeeHops = 5;

// uTLS HelloFirefox_120's GREASE ECH (u_parrots.go): CandidatePayloadLens
// {223} plus the 16-byte tag, AES-128-GCM or ChaCha20-Poly1305 per connection.
constexpr std::array<std::size_t, 1> kFirefoxEchPayloads{239};
constexpr std::array<std::uint16_t, 2> kFirefoxEchAeads{0x0001, 0x0003};

// quic-go's GREASE transport parameter without a parrot: 27 + 31 * a random
// byte (internal/wire/transport_parameters.go).
constexpr std::uint64_t kQuicGoGreaseParameterIdMax = 27 + (31 * 255);

// uTLS chrome permutes its extensions per connection (client_hello.h).
// VLESS comes from a share link on our side, with a fingerprint that isn't
// the importer's REALITY default (chrome): an importer that dropped `fp`
// would still connect, and only the wire would tell.
constexpr std::array kCases{
    Case{.name = "anytls-reality-chrome",
         .reality = true,
         .fingerprint = "chrome",
         .canonical = {.extensionOrderRandomized = true}},
    Case{.name = "anytls-tls-chrome",
         .reality = false,
         .fingerprint = "chrome",
         .canonical = {.extensionOrderRandomized = true}},
    Case{.name = "vless-reality-firefox",
         .protocol = Protocol::Vless,
         .reality = true,
         .fingerprint = "firefox",
         .canonical = {.extensionOrderRandomized = false,
                       .echPayloadLengths = kFirefoxEchPayloads,
                       .echAeads = kFirefoxEchAeads}},
    // A link's alpn without h2 (ws and grpc links carry http/1.1): since
    // sing-box 1.14.7 chrome's ALPS goes with it, before it still offered h2.
    // The link's alpn has to reach the wire through our importer.
    Case{.name = "vless-tls-chrome-http11",
         .protocol = Protocol::Vless,
         .reality = false,
         .fingerprint = "chrome",
         .canonical = {.extensionOrderRandomized = true},
         .alpn = "http/1.1"},
    // Hysteria 2: sing-box's quic-go parrots Chrome's QUIC (ChromeParrot, on
    // by default) - uTLS's Chrome QUIC ClientHello with its extension order
    // and transport parameter order drawn per connection, Chrome's Initial
    // packet size, its CRYPTO frames cut up and mixed with PINGs and padding.
    // No fingerprint option: hysteria2 has no utls.
    Case{.name = "hysteria2",
         .protocol = Protocol::Hysteria2,
         .canonical = {.extensionOrderRandomized = true, .quicParameterOrderRandomized = true}},
    Case{.name = "hysteria2-salamander",
         .protocol = Protocol::Hysteria2,
         .canonical = {.extensionOrderRandomized = true, .quicParameterOrderRandomized = true},
         .obfs = "conformance-obfs"},
    // The way a port hopping link reaches the core: mport, a range of ports.
    Case{.name = "hysteria2-hop",
         .protocol = Protocol::Hysteria2,
         .canonical = {.extensionOrderRandomized = true, .quicParameterOrderRandomized = true},
         .obfs = "conformance-obfs",
         .hopping = true},
    // TUIC: sing-quic dials plain quic-go - Go's own crypto/tls hello, and
    // quic-go's Initial DCID of a length drawn per connection, its GREASE
    // parameter's id 1 or 2 bytes. The reference names its alpn (sing-box
    // has no default for TUIC); our link doesn't, the importer's default has
    // to be the same h3.
    Case{.name = "tuic",
         .protocol = Protocol::Tuic,
         .canonical = {.quicGreaseParameterIdMax = kQuicGoGreaseParameterIdMax},
         .flight = {.dcidLengthRandomized = true},
         .alpn = "h3"},
    Case{.name = "warp", .protocol = Protocol::Warp},
    // Not a case of its own: the harness has to notice (CMakeLists.txt).
    Case{.name = "warp-past-the-vpn", .protocol = Protocol::Warp, .pastVpn = true},
};

// WARP's keys, throwaway and fixed: the golden packet is for this peer.
constexpr sovereign::tray::X25519Key kWarpPrivateKey{0x10, 0x53, 0x6f, 0x76, 0x65, 0x72, 0x65, 0x69, 0x67, 0x6e, 0x57,
                                                     0x41, 0x52, 0x50, 0x43, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x54, 0x65,
                                                     0x73, 0x74, 0x4b, 0x65, 0x79, 0x30, 0x30, 0x30, 0x31, 0x41};
constexpr sovereign::tray::X25519Key kWarpPeerPrivateKey{
    0x18, 0x53, 0x6f, 0x76, 0x65, 0x72, 0x65, 0x69, 0x67, 0x6e, 0x57, 0x41, 0x52, 0x50, 0x50, 0x65,
    0x65, 0x72, 0x54, 0x65, 0x73, 0x74, 0x4b, 0x65, 0x79, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x42};
// A registration's client_id: 21 ee 10.
constexpr std::string_view kWarpClientId = "Ie4Q";
constexpr std::array<int, 3> kWarpReserved{0x21, 0xEE, 0x10};
constexpr std::string_view kWarpAddress4 = "172.16.0.2";
constexpr std::string_view kWarpAddress6 = "2606:4700:110:8a1f:c1a7:3b42:9d0e:5f61";
// What goes through WARP (RFC 5737's addresses): nothing does, but without a
// rule for it the tray leaves WARP out of the config.
constexpr std::string_view kWarpSites = "192.0.2.0/24";

std::string Base64(const sovereign::tray::X25519Key& key) {
  return sovereign::tray::EncodeBase64(std::string(key.begin(), key.end()));
}

class Winsock {
 public:
  Winsock() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
      throw std::runtime_error("WSAStartup failed");
    }
  }
  ~Winsock() { WSACleanup(); }
  Winsock(const Winsock&) = delete;
  Winsock& operator=(const Winsock&) = delete;
  Winsock(Winsock&&) = delete;
  Winsock& operator=(Winsock&&) = delete;
};

sockaddr_in Loopback(std::uint16_t port) {
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  return address;
}

// A listening socket on a loopback port the system picks.
wil::unique_socket Listen(std::uint16_t& port) {
  wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  sockaddr_in address = Loopback(0);
  int length = sizeof address;
  if (!s || bind(s.get(), reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0 ||
      listen(s.get(), SOMAXCONN) != 0 || getsockname(s.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0) {
    throw std::runtime_error(std::format("cannot listen on loopback: {}", WSAGetLastError()));
  }
  port = ntohs(address.sin_port);
  return s;
}

// A UDP socket on a loopback port; port 0 lets the system pick one and sets
// it. An empty socket if the port is taken.
wil::unique_socket BindUdp(std::uint16_t& port) {
  wil::unique_socket s(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  sockaddr_in address = Loopback(port);
  int length = sizeof address;
  if (!s || bind(s.get(), reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0 ||
      getsockname(s.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0) {
    return {};
  }
  port = ntohs(address.sin_port);
  return s;
}

struct UdpListener {
  wil::unique_socket socket;
  std::uint16_t port = 0;
};

// UDP sockets on `count` consecutive loopback ports: the first is the
// link's own port, the rest a hopping range - or just the one.
std::vector<UdpListener> ListenUdp(std::size_t count) {
  constexpr int kAttempts = 20;
  // Failed attempts stay bound until the end: the system then picks another
  // first port each time.
  std::vector<std::vector<UdpListener>> tried;
  for (int attempt = 0; attempt < kAttempts; ++attempt) {
    std::vector<UdpListener> listeners;
    std::uint16_t first = 0;
    wil::unique_socket s = BindUdp(first);
    if (!s) {
      break;
    }
    listeners.push_back({.socket = std::move(s), .port = first});
    while (listeners.size() < count && listeners.back().port < UINT16_MAX) {
      auto port = static_cast<std::uint16_t>(listeners.back().port + 1);
      wil::unique_socket next = BindUdp(port);
      if (!next) {
        break;
      }
      listeners.push_back({.socket = std::move(next), .port = port});
    }
    if (listeners.size() == count) {
      return listeners;
    }
    tried.push_back(std::move(listeners));
  }
  throw std::runtime_error(std::format("cannot bind {} UDP port(s) in a row on loopback: {}", count, WSAGetLastError()));
}

// A loopback port free right now, for the core's mixed inbound.
std::uint16_t FreePort() {
  std::uint16_t port = 0;
  Listen(port);  // closed again on return
  return port;
}

std::optional<wil::unique_socket> Connect(std::uint16_t port) {
  wil::unique_socket s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  const sockaddr_in address = Loopback(port);
  if (!s || connect(s.get(), reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0) {
    return std::nullopt;
  }
  return s;
}

// The first TLS record the peer sends; nullopt if it isn't a handshake record.
std::optional<Bytes> FirstRecord(SOCKET s) {
  const DWORD timeout = kWaitMs;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof timeout);
  Bytes data;
  std::array<char, 4096> buffer{};
  const auto wanted = [&] { return data.size() < 5 ? 5 : 5 + ((static_cast<std::size_t>(data[3]) << 8U) | data[4]); };
  while (data.size() < wanted()) {
    const int n = recv(s, buffer.data(), static_cast<int>(buffer.size()), 0);
    if (n <= 0) {
      break;
    }
    data.insert(data.end(), buffer.begin(), buffer.begin() + n);
  }
  if (data.size() < 5 || data[0] != kHandshakeRecord || data.size() < wanted()) {
    return std::nullopt;
  }
  data.resize(wanted());
  return data;
}

// What one connection of the client sent first: the TCP record or the QUIC
// datagrams as they went out, the QUIC flight's shape (quic_initial.h), and
// the ClientHello as a TLS record either way.
struct Flight {
  std::vector<Bytes> wire;
  std::vector<std::string> shape;
  Bytes record;
  // The port a QUIC flight went to.
  std::uint16_t port = 0;
};

// A connection through the mixed inbound, asking for a tunnel.
wil::unique_socket ConnectThrough(std::uint16_t inboundPort) {
  auto client = Connect(inboundPort);
  if (!client) {
    throw std::runtime_error("the inbound refused a connection");
  }
  constexpr std::string_view request = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
  send(client->get(), request.data(), static_cast<int>(request.size()), 0);
  return std::move(*client);
}

// One connection through the inbound per run; the outbound under test dials
// the listener, which keeps its first record and hangs up.
std::vector<Flight> CaptureTls(SOCKET listener, std::uint16_t inboundPort, int runs) {
  std::vector<Flight> flights;
  for (int n = 0; n < runs; ++n) {
    const wil::unique_socket client = ConnectThrough(inboundPort);
    WSAPOLLFD poll{.fd = listener, .events = POLLRDNORM, .revents = 0};
    if (WSAPoll(&poll, 1, kWaitMs) != 1) {
      throw std::runtime_error(std::format("run {}: the outbound never dialed the listener", n + 1));
    }
    const wil::unique_socket connection(accept(listener, nullptr, nullptr));
    auto record = FirstRecord(connection.get());
    if (!record) {
      throw std::runtime_error(std::format("run {}: the first record isn't a TLS handshake", n + 1));
    }
    flights.push_back({.wire = {*record}, .shape = {}, .record = std::move(*record), .port = 0});
  }
  return flights;
}

constexpr std::size_t kMaxDatagram = 65536;

// Whatever an earlier connection left in the sockets (its retransmissions, a
// CONNECTION_CLOSE as the core stopped).
void Drain(const std::vector<UdpListener>& listeners) {
  Bytes buffer(kMaxDatagram);
  for (const UdpListener& listener : listeners) {
    WSAPOLLFD poll{.fd = listener.socket.get(), .events = POLLRDNORM, .revents = 0};
    while (WSAPoll(&poll, 1, 0) == 1 && recv(listener.socket.get(), reinterpret_cast<char*>(buffer.data()),
                                             static_cast<int>(buffer.size()), 0) >= 0) {
    }
  }
}

// Datagrams until their Initial packets hold a whole ClientHello: the first
// flight, all to one port of the listeners'. Retransmissions come only after
// a probe timeout, long after it.
Flight QuicFlight(const std::vector<UdpListener>& listeners, const Case& c, int run) {
  Flight flight;
  std::optional<std::size_t> to;
  std::vector<WSAPOLLFD> polls;
  polls.reserve(listeners.size());
  for (const UdpListener& listener : listeners) {
    polls.push_back({.fd = listener.socket.get(), .events = POLLRDNORM, .revents = 0});
  }
  Bytes buffer(kMaxDatagram);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kWaitMs);
  for (;;) {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
    for (WSAPOLLFD& poll : polls) {
      poll.revents = 0;
    }
    if (left <= 0 || WSAPoll(polls.data(), static_cast<ULONG>(polls.size()), static_cast<int>(left)) <= 0) {
      throw std::runtime_error(std::format("run {}: no whole ClientHello in {} datagram(s)", run, flight.wire.size()));
    }
    for (std::size_t i = 0; i < polls.size(); ++i) {
      if (polls[i].revents == 0) {
        continue;
      }
      if (to && *to != i) {
        throw std::runtime_error(std::format("run {}: the first flight went to port {}, then to {}", run,
                                             listeners[*to].port, listeners[i].port));
      }
      to = i;
      const int n = recv(polls[i].fd, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
      if (n < 0) {
        throw std::runtime_error(std::format("run {}: recv failed: {}", run, WSAGetLastError()));
      }
      flight.wire.emplace_back(buffer.begin(), buffer.begin() + n);
      auto read = ReadFirstFlight(flight.wire, c.obfs, c.flight);
      if (!read) {
        throw std::runtime_error(std::format("run {}: {}", run, read.error()));
      }
      if (read->clientHello) {
        flight.shape = std::move(read->shape);
        flight.record = std::move(*read->clientHello);
        flight.port = listeners[i].port;
        return flight;
      }
    }
  }
}

// Exactly `size` bytes; an error is the peer gone or silent.
Bytes ReceiveExactly(SOCKET s, std::size_t size) {
  const DWORD timeout = kWaitMs;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof timeout);
  Bytes data(size);
  std::size_t have = 0;
  while (have < size) {
    const int n = recv(s, reinterpret_cast<char*>(data.data() + have), static_cast<int>(size - have), 0);
    if (n <= 0) {
      throw std::runtime_error(std::format("the SOCKS5 client stopped after {} of {} bytes", have, size));
    }
    have += static_cast<std::size_t>(n);
  }
  return data;
}

void Send(SOCKET s, const Bytes& data) {
  send(s, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), 0);
}

constexpr std::uint8_t kSocksVersion = 5;
constexpr std::uint8_t kSocksUdpAssociate = 3;
constexpr std::uint8_t kSocksIpv4 = 1;
constexpr std::uint8_t kSocksIpv6 = 4;

// The VPN's server in WARP's case: SOCKS5 (RFC 1928) without a password, UDP
// ASSOCIATE only - all that WireGuard over it asks for.
class SocksServer {
 public:
  SocksServer() : listener_(Listen(port_)), relay_(std::move(ListenUdp(1).front())) {}

  std::uint16_t Port() const { return port_; }
  SOCKET Listener() const { return listener_.get(); }
  SOCKET Relay() const { return relay_.socket.get(); }

  // A client at the listener, through to its association - which lasts while
  // its connection does.
  void Associate() {
    wil::unique_socket client(accept(listener_.get(), nullptr, nullptr));
    const Bytes greeting = ReceiveExactly(client.get(), 2);
    ReceiveExactly(client.get(), greeting[1]);  // the ways to sign in: none is taken
    Send(client.get(), {kSocksVersion, 0});
    const Bytes request = ReceiveExactly(client.get(), 4);
    if (request[0] != kSocksVersion || request[1] != kSocksUdpAssociate ||
        (request[3] != kSocksIpv4 && request[3] != kSocksIpv6)) {
      throw std::runtime_error(std::format("asked of the VPN's server: command {}, address type {}, not a UDP association",
                                           request[1], request[3]));
    }
    // Where it means to send from, and the port: "anywhere", and of no use here.
    ReceiveExactly(client.get(), (request[3] == kSocksIpv4 ? std::size_t{4} : std::size_t{16}) + 2);
    Send(client.get(), {kSocksVersion, 0, 0, kSocksIpv4, 127, 0, 0, 1, static_cast<std::uint8_t>(relay_.port >> 8U),
                        static_cast<std::uint8_t>(relay_.port & 0xFFU)});
    clients_.push_back(std::move(client));
  }

  // Whoever waits for an answer gets a refusal instead.
  void Close() {
    clients_.clear();
    listener_.reset();
  }

 private:
  std::uint16_t port_ = 0;  // set by listener_'s initializer
  wil::unique_socket listener_;
  UdpListener relay_;
  std::vector<wil::unique_socket> clients_;
};

Bytes ReceiveDatagram(SOCKET s) {
  Bytes buffer(kMaxDatagram);
  const int n = recv(s, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
  if (n < 0) {
    throw std::runtime_error(std::format("recv failed: {}", WSAGetLastError()));
  }
  buffer.resize(static_cast<std::size_t>(n));
  return buffer;
}

// WARP's packet, read against the peer's key.
Flight WarpFlight(Bytes packet) {
  auto shape = ReadWireGuardInitiation(packet, sovereign::tray::X25519Public(kWarpPeerPrivateKey));
  if (!shape) {
    throw std::runtime_error(shape.error());
  }
  return {.wire = {std::move(packet)}, .shape = std::move(*shape), .record = {}, .port = 0};
}

// The first packet for `peer`, WARP's address, as it came to the VPN's server.
Flight CaptureWarp(SocksServer& vpn, const UdpListener& peer, int run) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kWaitMs);
  for (;;) {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
    std::array<WSAPOLLFD, 3> polls{{{.fd = peer.socket.get(), .events = POLLRDNORM, .revents = 0},
                                    {.fd = vpn.Listener(), .events = POLLRDNORM, .revents = 0},
                                    {.fd = vpn.Relay(), .events = POLLRDNORM, .revents = 0}}};
    if (left <= 0 || WSAPoll(polls.data(), static_cast<ULONG>(polls.size()), static_cast<int>(left)) <= 0) {
      throw std::runtime_error(std::format("run {}: WARP sent nothing", run));
    }
    if (polls[0].revents != 0) {
      throw std::runtime_error(std::format("run {}: WARP's packet went to Cloudflare past the VPN", run));
    }
    if (polls[1].revents != 0) {
      vpn.Associate();
    }
    if (polls[2].revents == 0) {
      continue;
    }
    const Bytes datagram = ReceiveDatagram(vpn.Relay());
    const Bytes header{0, 0, 0, kSocksIpv4, 127, 0, 0, 1, static_cast<std::uint8_t>(peer.port >> 8U),
                       static_cast<std::uint8_t>(peer.port & 0xFFU)};
    if (datagram.size() < header.size() || !std::equal(header.begin(), header.end(), datagram.begin())) {
      throw std::runtime_error(std::format("run {}: a datagram through the VPN isn't for WARP's address", run));
    }
    return WarpFlight(Bytes(datagram.begin() + static_cast<std::ptrdiff_t>(header.size()), datagram.end()));
  }
}

std::string Utf8(const fs::path& path) {
  const std::u8string text = path.u8string();
  return {text.begin(), text.end()};
}

// The outbound under test as one would write it for sing-box by hand.
Json PlainOutbound(const Case& c, std::uint16_t capturePort) {
  Json tls = Json::object();
  tls["enabled"] = true;
  tls["server_name"] = kServerName;
  tls["utls"] = {{"enabled", true}, {"fingerprint", c.fingerprint}};
  if (c.reality) {
    tls["reality"] = {{"enabled", true}, {"public_key", kRealityPublicKey}, {"short_id", kShortId}};
  }
  if (!c.alpn.empty()) {
    tls["alpn"] = Json::array({c.alpn});
  }
  Json outbound = Json::object();
  outbound["tag"] = "out";
  outbound["server"] = "127.0.0.1";
  outbound["server_port"] = capturePort;
  if (c.protocol == Protocol::Hysteria2) {
    tls.erase("utls");
    outbound["type"] = "hysteria2";
    outbound["password"] = "conformance";
    if (!c.obfs.empty()) {
      outbound["obfs"] = {{"type", "salamander"}, {"password", c.obfs}};
    }
    if (c.hopping) {
      outbound.erase("server_port");
      outbound["server_ports"] = Json::array({std::format("{}:{}", capturePort + 1, capturePort + kHopPorts)});
    }
  } else if (c.protocol == Protocol::Tuic) {
    tls.erase("utls");
    outbound["type"] = "tuic";
    outbound["uuid"] = kVlessUuid;
    outbound["password"] = "conformance";
    outbound["congestion_control"] = "bbr";
    outbound["udp_relay_mode"] = "native";
  } else if (c.protocol == Protocol::Vless) {
    outbound["type"] = "vless";
    outbound["uuid"] = kVlessUuid;
    outbound["flow"] = "xtls-rprx-vision";
    outbound["packet_encoding"] = "xudp";
  } else {
    outbound["type"] = "anytls";
    outbound["password"] = "conformance";
  }
  outbound["tls"] = std::move(tls);
  return outbound;
}

// The outbound the way it reaches Sovereign (see the top of the file).
Json SovereignOutbound(const Case& c, std::uint16_t capturePort) {
  if (c.protocol != Protocol::AnyTLS) {
    std::string link;
    if (c.protocol == Protocol::Hysteria2) {
      const std::string obfs = c.obfs.empty() ? "" : std::format("&obfs=salamander&obfs-password={}", c.obfs);
      const std::string ports =
          c.hopping ? std::format("mport={}-{}&", capturePort + 1, capturePort + kHopPorts) : std::string();
      link = std::format("hysteria2://conformance@127.0.0.1:{}?{}sni={}{}#conformance", capturePort, ports,
                         kServerName, obfs);
    } else if (c.protocol == Protocol::Tuic) {
      // No alpn: see the case.
      link = std::format(
          "tuic://{}:conformance@127.0.0.1:{}?sni={}&congestion_control=bbr&udp_relay_mode=native#conformance",
          kVlessUuid, capturePort, kServerName);
    } else {
      const std::string security =
          c.reality ? std::format("security=reality&pbk={}&sid={}", kRealityPublicKey, kShortId) : "security=tls";
      const std::string alpn = c.alpn.empty() ? "" : std::format("&alpn={}", c.alpn);
      link = std::format(
          "vless://{}@127.0.0.1:{}?encryption=none&flow=xtls-rprx-vision&{}&sni={}&fp={}{}&type=tcp#conformance",
          kVlessUuid, capturePort, security, kServerName, c.fingerprint, alpn);
    }
    const auto parsed = sovereign::tray::ParseShareLink(link);
    if (!parsed.outbound) {
      throw std::runtime_error("the share link didn't import: " + parsed.error);
    }
    Json outbound = Json::parse(*parsed.outbound);
    outbound["tag"] = "out";
    return outbound;
  }
  return Json(PlainOutbound(c, capturePort).get<AnyTLSOutbound>());
}

Json Config(Json outbound, std::uint16_t inboundPort) {
  Json inbound = Json::object();
  inbound["type"] = "mixed";
  inbound["tag"] = "in";
  inbound["listen"] = "127.0.0.1";
  inbound["listen_port"] = inboundPort;

  Json selector = Json::object();
  selector["type"] = "selector";
  selector["tag"] = "proxy";
  selector["outbounds"] = Json::array({"out"});

  Json config = Json::object();
  // The listener hangs up on every connection by design, so every run would
  // log a "failed to create session: EOF" error; only fatal ones matter here
  // (a box that doesn't start fails Start() with its reason anyway).
  config["log"] = {{"level", "fatal"}};
  config["inbounds"] = Json::array({inbound});
  config["outbounds"] = Json::array({selector, std::move(outbound)});
  config["route"] = {{"final", "proxy"}};
  return config;
}

// What the tray would send for that config, with a user's settings: a
// protocol pick, an app rule and the cache file. The app rule names no real
// program, so the harness's own connections still go through the proxy. No
// log level: it can't reach an outbound, and at any level the tray offers
// every run would log the listener's hang-up.
std::string SovereignConfig(const Case& c, std::uint16_t capturePort, std::uint16_t inboundPort,
                            const fs::path& cacheFile) {
  return sovereign::tray::EffectiveConfig(Config(SovereignOutbound(c, capturePort), inboundPort).dump(),
                                          {.protocol = "out",
                                           .appsMode = sovereign::tray::AppsMode::Exclude,
                                           .apps = {"not-this-harness.exe"},
                                           .cacheFile = Utf8(cacheFile)});
}

// WARP's configs: the loopback ports of its peer, the VPN's server and the
// inbound.
struct WarpPorts {
  std::uint16_t peer = 0;
  std::uint16_t vpn = 0;
  std::uint16_t inbound = 0;
};

Json WarpVpn(const WarpPorts& ports) {
  return Json{{"type", "socks"}, {"tag", "out"}, {"server", "127.0.0.1"}, {"server_port", ports.vpn}, {"version", "5"}};
}

// WARP over the VPN as one would write it for sing-box by hand.
std::string PlainWarpConfig(const WarpPorts& ports) {
  Json peer = Json::object();
  peer["address"] = "127.0.0.1";
  peer["port"] = ports.peer;
  peer["public_key"] = Base64(sovereign::tray::X25519Public(kWarpPeerPrivateKey));
  peer["allowed_ips"] = Json::array({"0.0.0.0/0", "::/0"});
  peer["persistent_keepalive_interval"] = sovereign::tray::kWarpKeepaliveSeconds;
  peer["reserved"] = kWarpReserved;
  Json endpoint = Json::object();
  endpoint["type"] = "wireguard";
  endpoint["tag"] = "warp";
  endpoint["detour"] = "out";
  endpoint["mtu"] = 1280;
  endpoint["address"] = Json::array({std::format("{}/32", kWarpAddress4), std::format("{}/128", kWarpAddress6)});
  endpoint["private_key"] = Base64(kWarpPrivateKey);
  endpoint["peers"] = Json::array({std::move(peer)});
  Json config = Config(WarpVpn(ports), ports.inbound);
  config["endpoints"] = Json::array({std::move(endpoint)});
  config["route"]["rules"] = Json::array({Json{{"ip_cidr", Json::array({kWarpSites})}, {"outbound", "warp"}}});
  return config.dump();
}

// The same from Cloudflare's answer to a registration, the tray's way.
std::string SovereignWarpConfig(const Case& c, const WarpPorts& ports, const fs::path& cacheFile) {
  Json peer = Json::object();
  peer["public_key"] = Base64(sovereign::tray::X25519Public(kWarpPeerPrivateKey));
  peer["endpoint"] = {{"host", std::format("127.0.0.1:{}", ports.peer)}};
  Json answer = Json::object();
  answer["id"] = "conformance";
  answer["token"] = "conformance";
  answer["config"] = {{"client_id", kWarpClientId},
                      {"peers", Json::array({std::move(peer)})},
                      {"interface", {{"addresses", {{"v4", kWarpAddress4}, {"v6", kWarpAddress6}}}}}};
  const auto registered = sovereign::tray::ParseWarpRegistration(answer.dump(), Base64(kWarpPrivateKey));
  if (!registered) {
    throw std::runtime_error("the registration's answer wasn't taken");
  }
  sovereign::tray::RoutingSettings routing;
  routing.warp = true;
  routing.warpAccount = sovereign::tray::WarpFromJson(sovereign::tray::WarpToJson(*registered));
  sovereign::tray::RouteRule rule;
  rule.ips = {std::string(kWarpSites)};
  rule.action = sovereign::tray::RouteRule::Action::Warp;
  routing.rules.push_back(std::move(rule));
  std::string config = sovereign::tray::ApplyRouting(Config(WarpVpn(ports), ports.inbound).dump(), routing, {});
  if (c.pastVpn) {
    Json picked = Json::parse(config);
    for (Json& outbound : picked["outbounds"]) {
      if (outbound.value("tag", "") == sovereign::tray::kWarpViaTag) {
        outbound["default"] = "direct";
      }
    }
    config = picked.dump();
  }
  return sovereign::tray::EffectiveConfig(config, {.cacheFile = Utf8(cacheFile)});
}

class Driver {
 public:
  Driver() = default;
  virtual ~Driver() = default;
  Driver(const Driver&) = delete;
  Driver& operator=(const Driver&) = delete;
  Driver(Driver&&) = delete;
  Driver& operator=(Driver&&) = delete;

  virtual void Start(const std::string& config) = 0;
  virtual void Stop() = 0;
  // Throws when the core has ended by itself.
  virtual void CheckRunning() const {}
  virtual std::string_view Name() const = 0;
};

// The core started: its inbound accepts connections.
void WaitForPort(const Driver& driver, std::uint16_t port) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kWaitMs);
  while (!Connect(port)) {
    driver.CheckRunning();
    if (std::chrono::steady_clock::now() > deadline) {
      throw std::runtime_error(std::format("nothing listens on the inbound port {}", port));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
}

// The service's side of box_start/box_stop: its ControlHandler over GoCore,
// fed the requests the tray would send down the pipe.
class GoCoreDriver final : public Driver {
 public:
  explicit GoCoreDriver(const fs::path& dll) : core_(dll.wstring()) {
    core_.SetLogSink([](sovereign::service::LogLevel level, std::string_view message) {
      if (level <= sovereign::service::LogLevel::Fatal) {
        std::cerr << "  core: " << message << "\n";
      }
    });
  }
  // Straight to the core: Handle() builds JSON and may throw, a destructor
  // mustn't.
  ~GoCoreDriver() override { static_cast<void>(core_.Stop()); }
  GoCoreDriver(const GoCoreDriver&) = delete;
  GoCoreDriver& operator=(const GoCoreDriver&) = delete;
  GoCoreDriver(GoCoreDriver&&) = delete;
  GoCoreDriver& operator=(GoCoreDriver&&) = delete;

  void Start(const std::string& config) override {
    Json request = Json::object();
    request["cmd"] = "box_start";
    request["config"] = Json::parse(config);  // as the tray's StartBox sends it
    const Json response = Json::parse(control_.Handle(request.dump()));
    if (response.value("cmd", "") != "box_started") {
      throw std::runtime_error("box_start: " + response.value("message", response.dump()));
    }
  }
  void Stop() override { control_.Handle(R"({"cmd":"box_stop"})"); }
  std::string_view Name() const override { return "gocore"; }

 private:
  static constexpr std::size_t kLogCapacity = 64;  // the ring is the service's; nothing here reads it

  sovereign::service::GoCore core_;
  sovereign::service::LogRing log_{kLogCapacity};
  std::optional<std::string> lastConfig_;
  sovereign::service::ControlHandler control_{&core_, log_, lastConfig_};
};

class BinaryDriver final : public Driver {
 public:
  explicit BinaryDriver(fs::path binary) : binary_(std::move(binary)) {}
  ~BinaryDriver() override { Stop(); }
  BinaryDriver(const BinaryDriver&) = delete;
  BinaryDriver& operator=(const BinaryDriver&) = delete;
  BinaryDriver(BinaryDriver&&) = delete;
  BinaryDriver& operator=(BinaryDriver&&) = delete;

  void Start(const std::string& config) override {
    configPath_ = fs::temp_directory_path() / std::format("sovereign-conformance-{}.json", GetCurrentProcessId());
    std::ofstream(configPath_) << config;
    std::wstring command = L"\"" + binary_.wstring() + L"\" run -c \"" + configPath_.wstring() + L"\"";
    STARTUPINFOW startup{};
    startup.cb = sizeof startup;
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                        &startup, &process)) {
      throw std::runtime_error(std::format("cannot start {}: {}", binary_.string(), GetLastError()));
    }
    process_.reset(process.hProcess);
    CloseHandle(process.hThread);
  }

  void Stop() override {
    if (process_) {
      TerminateProcess(process_.get(), 0);
      WaitForSingleObject(process_.get(), kWaitMs);
      process_.reset();
    }
    std::error_code ignored;
    fs::remove(configPath_, ignored);
  }

  // A config it doesn't take, most likely: a new sing-box may refuse what the old one took.
  void CheckRunning() const override {
    DWORD code = 0;
    if (process_ && WaitForSingleObject(process_.get(), 0) == WAIT_OBJECT_0 && GetExitCodeProcess(process_.get(), &code)) {
      throw std::runtime_error(std::format("{} ended by itself with code {}", binary_.string(), code));
    }
  }

  std::string_view Name() const override { return "binary"; }

 private:
  fs::path binary_;
  fs::path configPath_;
  wil::unique_handle process_;
};

std::string Hex(const Bytes& bytes) {
  std::string out;
  for (const std::uint8_t b : bytes) {
    out += std::format("{:02x}", b);
  }
  return out;
}

// A golden file: one hex string per line - a TLS record, or a QUIC flight's
// datagrams in the order they were sent.
std::vector<Bytes> ReadHex(const fs::path& path) {
  std::ifstream file(path);
  std::vector<Bytes> lines;
  std::string hex;
  while (file >> hex) {
    if (hex.size() % 2 != 0) {
      throw std::runtime_error("not hex: " + path.string());
    }
    Bytes bytes;
    for (std::size_t i = 0; i < hex.size(); i += 2) {
      bytes.push_back(static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    lines.push_back(std::move(bytes));
  }
  if (lines.empty()) {
    throw std::runtime_error("no hex in " + path.string());
  }
  return lines;
}

// The golden capture, read the way a fresh one is.
Flight GoldenFlight(const fs::path& path, const Case& c) {
  std::vector<Bytes> wire = ReadHex(path);
  if (!OverQuic(c)) {
    if (wire.size() != 1) {
      throw std::runtime_error("more than one record in " + path.string());
    }
    if (c.protocol == Protocol::Warp) {
      return WarpFlight(std::move(wire.front()));
    }
    Bytes record = wire.front();
    return {.wire = std::move(wire), .shape = {}, .record = std::move(record), .port = 0};
  }
  auto read = ReadFirstFlight(wire, c.obfs, c.flight);
  if (!read || !read->clientHello) {
    throw std::runtime_error(std::format("{}: {}", path.string(), read ? "no whole ClientHello" : read.error()));
  }
  return {.wire = std::move(wire),
          .shape = std::move(read->shape),
          .record = std::move(*read->clientHello),
          .port = 0};
}

Canonical CanonicalOf(const Bytes& record, const Case& c) {
  if (c.protocol == Protocol::Warp) {
    return {};  // no ClientHello: its shape is all there is
  }
  const auto hello = ParseClientHello(record);
  if (!hello) {
    throw std::runtime_error("unparsable ClientHello: " + hello.error());
  }
  return Canonicalize(*hello, c.canonical);
}

// The QUIC flights' or WARP's packets' shapes, line by line.
std::vector<std::string> ShapeDiff(const std::vector<std::string>& reference, const std::vector<std::string>& ours) {
  std::vector<std::string> out;
  for (std::size_t i = 0; i < std::max(reference.size(), ours.size()); ++i) {
    const std::string_view a = i < reference.size() ? std::string_view(reference[i]) : "(nothing)";
    const std::string_view b = i < ours.size() ? std::string_view(ours[i]) : "(nothing)";
    if (a != b) {
      out.push_back(std::format("flight: reference {}", a));
      out.push_back(std::format("        ours      {}", b));
    }
  }
  return out;
}

// Differences of every capture from `expected`, printed; how many captures differ.
int Report(const Flight& expected, const std::vector<Flight>& flights, const Case& c, std::string_view against) {
  const ClientHello expectedHello = CanonicalOf(expected.record, c).hello;
  int failed = 0;
  for (std::size_t n = 0; n < flights.size(); ++n) {
    const Canonical ours = CanonicalOf(flights[n].record, c);
    const auto shape = ShapeDiff(expected.shape, flights[n].shape);
    const auto diff = Diff(expectedHello, ours.hello);
    if (shape.empty() && diff.empty() && ours.violations.empty()) {
      continue;
    }
    ++failed;
    std::cout << std::format("  run {} differs from {}:\n", n + 1, against);
    for (const std::string& line : shape) {
      std::cout << "    " << line << "\n";
    }
    for (const std::string& line : diff) {
      std::cout << "    " << line << "\n";
    }
    for (const std::string& line : ours.violations) {
      std::cout << "    violation: " << line << "\n";
    }
  }
  return failed;
}

using ConfigFor = std::function<std::string(std::uint16_t capturePort, std::uint16_t inboundPort)>;

std::vector<Flight> Capture(Driver& driver, const ConfigFor& configFor, const Case& c, int runs) {
  if (!OverQuic(c)) {
    std::uint16_t capturePort = 0;
    const wil::unique_socket listener = Listen(capturePort);
    const std::uint16_t inboundPort = FreePort();
    driver.Start(configFor(capturePort, inboundPort));
    WaitForPort(driver, inboundPort);
    auto flights = CaptureTls(listener.get(), inboundPort, runs);
    driver.Stop();
    return flights;
  }
  const std::vector<UdpListener> listeners = ListenUdp(c.hopping ? std::size_t{1} + kHopPorts : std::size_t{1});
  const std::uint16_t capturePort = listeners.front().port;
  std::vector<Flight> flights;
  for (int n = 0; n < runs; ++n) {
    Drain(listeners);
    const std::uint16_t inboundPort = FreePort();
    driver.Start(configFor(capturePort, inboundPort));
    WaitForPort(driver, inboundPort);
    const wil::unique_socket client = ConnectThrough(inboundPort);
    flights.push_back(QuicFlight(listeners, c, n + 1));
    driver.Stop();
    if (c.hopping && flights.back().port == capturePort) {
      throw std::runtime_error(std::format("run {}: the flight went to the link's own port {}, not to the range",
                                           n + 1, capturePort));
    }
  }
  return flights;
}

using WarpConfigFor = std::function<std::string(const WarpPorts& ports)>;

// WireGuard starts a handshake while the box starts (the keepalive), and the
// box waits for the VPN's server to take it - so that one answers from a
// thread of its own, before the core is there. A fresh core, VPN and peer for
// each run.
std::vector<Flight> CaptureWarpRuns(Driver& driver, const WarpConfigFor& configFor, int runs) {
  std::vector<Flight> flights;
  for (int n = 0; n < runs; ++n) {
    const std::vector<UdpListener> peer = ListenUdp(1);
    SocksServer vpn;
    const WarpPorts ports{.peer = peer.front().port, .vpn = vpn.Port(), .inbound = FreePort()};
    std::future<Flight> caught = std::async(std::launch::async, [&vpn, &peer, n] {
      try {
        return CaptureWarp(vpn, peer.front(), n + 1);
      } catch (...) {
        vpn.Close();  // or the core's start would wait for it
        throw;
      }
    });
    driver.Start(configFor(ports));
    flights.push_back(caught.get());
    driver.Stop();
  }
  return flights;
}

// A hopping client draws a port per connection: the runs can't all have
// found the same one. Empty if they didn't (or too few runs to tell).
std::string SamePortEveryRun(const Case& c, const std::vector<Flight>& flights) {
  if (!c.hopping || flights.size() < kRunsToSeeHops ||
      !std::ranges::all_of(flights, [&](const Flight& f) { return f.port == flights.front().port; })) {
    return {};
  }
  return std::format("every run dialed port {} of the {} in the range", flights.front().port, kHopPorts);
}

// Everything a flight has that its client must have drawn for it alone: the
// masked bytes of the hello, a QUIC packet's connection ID and salamander's
// salt around it, WireGuard's keys.
std::vector<DrawnField> DrawnIn(const Flight& flight, const Case& c) {
  const Bytes& first = flight.wire.front();
  if (c.protocol == Protocol::Warp) {
    return DrawnFields(first);
  }
  const auto hello = ParseClientHello(flight.record);
  if (!hello) {
    throw std::runtime_error("unparsable ClientHello: " + hello.error());
  }
  std::vector<DrawnField> fields = DrawnFields(*hello, c.canonical);
  if (OverQuic(c)) {
    Bytes packet = first;
    if (!c.obfs.empty()) {
      auto plain = RemoveSalamander(first, c.obfs);
      if (!plain) {
        throw std::runtime_error(plain.error());
      }
      packet = std::move(*plain);
      fields.push_back({.name = "salamander's salt",
                        .value = Bytes(first.begin(), first.end() - static_cast<std::ptrdiff_t>(packet.size()))});
    }
    const auto initials = OpenClientInitials(packet);
    if (!initials) {
      throw std::runtime_error(initials.error());
    }
    fields.push_back({.name = "destination connection ID", .value = initials->front().dcid});
  }
  return fields;
}

// What the canonical form masks and the runs yet have in common.
std::vector<std::string> RepeatedIn(const std::vector<Flight>& flights, const Case& c) {
  std::vector<std::vector<DrawnField>> runs;
  runs.reserve(flights.size());
  for (const Flight& flight : flights) {
    runs.push_back(DrawnIn(flight, c));
  }
  return Repeated(runs);
}

struct Options {
  const Case* testCase = nullptr;
  std::optional<fs::path> gocore;
  std::optional<fs::path> binary;
  std::optional<fs::path> golden;
  std::optional<fs::path> record;
  std::optional<fs::path> save;
  int runs = kDefaultRuns;
};

Options Parse(const std::vector<std::string>& args) {
  Options o;
  if (args.empty()) {
    throw std::invalid_argument("no case");
  }
  for (const Case& c : kCases) {
    if (c.name == args[0]) {
      o.testCase = &c;
    }
  }
  if (o.testCase == nullptr) {
    throw std::invalid_argument("unknown case " + args[0]);
  }
  if (args.size() % 2 == 0) {
    throw std::invalid_argument("an option without its value: " + args.back());
  }
  for (std::size_t i = 1; i < args.size(); i += 2) {
    const std::string& key = args[i];
    const fs::path value = args[i + 1];
    if (key == "--gocore") {
      o.gocore = value;
    } else if (key == "--binary") {
      o.binary = value;
    } else if (key == "--golden") {
      o.golden = value;
    } else if (key == "--record") {
      o.record = value;
    } else if (key == "--save") {
      o.save = value;
    } else if (key == "--runs") {
      o.runs = std::stoi(args[i + 1]);
    } else {
      throw std::invalid_argument("unknown option " + key);
    }
  }
  if (o.gocore.has_value() == o.binary.has_value() || o.golden.has_value() == o.record.has_value() || o.runs < 2) {
    throw std::invalid_argument("need one of --gocore/--binary, one of --golden/--record, and --runs >= 2");
  }
  return o;
}

// This run's own %ProgramData%.
fs::path OwnProgramData() {
  return fs::temp_directory_path() / std::format("sovereign-conformance-{}", GetCurrentProcessId());
}

int Run(const Options& o) {
  const Case& c = *o.testCase;
  const Winsock winsock;

  // Where the tray points it: the core takes no other place (gocore/limits.go).
  const fs::path cacheFile = OwnProgramData() / "Sovereign" / "cache.db";
  std::unique_ptr<Driver> driver;
  ConfigFor configFor;
  WarpConfigFor warpConfigFor = PlainWarpConfig;
  if (o.gocore) {
    driver = std::make_unique<GoCoreDriver>(*o.gocore);
    warpConfigFor = [&](const WarpPorts& ports) { return SovereignWarpConfig(c, ports, cacheFile); };
    configFor = [&](std::uint16_t capturePort, std::uint16_t inboundPort) {
      return SovereignConfig(c, capturePort, inboundPort, cacheFile);
    };
  } else {
    driver = std::make_unique<BinaryDriver>(*o.binary);
    configFor = [&](std::uint16_t capturePort, std::uint16_t inboundPort) {
      return Config(PlainOutbound(c, capturePort), inboundPort).dump();
    };
  }
  const bool warp = c.protocol == Protocol::Warp;
  const std::string_view what = warp ? "handshake" : "ClientHello";
  const std::vector<Flight> flights =
      warp ? CaptureWarpRuns(*driver, warpConfigFor, o.runs) : Capture(*driver, configFor, c, o.runs);
  std::cout << std::format("{} ({}): {} {}s captured\n", c.name, driver->Name(), flights.size(), what);

  // The captures agree with each other first: otherwise the canonical form is
  // missing a mask and no comparison with anything else means much.
  if (Report(flights.front(), flights, c, "run 1") != 0) {
    std::cout << "FAIL: the client's own connections don't canonicalize equal\n";
    return 1;
  }
  if (const std::string stuck = SamePortEveryRun(c, flights); !stuck.empty()) {
    std::cout << "FAIL: no port hopping: " << stuck << "\n";
    return 1;
  }
  // And differ where the masks say they do.
  if (const std::vector<std::string> repeated = RepeatedIn(flights, c); !repeated.empty()) {
    for (const std::string& line : repeated) {
      std::cout << "    " << line << "\n";
    }
    std::cout << "FAIL: what is to be new in every connection repeats\n";
    return 1;
  }
  if (o.record) {
    std::ofstream golden(*o.record);
    for (const Bytes& datagram : flights.front().wire) {
      golden << Hex(datagram) << "\n";
    }
    if (o.save) {
      fs::create_directories(*o.save);
      for (std::size_t n = 0; n < flights.size(); ++n) {
        std::ofstream(*o.save / std::format("{}.{}.hex", c.name, n + 1)) << Hex(flights[n].record) << "\n";
      }
    }
    std::cout << "recorded " << o.record->string() << "\n";
    return 0;
  }

  const int failed = Report(GoldenFlight(*o.golden, c), flights, c, std::format("the golden {}", what));
  if (failed != 0) {
    std::cout << std::format("FAIL: {} of {} {}s differ from the golden one\n", failed, flights.size(), what);
    return 1;
  }
  std::cout << std::format("OK: every {} equals the golden one, byte for byte outside the masks\n", what);
  return 0;
}

}  // namespace

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    // The core keeps what it learns, and its compiled rule-sets, there: run on a computer with
    // Sovereign installed, the cases wiped the lists of the one in use (30.12.2026).
    const fs::path programData = OwnProgramData();
    fs::create_directories(programData / "Sovereign");
    const auto removed = wil::scope_exit([&programData] {
      std::error_code ignored;
      fs::remove_all(programData, ignored);
    });
    SetEnvironmentVariableW(L"ProgramData", programData.c_str());
    const Options options = Parse(std::vector<std::string>(argv + 1, argv + argc));
    return Run(options);
  } catch (const std::invalid_argument& e) {
    std::cerr << "usage: conformance-harness <case> (--gocore <dll> | --binary <exe>) (--golden <file> | --record <file> [--save <dir>]) [--runs N]\n"
              << "error: " << e.what() << "\n";
    return 2;
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
}
