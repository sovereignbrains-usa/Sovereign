#pragma once

// The first packet of a WireGuard client - the handshake initiation - as an
// observer on the wire reads it, for the conformance harness's WARP case:
//
//   type 1 | reserved (3) | sender index (4) | ephemeral key (32) |
//   encrypted static key (48) | encrypted timestamp (28) | mac1 (16) | mac2 (16)
//
// WireGuard leaves the reserved bytes zero; Cloudflare tells WARP's devices
// apart by them (the client_id of a registration), and a packet without them
// isn't answered. sing-box writes them after WireGuard has made the packet,
// so mac1 is over zeroes there (vendor/sing-box/transport/wireguard/
// client_bind.go).
//
// mac1 needs only the peer's public key, so it tells whether the packet was
// built for that peer. The rest is drawn or encrypted anew for each handshake:
// it isn't compared, only asked to be new (drawn.h).

#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

#include "drawn.h"
#include "quic_crypto.h"

namespace sovereign::conformance {

// What there is to compare of an initiation, line by line: its size and type,
// the reserved bytes, whether it carries a cookie (mac2). An error for
// anything else, and for one that isn't for the peer with `peerKey`.
std::expected<std::vector<std::string>, std::string> ReadWireGuardInitiation(std::span<const std::uint8_t> datagram,
                                                                             const crypto::Digest& peerKey);

// What each handshake draws anew, out of a packet ReadWireGuardInitiation has
// read; nothing for one of another size.
std::vector<DrawnField> DrawnFields(std::span<const std::uint8_t> initiation);
}  // namespace sovereign::conformance
