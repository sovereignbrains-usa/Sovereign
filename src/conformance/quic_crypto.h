#pragma once

// Just enough cryptography to read a QUIC client's first flight in the
// conformance harness (quic_initial.h): Initial packets are protected with
// keys anyone can derive from the packet itself (RFC 9001 5.2) - HKDF over
// SHA-256, AES-128 for header protection, AES-128-GCM for the payload - and
// Hysteria 2's salamander obfuscation XORs every datagram with a BLAKE2b-256
// keystream. And BLAKE2s for WireGuard's mac1 (wireguard_initiation.h).
//
// Plain textbook implementations, not constant-time: they only ever see test
// traffic on loopback. Written here rather than taken from CNG so that the
// library stays platform-independent (the fuzz and TSan jobs build it), and
// checked against the RFC 9001 appendix A and BLAKE2 vectors
// (tests/conformance/quic_initial_test.cpp, wireguard_initiation_test.cpp).

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace sovereign::conformance::crypto {

using Digest = std::array<std::uint8_t, 32>;
using Block = std::array<std::uint8_t, 16>;

// FIPS 180-4.
Digest Sha256(std::span<const std::uint8_t> data);

// RFC 2104 / RFC 5869 over SHA-256.
Digest HmacSha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);
Digest HkdfExtract(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm);

// RFC 8446 7.1 HKDF-Expand-Label with an empty context - the "tls13 " prefix
// is added here. QUIC derives all its Initial secrets and keys with it.
std::vector<std::uint8_t> HkdfExpandLabel(std::span<const std::uint8_t> secret, std::string_view label,
                                          std::size_t length);

// FIPS 197, one block, a 16-byte key.
Block Aes128(std::span<const std::uint8_t, 16> key, const Block& block);

// NIST SP 800-38D with a 12-byte nonce and a 16-byte tag at the end of
// `sealed`: the plaintext, or nullopt if the tag doesn't match.
std::optional<std::vector<std::uint8_t>> Aes128GcmOpen(std::span<const std::uint8_t, 16> key,
                                                       std::span<const std::uint8_t, 12> nonce,
                                                       std::span<const std::uint8_t> aad,
                                                       std::span<const std::uint8_t> sealed);

// RFC 7693, unkeyed, a 32-byte digest.
Digest Blake2b256(std::span<const std::uint8_t> data);

// RFC 7693's BLAKE2s: unkeyed with a 32-byte digest, and keyed with a 16-byte
// one - WireGuard's Hash and Mac.
Digest Blake2s256(std::span<const std::uint8_t> data);
Block Blake2s128Keyed(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t> data);

}  // namespace sovereign::conformance::crypto
