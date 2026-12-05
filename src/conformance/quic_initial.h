#pragma once

// A QUIC client's first flight as it reaches the wire - for Hysteria 2, the
// datagrams of the connection attempt up to the end of its ClientHello - read
// back into what the conformance harness compares: the shape of every
// datagram and Initial packet, and the ClientHello the CRYPTO frames carry.
//
// Initial packets are encrypted, but with keys derived from the packet's own
// Destination Connection ID (RFC 9001 5.2), so any observer - a DPI box
// included - can read them; this is that reading. Version 1 only (RFC 9000),
// client Initials only: anything else in a first flight is an error, not a
// guess. Hysteria 2's salamander obfuscation (an 8-byte salt, then the packet
// XORed with BLAKE2b-256(password | salt)) is removed first when a password
// is given.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sovereign::conformance {

struct InitialKeys {
  std::array<std::uint8_t, 16> key{};
  std::array<std::uint8_t, 12> iv{};
  std::array<std::uint8_t, 16> hp{};
};

// RFC 9001 5.2: the client's Initial keys for a Destination Connection ID.
InitialKeys ClientInitialKeys(std::span<const std::uint8_t> dcid);

struct CryptoData {
  std::uint64_t offset = 0;
  std::vector<std::uint8_t> data;
};

struct InitialPacket {
  std::size_t size = 0;           // bytes of the datagram this packet takes
  std::uint8_t firstByte = 0;     // header protection removed
  std::uint32_t version = 0;
  std::vector<std::uint8_t> dcid;
  std::vector<std::uint8_t> scid;
  std::vector<std::uint8_t> token;
  std::uint64_t length = 0;       // the Length field: packet number and payload
  std::size_t lengthWidth = 0;    // bytes of that varint
  std::size_t packetNumberLength = 0;
  // The truncated packet number as sent: the first packets of a connection
  // are small enough for it to be the full one.
  std::uint64_t packetNumber = 0;
  // Frame types in wire order, a run of PADDING counted once.
  std::vector<std::uint8_t> frameTypes;
  std::vector<CryptoData> crypto;
};

// The QUIC packet inside a salamander datagram; an error if there is no salt.
std::expected<std::vector<std::uint8_t>, std::string> RemoveSalamander(std::span<const std::uint8_t> datagram,
                                                                       std::string_view password);

// The client Initial packets of one datagram (coalesced ones included),
// decrypted, their frames parsed. Bytes after the last packet, another
// packet type or version, a frame an Initial can't carry, a bad tag - errors.
std::expected<std::vector<InitialPacket>, std::string> OpenClientInitials(std::span<const std::uint8_t> datagram);

// What a client draws per connection in a flight's shape.
struct FlightOptions {
  // quic-go's own Initial DCID is 8 to 20 bytes, drawn per connection
  // (Chrome, and quic-go parroting it, sends 8). The shape then holds the
  // range, checked, instead of the length - and no Length field: it is the
  // packet's size less its header, the DCID with it.
  bool dcidLengthRandomized = false;
};

struct FirstFlight {
  // One line per datagram and per packet, every field a client fixes by
  // design: sizes, header bytes, ID lengths (the IDs themselves are random
  // per connection), packet numbers, and the set of frame types per packet
  // (a client may shuffle their order, as Chrome's chaos protection does).
  std::vector<std::string> shape;
  // The ClientHello reassembled from the CRYPTO frames, wrapped in a TLS
  // handshake record (version 0x0301) for ParseClientHello - nullopt until
  // the flight holds all of it.
  std::optional<std::vector<std::uint8_t>> clientHello;
};

// The datagrams of one connection attempt, in arrival order. All packets
// must belong to one connection (one DCID); CRYPTO data that overlaps
// inconsistently, doesn't start with a ClientHello, or runs past it is an
// error.
std::expected<FirstFlight, std::string> ReadFirstFlight(std::span<const std::vector<std::uint8_t>> datagrams,
                                                        std::string_view salamanderPassword,
                                                        const FlightOptions& options = {});

}  // namespace sovereign::conformance
