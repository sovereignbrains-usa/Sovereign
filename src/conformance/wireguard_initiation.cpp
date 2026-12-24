#include "wireguard_initiation.h"

#include <algorithm>
#include <cstddef>
#include <format>
#include <string_view>

namespace sovereign::conformance {

namespace {

constexpr std::uint8_t kInitiation = 1;
constexpr std::size_t kInitiationSize = 148;
constexpr std::size_t kReservedAt = 1;
constexpr std::size_t kReservedSize = 3;
constexpr std::size_t kMac1At = 116;
constexpr std::size_t kMac2At = 132;
constexpr std::size_t kMacSize = 16;
constexpr std::string_view kMac1Label = "mac1----";

std::string Hex(std::span<const std::uint8_t> bytes) {
  std::string out;
  for (const std::uint8_t b : bytes) {
    out += std::format("{:02x}", b);
  }
  return out;
}

}  // namespace

std::expected<std::vector<std::string>, std::string> ReadWireGuardInitiation(std::span<const std::uint8_t> datagram,
                                                                             const crypto::Digest& peerKey) {
  if (datagram.empty()) {
    return std::unexpected("an empty datagram");
  }
  if (datagram.size() != kInitiationSize || datagram[0] != kInitiation) {
    return std::unexpected(
        std::format("not a WireGuard handshake initiation: {} bytes, type {}", datagram.size(), datagram[0]));
  }
  std::vector<std::uint8_t> labelled(kMac1Label.begin(), kMac1Label.end());
  labelled.insert(labelled.end(), peerKey.begin(), peerKey.end());
  const crypto::Digest key = crypto::Blake2s256(labelled);
  std::vector<std::uint8_t> covered(datagram.begin(), datagram.begin() + kMac1At);
  std::fill_n(covered.begin() + kReservedAt, kReservedSize, std::uint8_t{0});
  if (!std::ranges::equal(crypto::Blake2s128Keyed(key, covered), datagram.subspan(kMac1At, kMacSize))) {
    return std::unexpected("mac1 isn't for the peer's key");
  }
  return std::vector<std::string>{
      std::format("a handshake initiation, {} bytes", datagram.size()),
      std::format("reserved {}", Hex(datagram.subspan(kReservedAt, kReservedSize))),
      std::format("mac2 {}", Hex(datagram.subspan(kMac2At, kMacSize))),
  };
}

}  // namespace sovereign::conformance
