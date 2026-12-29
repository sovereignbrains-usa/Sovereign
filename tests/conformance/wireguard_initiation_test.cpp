// Reading a WireGuard handshake initiation (src/conformance/
// wireguard_initiation.h): BLAKE2s (RFC 7693's "abc", the rest computed with
// golang.org/x/crypto/blake2s), a packet with a mac1 made there, and what has
// to be refused.
//
//   conformance-wireguard-initiation

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "quic_crypto.h"
#include "wireguard_initiation.h"

namespace {

using namespace sovereign::conformance;
using Bytes = std::vector<std::uint8_t>;

std::string Hex(std::span<const std::uint8_t> bytes) {
  static constexpr std::string_view kDigits = "0123456789abcdef";
  std::string out;
  for (const std::uint8_t b : bytes) {
    out += kDigits[b >> 4U];
    out += kDigits[b & 0x0FU];
  }
  return out;
}

// 00 01 02 ...
Bytes Counting(std::size_t size) {
  Bytes out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<std::uint8_t>(i);
  }
  return out;
}

crypto::Digest CountingKey() {
  crypto::Digest key{};
  for (std::size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<std::uint8_t>(i);
  }
  return key;
}

void TestBlake2s() {
  constexpr std::string_view kAbc = "abc";
  CHECK(Hex(crypto::Blake2s256({})) ==
           "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
  CHECK(Hex(crypto::Blake2s256(Bytes(kAbc.begin(), kAbc.end()))) ==
           "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
  // A block exactly, and several with a part of one.
  CHECK(Hex(crypto::Blake2s256(Counting(64))) ==
           "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e");
  CHECK(Hex(crypto::Blake2s256(Counting(200))) ==
           "6d244e1a06ce4ef578dd0f63aff0936706735119ca9c8d22d86c801414ab9741");

  const crypto::Digest key = CountingKey();
  CHECK(Hex(crypto::Blake2s128Keyed(key, {})) == "9536f9b267655743dee97b8a670f9f53");
  CHECK(Hex(crypto::Blake2s128Keyed(key, Counting(64))) == "f1efa90d2547036841ecd3627fafbc36");
  CHECK(Hex(crypto::Blake2s128Keyed(key, Counting(116))) == "072e94ffbfc684bd8ab2a1b9dade2fd5");
  CHECK(Hex(crypto::Blake2s128Keyed(key, Counting(200))) == "42a6f8ff590af21b512e9e088257aa34");
}

// An initiation for the peer whose key is CountingKey(): type 1, counting
// bytes for what's encrypted, and mac1 as the Go implementation makes it.
Bytes Initiation() {
  constexpr crypto::Block kMac1{0x44, 0xa5, 0x27, 0x6c, 0x0c, 0x75, 0xb3, 0x7d,
                                0x5c, 0xfe, 0xde, 0x7e, 0xae, 0xb9, 0xcf, 0x59};
  Bytes packet = Counting(116);
  packet[0] = 1;
  packet[1] = packet[2] = packet[3] = 0;
  packet.insert(packet.end(), kMac1.begin(), kMac1.end());
  packet.resize(148);
  return packet;
}

void TestInitiation() {
  const crypto::Digest peer = CountingKey();
  const auto plain = ReadWireGuardInitiation(Initiation(), peer);
  CHECK(plain.has_value());
  if (plain) {
    CHECK(plain->size() == 3);
    CHECK(plain->at(0) == "a handshake initiation, 148 bytes");
    CHECK(plain->at(1) == "reserved 000000");
    CHECK(plain->at(2) == "mac2 00000000000000000000000000000000");
  }

  // The device's bytes, written over the packet once it's made: mac1 stands.
  Bytes marked = Initiation();
  marked[1] = 0x21;
  marked[2] = 0xEE;
  marked[3] = 0x10;
  const auto device = ReadWireGuardInitiation(marked, peer);
  CHECK(device.has_value());
  if (device) {
    CHECK(device->at(1) == "reserved 21ee10");
  }

  // A cookie is seen.
  Bytes cookie = Initiation();
  cookie[147] = 0xAB;
  const auto withCookie = ReadWireGuardInitiation(cookie, peer);
  CHECK(withCookie.has_value());
  if (withCookie) {
    CHECK(withCookie->at(2) == "mac2 000000000000000000000000000000ab");
  }
}

void TestRefused() {
  const crypto::Digest peer = CountingKey();
  CHECK(!ReadWireGuardInitiation({}, peer).has_value());

  crypto::Digest other = peer;
  other[31] ^= 1U;
  const auto forAnother = ReadWireGuardInitiation(Initiation(), other);
  CHECK(!forAnother.has_value());
  if (!forAnother) {
    CHECK(forAnother.error() == "mac1 isn't for the peer's key");
  }

  // Every byte that mac1 covers, and mac1 itself.
  for (std::size_t i = 4; i < 132; ++i) {
    Bytes changed = Initiation();
    changed[i] ^= 1U;
    CHECK(!ReadWireGuardInitiation(changed, peer).has_value());
  }

  Bytes data = Initiation();
  data[0] = 4;  // a transport packet
  CHECK(!ReadWireGuardInitiation(data, peer).has_value());
  Bytes cut = Initiation();
  cut.pop_back();
  CHECK(!ReadWireGuardInitiation(cut, peer).has_value());
  Bytes padded = Initiation();
  padded.push_back(0);
  CHECK(!ReadWireGuardInitiation(padded, peer).has_value());
}

// Two handshakes have nothing of what is drawn in common.
void TestDrawnFields() {
  const auto fields = DrawnFields(Initiation());
  CHECK(fields.size() == 4);
  std::size_t covered = 0;
  for (const DrawnField& field : fields) {
    covered += field.value.size();
    CHECK(!field.mayRepeat);
  }
  CHECK(covered == 116 - 4);  // all between the reserved bytes and mac1
  if (fields.size() == 4) {
    CHECK(fields[1].name == "ephemeral key" && fields[1].value.size() == 32 && fields[1].value.front() == 8);
  }
  Bytes next = Initiation();
  for (std::size_t i = 4; i < 116; ++i) {
    next[i] ^= 0xFFU;
  }
  CHECK(Repeated(std::vector{fields, DrawnFields(next)}).empty());
  std::ranges::copy(fields.at(1).value, next.begin() + 8);
  const auto lines = Repeated(std::vector{fields, DrawnFields(next)});
  CHECK(lines.size() == 1 && lines.front() == "ephemeral key: 1 different in 2 connections");
  CHECK(DrawnFields(Counting(147)).empty());
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestBlake2s();
    TestInitiation();
    TestRefused();
    TestDrawnFields();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
