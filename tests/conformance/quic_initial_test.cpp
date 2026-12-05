// Reading a QUIC client's first flight (src/conformance/quic_initial.h,
// quic_crypto.h) against published vectors: RFC 9001 appendix A.2 (the
// client Initial, keys, header protection), BLAKE2b-256 (RFC 7693 and the
// reference implementation), salamander as sing-quic computes it; then the
// golden Hysteria 2 and TUIC flights of the reference sing-box, and the transport
// parameter masks of client_hello.h.
//
//   conformance-quic-initial <fixtures dir> <golden dir>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "check.h"
#include "client_hello.h"
#include "quic_crypto.h"
#include "quic_initial.h"

namespace {

using namespace sovereign::conformance;
using Bytes = std::vector<std::uint8_t>;

std::filesystem::path g_fixtures;
std::filesystem::path g_golden;

Bytes FromHex(std::string_view hex) {
  Bytes out;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
  }
  return out;
}

std::string Hex(std::span<const std::uint8_t> bytes) {
  static constexpr std::string_view kDigits = "0123456789abcdef";
  std::string out;
  for (const std::uint8_t b : bytes) {
    out += kDigits[b >> 4U];
    out += kDigits[b & 0x0FU];
  }
  return out;
}

// Every hex token of a file: one per line, a datagram each.
std::vector<Bytes> HexLines(const std::filesystem::path& path) {
  std::ifstream file(path);
  std::vector<Bytes> out;
  std::string hex;
  while (file >> hex) {
    out.push_back(FromHex(hex));
  }
  return out;
}

Bytes Ascii(std::string_view text) { return {text.begin(), text.end()}; }

// RFC 9001 A.1, A.2.
constexpr std::string_view kDcid = "8394c8f03e515708";
// A.2: the CRYPTO frame of the client's Initial - the ClientHello whole, at
// offset 0 - after the 4-byte frame header 06 00 40f1.
constexpr std::string_view kRfcClientHello =
    "010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"
    "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"
    "616d706c652e636f6dff01000100000a00080006001d00170018001000070005"
    "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"
    "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"
    "0d0010000e0403050306030203080408050806002d00020101001c0002400100"
    "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000"
    "75300901100f088394c8f03e51570806048000ffff";

void TestInitialKeys() {
  const Bytes dcid = FromHex(kDcid);
  const Bytes salt = FromHex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
  const crypto::Digest initial = crypto::HkdfExtract(salt, dcid);
  CHECK(Hex(initial) == "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44");
  const Bytes client = crypto::HkdfExpandLabel(initial, "client in", 32);
  CHECK(Hex(client) == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");

  const InitialKeys keys = ClientInitialKeys(dcid);
  CHECK(Hex(keys.key) == "1f369613dd76d5467730efcbe3b1a22d");
  CHECK(Hex(keys.iv) == "fa044b2f42a3fd3b46fb255c");
  CHECK(Hex(keys.hp) == "9f50449e04a0e810283a1e9933adedd2");

  // A.2 header protection: sample -> mask.
  crypto::Block sample{};
  const Bytes sampleBytes = FromHex("d1b1c98dd7689fb8ec11d242b123dc9b");
  std::ranges::copy(sampleBytes, sample.begin());
  const crypto::Block mask = crypto::Aes128(keys.hp, sample);
  CHECK(Hex(std::span(mask).first(5)) == "437b9aec36");
}

Bytes RfcPacket() {
  const auto lines = HexLines(g_fixtures / "rfc9001-client-initial.hex");
  CHECK(lines.size() == 1);
  return lines.empty() ? Bytes{} : lines.front();
}

void TestRfcClientInitial() {
  const Bytes datagram = RfcPacket();
  CHECK(datagram.size() == 1200);
  const auto packets = OpenClientInitials(datagram);
  CHECK(packets.has_value());
  if (!packets) {
    std::cerr << "  " << packets.error() << "\n";
    return;
  }
  CHECK(packets->size() == 1);
  const InitialPacket& p = packets->front();
  CHECK(p.size == 1200);
  CHECK(p.firstByte == 0xC3);
  CHECK(p.version == 1);
  CHECK(Hex(p.dcid) == kDcid);
  CHECK(p.scid.empty());
  CHECK(p.token.empty());
  CHECK(p.length == 1182);
  CHECK(p.lengthWidth == 2);
  CHECK(p.packetNumberLength == 4);
  CHECK(p.packetNumber == 2);
  CHECK((p.frameTypes == Bytes{0x06, 0x00}));  // CRYPTO, then PADDING
  CHECK(p.crypto.size() == 1);
  if (p.crypto.size() == 1) {
    CHECK(p.crypto[0].offset == 0);
    CHECK(Hex(p.crypto[0].data) == kRfcClientHello);
    if (Hex(p.crypto[0].data) != kRfcClientHello) {
      std::cerr << "  decrypted: " << Hex(p.crypto[0].data) << "\n";
    }
  }

  const std::vector<Bytes> flight{datagram};
  const auto read = ReadFirstFlight(flight, {});
  CHECK(read.has_value());
  if (!read) {
    return;
  }
  CHECK(read->shape.size() == 2);
  if (read->shape.size() == 2) {
    CHECK(read->shape[0] == "datagram 1: 1200 bytes, 1 packet(s)");
    CHECK(read->shape[1] ==
          "  Initial 1200 bytes: first byte c3, version 0x00000001, DCID 8 bytes, SCID 0 bytes, token 0 bytes, "
          "Length 1182 (2-byte varint), packet number 2 (4 bytes), frames CRYPTO PADDING");
  }
  CHECK(read->clientHello.has_value());
  if (read->clientHello) {
    CHECK(Hex(*read->clientHello) == "16030100f1" + std::string(kRfcClientHello));
    CHECK(ParseClientHello(*read->clientHello).has_value());
  }
}

// Any flipped byte of a protected packet - header or payload - is caught by
// the tag (or breaks the header outright); a cut packet doesn't decrypt.
void TestTamperingIsRejected() {
  const Bytes datagram = RfcPacket();
  std::size_t accepted = 0;
  for (std::size_t i = 0; i < datagram.size(); ++i) {
    Bytes mutated = datagram;
    mutated[i] ^= 0x01U;
    accepted += OpenClientInitials(mutated).has_value() ? 1U : 0U;
  }
  CHECK(accepted == 0);
  for (const std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{17}, std::size_t{40}, std::size_t{1199}}) {
    CHECK(!OpenClientInitials(std::span(datagram).first(n)).has_value());
  }
  Bytes longer = datagram;
  longer.push_back(0xC3);
  CHECK(!OpenClientInitials(longer).has_value());  // a second packet that isn't one
}

// The same CRYPTO data twice (a retransmission) is the same hello; an empty
// flight holds none yet.
void TestReassembly() {
  const Bytes datagram = RfcPacket();
  const std::vector<Bytes> one{datagram};
  const auto whole = ReadFirstFlight(one, {});
  CHECK(whole.has_value() && whole->clientHello.has_value());

  const std::vector<Bytes> twice{datagram, datagram};
  const auto repeated = ReadFirstFlight(twice, {});
  CHECK(repeated.has_value() && whole.has_value() && repeated->clientHello == whole->clientHello);
  CHECK(repeated.has_value() && repeated->shape.size() == 4);

  const auto none = ReadFirstFlight(std::span<const Bytes>{}, {});
  CHECK(none.has_value() && !none->clientHello.has_value());
}

void TestBlake2b() {
  CHECK(Hex(crypto::Blake2b256({})) == "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
  CHECK(Hex(crypto::Blake2b256(Ascii("abc"))) == "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
  Bytes counting(200);
  for (std::size_t i = 0; i < counting.size(); ++i) {
    counting[i] = static_cast<std::uint8_t>(i);
  }
  // Two blocks: the counter and the last-block flag both matter.
  CHECK(Hex(crypto::Blake2b256(counting)) == "63c3d97a9f8894d5e043a707b0fee7f7ec4c049a23bbf1079df20b4165f9e22d");
}

// sing-quic's salamander: an 8-byte salt, then the packet XORed with
// BLAKE2b-256(password | salt), repeated.
void TestSalamander() {
  Bytes plain(70);
  for (std::size_t i = 0; i < plain.size(); ++i) {
    plain[i] = static_cast<std::uint8_t>((i * 7 + 3) & 0xFFU);
  }
  const Bytes datagram = FromHex(
      "0001020304050607fb86c2c2a513c118d40c6846484ec23fbd9d8d965a3b2586a7a78f1f74e866cb1b6622224533e138f46c08"
      "26282ee21f9dbd6d76badbc5a68787af7f148806ab3b46020265d3");
  Bytes keyInput = Ascii("conformance-obfs");
  keyInput.insert(keyInput.end(), datagram.begin(), datagram.begin() + 8);
  CHECK(Hex(crypto::Blake2b256(keyInput)) == "f88cd3daba35ec2cef4e21161f10a753cee70c1ed5adb8220c1536dfb326b317");
  const auto removed = RemoveSalamander(datagram, "conformance-obfs");
  CHECK(removed.has_value() && *removed == plain);
  CHECK(!RemoveSalamander(std::span(datagram).first(8), "conformance-obfs").has_value());
  // The wrong password leaves noise, which isn't a QUIC packet.
  const std::vector<Bytes> flight{datagram};
  CHECK(!ReadFirstFlight(flight, "another-password").has_value());
}

// The reference's QUIC flights (golden/*.hex, one datagram per line): they
// decode, every packet of one connection, into a whole ClientHello.
void TestGoldenFlights() {
  struct Golden {
    std::string_view name;
    std::string_view obfs;
    FlightOptions options;
  };
  for (const auto& [name, obfs, options] : {Golden{"hysteria2", "", {}},
                                            Golden{"hysteria2-salamander", "conformance-obfs", {}},
                                            Golden{"hysteria2-hop", "conformance-obfs", {}},
                                            Golden{"tuic", "", {.dcidLengthRandomized = true}}}) {
    const std::vector<Bytes> datagrams = HexLines(g_golden / (std::string(name) + ".hex"));
    CHECK(!datagrams.empty());
    const auto read = ReadFirstFlight(datagrams, obfs, options);
    CHECK(read.has_value());
    if (!read) {
      std::cerr << "  " << name << ": " << read.error() << "\n";
      continue;
    }
    CHECK(read->clientHello.has_value());
    if (read->clientHello) {
      CHECK(ParseClientHello(*read->clientHello).has_value());
    }
    // Without its salamander the obfuscated flight is noise.
    if (!obfs.empty()) {
      CHECK(!ReadFirstFlight(datagrams, {}).has_value());
    }
    // quic-go's random DCID length: masked in the shape, and the Length that
    // follows from it - its varint's width still compared.
    if (options.dcidLengthRandomized) {
      CHECK(read->shape.size() >= 2 && read->shape[1].find("DCID 8-20 bytes") != std::string::npos);
      CHECK(read->shape.size() >= 2 && read->shape[1].find("Length (2-byte varint)") != std::string::npos);
      const auto exact = ReadFirstFlight(datagrams, obfs);
      CHECK(exact.has_value() && exact->shape != read->shape && exact->clientHello == read->clientHello);
    }
  }
}

// The RFC's hello with a piece of its transport parameters (extension 57's
// data, as hex) replaced.
ClientHello EditParameters(ClientHello hello, std::string_view from, std::string_view to) {
  for (Extension& e : hello.extensions) {
    if (e.type != 57) {
      continue;
    }
    std::string hex = Hex(e.data);
    const std::size_t at = hex.find(from);
    CHECK(at != std::string::npos && at % 2 == 0);
    if (at != std::string::npos) {
      hex.replace(at, from.size(), to);
    }
    e.data = FromHex(hex);
  }
  return hello;
}

// Chrome's GREASE parameter ids: 31 * N + 27 as an 8-byte varint.
constexpr std::string_view kGreaseA = "c0000003e000001b";  // N = 2^29
constexpr std::string_view kGreaseB = "c0000003e000003a";  // N = 2^29 + 1
constexpr std::string_view kFirstParameter = "0408ffffffffffffffff";

std::string GreaseParameter(std::string_view id, std::size_t valueLength, char fill) {
  return std::string(id) + Hex(Bytes{static_cast<std::uint8_t>(valueLength)}) + std::string(valueLength * 2, fill);
}

// The transport parameter masks on the RFC's hello: the client's connection
// ID, GREASE parameters and versions, the order when it's random - and every
// other byte compared.
void TestTransportParameterMasks() {
  const auto parsed = ParseClientHello(FromHex("16030100f1" + std::string(kRfcClientHello)));
  CHECK(parsed.has_value());
  if (!parsed) {
    return;
  }
  const CanonicalOptions random{.extensionOrderRandomized = true, .quicParameterOrderRandomized = true};
  const auto same = [&](const ClientHello& a, const ClientHello& b, const CanonicalOptions& options) {
    const Canonical ca = Canonicalize(a, options);
    const Canonical cb = Canonicalize(b, options);
    return ca.violations.empty() && cb.violations.empty() && Diff(ca.hello, cb.hello).empty();
  };
  const ClientHello& rfc = *parsed;

  // initial_source_connection_id: per connection.
  CHECK(same(rfc, EditParameters(rfc, "0f088394c8f03e515708", "0f080102030405060708"), random));
  CHECK(same(rfc, EditParameters(rfc, "0f088394c8f03e515708", "0f080102030405060708"), {}));
  // Its length isn't.
  CHECK(!same(rfc, EditParameters(rfc, "0f088394c8f03e515708", "0f0401020304"), random));
  // initial_max_stream_data_bidi_local: compared.
  CHECK(!same(rfc, EditParameters(rfc, "05048000ffff", "05048000fffe"), random));
  // The same value in a wider varint: compared.
  CHECK(!same(rfc, EditParameters(rfc, "0801100104", "080240100104"), random));

  // The order: masked only when it's random.
  const ClientHello swapped = EditParameters(rfc, "05048000ffff07048000ffff", "07048000ffff05048000ffff");
  CHECK(same(rfc, swapped, random));
  CHECK(!same(rfc, swapped, {}));

  // GREASE: another id and value length per connection.
  const auto grease = [&](std::string_view id, std::size_t length, char fill) {
    return EditParameters(rfc, kFirstParameter, GreaseParameter(id, length, fill) + std::string(kFirstParameter));
  };
  CHECK(same(grease(kGreaseA, 3, 'a'), grease(kGreaseB, 15, 'b'), random));
  CHECK(same(grease(kGreaseA, 0, 'a'), grease(kGreaseB, 7, 'b'), {}));
  // Missing, or 27 in one byte rather than eight: compared.
  CHECK(!same(rfc, grease(kGreaseA, 3, 'a'), random));
  CHECK(!same(grease(kGreaseA, 3, 'a'), grease("1b", 3, 'a'), random));
  // An id next to a GREASE one is a real parameter.
  CHECK(!same(grease(kGreaseA, 3, 'a'), grease("c0000003e000001c", 3, 'a'), random));
  // Longer than Chrome's 15 bytes: a violation.
  const Canonical tooLong = Canonicalize(grease(kGreaseA, 16, 'a'), random);
  CHECK(tooLong.violations.size() == 1);
  CHECK(!tooLong.violations.empty() && tooLong.violations[0].find("GREASE parameter of 16 bytes") != std::string::npos);

  // quic-go's own GREASE id (TUIC): 27 + 31 * a random byte, in as many bytes
  // as it needs - 27 in one, 89 in two are the same client.
  const CanonicalOptions quicGo{.quicGreaseParameterIdMax = 27 + (31 * 255)};
  CHECK(same(grease("1b", 3, 'a'), grease("4059", 0, 'b'), quicGo));
  CHECK(!same(grease("1b", 3, 'a'), grease("4059", 0, 'b'), {}));
  CHECK(Canonicalize(grease("5efc", 0, 'a'), quicGo).violations.empty());  // 27 + 31 * 255
  // 27 in two bytes, 27 + 31 * 256, Chrome's 8-byte id: not quic-go's.
  for (const std::string_view id : {std::string_view{"401b"}, std::string_view{"5f1b"}, kGreaseA}) {
    CHECK(!Canonicalize(grease(id, 0, 'a'), quicGo).violations.empty());
  }

  // version_information: v1 chosen, v1 and a GREASE version available, the
  // two in either order.
  const auto versions = [&](std::string_view value) {
    return EditParameters(rfc, kFirstParameter, "110c" + std::string(value) + std::string(kFirstParameter));
  };
  const ClientHello v1First = versions("00000001000000011a2a3a4a");
  CHECK(same(v1First, versions("00000001000000015a6a7a8a"), {}));
  CHECK(same(v1First, versions("00000001fafafafa00000001"), random));
  CHECK(!same(v1First, versions("00000001fafafafa00000001"), {}));
  // Not a GREASE version, or another chosen one: compared.
  CHECK(!same(v1First, versions("00000001000000011a2a3a4b"), random));
  CHECK(!same(v1First, versions("6b3343cf000000011a2a3a4a"), random));
  CHECK(!Canonicalize(EditParameters(rfc, kFirstParameter, "1103000001" + std::string(kFirstParameter)), random)
             .violations.empty());

  // Malformed: compared as is, and said so.
  const Canonical cut = Canonicalize(EditParameters(rfc, "06048000ffff", "06048000ff"), random);
  CHECK(!cut.violations.empty());
}
}  // namespace

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    if (argc < 3) {
      std::cerr << "usage: conformance-quic-initial <fixtures dir> <golden dir>\n";
      return 2;
    }
    g_fixtures = argv[1];
    g_golden = argv[2];
    TestInitialKeys();
    TestRfcClientInitial();
    TestTamperingIsRejected();
    TestReassembly();
    TestBlake2b();
    TestSalamander();
    TestGoldenFlights();
    TestTransportParameterMasks();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
