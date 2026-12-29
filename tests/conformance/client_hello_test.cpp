// ClientHello parsing and canonicalization (src/conformance/client_hello.h)
// against real captures of the pinned reference sing-box: argv[1] is the
// fixtures directory (conformance-harness --record ... --save wrote it).

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "client_hello.h"

namespace {

using namespace sovereign::conformance;
using Bytes = std::vector<std::uint8_t>;

constexpr int kRuns = 5;
std::filesystem::path g_fixtures;

Bytes FromHex(std::string_view hex) {
  Bytes out;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
  }
  return out;
}

std::vector<Bytes> Captures(std::string_view name) {
  std::vector<Bytes> out;
  for (int n = 1; n <= kRuns; ++n) {
    std::ifstream file(g_fixtures / (std::string(name) + "." + std::to_string(n) + ".hex"));
    std::string hex;
    file >> hex;
    out.push_back(FromHex(hex));
  }
  return out;
}

const std::vector<Bytes>& Reality() {
  static const std::vector<Bytes> captures = Captures("anytls-reality-chrome");
  return captures;
}

const std::vector<Bytes>& Tls() {
  static const std::vector<Bytes> captures = Captures("anytls-tls-chrome");
  return captures;
}

// Picked so that both of Firefox's GREASE ECH AEADs occur.
const std::vector<Bytes>& Firefox() {
  static const std::vector<Bytes> captures = Captures("vless-reality-firefox");
  return captures;
}

// Hysteria 2's ClientHello, taken out of the QUIC Initial packets (quic-go's
// chrome parrot), with and without salamander around them.
const std::vector<Bytes>& Hysteria2() {
  static const std::vector<Bytes> captures = Captures("hysteria2");
  return captures;
}

const std::vector<Bytes>& Salamander() {
  static const std::vector<Bytes> captures = Captures("hysteria2-salamander");
  return captures;
}

// The same with port hopping: every connection to its own port of the range.
const std::vector<Bytes>& Hopping() {
  static const std::vector<Bytes> captures = Captures("hysteria2-hop");
  return captures;
}

// TUIC: plain quic-go and Go's crypto/tls, no fingerprint - fixed extension
// and transport parameter order.
const std::vector<Bytes>& Tuic() {
  static const std::vector<Bytes> captures = Captures("tuic");
  return captures;
}

constexpr CanonicalOptions kChrome{.extensionOrderRandomized = true};
constexpr CanonicalOptions kChromeQuic{.extensionOrderRandomized = true, .quicParameterOrderRandomized = true};
// As in harness.cpp: uTLS HelloFirefox_120's GREASE ECH candidates.
constexpr std::array<std::size_t, 1> kFirefoxEchPayloads{239};
constexpr std::array<std::uint16_t, 2> kFirefoxEchAeads{0x0001, 0x0003};
constexpr CanonicalOptions kFirefox{.echPayloadLengths = kFirefoxEchPayloads, .echAeads = kFirefoxEchAeads};
// As in harness.cpp: plain quic-go's GREASE transport parameter id.
constexpr CanonicalOptions kQuicGo{.quicGreaseParameterIdMax = 27 + (31 * 255)};

struct FixtureSet {
  const std::vector<Bytes>* captures;
  CanonicalOptions options;
};

std::array<FixtureSet, 7> AllSets() {
  return {FixtureSet{&Reality(), kChrome},        FixtureSet{&Tls(), kChrome},
          FixtureSet{&Firefox(), kFirefox},       FixtureSet{&Hysteria2(), kChromeQuic},
          FixtureSet{&Salamander(), kChromeQuic}, FixtureSet{&Hopping(), kChromeQuic},
          FixtureSet{&Tuic(), kQuicGo}};
}

constexpr std::uint16_t kEch = 0xFE0D;
constexpr std::uint16_t kQuicTransportParameters = 57;
constexpr std::uint64_t kGreaseParameter = 27;
constexpr std::uint64_t kGreaseParameterStep = 31;

// The QUIC varint at data[i] (RFC 9000 16); i moves past it.
std::uint64_t Varint(const Bytes& data, std::size_t& i) {
  const std::size_t width = std::size_t{1} << (data.at(i) >> 6U);
  std::uint64_t value = data.at(i) & 0x3FU;
  for (std::size_t k = 1; k < width; ++k) {
    value = (value << 8U) | data.at(i + k);
  }
  i += width;
  return value;
}

// The ECH extension's AEAD id (after type, KDF).
std::uint16_t EchAead(const Extension& e) {
  return static_cast<std::uint16_t>((static_cast<unsigned>(e.data[3]) << 8U) | e.data[4]);
}

// The extension's data with its payload replaced by `length` bytes.
void SetEchPayload(Extension& e, std::size_t length) {
  const std::size_t encLength = (static_cast<std::size_t>(e.data[6]) << 8U) | e.data[7];
  e.data.resize(8 + encLength);
  e.data.push_back(static_cast<std::uint8_t>(length >> 8U));
  e.data.push_back(static_cast<std::uint8_t>(length & 0xFFU));
  e.data.resize(e.data.size() + length, 0xAB);
}

// Canonical form of a capture; a parse failure fails the check and yields an
// empty hello (which then matches nothing real).
Canonical CanonicalOf(const Bytes& record, const CanonicalOptions& options = kChrome) {
  const auto parsed = ParseClientHello(record);
  CHECK(parsed.has_value());
  return parsed ? Canonicalize(*parsed, options) : Canonical{};
}

bool Mentions(const std::vector<std::string>& lines, std::string_view what) {
  for (const std::string& line : lines) {
    if (line.find(what) != std::string::npos) {
      return true;
    }
  }
  return false;
}

void TestRoundTrip() {
  for (const FixtureSet& set : AllSets()) {
    for (const Bytes& record : *set.captures) {
      CHECK(!record.empty());
      const auto parsed = ParseClientHello(record);
      CHECK(parsed.has_value());
      if (parsed) {
        CHECK(Serialize(*parsed) == record);
      }
    }
  }
}

// The self-test of the mask list: five connections of the same reference
// client, every one of them different on the wire, are one canonical hello.
void TestReferenceAgreesWithItself() {
  for (const FixtureSet& set : AllSets()) {
    const std::vector<Bytes>& captures = *set.captures;
    const Canonical first = CanonicalOf(captures[0], set.options);
    CHECK(first.violations.empty());
    for (const Bytes& record : captures) {
      if (&record != &captures[0]) {
        CHECK(record != captures[0]);  // on the wire every connection differs
      }
      const Canonical other = CanonicalOf(record, set.options);
      CHECK(other.violations.empty());
      CHECK(Diff(first.hello, other.hello).empty());
      CHECK(Serialize(first.hello) == Serialize(other.hello));
    }
  }
}

// Without the permutation allowance the order differences are real and
// reported - the option is needed for chrome, and strict mode would catch it.
void TestOrderIsComparedUnlessRandomized() {
  const CanonicalOptions strict{};
  bool anyOrderDifference = false;
  const Canonical first = CanonicalOf(Reality()[0], strict);
  for (const Bytes& record : Reality()) {
    const auto diff = Diff(first.hello, CanonicalOf(record, strict).hello);
    anyOrderDifference = anyOrderDifference || Mentions(diff, "extension order");
  }
  CHECK(anyOrderDifference);
}

// Since sing-box 1.14.5 REALITY keeps the fingerprint: chrome REALITY and plain
// TLS chrome are one canonical ClientHello (X25519MLKEM768 stays, ALPN is not
// overridden). Firefox against that chrome hello still differs, so Diff is not
// vacuous.
void TestRealityVersusTls() {
  const auto same = Diff(CanonicalOf(Tls()[0]).hello, CanonicalOf(Reality()[0]).hello);
  CHECK(same.empty());
  const auto diff = Diff(CanonicalOf(Tls()[0]).hello, CanonicalOf(Firefox()[0], kFirefox).hello);
  CHECK(!diff.empty());
  CHECK(Mentions(diff, "supported_groups"));
}

// Salamander wraps the packets, not the hello: one canonical ClientHello with
// and without it. Hysteria 2's hello is not the TCP chrome one (transport
// parameters, no GREASE), and its parameter order is random per connection,
// so strict comparison would report it.
void TestHysteria2() {
  CHECK(Diff(CanonicalOf(Hysteria2()[0], kChromeQuic).hello, CanonicalOf(Salamander()[0], kChromeQuic).hello).empty());
  const auto diff = Diff(CanonicalOf(Tls()[0]).hello, CanonicalOf(Hysteria2()[0], kChromeQuic).hello);
  CHECK(Mentions(diff, "quic_transport_parameters"));

  bool anyParameterDifference = false;
  const Canonical first = CanonicalOf(Hysteria2()[0], kChrome);
  CHECK(first.violations.empty());
  for (const Bytes& record : Hysteria2()) {
    const auto other = Diff(first.hello, CanonicalOf(record, kChrome).hello);
    anyParameterDifference = anyParameterDifference || Mentions(other, "quic_transport_parameters");
  }
  CHECK(anyParameterDifference);
}

// Port hopping moves the packets, not the hello. TUIC's hello is Go's own:
// no GREASE anywhere, not Hysteria 2's chrome parrot; its order is fixed and
// compared strictly.
void TestHoppingAndTuic() {
  CHECK(Diff(CanonicalOf(Salamander()[0], kChromeQuic).hello, CanonicalOf(Hopping()[0], kChromeQuic).hello).empty());

  const Canonical tuic = CanonicalOf(Tuic()[0], kQuicGo);
  CHECK(tuic.violations.empty());
  CHECK(!Diff(CanonicalOf(Hysteria2()[0], kChromeQuic).hello, tuic.hello).empty());
  const auto parsed = ParseClientHello(Tuic()[0]);
  CHECK(parsed.has_value());
  bool anyGrease = false;
  bool parameters = false;
  for (const Extension& e : parsed ? parsed->extensions : std::vector<Extension>{}) {
    anyGrease = anyGrease || IsGrease(e.type);
    parameters = parameters || e.type == kQuicTransportParameters;
  }
  CHECK(!anyGrease);
  CHECK(parameters);
}

// Flip every byte of a capture, one at a time. The flips that go unnoticed
// must be exactly the masked bytes - no more (a stable field would be
// unprotected), no fewer (a mask would be missing). A flipped ECH AEAD, even
// where it's masked, leaves the fingerprint's candidates: noticed.
void TestEveryUnmaskedByteIsCompared(const std::vector<Bytes>& captures, const CanonicalOptions& options) {
  const Bytes& record = captures[0];
  const auto parsed = ParseClientHello(record);
  CHECK(parsed.has_value());
  if (!parsed) {
    return;
  }
  // Masked bytes: random, session id, key share keys, ECH config id + enc +
  // payload, the GREASE transport parameter's value.
  std::size_t masked = parsed->random.size() + parsed->sessionId.size();
  for (const Extension& e : parsed->extensions) {
    if (e.type == 51) {
      std::size_t i = 2;
      while (i + 4 <= e.data.size()) {
        const std::size_t length = (static_cast<std::size_t>(e.data[i + 2]) << 8U) | e.data[i + 3];
        masked += length;
        i += 4 + length;
      }
    } else if (e.type == 0xFE0D) {
      const std::size_t encLength = (static_cast<std::size_t>(e.data[6]) << 8U) | e.data[7];
      const std::size_t payloadAt = 8 + encLength;
      const std::size_t payloadLength = (static_cast<std::size_t>(e.data[payloadAt]) << 8U) | e.data[payloadAt + 1];
      masked += 1 + encLength + payloadLength;
    } else if (e.type == kQuicTransportParameters) {
      // The GREASE parameter's value; its id flipped is no longer GREASE.
      std::size_t i = 0;
      while (i < e.data.size()) {
        const std::uint64_t id = Varint(e.data, i);
        const auto length = static_cast<std::size_t>(Varint(e.data, i));
        if (id >= kGreaseParameter && (id - kGreaseParameter) % kGreaseParameterStep == 0) {
          masked += length;
        }
        i += length;
      }
    }
  }
  const Canonical reference = CanonicalOf(captures[1], options);
  std::size_t unnoticed = 0;
  for (std::size_t i = 0; i < record.size(); ++i) {
    Bytes mutated = record;
    mutated[i] ^= 0x01U;
    const auto hello = ParseClientHello(mutated);
    if (!hello) {
      continue;  // rejected outright: noticed
    }
    const Canonical canonical = Canonicalize(*hello, options);
    if (canonical.violations.empty() && Serialize(canonical.hello) == Serialize(reference.hello)) {
      ++unnoticed;
    }
  }
  std::cout << "mutation: " << unnoticed << " of " << record.size() << " single-byte flips unnoticed, "
            << masked << " bytes masked\n";
  CHECK(unnoticed == masked);
}

void TestTruncationIsRejected() {
  const Bytes& record = Reality()[0];
  for (std::size_t n = 0; n < record.size(); ++n) {
    CHECK(!ParseClientHello(std::span(record).first(n)).has_value());
  }
  Bytes longer = record;
  longer.push_back(0);
  CHECK(!ParseClientHello(longer).has_value());
}

// No extensions block parses (legal before TLS 1.3) and round-trips; an empty
// one is rejected - Serialize can't tell it from none (found by the fuzzer).
void TestEmptyExtensionsBlock() {
  ClientHello bare;
  bare.recordVersion = 0x0301;
  bare.legacyVersion = 0x0303;
  bare.cipherSuites = {0x1301};
  bare.compressionMethods = {0};
  const Bytes none = Serialize(bare);
  const auto parsed = ParseClientHello(none);
  CHECK(parsed.has_value() && Serialize(*parsed) == none);
  Bytes empty = none;
  empty.push_back(0);
  empty.push_back(0);
  empty[4] = static_cast<std::uint8_t>(empty[4] + 2);  // the record's length (50: no carry)
  empty[8] = static_cast<std::uint8_t>(empty[8] + 2);  // the handshake's
  CHECK(!ParseClientHello(empty).has_value());
}

void TestEchPayloadRule() {
  auto parsed = ParseClientHello(Reality()[0]);
  CHECK(parsed.has_value());
  if (!parsed) {
    return;
  }
  for (Extension& e : parsed->extensions) {
    if (e.type == kEch) {
      SetEchPayload(e, 150);  // not 32-byte padding plus a 16-byte tag
    }
  }
  const Canonical canonical = Canonicalize(*parsed, kChrome);
  CHECK(Mentions(canonical.violations, "encrypted_client_hello"));
}

// Firefox's GREASE ECH: its fixed payload length and its two AEADs, both
// seen in the fixtures and masked; anything else is a violation.
void TestFirefoxEch() {
  bool aes = false;
  bool chacha = false;
  for (const Bytes& record : Firefox()) {
    const auto parsed = ParseClientHello(record);
    CHECK(parsed.has_value());
    for (const Extension& e : parsed ? parsed->extensions : std::vector<Extension>{}) {
      if (e.type == kEch) {
        aes = aes || EchAead(e) == 0x0001;
        chacha = chacha || EchAead(e) == 0x0003;
      }
    }
  }
  CHECK(aes && chacha);

  // Chrome's rule would reject Firefox's 239-byte payload: the options matter.
  CHECK(Mentions(CanonicalOf(Firefox()[0], CanonicalOptions{}).violations, "encrypted_client_hello"));

  const auto broken = [](auto&& change) {
    auto parsed = ParseClientHello(Firefox()[0]);
    CHECK(parsed.has_value());
    if (!parsed) {
      return std::vector<std::string>{};
    }
    for (Extension& e : parsed->extensions) {
      if (e.type == kEch) {
        change(e);
      }
    }
    return Canonicalize(*parsed, kFirefox).violations;
  };
  // 272 = 256 + 16 would pass Chrome's padding rule, not Firefox's.
  CHECK(Mentions(broken([](Extension& e) { SetEchPayload(e, 272); }), "payload of 272 bytes"));
  CHECK(Mentions(broken([](Extension& e) { e.data[4] = 0x02; }), "AEAD 0x0002"));  // AES-256-GCM
  CHECK(broken([](Extension&) {}).empty());
}

void TestGrease() {
  for (unsigned k = 0; k < 16; ++k) {
    CHECK(IsGrease(static_cast<std::uint16_t>(0x0A0AU + 0x1010U * k)));
  }
  CHECK(!IsGrease(0x0A1A));
  CHECK(!IsGrease(0x1301));
  CHECK(!IsGrease(0x0000));
  CHECK(ExtensionName(0x3A3A) == "GREASE");
  CHECK(ExtensionName(51) == "key_share");
}

// What the masks hide is asked to be new in every connection: the reference's
// is, and one value carried over from another run is named.
void TestDrawnFieldsAreNew() {
  using Runs = std::vector<std::vector<DrawnField>>;
  const auto drawn = [](const std::vector<Bytes>& captures, const CanonicalOptions& options) {
    Runs runs;
    for (const Bytes& record : captures) {
      const auto parsed = ParseClientHello(record);
      CHECK(parsed.has_value());
      runs.push_back(DrawnFields(parsed.value_or(ClientHello{}), options));
    }
    return runs;
  };
  const auto has = [](const Runs& runs, std::string_view name) {
    return std::ranges::contains(runs.front(), name, &DrawnField::name);
  };
  for (const FixtureSet& set : AllSets()) {
    const Runs runs = drawn(*set.captures, set.options);
    for (const std::string& line : Repeated(runs)) {
      std::cerr << line << "\n";
    }
    CHECK(Repeated(runs).empty());
    CHECK(has(runs, "random"));
    CHECK(std::ranges::any_of(runs.front(), [](const DrawnField& f) { return f.name.starts_with("key_share of"); }));
    // Each field, taken by every run from the first, is what gets named; by
    // one run alone only where nothing repeats by chance.
    for (std::size_t f = 0; f < runs.front().size(); ++f) {
      const DrawnField& field = runs.front()[f];
      const auto take = [&](DrawnField& into) {
        if (into.name == field.name) {
          into.value = field.value;
        }
      };
      Runs one = runs;
      std::ranges::for_each(one.back(), take);
      CHECK(Repeated(one).size() == (field.mayRepeat ? 0U : 1U));
      Runs all = runs;
      for (auto& run : all) {
        std::ranges::for_each(run, take);
      }
      const auto lines = Repeated(all);
      CHECK(lines.size() == 1 && lines.front() == field.name + ": 1 different in 5 connections");
    }
  }
  const Runs chrome = drawn(Reality(), kChrome);
  CHECK(has(chrome, "legacy_session_id") && has(chrome, "key_share of group 0x11ec") && has(chrome, "GREASE") &&
        has(chrome, "encrypted_client_hello payload") && has(chrome, "extension order"));
  const Runs firefox = drawn(Firefox(), kFirefox);
  CHECK(has(firefox, "encrypted_client_hello enc") && !has(firefox, "GREASE") && !has(firefox, "extension order"));
  const Runs quic = drawn(Hysteria2(), kChromeQuic);
  CHECK(has(quic, "quic_transport_parameters' GREASE") && has(quic, "quic_transport_parameters' order") &&
        !has(quic, "legacy_session_id"));
  // A fixed order isn't asked to change.
  CHECK(!has(drawn(Tuic(), kQuicGo), "quic_transport_parameters' order"));
  // A client that sends the same hello twice.
  CHECK(!Repeated(drawn({Tls()[0], Tls()[0]}, kChrome)).empty());
  CHECK(Repeated({}).empty());
}

}  // namespace

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    if (argc < 2) {
      std::cerr << "usage: conformance-client-hello <fixtures dir>\n";
      return 2;
    }
    g_fixtures = argv[1];
    TestRoundTrip();
    TestReferenceAgreesWithItself();
    TestOrderIsComparedUnlessRandomized();
    TestRealityVersusTls();
    TestHysteria2();
    TestHoppingAndTuic();
    TestEveryUnmaskedByteIsCompared(Reality(), kChrome);
    TestEveryUnmaskedByteIsCompared(Firefox(), kFirefox);
    TestEveryUnmaskedByteIsCompared(Hysteria2(), kChromeQuic);
    TestEveryUnmaskedByteIsCompared(Tuic(), kQuicGo);
    TestTruncationIsRejected();
    TestEmptyExtensionsBlock();
    TestEchPayloadRule();
    TestFirefoxEch();
    TestGrease();
    TestDrawnFieldsAreNew();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
