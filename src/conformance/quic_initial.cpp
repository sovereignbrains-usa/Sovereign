#include "quic_initial.h"

#include <algorithm>
#include <format>
#include <set>
#include <utility>

#include "quic_crypto.h"

namespace sovereign::conformance {

namespace {

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint32_t kVersion1 = 0x00000001;
// RFC 9001 5.2: the version 1 Initial salt.
constexpr std::array<std::uint8_t, 20> kInitialSalt{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                                    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
constexpr std::size_t kSalamanderSalt = 8;
constexpr std::size_t kMaxConnectionId = 20;  // RFC 9000 17.2
constexpr std::size_t kSampleOffset = 4;      // RFC 9001 5.4.2
constexpr std::size_t kSample = 16;
// A first flight's CRYPTO stream holds one ClientHello; anything beyond this
// is garbage, not a reason to allocate.
constexpr std::uint64_t kMaxCryptoStream = std::uint64_t{64} * 1024;

constexpr std::uint8_t kPadding = 0x00;
constexpr std::uint8_t kPing = 0x01;
constexpr std::uint8_t kAck = 0x02;
constexpr std::uint8_t kAckEcn = 0x03;
constexpr std::uint8_t kCrypto = 0x06;
constexpr std::uint8_t kConnectionClose = 0x1C;

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> data) : data_(data) {}

  std::size_t Position() const { return pos_; }
  std::size_t Left() const { return data_.size() - pos_; }

  std::optional<std::uint8_t> U8() {
    if (Left() < 1) {
      return std::nullopt;
    }
    return data_[pos_++];
  }

  std::optional<std::uint32_t> U32() {
    const auto bytes = Bytes(4);
    if (!bytes) {
      return std::nullopt;
    }
    return (static_cast<std::uint32_t>((*bytes)[0]) << 24U) | (static_cast<std::uint32_t>((*bytes)[1]) << 16U) |
           (static_cast<std::uint32_t>((*bytes)[2]) << 8U) | (*bytes)[3];
  }

  std::optional<std::span<const std::uint8_t>> Bytes(std::uint64_t n) {
    if (Left() < n) {
      return std::nullopt;
    }
    const auto bytes = data_.subspan(pos_, static_cast<std::size_t>(n));
    pos_ += static_cast<std::size_t>(n);
    return bytes;
  }

  // RFC 9000 16: the two top bits give the length, 1/2/4/8 bytes.
  std::optional<std::uint64_t> Varint(std::size_t* width = nullptr) {
    if (Left() < 1) {
      return std::nullopt;
    }
    const std::size_t n = std::size_t{1} << (data_[pos_] >> 6U);
    if (Left() < n) {
      return std::nullopt;
    }
    std::uint64_t value = data_[pos_] & 0x3FU;
    for (std::size_t i = 1; i < n; ++i) {
      value = (value << 8U) | data_[pos_ + i];
    }
    pos_ += n;
    if (width != nullptr) {
      *width = n;
    }
    return value;
  }

 private:
  std::span<const std::uint8_t> data_;
  std::size_t pos_ = 0;
};

std::string FrameName(std::uint8_t type) {
  switch (type) {
    case kPadding: return "PADDING";
    case kPing: return "PING";
    case kAck: return "ACK";
    case kAckEcn: return "ACK_ECN";
    case kCrypto: return "CRYPTO";
    case kConnectionClose: return "CONNECTION_CLOSE";
    default: break;
  }
  return std::format("frame {:#04x}", type);
}

// RFC 9000 12.4: what an Initial packet may carry, nothing else.
std::expected<void, std::string> ParseFrames(std::span<const std::uint8_t> payload, InitialPacket& packet) {
  Reader r(payload);
  while (r.Left() != 0) {
    const std::uint8_t type = payload[r.Position()];
    r.U8();
    if (type == kPadding) {
      while (r.Left() != 0 && payload[r.Position()] == kPadding) {
        r.U8();
      }
    } else if (type == kPing) {
      // no body
    } else if (type == kAck || type == kAckEcn) {
      const auto largest = r.Varint();
      const auto delay = r.Varint();
      const auto ranges = r.Varint();
      const auto first = r.Varint();
      if (!largest || !delay || !ranges || !first) {
        return std::unexpected("truncated ACK frame");
      }
      for (std::uint64_t i = 0; i < *ranges * 2 + (type == kAckEcn ? 3 : 0); ++i) {
        if (!r.Varint()) {
          return std::unexpected("truncated ACK frame");
        }
      }
    } else if (type == kCrypto) {
      const auto offset = r.Varint();
      const auto length = r.Varint();
      const auto data = length ? r.Bytes(*length) : std::nullopt;
      if (!offset || !data) {
        return std::unexpected("truncated CRYPTO frame");
      }
      packet.crypto.push_back({*offset, {data->begin(), data->end()}});
    } else if (type == kConnectionClose) {
      const auto code = r.Varint();
      const auto frameType = r.Varint();
      const auto reasonLength = r.Varint();
      if (!code || !frameType || !reasonLength || !r.Bytes(*reasonLength)) {
        return std::unexpected("truncated CONNECTION_CLOSE frame");
      }
    } else {
      return std::unexpected(std::format("{} can't be in an Initial packet", FrameName(type)));
    }
    packet.frameTypes.push_back(type);
  }
  return {};
}

// One long-header packet at the start of `data`: its header protection
// removed, its payload decrypted (RFC 9001 5.4, 5.3).
std::expected<InitialPacket, std::string> OpenInitial(std::span<const std::uint8_t> data) {
  Reader r(data);
  InitialPacket packet;
  const auto first = r.U8();
  const auto version = r.U32();
  if (!first || !version) {
    return std::unexpected("truncated long header");
  }
  if ((*first & 0x80U) == 0) {
    return std::unexpected("a short-header packet in a first flight");
  }
  if (*version != kVersion1) {
    return std::unexpected(std::format("QUIC version {:#010x}, only version 1 is read", *version));
  }
  if ((*first & 0x30U) != 0) {
    return std::unexpected(std::format("long packet type {}, not Initial", (*first >> 4U) & 0x03U));
  }
  const auto dcidLength = r.U8();
  const auto dcid = dcidLength ? r.Bytes(*dcidLength) : std::nullopt;
  const auto scidLength = dcid ? r.U8() : std::nullopt;
  const auto scid = scidLength ? r.Bytes(*scidLength) : std::nullopt;
  const auto tokenLength = scid ? r.Varint() : std::nullopt;
  const auto token = tokenLength ? r.Bytes(*tokenLength) : std::nullopt;
  std::size_t lengthWidth = 0;
  const auto length = token ? r.Varint(&lengthWidth) : std::nullopt;
  if (!dcidLength || !dcid || !scidLength || !scid || !tokenLength || !token || !length) {
    return std::unexpected("truncated Initial header");
  }
  if (*dcidLength > kMaxConnectionId || *scidLength > kMaxConnectionId) {
    return std::unexpected("a connection ID longer than 20 bytes");
  }
  const std::size_t pnOffset = r.Position();
  if (*length > r.Left() || *length < kSampleOffset + kSample) {
    return std::unexpected(std::format("Length {} doesn't fit the datagram", *length));
  }

  packet.size = pnOffset + static_cast<std::size_t>(*length);
  packet.version = *version;
  packet.dcid.assign(dcid->begin(), dcid->end());
  packet.scid.assign(scid->begin(), scid->end());
  packet.token.assign(token->begin(), token->end());
  packet.length = *length;
  packet.lengthWidth = lengthWidth;

  const InitialKeys keys = ClientInitialKeys(packet.dcid);
  crypto::Block sample{};
  std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(pnOffset + kSampleOffset), kSample, sample.begin());
  const crypto::Block mask = crypto::Aes128(keys.hp, sample);

  Bytes header(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(pnOffset));
  header[0] = static_cast<std::uint8_t>(header[0] ^ (mask[0] & 0x0FU));
  packet.firstByte = header[0];
  packet.packetNumberLength = (packet.firstByte & 0x03U) + 1U;
  for (std::size_t i = 0; i < packet.packetNumberLength; ++i) {
    const auto b = static_cast<std::uint8_t>(data[pnOffset + i] ^ mask[1 + i]);
    header.push_back(b);
    packet.packetNumber = (packet.packetNumber << 8U) | b;
  }

  std::array<std::uint8_t, 12> nonce = keys.iv;
  for (std::size_t i = 0; i < 8; ++i) {
    nonce[nonce.size() - 1 - i] =
        static_cast<std::uint8_t>(nonce[nonce.size() - 1 - i] ^ ((packet.packetNumber >> (8U * i)) & 0xFFU));
  }
  const auto sealed = data.subspan(pnOffset + packet.packetNumberLength,
                                   static_cast<std::size_t>(*length) - packet.packetNumberLength);
  const auto payload = crypto::Aes128GcmOpen(keys.key, nonce, header, sealed);
  if (!payload) {
    return std::unexpected("the Initial packet doesn't decrypt (bad tag)");
  }
  if ((packet.firstByte & 0x0CU) != 0) {
    return std::unexpected(std::format("reserved bits set in the first byte {:#04x}", packet.firstByte));
  }
  if (payload->empty()) {
    return std::unexpected("an Initial packet without frames");
  }
  if (auto parsed = ParseFrames(*payload, packet); !parsed) {
    return std::unexpected(parsed.error());
  }
  return packet;
}

std::string Join(const std::set<std::string>& names) {
  std::string out;
  for (const std::string& name : names) {
    out += (out.empty() ? "" : " ") + name;
  }
  return out;
}

// The CRYPTO stream of the flight, byte by byte: what each offset holds, and
// whether anything has been seen there.
class CryptoStream {
 public:
  std::expected<void, std::string> Add(const CryptoData& piece) {
    const std::uint64_t end = piece.offset + piece.data.size();
    if (end > kMaxCryptoStream) {
      return std::unexpected(std::format("CRYPTO data up to offset {}, past any ClientHello", end));
    }
    if (end > bytes_.size()) {
      bytes_.resize(static_cast<std::size_t>(end));
      seen_.resize(static_cast<std::size_t>(end));
    }
    for (std::size_t i = 0; i < piece.data.size(); ++i) {
      const auto at = static_cast<std::size_t>(piece.offset) + i;
      if (seen_[at] && bytes_[at] != piece.data[i]) {
        return std::unexpected(std::format("CRYPTO data at offset {} sent twice, differently", at));
      }
      bytes_[at] = piece.data[i];
      seen_[at] = true;
    }
    return {};
  }

  // The ClientHello as a TLS record once the stream holds all of it.
  std::expected<std::optional<Bytes>, std::string> Hello() const {
    const auto gap = std::find(seen_.begin(), seen_.end(), false);
    const auto contiguous = static_cast<std::size_t>(gap - seen_.begin());
    if (contiguous < 4) {
      return std::nullopt;
    }
    if (bytes_[0] != 1) {
      return std::unexpected(std::format("the CRYPTO stream starts with handshake message {}, not a ClientHello",
                                         bytes_[0]));
    }
    const std::size_t message =
        4 + ((static_cast<std::size_t>(bytes_[1]) << 16U) | (static_cast<std::size_t>(bytes_[2]) << 8U) | bytes_[3]);
    if (message > 0xFFFF) {
      return std::unexpected("a ClientHello longer than one TLS record");
    }
    if (bytes_.size() > message) {
      return std::unexpected("CRYPTO data past the end of the ClientHello");
    }
    if (contiguous < message) {
      return std::nullopt;
    }
    Bytes record{0x16, 0x03, 0x01, static_cast<std::uint8_t>(message >> 8U), static_cast<std::uint8_t>(message & 0xFFU)};
    record.insert(record.end(), bytes_.begin(), bytes_.begin() + static_cast<std::ptrdiff_t>(message));
    return record;
  }

 private:
  Bytes bytes_;
  std::vector<bool> seen_;
};

}  // namespace

InitialKeys ClientInitialKeys(std::span<const std::uint8_t> dcid) {
  const crypto::Digest initial = crypto::HkdfExtract(kInitialSalt, dcid);
  const Bytes client = crypto::HkdfExpandLabel(initial, "client in", 32);
  InitialKeys keys;
  std::ranges::copy(crypto::HkdfExpandLabel(client, "quic key", keys.key.size()), keys.key.begin());
  std::ranges::copy(crypto::HkdfExpandLabel(client, "quic iv", keys.iv.size()), keys.iv.begin());
  std::ranges::copy(crypto::HkdfExpandLabel(client, "quic hp", keys.hp.size()), keys.hp.begin());
  return keys;
}

std::expected<std::vector<std::uint8_t>, std::string> RemoveSalamander(std::span<const std::uint8_t> datagram,
                                                                       std::string_view password) {
  if (datagram.size() <= kSalamanderSalt) {
    return std::unexpected(std::format("a salamander datagram of {} bytes: no room for the salt and a packet",
                                       datagram.size()));
  }
  // sing-quic hysteria2/salamander.go: key = BLAKE2b-256(password | salt).
  Bytes keyInput(password.begin(), password.end());
  keyInput.insert(keyInput.end(), datagram.begin(), datagram.begin() + kSalamanderSalt);
  const crypto::Digest key = crypto::Blake2b256(keyInput);
  Bytes packet(datagram.begin() + kSalamanderSalt, datagram.end());
  for (std::size_t i = 0; i < packet.size(); ++i) {
    packet[i] = static_cast<std::uint8_t>(packet[i] ^ key[i % key.size()]);
  }
  return packet;
}

std::expected<std::vector<InitialPacket>, std::string> OpenClientInitials(std::span<const std::uint8_t> datagram) {
  std::vector<InitialPacket> packets;
  std::size_t at = 0;
  while (at < datagram.size()) {
    auto packet = OpenInitial(datagram.subspan(at));
    if (!packet) {
      return std::unexpected(std::format("packet {} at byte {}: {}", packets.size() + 1, at, packet.error()));
    }
    at += packet->size;
    packets.push_back(std::move(*packet));
  }
  if (packets.empty()) {
    return std::unexpected("an empty datagram");
  }
  return packets;
}

std::expected<FirstFlight, std::string> ReadFirstFlight(std::span<const std::vector<std::uint8_t>> datagrams,
                                                        std::string_view salamanderPassword,
                                                        const FlightOptions& options) {
  // quic-go's range for its own Initial DCID (protocol.GenerateConnectionIDForInitial).
  constexpr std::size_t kRandomDcidMin = 8;
  constexpr std::size_t kRandomDcidMax = 20;
  FirstFlight flight;
  CryptoStream stream;
  std::optional<Bytes> dcid;
  for (std::size_t n = 0; n < datagrams.size(); ++n) {
    const Bytes& raw = datagrams[n];
    Bytes plain;
    if (!salamanderPassword.empty()) {
      auto removed = RemoveSalamander(raw, salamanderPassword);
      if (!removed) {
        return std::unexpected(std::format("datagram {}: {}", n + 1, removed.error()));
      }
      plain = std::move(*removed);
    } else {
      plain = raw;
    }
    const auto packets = OpenClientInitials(plain);
    if (!packets) {
      return std::unexpected(std::format("datagram {}: {}", n + 1, packets.error()));
    }
    flight.shape.push_back(std::format("datagram {}: {} bytes, {} packet(s)", n + 1, raw.size(), packets->size()));
    for (const InitialPacket& p : *packets) {
      if (!dcid) {
        dcid = p.dcid;
      } else if (*dcid != p.dcid) {
        return std::unexpected(std::format("datagram {}: another connection's packet (DCID differs)", n + 1));
      }
      std::set<std::string> frames;
      for (const std::uint8_t type : p.frameTypes) {
        frames.insert(FrameName(type));
      }
      std::string dcidLength = std::format("{}", p.dcid.size());
      std::string length = std::format("Length {} ({}-byte varint)", p.length, p.lengthWidth);
      if (options.dcidLengthRandomized) {
        if (p.dcid.size() < kRandomDcidMin || p.dcid.size() > kRandomDcidMax) {
          return std::unexpected(std::format("datagram {}: a DCID of {} bytes, not {} to {}", n + 1, p.dcid.size(),
                                             kRandomDcidMin, kRandomDcidMax));
        }
        dcidLength = std::format("{}-{}", kRandomDcidMin, kRandomDcidMax);
        length = std::format("Length ({}-byte varint)", p.lengthWidth);
      }
      flight.shape.push_back(std::format(
          "  Initial {} bytes: first byte {:02x}, version {:#010x}, DCID {} bytes, SCID {} bytes, token {} bytes, "
          "{}, packet number {} ({} bytes), frames {}",
          p.size, p.firstByte, p.version, dcidLength, p.scid.size(), p.token.size(), length, p.packetNumber,
          p.packetNumberLength, Join(frames)));
      for (const CryptoData& piece : p.crypto) {
        if (auto added = stream.Add(piece); !added) {
          return std::unexpected(std::format("datagram {}: {}", n + 1, added.error()));
        }
      }
    }
  }
  auto hello = stream.Hello();
  if (!hello) {
    return std::unexpected(hello.error());
  }
  flight.clientHello = std::move(*hello);
  return flight;
}

}  // namespace sovereign::conformance
