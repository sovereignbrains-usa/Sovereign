#include "quic_crypto.h"

#include <algorithm>
#include <bit>
#include <string>

namespace sovereign::conformance::crypto {

namespace {

using Bytes = std::vector<std::uint8_t>;

// ---- SHA-256 (FIPS 180-4) ----

constexpr std::array<std::uint32_t, 64> kSha256K{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

constexpr std::size_t kSha256Block = 64;

void Sha256Compress(std::array<std::uint32_t, 8>& h, std::span<const std::uint8_t> block) {
  std::array<std::uint32_t, 64> w{};
  for (std::size_t t = 0; t < 16; ++t) {
    w[t] = (static_cast<std::uint32_t>(block[4 * t]) << 24U) | (static_cast<std::uint32_t>(block[4 * t + 1]) << 16U) |
           (static_cast<std::uint32_t>(block[4 * t + 2]) << 8U) | block[4 * t + 3];
  }
  for (std::size_t t = 16; t < 64; ++t) {
    const std::uint32_t s0 = std::rotr(w[t - 15], 7) ^ std::rotr(w[t - 15], 18) ^ (w[t - 15] >> 3U);
    const std::uint32_t s1 = std::rotr(w[t - 2], 17) ^ std::rotr(w[t - 2], 19) ^ (w[t - 2] >> 10U);
    w[t] = w[t - 16] + s0 + w[t - 7] + s1;
  }
  auto [a, b, c, d, e, f, g, hh] = h;
  for (std::size_t t = 0; t < 64; ++t) {
    const std::uint32_t t1 =
        hh + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) + ((e & f) ^ (~e & g)) + kSha256K[t] + w[t];
    const std::uint32_t t2 = (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

// ---- AES-128 (FIPS 197) ----

constexpr std::uint8_t Xtime(std::uint8_t x) {
  return static_cast<std::uint8_t>((static_cast<unsigned>(x) << 1U) ^ ((x & 0x80U) != 0 ? 0x1BU : 0U));
}

constexpr std::uint8_t GfMul(std::uint8_t a, std::uint8_t b) {
  std::uint8_t product = 0;
  for (int i = 0; i < 8; ++i) {
    if ((b & 1U) != 0) {
      product = static_cast<std::uint8_t>(product ^ a);
    }
    a = Xtime(a);
    b = static_cast<std::uint8_t>(b >> 1U);
  }
  return product;
}

// The S-box from its definition (FIPS 197 5.1.1) - the multiplicative
// inverse in GF(2^8), then the affine map - rather than a typed-in table.
constexpr std::array<std::uint8_t, 256> MakeSbox() {
  std::array<std::uint8_t, 256> box{};
  for (unsigned x = 0; x < 256; ++x) {
    std::uint8_t inverse = 0;
    if (x != 0) {
      // x^254 = x^-1.
      std::uint8_t base = static_cast<std::uint8_t>(x);
      std::uint8_t power = 1;
      for (unsigned e = 254; e != 0; e >>= 1U) {
        if ((e & 1U) != 0) {
          power = GfMul(power, base);
        }
        base = GfMul(base, base);
      }
      inverse = power;
    }
    const auto rotl = [](std::uint8_t v, unsigned n) {
      return static_cast<std::uint8_t>((static_cast<unsigned>(v) << n) | (static_cast<unsigned>(v) >> (8U - n)));
    };
    box[x] = static_cast<std::uint8_t>(inverse ^ rotl(inverse, 1) ^ rotl(inverse, 2) ^ rotl(inverse, 3) ^
                                       rotl(inverse, 4) ^ 0x63U);
  }
  return box;
}

constexpr std::array<std::uint8_t, 256> kSbox = MakeSbox();
static_assert(kSbox[0x00] == 0x63 && kSbox[0x01] == 0x7C && kSbox[0x53] == 0xED && kSbox[0xFF] == 0x16);

constexpr std::size_t kAesRounds = 10;

class Aes128Key {
 public:
  explicit Aes128Key(std::span<const std::uint8_t, 16> key) {
    std::ranges::copy(key, schedule_.begin());
    std::uint8_t rcon = 1;
    for (std::size_t i = 16; i < schedule_.size(); i += 4) {
      std::array<std::uint8_t, 4> t{schedule_[i - 4], schedule_[i - 3], schedule_[i - 2], schedule_[i - 1]};
      if (i % 16 == 0) {
        t = {static_cast<std::uint8_t>(kSbox[t[1]] ^ rcon), kSbox[t[2]], kSbox[t[3]], kSbox[t[0]]};
        rcon = Xtime(rcon);
      }
      for (std::size_t j = 0; j < 4; ++j) {
        schedule_[i + j] = static_cast<std::uint8_t>(schedule_[i - 16 + j] ^ t[j]);
      }
    }
  }

  Block Encrypt(const Block& input) const {
    Block s = input;
    AddRoundKey(s, 0);
    for (std::size_t round = 1; round <= kAesRounds; ++round) {
      for (std::uint8_t& b : s) {
        b = kSbox[b];
      }
      // ShiftRows: row r (bytes r, r+4, r+8, r+12) rotates left by r.
      const Block t = s;
      for (std::size_t r = 1; r < 4; ++r) {
        for (std::size_t c = 0; c < 4; ++c) {
          s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
        }
      }
      if (round != kAesRounds) {
        for (std::size_t c = 0; c < 4; ++c) {
          const std::uint8_t a0 = s[4 * c];
          const std::uint8_t a1 = s[4 * c + 1];
          const std::uint8_t a2 = s[4 * c + 2];
          const std::uint8_t a3 = s[4 * c + 3];
          s[4 * c] = static_cast<std::uint8_t>(Xtime(a0) ^ Xtime(a1) ^ a1 ^ a2 ^ a3);
          s[4 * c + 1] = static_cast<std::uint8_t>(a0 ^ Xtime(a1) ^ Xtime(a2) ^ a2 ^ a3);
          s[4 * c + 2] = static_cast<std::uint8_t>(a0 ^ a1 ^ Xtime(a2) ^ Xtime(a3) ^ a3);
          s[4 * c + 3] = static_cast<std::uint8_t>(Xtime(a0) ^ a0 ^ a1 ^ a2 ^ Xtime(a3));
        }
      }
      AddRoundKey(s, round);
    }
    return s;
  }

 private:
  void AddRoundKey(Block& s, std::size_t round) const {
    for (std::size_t i = 0; i < s.size(); ++i) {
      s[i] = static_cast<std::uint8_t>(s[i] ^ schedule_[16 * round + i]);
    }
  }

  std::array<std::uint8_t, 16 * (kAesRounds + 1)> schedule_{};
};

// ---- GCM (NIST SP 800-38D) ----

// A GF(2^128) element in GCM's bit order: byte 0's top bit is x^0.
struct Field {
  std::uint64_t hi = 0;
  std::uint64_t lo = 0;
};

Field LoadField(std::span<const std::uint8_t> bytes) {
  Field f;
  for (std::size_t i = 0; i < 8; ++i) {
    f.hi = (f.hi << 8U) | bytes[i];
    f.lo = (f.lo << 8U) | bytes[8 + i];
  }
  return f;
}

// SP 800-38D 6.3, Algorithm 1.
Field Multiply(const Field& x, const Field& y) {
  Field z;
  Field v = y;
  for (unsigned i = 0; i < 128; ++i) {
    const std::uint64_t bit = i < 64 ? (x.hi >> (63U - i)) & 1U : (x.lo >> (127U - i)) & 1U;
    if (bit != 0) {
      z.hi ^= v.hi;
      z.lo ^= v.lo;
    }
    const bool carry = (v.lo & 1U) != 0;
    v.lo = (v.lo >> 1U) | (v.hi << 63U);
    v.hi >>= 1U;
    if (carry) {
      v.hi ^= 0xE100000000000000ULL;
    }
  }
  return z;
}

class Ghash {
 public:
  explicit Ghash(const Field& h) : h_(h) {}

  // The data in 16-byte blocks, the last one zero-padded.
  void Absorb(std::span<const std::uint8_t> data) {
    for (std::size_t at = 0; at < data.size(); at += 16) {
      Block block{};
      const std::size_t n = std::min<std::size_t>(16, data.size() - at);
      std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(at), n, block.begin());
      Mix(LoadField(block));
    }
  }

  Block Finish(std::size_t aadBytes, std::size_t textBytes) {
    Mix({.hi = static_cast<std::uint64_t>(aadBytes) * 8U, .lo = static_cast<std::uint64_t>(textBytes) * 8U});
    Block out{};
    for (std::size_t i = 0; i < 8; ++i) {
      out[i] = static_cast<std::uint8_t>((state_.hi >> (56U - 8U * i)) & 0xFFU);
      out[8 + i] = static_cast<std::uint8_t>((state_.lo >> (56U - 8U * i)) & 0xFFU);
    }
    return out;
  }

 private:
  void Mix(const Field& block) {
    state_.hi ^= block.hi;
    state_.lo ^= block.lo;
    state_ = Multiply(state_, h_);
  }

  Field h_;
  Field state_;
};

constexpr std::size_t kGcmTag = 16;

// ---- BLAKE2b (RFC 7693) ----

constexpr std::array<std::uint64_t, 8> kBlake2bIv{0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                                                  0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                                  0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

// BLAKE2s's too.
constexpr std::array<std::array<std::uint8_t, 16>, 10> kBlake2Sigma{{
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}};

constexpr std::size_t kBlake2bBlock = 128;
constexpr std::size_t kBlake2bRounds = 12;

void Blake2bCompress(std::array<std::uint64_t, 8>& h, std::span<const std::uint8_t> block, std::uint64_t counter,
                     bool last) {
  std::array<std::uint64_t, 16> m{};
  for (std::size_t i = 0; i < 16; ++i) {
    for (std::size_t j = 0; j < 8; ++j) {
      m[i] |= static_cast<std::uint64_t>(block[8 * i + j]) << (8U * j);
    }
  }
  std::array<std::uint64_t, 16> v{};
  std::ranges::copy(h, v.begin());
  std::ranges::copy(kBlake2bIv, v.begin() + 8);
  v[12] ^= counter;  // the counter's high word stays 0: inputs here are far below 2^64 bytes
  if (last) {
    v[14] = ~v[14];
  }
  const auto g = [&v](std::size_t a, std::size_t b, std::size_t c, std::size_t d, std::uint64_t x, std::uint64_t y) {
    v[a] = v[a] + v[b] + x;
    v[d] = std::rotr(v[d] ^ v[a], 32);
    v[c] = v[c] + v[d];
    v[b] = std::rotr(v[b] ^ v[c], 24);
    v[a] = v[a] + v[b] + y;
    v[d] = std::rotr(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = std::rotr(v[b] ^ v[c], 63);
  };
  for (std::size_t round = 0; round < kBlake2bRounds; ++round) {
    const auto& s = kBlake2Sigma[round % kBlake2Sigma.size()];
    g(0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (std::size_t i = 0; i < 8; ++i) {
    h[i] ^= v[i] ^ v[i + 8];
  }
}

// ---- BLAKE2s (RFC 7693) ----

// SHA-256's initial hash values.
constexpr std::array<std::uint32_t, 8> kBlake2sIv{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                                  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
constexpr std::size_t kBlake2sBlock = 64;

void Blake2sCompress(std::array<std::uint32_t, 8>& h, std::span<const std::uint8_t> block, std::uint32_t counter,
                     bool last) {
  std::array<std::uint32_t, 16> m{};
  for (std::size_t i = 0; i < 16; ++i) {
    for (std::size_t j = 0; j < 4; ++j) {
      m[i] |= static_cast<std::uint32_t>(block[4 * i + j]) << (8U * j);
    }
  }
  std::array<std::uint32_t, 16> v{};
  std::ranges::copy(h, v.begin());
  std::ranges::copy(kBlake2sIv, v.begin() + 8);
  v[12] ^= counter;  // the counter's high word stays 0: inputs here are far below 2^32 bytes
  if (last) {
    v[14] = ~v[14];
  }
  const auto g = [&v](std::size_t a, std::size_t b, std::size_t c, std::size_t d, std::uint32_t x, std::uint32_t y) {
    v[a] = v[a] + v[b] + x;
    v[d] = std::rotr(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = std::rotr(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y;
    v[d] = std::rotr(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d];
    v[b] = std::rotr(v[b] ^ v[c], 7);
  };
  for (const auto& s : kBlake2Sigma) {  // ten rounds
    g(0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (std::size_t i = 0; i < 8; ++i) {
    h[i] ^= v[i] ^ v[i + 8];
  }
}

// `Out` bytes of digest; an empty key is none.
template <std::size_t Out>
std::array<std::uint8_t, Out> Blake2s(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
  std::array<std::uint32_t, 8> h = kBlake2sIv;
  h[0] ^= 0x01010000U ^ (static_cast<std::uint32_t>(key.size()) << 8U) ^ static_cast<std::uint32_t>(Out);
  // A key is a block of its own, padded, ahead of the data.
  Bytes message(key.begin(), key.end());
  message.resize(key.empty() ? 0 : kBlake2sBlock);
  message.insert(message.end(), data.begin(), data.end());
  std::uint32_t counter = 0;
  std::size_t at = 0;
  while (message.size() - at > kBlake2sBlock) {
    counter += static_cast<std::uint32_t>(kBlake2sBlock);
    Blake2sCompress(h, std::span(message).subspan(at, kBlake2sBlock), counter, false);
    at += kBlake2sBlock;
  }
  std::array<std::uint8_t, kBlake2sBlock> last{};
  std::ranges::copy(std::span(message).subspan(at), last.begin());
  counter += static_cast<std::uint32_t>(message.size() - at);
  Blake2sCompress(h, last, counter, true);

  std::array<std::uint8_t, Out> digest{};
  for (std::size_t i = 0; i < Out; ++i) {
    digest[i] = static_cast<std::uint8_t>((h[i / 4] >> (8U * (i % 4))) & 0xFFU);
  }
  return digest;
}

}  // namespace

Digest Sha256(std::span<const std::uint8_t> data) {
  std::array<std::uint32_t, 8> h{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  // The message, 0x80, zeroes up to 56 mod 64, then the bit length big-endian.
  Bytes message(data.begin(), data.end());
  const std::uint64_t bits = static_cast<std::uint64_t>(data.size()) * 8U;
  message.push_back(0x80);
  while (message.size() % kSha256Block != 56) {
    message.push_back(0);
  }
  for (unsigned i = 8; i-- > 0;) {
    message.push_back(static_cast<std::uint8_t>((bits >> (8U * i)) & 0xFFU));
  }
  for (std::size_t at = 0; at < message.size(); at += kSha256Block) {
    Sha256Compress(h, std::span(message).subspan(at, kSha256Block));
  }
  Digest digest{};
  for (std::size_t i = 0; i < 8; ++i) {
    for (std::size_t j = 0; j < 4; ++j) {
      digest[4 * i + j] = static_cast<std::uint8_t>((h[i] >> (24U - 8U * j)) & 0xFFU);
    }
  }
  return digest;
}

Digest HmacSha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
  std::array<std::uint8_t, kSha256Block> block{};
  if (key.size() > kSha256Block) {
    const Digest hashed = Sha256(key);
    std::ranges::copy(hashed, block.begin());
  } else {
    std::ranges::copy(key, block.begin());
  }
  Bytes inner;
  Bytes outer;
  for (const std::uint8_t b : block) {
    inner.push_back(static_cast<std::uint8_t>(b ^ 0x36U));
    outer.push_back(static_cast<std::uint8_t>(b ^ 0x5CU));
  }
  inner.insert(inner.end(), data.begin(), data.end());
  const Digest innerHash = Sha256(inner);
  outer.insert(outer.end(), innerHash.begin(), innerHash.end());
  return Sha256(outer);
}

Digest HkdfExtract(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm) {
  return HmacSha256(salt, ikm);
}

std::vector<std::uint8_t> HkdfExpandLabel(std::span<const std::uint8_t> secret, std::string_view label,
                                          std::size_t length) {
  // struct { uint16 length; opaque label<7..255> = "tls13 " + Label; opaque context<0..255>; }
  const std::string fullLabel = std::string("tls13 ") + std::string(label);
  Bytes info;
  info.push_back(static_cast<std::uint8_t>(length >> 8U));
  info.push_back(static_cast<std::uint8_t>(length & 0xFFU));
  info.push_back(static_cast<std::uint8_t>(fullLabel.size()));
  info.insert(info.end(), fullLabel.begin(), fullLabel.end());
  info.push_back(0);

  // RFC 5869 2.3: T(i) = HMAC(PRK, T(i-1) | info | i).
  Bytes out;
  Bytes previous;
  for (std::uint8_t i = 1; out.size() < length; ++i) {
    Bytes input = previous;
    input.insert(input.end(), info.begin(), info.end());
    input.push_back(i);
    const Digest t = HmacSha256(secret, input);
    previous.assign(t.begin(), t.end());
    out.insert(out.end(), t.begin(), t.end());
  }
  out.resize(length);
  return out;
}

Block Aes128(std::span<const std::uint8_t, 16> key, const Block& block) { return Aes128Key(key).Encrypt(block); }

std::optional<std::vector<std::uint8_t>> Aes128GcmOpen(std::span<const std::uint8_t, 16> key,
                                                       std::span<const std::uint8_t, 12> nonce,
                                                       std::span<const std::uint8_t> aad,
                                                       std::span<const std::uint8_t> sealed) {
  if (sealed.size() < kGcmTag) {
    return std::nullopt;
  }
  const Aes128Key aes(key);
  const auto text = sealed.first(sealed.size() - kGcmTag);
  const auto tag = sealed.last(kGcmTag);

  Ghash ghash(LoadField(aes.Encrypt(Block{})));
  ghash.Absorb(aad);
  ghash.Absorb(text);
  const Block hash = ghash.Finish(aad.size(), text.size());

  // J0 = nonce | 00000001; the tag is E(J0) ^ GHASH, the text runs from inc32(J0).
  Block counter{};
  std::ranges::copy(nonce, counter.begin());
  counter[15] = 1;
  const Block tagMask = aes.Encrypt(counter);
  bool tagMatches = true;
  for (std::size_t i = 0; i < kGcmTag; ++i) {
    tagMatches = tagMatches && static_cast<std::uint8_t>(hash[i] ^ tagMask[i]) == tag[i];
  }
  if (!tagMatches) {
    return std::nullopt;
  }

  Bytes plain(text.begin(), text.end());
  for (std::size_t at = 0; at < plain.size(); at += 16) {
    for (std::size_t i = 16; i-- > 12;) {  // inc32: the last four bytes, big-endian
      if (++counter[i] != 0) {
        break;
      }
    }
    const Block keystream = aes.Encrypt(counter);
    for (std::size_t i = 0; i < 16 && at + i < plain.size(); ++i) {
      plain[at + i] = static_cast<std::uint8_t>(plain[at + i] ^ keystream[i]);
    }
  }
  return plain;
}

Digest Blake2b256(std::span<const std::uint8_t> data) {
  constexpr std::uint64_t kDigestLength = 32;
  std::array<std::uint64_t, 8> h = kBlake2bIv;
  h[0] ^= 0x01010000ULL ^ kDigestLength;  // no key, fanout 1, depth 1
  std::uint64_t counter = 0;
  std::size_t at = 0;
  // Every block but the last, which is flagged final - and padded, or a
  // block of zeroes for empty input.
  while (data.size() - at > kBlake2bBlock) {
    counter += kBlake2bBlock;
    Blake2bCompress(h, data.subspan(at, kBlake2bBlock), counter, false);
    at += kBlake2bBlock;
  }
  std::array<std::uint8_t, kBlake2bBlock> last{};
  std::ranges::copy(data.subspan(at), last.begin());
  counter += data.size() - at;
  Blake2bCompress(h, last, counter, true);

  Digest digest{};
  for (std::size_t i = 0; i < digest.size(); ++i) {
    digest[i] = static_cast<std::uint8_t>((h[i / 8] >> (8U * (i % 8))) & 0xFFU);
  }
  return digest;
}

Digest Blake2s256(std::span<const std::uint8_t> data) { return Blake2s<32>({}, data); }

Block Blake2s128Keyed(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t> data) {
  return Blake2s<16>(key, data);
}

}  // namespace sovereign::conformance::crypto
