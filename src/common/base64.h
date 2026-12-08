#pragma once

// Base64 (RFC 4648, the standard alphabet, padded) for bytes carried inside
// the control pipe's JSON: seal/unseal (src/service/seal.h). Strict on input -
// the other end is our own encoder, so anything else is a malformed request,
// not text to be guessed at. Header-only and portable: control.cpp, which
// uses it, is built on Linux too (tests/tsan).

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace sovereign::base64 {

inline std::string Encode(std::string_view bytes) {
  static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve((bytes.size() + 2) / 3 * 4);
  std::size_t i = 0;
  for (; i + 2 < bytes.size(); i += 3) {
    const std::uint32_t n = (std::uint32_t{static_cast<std::uint8_t>(bytes[i])} << 16) |
                            (std::uint32_t{static_cast<std::uint8_t>(bytes[i + 1])} << 8) |
                            std::uint32_t{static_cast<std::uint8_t>(bytes[i + 2])};
    out += kAlphabet[(n >> 18) & 63];
    out += kAlphabet[(n >> 12) & 63];
    out += kAlphabet[(n >> 6) & 63];
    out += kAlphabet[n & 63];
  }
  if (const std::size_t left = bytes.size() - i; left > 0) {
    std::uint32_t n = std::uint32_t{static_cast<std::uint8_t>(bytes[i])} << 16;
    if (left == 2) {
      n |= std::uint32_t{static_cast<std::uint8_t>(bytes[i + 1])} << 8;
    }
    out += kAlphabet[(n >> 18) & 63];
    out += kAlphabet[(n >> 12) & 63];
    out += left == 2 ? kAlphabet[(n >> 6) & 63] : '=';
    out += '=';
  }
  return out;
}

// nullopt: not canonical base64 - a length that isn't a multiple of 4, a
// character outside the alphabet, padding anywhere but the end, or bits left
// over in the last symbol.
inline std::optional<std::string> Decode(std::string_view text) {
  const auto value = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') {
      return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
      return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
      return c - '0' + 52;
    }
    if (c == '+') {
      return 62;
    }
    if (c == '/') {
      return 63;
    }
    return -1;
  };
  if (text.size() % 4 != 0) {
    return std::nullopt;
  }
  std::size_t padding = 0;
  if (!text.empty() && text.back() == '=') {
    padding = text[text.size() - 2] == '=' ? 2 : 1;
  }
  std::string out;
  out.reserve(text.size() / 4 * 3);
  for (std::size_t i = 0; i < text.size(); i += 4) {
    const bool last = i + 4 == text.size();
    const std::size_t symbols = last ? 4 - padding : 4;
    std::uint32_t n = 0;
    for (std::size_t k = 0; k < 4; ++k) {
      int v = 0;
      if (k < symbols) {
        v = value(text[i + k]);
        if (v < 0) {
          return std::nullopt;
        }
      } else if (text[i + k] != '=') {
        return std::nullopt;
      }
      n = (n << 6) | static_cast<std::uint32_t>(v);
    }
    out += static_cast<char>((n >> 16) & 0xFF);
    if (symbols >= 3) {
      out += static_cast<char>((n >> 8) & 0xFF);
    } else if ((n & 0xFFFF) != 0) {
      return std::nullopt;
    }
    if (symbols == 4) {
      out += static_cast<char>(n & 0xFF);
    } else if (symbols == 3 && (n & 0xFF) != 0) {
      return std::nullopt;
    }
  }
  return out;
}

}  // namespace sovereign::base64
