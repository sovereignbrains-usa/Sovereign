#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// QR codes in a picture - a screenshot on the clipboard, an image file, the
// screen itself - read with ZXing. What they hold goes where pasted text goes
// (share_links.h). And one made for a link, the own server's to share (the
// window draws it). No Win32 here: the pixels come from main.cpp's capture;
// unit-tested in tests/unit/qr_codes_test.cpp.

namespace sovereign::tray {

// 32-bit pixels, blue-green-red-unused in memory (a Windows DIB), top row
// first; `stride` bytes from one row to the next.
struct BgraImage {
  const std::uint8_t* pixels = nullptr;
  int width = 0;
  int height = 0;
  int stride = 0;
};

// The text of every QR code in the picture, each once, in reading order.
std::vector<std::string> ReadQrCodes(const BgraImage& image);

// A QR code's modules, `size` by `size`, top row first, without the quiet
// zone - the one who draws it adds that (4 modules light around).
struct QrMatrix {
  int size = 0;
  std::vector<std::uint8_t> dark;  // 1: a dark module

  bool At(int x, int y) const {
    return x >= 0 && y >= 0 && x < size && y < size &&
           dark[static_cast<std::size_t>(y) * static_cast<std::size_t>(size) + static_cast<std::size_t>(x)] != 0;
  }
};

// The QR code of `text` (UTF-8, error correction L: the least modules - a
// screen shows it sharp); empty (size 0) when the text doesn't fit one.
QrMatrix MakeQrCode(std::string_view text);

}  // namespace sovereign::tray
