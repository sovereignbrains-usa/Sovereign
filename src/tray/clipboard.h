#pragma once

// windows.h's min/max macros break std::min/max (see icons.h).
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstddef>
#include <optional>
#include <string>

namespace sovereign::tray {

// How often the clipboard is asked for while another program holds it - a
// clipboard manager does, for a moment after every copy. 20 ms apart.
inline constexpr int kClipboardTries = 10;

// The clipboard opened, asked for `tries` times over; the caller closes it.
bool OpenClipboardPatiently(HWND window, int tries = kClipboardTries);

// `text` onto the clipboard; false if it wouldn't take it. `secret` - a link
// with a key in it: it isn't kept by Windows' own clipboard history (Win+V),
// nor sent to the user's other devices, nor read by the managers that ask.
bool PutOnClipboard(HWND owner, const std::wstring& text, bool secret = false);

// The text on the clipboard, no more than `most` of it. nullopt while another
// program holds the clipboard, `tries` times over.
std::optional<std::wstring> ClipboardText(HWND window, std::size_t most, int tries);

}  // namespace sovereign::tray
