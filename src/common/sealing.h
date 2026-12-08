#pragma once

#include <cstddef>
#include <string_view>

// The service's seal and unseal (src/service/seal.h), as both sides of the
// pipe see them. Portable: no <windows.h>, the tsan build compiles the
// handler on Linux.

namespace sovereign::ipc {

// What one seal or unseal takes, before base64: the answer - a third bigger,
// plus DPAPI's few hundred bytes - still fits one message (kMaxMessageBytes).
// Anything bigger isn't sealed at all.
inline constexpr std::size_t kMaxSealBytes = std::size_t{3} * 1024 * 1024 - std::size_t{64} * 1024;

// unseal's error for a blob that doesn't open for this caller: not ours,
// altered, another user's, another Windows'. Told apart from the rest - the
// tray gives such a file up, while any other error just means "not now".
inline constexpr std::string_view kUnsealRefused = "does not open";

}  // namespace sovereign::ipc
