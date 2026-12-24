#pragma once

#include <expected>

#include "warp.h"

// The network's half of warp.h: a device registered with Cloudflare. Used by
// the tray and, against the live API, by tests/unit's warp-probe.

namespace sovereign::tray {

// A WARP device of the user's own: a WireGuard key made here, its public half
// registered with Cloudflare as the official client does, the device then
// switched on. In vain: the status it answered with, 0 - no answer
// (WarpRefusal says it). Blocking: off the UI thread.
[[nodiscard]] std::expected<WarpAccount, int> RegisterWarpDevice();

// The device taken off Cloudflare's books: the status it answered with (204
// or another 2xx is done), 0 - no answer. The client never does it by itself.
[[nodiscard]] int DeleteWarpDevice(const WarpAccount& account);

}  // namespace sovereign::tray
