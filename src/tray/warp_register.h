#pragma once

#include <expected>
#include <stop_token>

#include "warp.h"

// The network's half of warp.h: a device registered with Cloudflare. Used by
// the tray and, against the live API, by tests/unit's warp-probe.

namespace sovereign::tray {

// A WARP device of the user's own: a WireGuard key made here, its public half
// registered with Cloudflare as the official client does, the device then
// switched on. In vain: the status it answered with, 0 - no answer
// (WarpRefusal says it), and a device made by an answer we can't read is
// deleted. Blocking: off the UI thread; `stop` breaks it off (fetch.h), and a
// device registered by then still comes back.
[[nodiscard]] std::expected<WarpAccount, int> RegisterWarpDevice(const std::stop_token& stop = {});

// Whether Cloudflare has the device on its books: the status it answered with
// (WarpDeviceGone reads it), 0 - no answer.
[[nodiscard]] int AskWarpDevice(const WarpAccount& account, const std::stop_token& stop = {});

// The device taken off Cloudflare's books: the status it answered with (204
// or another 2xx is done), 0 - no answer. The client does it only to one just
// made that it can't use.
[[nodiscard]] int DeleteWarpDevice(const WarpAccount& account, const std::stop_token& stop = {});

}  // namespace sovereign::tray
