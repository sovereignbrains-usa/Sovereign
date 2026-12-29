#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json_fwd.hpp>

// What sing-box refuses in a server. It checks a config whole: one server with
// a fingerprint, a cipher or a key it doesn't know and the box doesn't start
// at all - every other server of the subscription goes down with it
// (28.12.2026: a list of fifty and one of them with "fp=hellochrome_120" was
// no VPN). So a server is looked at before it gets into a config: what has one
// evident reading is put right, what the core is known to refuse is left out
// and said, and the ones nothing here knows about are found by the core's own
// error at the failed start. No Win32 here: tests/unit/server_check_test.cpp,
// whose table goes through the pinned sing-box's `check` as well.

namespace sovereign::tray {

// Puts right what other clients take and sing-box spells otherwise, and what
// the server doesn't see: a cipher's other name, base64 of the other alphabet,
// an address without its prefix, a TLS fingerprint sing-box hasn't got (then
// Chrome's). `server` is an outbound or an endpoint. True if it changed.
bool MendServer(nlohmann::ordered_json& server);

// Why sing-box refuses `server`, for the user ("неверный ключ REALITY (pbk)");
// empty: nothing is known against it. Only what the core refuses for certain -
// a server is never dropped for looking odd.
std::string ServerTrouble(const nlohmann::ordered_json& server);

// A server and the one it connects through (its "detour"; empty: directly),
// by the tags they came with.
struct ChainLink {
  std::string tag;
  std::string through;
};

// For each of `servers`, why its chain leads nowhere: through what isn't
// among them (a group, a server left out), or round in a circle - sing-box
// starts with neither. Empty: it connects.
std::vector<std::string> ChainTroubles(const std::vector<ChainLink>& servers);

// The server a box's start failed on, by the core's error ("create box:
// initialize outbound[3]: ...", "start box: ... outbound/vless[NL]: ...") and
// the config it was given.
struct FailedStart {
  std::string tag;
  std::string why;  // the core's words from there on, one line, no keys
};
std::optional<FailedStart> FailedServer(std::string_view error, std::string_view config);

}  // namespace sovereign::tray
