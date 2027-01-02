#pragma once

#include <chrono>
#include <optional>
#include <string>

#include "protocol.h"

namespace sovereign::tray {

// How long the service may take over a request. Most are answered from what it
// knows already, but one at a time, and some only after a restart of the box it
// makes by itself once the computer wakes: up to half a minute.
inline constexpr std::chrono::seconds kAnswerLimit{30};
// A start or a stop of the box, an update's installer copied and checked. The
// service itself ends a start that hangs after two minutes and a stop after one
// (go_core.h), its process with them: this is for what it doesn't watch, and
// longer than one of them waiting for another.
inline constexpr std::chrono::seconds kLongAnswerLimit{300};

// One request/response round trip over the service's control pipe
// (sovereign::ipc::kPipeName). Blocking - call it off the UI thread - but for
// `limit` at most, the request and its answer together: a service that took the
// request and hung held the tray up for good (02.01.2027).
// nullopt means the service isn't reachable (not installed, stopped, the pipe
// broke mid-request, no answer in time, or it's another program's:
// PipeStranger), or the request is over ipc::kMaxMessageBytes, which it never
// reads: that one isn't sent. Anything the service answered, including an
// {"cmd":"error"} response, comes back as text.
// `pipeName`: a pipe of its own for the tests.
[[nodiscard]] std::optional<std::string> RequestService(const std::string& json,
                                                        std::chrono::milliseconds limit = kAnswerLimit,
                                                        const wchar_t* pipeName = ipc::kPipeName);

// The program found on the pipe in the service's place at the last request: its
// file's name, empty if it can't be told. Nothing was sent to it. nullopt: none.
// Any thread.
[[nodiscard]] std::optional<std::wstring> PipeStranger();

}  // namespace sovereign::tray
