#pragma once

#include <optional>
#include <string>

#include "protocol.h"

namespace sovereign::tray {

// One request/response round trip over the service's control pipe
// (sovereign::ipc::kPipeName). Blocking - call it off the UI thread.
// nullopt means the service isn't reachable (not installed, stopped, the pipe
// broke mid-request, or it's another program's: PipeStranger); anything the
// service answered, including an {"cmd":"error"} response, comes back as text.
// `pipeName`: a pipe of its own for the tests.
[[nodiscard]] std::optional<std::string> RequestService(const std::string& json,
                                                        const wchar_t* pipeName = ipc::kPipeName);

// The program found on the pipe in the service's place at the last request: its
// file's name, empty if it can't be told. Nothing was sent to it. nullopt: none.
// Any thread.
[[nodiscard]] std::optional<std::wstring> PipeStranger();

}  // namespace sovereign::tray
