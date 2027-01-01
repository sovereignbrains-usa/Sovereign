#pragma once

#include <windows.h>

#include <cstddef>

// P0: минимальный контракт control-plane pipe. Реальная схема команд
// (start/stop/stats) появится в P1 вместе с кодоген option-structs.

namespace sovereign::ipc {

inline constexpr wchar_t kPipeName[] = LR"(\\.\pipe\sovereign-control)";
inline constexpr DWORD kPipeBufferSize = 4096;

// What a client without an administrator's rights gets of the pipe, and what
// the tray opens it with: reading and writing. Not GENERIC_WRITE: on a pipe that
// has FILE_CREATE_PIPE_INSTANCE in it, the right to serve the pipe alongside the
// service.
inline constexpr DWORD kPipeClientAccess = FILE_GENERIC_READ | (FILE_GENERIC_WRITE & ~FILE_CREATE_PIPE_INSTANCE);

// Upper bound for one message. kPipeBufferSize is only the read chunk: a full
// sing-box config with several outbounds and inline rules is tens of KB and
// arrives in pieces. This cap only stops a runaway client from growing the
// service's memory without limit.
inline constexpr std::size_t kMaxMessageBytes = std::size_t{4} * 1024 * 1024;

}  // namespace sovereign::ipc
