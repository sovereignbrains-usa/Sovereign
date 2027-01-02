#include "pipe_client.h"

#include <windows.h>

#include <aclapi.h>
#include <wil/resource.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <span>
#include <string_view>
#include <utility>

#include "protocol.h"

namespace sovereign::tray {

namespace {

// Whether an administrator or the system made the pipe this is open on. The
// service runs as SYSTEM, and what SYSTEM makes belongs to the administrators.
// While it's stopped, or hasn't made its pipe yet, the name is free for any
// program of the user's to take, and that one would get the configs with their
// keys and answer as it likes. The owner gives it away: without an
// administrator's rights a program can't make a pipe in their name. Asked of
// the open handle, so it's about the very pipe the request then goes to.
bool AdministratorsPipe(HANDLE pipe) {
  PSID owner = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr,
                      &descriptor) != ERROR_SUCCESS) {
    return false;
  }
  const wil::unique_hlocal owned(descriptor);
  return owner != nullptr &&
         (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) || IsWellKnownSid(owner, WinLocalSystemSid));
}

// The file's name of the program that made the pipe; empty: it can't be told.
std::wstring PipeProgram(HANDLE pipe) {
  ULONG id = 0;
  if (!GetNamedPipeServerProcessId(pipe, &id)) {
    return {};
  }
  const wil::unique_handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id));
  std::wstring image(32768, L'\0');
  DWORD size = static_cast<DWORD>(image.size());
  if (!process || !QueryFullProcessImageNameW(process.get(), 0, image.data(), &size)) {
    return {};
  }
  image.resize(size);
  return std::filesystem::path(image).filename().wstring();
}

// Who was on the pipe instead of the service, for PipeStranger: the requests
// come from several threads.
struct Stranger {
  std::mutex mutex;
  std::optional<std::wstring> program;
};

Stranger& LastStranger() {
  static Stranger stranger;
  return stranger;
}

void SetStranger(std::optional<std::wstring> program) {
  auto& last = LastStranger();
  const std::scoped_lock lock(last.mutex);
  last.program = std::move(program);
}

using Clock = std::chrono::steady_clock;

// One read or write on the pipe, over by `until`. The kernel writes to the
// OVERLAPPED and to the buffer for as long as it goes on: one given up on is
// cancelled and waited for before either goes.
class PipeIo {
 public:
  PipeIo(HANDLE pipe, Clock::time_point until)
      : pipe_(pipe), until_(until), done_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {
    overlapped_.hEvent = done_.get();
  }

  // The operation's error. ERROR_TIMEOUT: `until` has come.
  DWORD Write(std::string_view bytes, DWORD* written) {
    return Finish(WriteFile(pipe_, bytes.data(), static_cast<DWORD>(bytes.size()), nullptr, &overlapped_), written);
  }
  // ERROR_MORE_DATA: read, and the message goes on.
  DWORD Read(std::span<char> into, DWORD* read) {
    return Finish(ReadFile(pipe_, into.data(), static_cast<DWORD>(into.size()), nullptr, &overlapped_), read);
  }

 private:
  // `ended`: what the call that began it returned.
  DWORD Finish(BOOL ended, DWORD* transferred) {
    const DWORD error = ended ? ERROR_SUCCESS : GetLastError();
    if (error != ERROR_SUCCESS && error != ERROR_IO_PENDING && error != ERROR_MORE_DATA) {
      return error;
    }
    const std::int64_t left = std::chrono::ceil<std::chrono::milliseconds>(until_ - Clock::now()).count();
    const auto wait = static_cast<DWORD>(std::clamp<std::int64_t>(left, 0, std::int64_t{INFINITE} - 1));
    if (WaitForSingleObject(done_.get(), wait) != WAIT_OBJECT_0) {
      CancelIoEx(pipe_, &overlapped_);
      GetOverlappedResult(pipe_, &overlapped_, transferred, TRUE);
      return ERROR_TIMEOUT;
    }
    return GetOverlappedResult(pipe_, &overlapped_, transferred, TRUE) ? ERROR_SUCCESS : GetLastError();
  }

  HANDLE pipe_;
  Clock::time_point until_;
  OVERLAPPED overlapped_{};
  wil::unique_handle done_;
};

}  // namespace

std::optional<std::wstring> PipeStranger() {
  auto& last = LastStranger();
  const std::scoped_lock lock(last.mutex);
  return last.program;
}

std::optional<std::string> RequestService(const std::string& json, std::chrono::milliseconds limit,
                                          const wchar_t* pipeName) {
  if (json.size() > ipc::kMaxMessageBytes) {
    return std::nullopt;  // the service would only drop the connection
  }
  const Clock::time_point until = Clock::now() + limit;

  // A busy instance means the service is mid-request with another client;
  // wait briefly for the next one rather than report the service as down.
  constexpr DWORD kBusyWaitMs = 2000;

  wil::unique_hfile pipe;
  for (int attempt = 0; attempt < 2; ++attempt) {
    // IDENTIFICATION: whoever serves the pipe may see whose request it is, not
    // act as that user - without it CreateFileW allows both.
    pipe.reset(CreateFileW(pipeName, ipc::kPipeClientAccess, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    if (pipe || GetLastError() != ERROR_PIPE_BUSY || !WaitNamedPipeW(pipeName, kBusyWaitMs)) {
      break;
    }
  }
  if (!pipe) {
    SetStranger(std::nullopt);
    return std::nullopt;
  }
  if (!AdministratorsPipe(pipe.get())) {
    SetStranger(PipeProgram(pipe.get()));
    return std::nullopt;
  }
  SetStranger(std::nullopt);

  // The service writes one message per response; message read mode lets a
  // response larger than one read arrive as ERROR_MORE_DATA chunks.
  DWORD mode = PIPE_READMODE_MESSAGE;
  if (!SetNamedPipeHandleState(pipe.get(), &mode, nullptr, nullptr)) {
    return std::nullopt;
  }

  DWORD written = 0;
  if (PipeIo(pipe.get(), until).Write(json, &written) != ERROR_SUCCESS || written != json.size()) {
    return std::nullopt;
  }

  std::string response;
  std::array<char, ipc::kPipeBufferSize> chunk{};
  for (;;) {
    DWORD read = 0;
    const DWORD error = PipeIo(pipe.get(), until).Read(chunk, &read);
    response.append(chunk.data(), read);
    if (error == ERROR_SUCCESS) {
      return response;
    }
    if (error != ERROR_MORE_DATA || response.size() > ipc::kMaxMessageBytes) {
      return std::nullopt;
    }
  }
}

}  // namespace sovereign::tray
