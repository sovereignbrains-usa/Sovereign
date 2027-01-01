#include "pipe_client.h"

#include <windows.h>

#include <aclapi.h>
#include <wil/resource.h>

#include <array>
#include <filesystem>
#include <mutex>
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

}  // namespace

std::optional<std::wstring> PipeStranger() {
  auto& last = LastStranger();
  const std::scoped_lock lock(last.mutex);
  return last.program;
}

std::optional<std::string> RequestService(const std::string& json, const wchar_t* pipeName) {
  // A busy instance means the service is mid-request with another client;
  // wait briefly for the next one rather than report the service as down.
  constexpr DWORD kBusyWaitMs = 2000;

  wil::unique_hfile pipe;
  for (int attempt = 0; attempt < 2; ++attempt) {
    // IDENTIFICATION: whoever serves the pipe may see whose request it is, not
    // act as that user - without it CreateFileW allows both.
    pipe.reset(CreateFileW(pipeName, ipc::kPipeClientAccess, 0, nullptr, OPEN_EXISTING,
                           SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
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
  if (!WriteFile(pipe.get(), json.data(), static_cast<DWORD>(json.size()), &written, nullptr) ||
      written != json.size()) {
    return std::nullopt;
  }

  std::string response;
  std::array<char, ipc::kPipeBufferSize> chunk{};
  for (;;) {
    DWORD read = 0;
    const BOOL ok = ReadFile(pipe.get(), chunk.data(), static_cast<DWORD>(chunk.size()), &read, nullptr);
    response.append(chunk.data(), read);
    if (ok) {
      return response;
    }
    if (GetLastError() != ERROR_MORE_DATA || response.size() > ipc::kMaxMessageBytes) {
      return std::nullopt;
    }
  }
}

}  // namespace sovereign::tray
