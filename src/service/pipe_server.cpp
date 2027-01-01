#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "pipe_server.h"

#include <sddl.h>
#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <format>
#include <string>
#include <utility>
#include <vector>

#include "pipe_access.h"
#include "protocol.h"

namespace sovereign::service {

namespace {

// Служба создаёт пайп под SYSTEM, а будущий трей подключается из обычной
// (неэлевированной) пользовательской сессии — CreateNamedPipeW с
// nullptr-дескриптором безопасности берёт DACL по умолчанию из токена
// создающего процесса, который не включает SID сессии другого контекста
// того же пользователя (split-token). Без явного ACL клиент получает
// "Access to the path is denied" на ConnectNamedPipe/CreateFile — не
// баг клиента, а отсутствие ACL на сервере. SY/BA/IU = SYSTEM/Built-in
// Administrators/Interactive (those signed in at this computer - the tray's
// users; not network logons, service accounts and scheduled tasks, which
// "Authenticated Users" let in too). Read and write, not "all": a client
// has no business changing the pipe's own DACL, nor making an instance of the
// pipe (protocol.h kPipeClientAccess). Who of those may actually give commands
// is IsAllowedPipeClient's call (pipe_access.h).
wil::unique_hlocal_ptr<SECURITY_DESCRIPTOR> CreatePipeSecurityDescriptor() {
  const std::wstring sddl = std::format(L"D:P(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;{:#x};;;IU)",
                                        static_cast<unsigned long>(sovereign::ipc::kPipeClientAccess));
  PSECURITY_DESCRIPTOR rawDescriptor = nullptr;
  THROW_IF_WIN32_BOOL_FALSE(
      ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &rawDescriptor, nullptr));
  return wil::unique_hlocal_ptr<SECURITY_DESCRIPTOR>(
      static_cast<SECURITY_DESCRIPTOR*>(rawDescriptor));
}

wil::unique_hfile CreatePipeInstance(const std::wstring& pipeName) {
  const auto securityDescriptor = CreatePipeSecurityDescriptor();
  SECURITY_ATTRIBUTES securityAttributes{sizeof(SECURITY_ATTRIBUTES),
                                          securityDescriptor.get(), FALSE};

  wil::unique_hfile pipe(CreateNamedPipeW(
      // FIRST_PIPE_INSTANCE: without it, on a name another program took first,
      // this would be one more instance of its pipe - under its DACL, with the
      // tray's configs going to whichever of the two is free.
      pipeName.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
      // REJECT_REMOTE_CLIENTS: without it \\computer\pipe\sovereign-control
      // opens over SMB for anyone the DACL names.
      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
      1,  // nMaxInstances: один инстанс, обрабатываем клиентов по очереди
      sovereign::ipc::kPipeBufferSize, sovereign::ipc::kPipeBufferSize, 0,
      &securityAttributes));
  THROW_LAST_ERROR_IF(!pipe);
  return pipe;
}

// One overlapped operation on the pipe. The kernel writes to `overlapped` and
// signals the event whenever it ends, so neither leaves the stack before it has:
// one given up on is cancelled and waited for.
class PipeIo {
 public:
  PipeIo() {
    THROW_IF_FAILED(done_.create(wil::EventOptions::ManualReset));
    overlapped_.hEvent = done_.get();
  }

  OVERLAPPED* Overlapped() { return &overlapped_; }

  // Waits for the operation just started and returns its error. ERROR_CANCELLED:
  // the server is to stop. ERROR_TIMEOUT: `limit` is up.
  DWORD Finish(HANDLE pipe, HANDLE stopEvent, DWORD limit, DWORD* transferred) {
    const std::array<HANDLE, 2> waitHandles{done_.get(), stopEvent};
    const DWORD waited =
        WaitForMultipleObjects(static_cast<DWORD>(waitHandles.size()), waitHandles.data(), FALSE, limit);
    if (waited != WAIT_OBJECT_0) {
      CancelIoEx(pipe, &overlapped_);
      GetOverlappedResult(pipe, &overlapped_, transferred, TRUE);
      return waited == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_CANCELLED;
    }
    return GetOverlappedResult(pipe, &overlapped_, transferred, TRUE) ? ERROR_SUCCESS : GetLastError();
  }

 private:
  OVERLAPPED overlapped_{};
  wil::unique_event_nothrow done_;
};

// Waits for a client as long as it takes. false: the server is to stop.
bool WaitForClient(HANDLE pipe, HANDLE stopEvent) {
  for (;;) {
    PipeIo connect;
    if (ConnectNamedPipe(pipe, connect.Overlapped())) {
      return true;
    }
    DWORD error = GetLastError();
    if (error == ERROR_IO_PENDING) {
      DWORD transferred = 0;
      error = connect.Finish(pipe, stopEvent, INFINITE, &transferred);
    }
    switch (error) {
      case ERROR_SUCCESS:
      case ERROR_PIPE_CONNECTED:
        return true;
      case ERROR_CANCELLED:
        return false;
      case ERROR_NO_DATA:
        // It opened the pipe before the server listened and is gone already:
        // the instance is still its, till it's disconnected.
        THROW_IF_WIN32_BOOL_FALSE(DisconnectNamedPipe(pipe));
        break;
      default:
        THROW_WIN32(error);
    }
  }
}

// Who is on the other end: its executable and whether its token is elevated.
// What can't be read counts as "no": an image that isn't there is no tray, a
// token that can't be opened isn't proof of an administrator.
PipeClient QueryPipeClient(HANDLE pipe, ULONG* processId) {
  PipeClient client;
  *processId = 0;
  if (!GetNamedPipeClientProcessId(pipe, processId)) {
    return client;
  }
  // The handle keeps the process object, and so its id, from being reused
  // while we look at it.
  wil::unique_handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, *processId));
  if (!process) {
    return client;
  }
  std::wstring image(32768, L'\0');
  DWORD size = static_cast<DWORD>(image.size());
  if (QueryFullProcessImageNameW(process.get(), 0, image.data(), &size)) {
    image.resize(size);
    client.image = std::move(image);
  }
  // The same process, as `process` holds its id; a handle of its own, that
  // outlives the request, with the one right it's for.
  if (HANDLE waitable = OpenProcess(SYNCHRONIZE, FALSE, *processId); waitable != nullptr) {
    client.process = ProcessRef(waitable, [](void* handle) { CloseHandle(handle); });
  }
  wil::unique_handle token;
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  if (!OpenProcessToken(process.get(), TOKEN_QUERY, &token)) {
    return client;
  }
  if (GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof elevation, &returned)) {
    client.elevated = elevation.TokenIsElevated != 0;
  }
  // Whose it is: TOKEN_USER and the SID after it, in one buffer.
  DWORD needed = 0;
  GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed);
  if (needed >= sizeof(TOKEN_USER) && needed <= 1024) {
    std::vector<std::byte> buffer(needed);
    char* text = nullptr;
    if (GetTokenInformation(token.get(), TokenUser, buffer.data(), needed, &needed) &&
        ConvertSidToStringSidA(reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid, &text)) {
      const wil::unique_hlocal owned(text);
      client.sid = text;
    }
  }
  return client;
}

// Reads one whole pipe message. In message mode a message longer than the
// read buffer does not arrive in one ReadFile: the read completes with
// ERROR_MORE_DATA and the rest has to be read on — without this loop any
// request over kPipeBufferSize (a real sing-box config easily is) failed and
// the client just saw the connection close.
std::string ReadMessage(HANDLE pipe, HANDLE stopEvent, DWORD limit) {
  std::array<char, sovereign::ipc::kPipeBufferSize> buffer{};
  std::string message;
  for (;;) {
    PipeIo read;
    if (!ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), nullptr, read.Overlapped())) {
      const DWORD error = GetLastError();
      THROW_WIN32_IF(error, error != ERROR_IO_PENDING && error != ERROR_MORE_DATA);
    }
    DWORD bytesRead = 0;
    const DWORD error = read.Finish(pipe, stopEvent, limit, &bytesRead);
    THROW_WIN32_IF(error, error != ERROR_SUCCESS && error != ERROR_MORE_DATA);
    message.append(buffer.data(), bytesRead);
    if (error == ERROR_SUCCESS) {
      return message;
    }
    THROW_WIN32_IF(ERROR_MESSAGE_EXCEEDS_MAX_SIZE,
                   message.size() > sovereign::ipc::kMaxMessageBytes);
  }
}

void WriteMessage(HANDLE pipe, HANDLE stopEvent, DWORD limit, const std::string& message) {
  PipeIo write;
  if (!WriteFile(pipe, message.data(), static_cast<DWORD>(message.size()), nullptr, write.Overlapped())) {
    THROW_LAST_ERROR_IF(GetLastError() != ERROR_IO_PENDING);
  }
  DWORD bytesWritten = 0;
  const DWORD error = write.Finish(pipe, stopEvent, limit, &bytesWritten);
  THROW_IF_WIN32_ERROR(error);
}

// A write ends once the answer is in the pipe's buffer, not once the client has
// it, and DisconnectNamedPipe throws away what it hasn't read. So its end is
// waited for: it closes the pipe when it has read the answer, and the read here
// fails with that. Not FlushFileBuffers: that one has no limit and can't be
// called off, and a client that doesn't read held the only instance with it.
void WaitForClientToLeave(HANDLE pipe, HANDLE stopEvent, DWORD limit) {
  PipeIo read;
  char byte = 0;
  if (!ReadFile(pipe, &byte, 1, nullptr, read.Overlapped()) && GetLastError() != ERROR_IO_PENDING) {
    return;
  }
  DWORD bytesRead = 0;
  read.Finish(pipe, stopEvent, limit, &bytesRead);
}

}  // namespace

PipeServer::PipeServer(std::wstring pipeName, RequestHandler handler, std::optional<std::wstring> trustedClientImage,
                       std::chrono::milliseconds clientLimit)
    : pipeName_(std::move(pipeName)),
      handler_(std::move(handler)),
      trustedClientImage_(std::move(trustedClientImage)),
      clientLimit_(static_cast<DWORD>(clientLimit.count())) {}

void PipeServer::Run(const std::stop_token& stopToken) {
  wil::unique_event_nothrow stopEvent;
  THROW_IF_FAILED(stopEvent.create(wil::EventOptions::ManualReset));

  std::stop_callback signalStop(stopToken,
                                 [&] { SetEvent(stopEvent.get()); });

  // The service is the VPN: a pipe that can't be made or listened on - its name
  // is taken, the instance broke - leaves the tray without answers for a while,
  // and is no reason to end the process and the box in it.
  constexpr DWORD kFirstPauseMs = 500;
  constexpr DWORD kLongestPauseMs = 30'000;
  DWORD pause = kFirstPauseMs;
  while (!stopToken.stop_requested()) {
    try {
      const wil::unique_hfile pipe = CreatePipeInstance(pipeName_);
      while (!stopToken.stop_requested() && WaitForClient(pipe.get(), stopEvent.get())) {
        pause = kFirstPauseMs;
        Serve(pipe.get(), stopEvent.get());
        THROW_IF_WIN32_BOOL_FALSE(DisconnectNamedPipe(pipe.get()));
      }
      return;
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("the control pipe isn't served, again in %lu ms", pause);
    }
    WaitForSingleObject(stopEvent.get(), pause);
    pause = std::min(pause * 2, kLongestPauseMs);
  }
}

void PipeServer::Serve(HANDLE pipe, HANDLE stopEvent) {
  try {
    // Before reading a byte: a client that isn't allowed doesn't get to hold
    // the single instance with a half-sent message either.
    ULONG clientProcess = 0;
    const PipeClient client = QueryPipeClient(pipe, &clientProcess);
    if (!IsAllowedPipeClient(client, trustedClientImage_)) {
      LOG_WIN32_MSG(ERROR_ACCESS_DENIED, "pipe client %lu refused: not the tray, not elevated", clientProcess);
      return;
    }
    const std::string request = ReadMessage(pipe, stopEvent, clientLimit_);
    WriteMessage(pipe, stopEvent, clientLimit_, handler_(request, client));
    WaitForClientToLeave(pipe, stopEvent, clientLimit_);
  } catch (...) {
    // One bad client must not take the server down; the instance is reset by
    // Run's DisconnectNamedPipe. WIL reports it to ETW (trace.h, keyword
    // kFailures) with the HRESULT - there is no console under SCM.
    LOG_CAUGHT_EXCEPTION_MSG("pipe client request failed");
  }
}

}  // namespace sovereign::service
