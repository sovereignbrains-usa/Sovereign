#pragma once

#include <windows.h>

#include <chrono>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>

#include "pipe_access.h"

namespace sovereign::service {

// Однопоточный echo-сервер именованного канала. Принимает один запрос за
// подключение, отвечает через handler и закрывает соединение. Приём нового
// клиента (ConnectNamedPipe) выполняется через overlapped I/O, чтобы
// std::stop_token мог прервать ожидание — без этого служба не смогла бы
// остановиться, пока не подключится клиент.
class PipeServer {
 public:
  // `client`: who sent it, as IsAllowedPipeClient saw it - seal/unseal serve
  // its user (seal.h).
  using RequestHandler = std::function<std::string(const std::string& request, const PipeClient& client)>;

  // `trustedClientImage`: the one program that may use the pipe besides
  // elevated processes (pipe_access.h); none - anyone the DACL lets in.
  // `clientLimit`: how long a client may keep the only instance waiting - for
  // the next part of its request, or for it to take its answer and leave. The
  // handler's own time isn't limited here.
  PipeServer(std::wstring pipeName, RequestHandler handler, std::optional<std::wstring> trustedClientImage = std::nullopt,
             std::chrono::milliseconds clientLimit = std::chrono::seconds(10));

  // Блокирует вызывающий поток до stopToken.stop_requested(). What goes wrong
  // with the pipe itself is tried again, not thrown.
  void Run(const std::stop_token& stopToken);

 private:
  // One connected client, from who it is to its answer; its failures stay here.
  void Serve(HANDLE pipe, HANDLE stopEvent);

  std::wstring pipeName_;
  RequestHandler handler_;
  std::optional<std::wstring> trustedClientImage_;
  DWORD clientLimit_;
};

}  // namespace sovereign::service
