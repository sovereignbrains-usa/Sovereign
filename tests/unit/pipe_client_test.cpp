// Whom the tray talks to on the service's control pipe (src/tray/pipe_client.h):
// a pipe made with an administrator's rights, as the service's is, gets the
// request; one a program of the user's made in its place gets not a byte of it,
// and is named. Run elevated (CI) it sees both sides, otherwise the refusals.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <wil/resource.h>

#include <atomic>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <format>
#include <iostream>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

#include "check.h"
#include "pipe_client.h"
#include "pipe_server.h"

namespace {

using sovereign::service::PipeClient;
using sovereign::service::PipeServer;
using sovereign::tray::PipeStranger;
using sovereign::tray::RequestService;

// Something of this process's token that begins with a SID's pointer (TOKEN_USER, TOKEN_OWNER).
std::vector<std::byte> TokenInformation(TOKEN_INFORMATION_CLASS what) {
  wil::unique_handle token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return {};
  }
  DWORD needed = 0;
  GetTokenInformation(token.get(), what, nullptr, 0, &needed);
  std::vector<std::byte> buffer(needed);
  if (needed == 0 || !GetTokenInformation(token.get(), what, buffer.data(), needed, &needed)) {
    return {};
  }
  return buffer;
}

std::wstring OwnSid() {
  const auto user = TokenInformation(TokenUser);
  wchar_t* text = nullptr;
  if (user.empty() || !ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid, &text)) {
    return {};
  }
  const wil::unique_hlocal owned(text);
  return text;
}

// Whether what this process makes belongs to the administrators, as the service's pipe does.
bool MakesAdministratorsPipes() {
  const auto owner = TokenInformation(TokenOwner);
  return !owner.empty() &&
         IsWellKnownSid(reinterpret_cast<const TOKEN_OWNER*>(owner.data())->Owner, WinBuiltinAdministratorsSid) != 0;
}

std::wstring OwnProgram() {
  std::wstring path(32768, L'\0');
  path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
  return std::filesystem::path(path).filename().wstring();
}

// The service's server (pipe_server.h), answering "served".
struct Served {
  std::atomic<int> calls{0};
  std::jthread thread;
  explicit Served(const std::wstring& pipeName) {
    thread = std::jthread([this, pipeName](const std::stop_token& stop) {  // NOLINT(bugprone-exception-escape)
      PipeServer server(
          pipeName,
          [this](const std::string&, const PipeClient&) {
            ++calls;
            return std::string("served");
          },
          std::nullopt);
      server.Run(stop);
    });
    // There once its name is: asked without opening it.
    for (int attempt = 0; attempt < 200 && !WaitNamedPipeW(pipeName.c_str(), 50); ++attempt) {
      Sleep(20);
    }
  }
};

// A pipe as a program without an administrator's rights makes it: its user's
// own. A client gets no more of it than the service's gives the tray
// (protocol.h kPipeClientAccess).
wil::unique_hfile UsersPipe(const std::wstring& pipeName) {
  const std::wstring sid = OwnSid();
  const std::wstring sddl =
      std::format(L"O:{}D:P(A;;{:#x};;;{})", sid, static_cast<unsigned long>(sovereign::ipc::kPipeClientAccess), sid);
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
    return {};
  }
  const wil::unique_hlocal owned(descriptor);
  SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
  return wil::unique_hfile(CreateNamedPipeW(pipeName.c_str(), PIPE_ACCESS_DUPLEX,
                                            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                            PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &attributes));
}

void TestService(const std::wstring& name, bool administrators) {
  const Served served(name);
  const auto answer = RequestService(R"({"cmd":"ping"})", name.c_str());
  if (administrators) {
    CHECK(answer == "served");
    CHECK(served.calls == 1);
    CHECK(!PipeStranger());
  } else {  // this test's own server is no service
    CHECK(!answer);
    CHECK(served.calls == 0);
    CHECK(PipeStranger() == OwnProgram());
  }
}

void TestStranger(const std::wstring& name) {
  {
    const wil::unique_hfile pipe = UsersPipe(name);
    CHECK(pipe.is_valid());
    CHECK(!RequestService(R"({"cmd":"seal","data":"c2VjcmV0"})", name.c_str()));
    CHECK(PipeStranger() == OwnProgram());
    // It came and went, and left nothing to read.
    CHECK(!ConnectNamedPipe(pipe.get(), nullptr) && GetLastError() == ERROR_NO_DATA);
    char buffer[64]{};
    DWORD read = 0;
    CHECK(!ReadFile(pipe.get(), buffer, sizeof buffer, &read, nullptr) && read == 0);

    // With a client's rights to the pipe there's no making one more of it.
    const wil::unique_hfile second(CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE,
                                                    PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nullptr));
    CHECK(!second.is_valid() && GetLastError() == ERROR_ACCESS_DENIED);
  }
  {  // A tray older than this service asks for GENERIC_WRITE, and gets in all the same.
    const wil::unique_hfile pipe = UsersPipe(name);
    const wil::unique_hfile older(
        CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
    CHECK(older.is_valid());
  }
  // Nobody there at all: no stranger either.
  CHECK(!RequestService("{}", name.c_str()));
  CHECK(!PipeStranger());
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    const std::wstring base = L"\\\\.\\pipe\\sovereign-pipe-client-test-" + std::to_wstring(GetCurrentProcessId());
    const bool administrators = MakesAdministratorsPipes();
    TestService(base + L"-service", administrators);
    TestStranger(base + L"-stranger");
    TestService(base + L"-after", administrators);
    std::cout << "pipe client tested " << (administrators ? "as an administrator" : "as a user") << "\n";
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
