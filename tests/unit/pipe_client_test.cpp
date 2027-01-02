// Whom the tray talks to on the service's control pipe (src/tray/pipe_client.h):
// a pipe made with an administrator's rights, as the service's is, gets the
// request; one a program of the user's made in its place gets not a byte of it,
// and is named. And for how long: a service that hangs doesn't hold the tray.
// Run elevated (CI) it sees both sides, otherwise the refusals.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <wil/resource.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <format>
#include <iostream>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "check.h"
#include "pipe_client.h"
#include "pipe_server.h"

namespace {

using sovereign::service::PipeClient;
using sovereign::service::PipeServer;
using sovereign::tray::kAnswerLimit;
using sovereign::tray::PipeStranger;
using sovereign::tray::RequestService;
using namespace std::chrono_literals;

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

// The service's server (pipe_server.h), answering "served", or `answer`.
struct Served {
  std::atomic<int> calls{0};
  std::atomic<std::size_t> received{0};  // bytes of the last request
  std::atomic<bool> hangs{false};        // it takes a request and doesn't answer while this is so
  std::jthread thread;
  explicit Served(const std::wstring& pipeName, std::string answer = "served") {
    // NOLINTNEXTLINE(bugprone-exception-escape)
    thread = std::jthread([this, pipeName, answer = std::move(answer)](const std::stop_token& stop) {
      PipeServer server(
          pipeName,
          [this, &answer, &stop](const std::string& request, const PipeClient&) {
            ++calls;
            received = request.size();
            while (hangs && !stop.stop_requested()) {
              Sleep(5);
            }
            return answer;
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
  const auto answer = RequestService(R"({"cmd":"ping"})", kAnswerLimit, name.c_str());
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
    CHECK(!RequestService(R"({"cmd":"seal","data":"c2VjcmV0"})", kAnswerLimit, name.c_str()));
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
  CHECK(!RequestService("{}", kAnswerLimit, name.c_str()));
  CHECK(!PipeStranger());
}

// A service that took the request and hung: given up on in time, and asked again once it's itself.
void TestHungService(const std::wstring& name) {
  Served served(name);
  served.hangs = true;
  const auto begun = std::chrono::steady_clock::now();
  CHECK(!RequestService("{}", 200ms, name.c_str()));
  const auto took = std::chrono::steady_clock::now() - begun;
  CHECK(took >= 190ms && took < 20s);
  CHECK(served.calls == 1);
  served.hangs = false;
  CHECK(RequestService("{}", kAnswerLimit, name.c_str()) == "served");
}

// Nobody reads the pipe: a request that doesn't fit its buffer can't even be written.
void TestUnreadRequest(const std::wstring& name) {
  const wil::unique_hfile pipe(CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX,
                                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0,
                                                nullptr));
  CHECK(pipe.is_valid());
  const auto begun = std::chrono::steady_clock::now();
  CHECK(!RequestService(std::string(std::size_t{1} << 20U, 'x'), 200ms, name.c_str()));
  CHECK(std::chrono::steady_clock::now() - begun < 20s);
  CHECK(!PipeStranger());  // it was the service's, by its owner
}

// As big as a message may be, both ways; one byte more isn't sent at all.
void TestBigMessages(const std::wstring& name) {
  const std::string most(sovereign::ipc::kMaxMessageBytes, 'x');
  const Served served(name, most);
  CHECK(RequestService(most, kAnswerLimit, name.c_str()) == most);
  CHECK(served.calls == 1 && served.received == most.size());
  CHECK(!RequestService(most + "x", kAnswerLimit, name.c_str()));
  CHECK(served.calls == 1);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    const std::wstring base = L"\\\\.\\pipe\\sovereign-pipe-client-test-" + std::to_wstring(GetCurrentProcessId());
    const bool administrators = MakesAdministratorsPipes();
    TestService(base + L"-service", administrators);
    TestStranger(base + L"-stranger");
    TestService(base + L"-after", administrators);
    if (administrators) {  // nothing is sent to a server of a user's
      TestHungService(base + L"-hung");
      TestUnreadRequest(base + L"-unread");
      TestBigMessages(base + L"-big");
    }
    std::cout << "pipe client tested " << (administrators ? "as an administrator" : "as a user") << "\n";
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
