// The client's ssh key in Windows' key storage and the agent ssh gets it through (ssh_agent.h): a
// test key of its own (the software storage, never the TPM, deleted after), the agent's answers over
// its pipe, signatures checked with the key's public half - and, where Windows has OpenSSH, by
// ssh-add and ssh-keygen themselves.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <bcrypt.h>
#include <wil/resource.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include "check.h"
#include "ssh_agent.h"
#include "ssh_run.h"
#include "ssh_wire.h"

namespace {

using namespace sovereign::tray;

std::optional<std::string_view> Take(std::string_view& rest) {
  if (rest.size() < 4) {
    return std::nullopt;
  }
  std::uint32_t size = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    size = (size << 8) | static_cast<std::uint8_t>(rest[i]);
  }
  rest.remove_prefix(4);
  if (size > rest.size()) {
    return std::nullopt;
  }
  const std::string_view out = rest.substr(0, size);
  rest.remove_prefix(size);
  return out;
}

std::string Number32(std::uint32_t n) {
  return {static_cast<char>((n >> 24) & 0xFF), static_cast<char>((n >> 16) & 0xFF), static_cast<char>((n >> 8) & 0xFF),
          static_cast<char>(n & 0xFF)};
}

// A message over the pipe and its answer, both framed by their length.
bool Send(HANDLE pipe, std::string_view message) {
  const std::string framed = SshString(message);
  DWORD put = 0;
  return WriteFile(pipe, framed.data(), static_cast<DWORD>(framed.size()), &put, nullptr) && put == framed.size();
}

bool ReadAll(HANDLE pipe, char* data, DWORD size) {
  DWORD at = 0;
  while (at < size) {
    DWORD got = 0;
    if (!ReadFile(pipe, data + at, size - at, &got, nullptr) || got == 0) {
      return false;
    }
    at += got;
  }
  return true;
}

std::optional<std::string> Receive(HANDLE pipe) {
  std::array<char, 4> head{};
  if (!ReadAll(pipe, head.data(), 4)) {
    return std::nullopt;
  }
  std::string_view view(head.data(), head.size());
  std::uint32_t size = 0;
  for (const char c : view) {
    size = (size << 8) | static_cast<std::uint8_t>(c);
  }
  if (size == 0 || size > kAgentMaxMessage) {
    return std::nullopt;
  }
  std::string message(size, '\0');
  if (!ReadAll(pipe, message.data(), size)) {
    return std::nullopt;
  }
  return message;
}

std::optional<std::string> Ask(HANDLE pipe, std::string_view message) {
  if (!Send(pipe, message)) {
    return std::nullopt;
  }
  return Receive(pipe);
}

wil::unique_hfile Connect(const std::wstring& pipe) {
  return wil::unique_hfile(
      CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
}

std::string SignRequest(std::string_view blob, std::string_view data) {
  return std::string(1, static_cast<char>(kAgentSignRequest)) + SshString(blob) + SshString(data) + Number32(0);
}

// An mpint's number as 32 bytes, as BCrypt takes r and s.
std::optional<std::string> Fixed32(std::string_view mpint) {
  while (!mpint.empty() && mpint.front() == '\0') {
    mpint.remove_prefix(1);
  }
  if (mpint.size() > 32) {
    return std::nullopt;
  }
  return std::string(32 - mpint.size(), '\0') + std::string(mpint);
}

// The agent's signature checked with the key's blob, apart from the agent: RFC 5656's encoding,
// ECDSA over SHA-256 of the data.
bool Verifies(std::string_view blob, std::string_view data, std::string_view signature) {
  std::string_view key = blob;
  const auto type = Take(key);
  const auto curve = Take(key);
  const auto point = Take(key);
  if (!type || *type != kOwnKeyType || !curve || *curve != "nistp256" || !point || point->size() != 65) {
    return false;
  }
  std::string_view sig = signature;
  const auto sigType = Take(sig);
  const auto inner = Take(sig);
  if (!sigType || *sigType != kOwnKeyType || !inner || !sig.empty()) {
    return false;
  }
  std::string_view numbers = *inner;
  const auto r = Take(numbers);
  const auto s = Take(numbers);
  if (!r || !s || !numbers.empty()) {
    return false;
  }
  const auto fixedR = Fixed32(*r);
  const auto fixedS = Fixed32(*s);
  if (!fixedR || !fixedS) {
    return false;
  }
  std::string rs = *fixedR + *fixedS;

  std::string publicBlob(sizeof(BCRYPT_ECCKEY_BLOB), '\0');
  const BCRYPT_ECCKEY_BLOB head{BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32};
  std::memcpy(publicBlob.data(), &head, sizeof head);
  publicBlob.append(point->substr(1));
  wil::unique_bcrypt_key handle;
  if (!BCRYPT_SUCCESS(BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, nullptr, BCRYPT_ECCPUBLIC_BLOB, handle.put(),
                                          reinterpret_cast<PUCHAR>(publicBlob.data()),
                                          static_cast<ULONG>(publicBlob.size()), 0))) {
    return false;
  }
  std::string input(data);
  std::array<UCHAR, 32> hash{};
  if (!BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(input.data()),
                                 static_cast<ULONG>(input.size()), hash.data(), static_cast<ULONG>(hash.size())))) {
    return false;
  }
  return BCRYPT_SUCCESS(BCryptVerifySignature(handle.get(), nullptr, hash.data(), static_cast<ULONG>(hash.size()),
                                              reinterpret_cast<PUCHAR>(rs.data()), static_cast<ULONG>(rs.size()), 0));
}

// The user's own agent, played: one connection, its keys "their key" and the client's own again,
// a signature of its own, a success for anything else - and what it was asked, kept.
class FakeUpstream {
 public:
  FakeUpstream(std::wstring name, std::string ownBlob) : name_(std::move(name)), ownBlob_(std::move(ownBlob)) {
    pipe_.reset(CreateNamedPipeW(name_.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1,
                                 65536, 65536, 0, nullptr));
    thread_ = std::thread([this] { Run(); });
  }
  ~FakeUpstream() {
    if (thread_.joinable()) {
      thread_.join();
    }
  }
  FakeUpstream(const FakeUpstream&) = delete;
  FakeUpstream& operator=(const FakeUpstream&) = delete;
  FakeUpstream(FakeUpstream&&) = delete;
  FakeUpstream& operator=(FakeUpstream&&) = delete;

  // Its connection, if none came (the agent never asked it): one of ours, so the thread ends.
  void Join() {
    wil::unique_hfile poke(CreateFileW(name_.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
    poke.reset();
    thread_.join();
  }
  [[nodiscard]] const std::vector<int>& Asked() const { return asked_; }

 private:
  void Run() {
    if (!pipe_.is_valid() || (!ConnectNamedPipe(pipe_.get(), nullptr) && GetLastError() != ERROR_PIPE_CONNECTED)) {
      return;
    }
    while (const auto message = Receive(pipe_.get())) {
      const auto type = static_cast<std::uint8_t>(message->front());
      asked_.push_back(type);
      std::string answer;
      if (type == kAgentRequestIdentities) {
        answer = IdentitiesAnswer({{"their key", "theirs"}, {ownBlob_, "the client's, again"}});
      } else if (type == kAgentSignRequest) {
        answer = SignResponse("their signature");
      } else {
        answer = std::string(1, '\x06');  // SSH_AGENT_SUCCESS
      }
      if (!Send(pipe_.get(), answer)) {
        break;
      }
    }
  }

  std::wstring name_;
  std::string ownBlob_;
  wil::unique_hfile pipe_;
  std::vector<int> asked_;
  std::thread thread_;
};

void TestKey(const KeyPlace& place, std::string& blob) {
  DeleteOwnKey(place);  // a run that died before its end
  CHECK(OwnKeyBlob(place, false).empty());
  blob = OwnKeyBlob(place, true);
  CHECK(!blob.empty());
  CHECK(OwnKeyBlob(place, false) == blob);  // the same key, found again
  CHECK(OwnKeyBlob(place, true) == blob);   // not made anew
  CHECK(AuthorizedKeyLine(blob).starts_with("ecdsa-sha2-nistp256 AAAA"));
}

void TestAgent(const KeyPlace& place, const std::string& blob) {
  const std::wstring upstreamName = L"\\\\.\\pipe\\sovereign-test-upstream-" + std::to_wstring(GetCurrentProcessId());
  SetEnvironmentVariableW(L"SSH_AUTH_SOCK", upstreamName.c_str());
  FakeUpstream upstream(upstreamName, blob);
  {
    SshAgent agent(place);
    CHECK(agent.Pipe().starts_with(L"\\\\.\\pipe\\sovereign-agent-") && agent.Pipe().size() == 25 + 32);
    agent.Admit(GetCurrentProcessId());
    wil::unique_hfile pipe = Connect(agent.Pipe());
    CHECK(pipe.is_valid());

    // The client's key first, then the user's own agent's - the client's not twice.
    const auto identities = Ask(pipe.get(), std::string(1, static_cast<char>(kAgentRequestIdentities)));
    const auto list = identities ? ParseIdentitiesAnswer(*identities) : std::nullopt;
    CHECK(list && list->size() == 2);
    if (list && list->size() == 2) {
      CHECK((*list)[0].blob == blob && (*list)[0].comment == "Sovereign");
      CHECK((*list)[1].blob == "their key" && (*list)[1].comment == "theirs");
    }

    // Signed by the key in the storage, and the signature holds - for that data only.
    const std::string data = "session id and the userauth request, as ssh signs them";
    const auto signed1 = Ask(pipe.get(), SignRequest(blob, data));
    CHECK(signed1 && signed1->front() == kAgentSignResponse);
    if (signed1 && signed1->size() > 1) {
      std::string_view rest = std::string_view(*signed1).substr(1);
      const auto signature = Take(rest);
      CHECK(signature && rest.empty() && Verifies(blob, data, *signature));
      CHECK(signature && !Verifies(blob, data + ".", *signature));
    }

    // Another key's signature and a message it doesn't know: the user's agent answers them.
    const auto theirs = Ask(pipe.get(), SignRequest("their key", data));
    CHECK(theirs && *theirs == SignResponse("their signature"));
    const std::string bind = std::string(1, '\x1b') + SshString("session-bind@openssh.com");
    const auto bound = Ask(pipe.get(), bind);
    CHECK(bound && *bound == std::string(1, '\x06'));
    // A message that isn't one: nothing signed, the connection still answers.
    const auto broken = Ask(pipe.get(), std::string(1, static_cast<char>(kAgentSignRequest)) + "x");
    CHECK(broken && *broken == SignResponse("their signature"));  // on to the user's agent, as it came
  }
  upstream.Join();
  CHECK((upstream.Asked() == std::vector<int>{kAgentRequestIdentities, kAgentSignRequest, 0x1b, kAgentSignRequest}));

  // No agent of the user's: the client's key alone, the rest a failure.
  const std::wstring none = L"\\\\.\\pipe\\sovereign-test-none-" + std::to_wstring(GetCurrentProcessId());
  SetEnvironmentVariableW(L"SSH_AUTH_SOCK", none.c_str());
  {
    SshAgent agent(place);
    agent.Admit(GetCurrentProcessId());
    wil::unique_hfile pipe = Connect(agent.Pipe());
    const auto identities = Ask(pipe.get(), std::string(1, static_cast<char>(kAgentRequestIdentities)));
    const auto list = identities ? ParseIdentitiesAnswer(*identities) : std::nullopt;
    CHECK(list && list->size() == 1 && list->front().blob == blob);
    const auto theirs = Ask(pipe.get(), SignRequest("their key", "data"));
    CHECK(theirs && *theirs == AgentFailureMessage());
  }

  // A process that isn't the one admitted: cut off unanswered.
  {
    SshAgent agent(place);
    agent.Admit(4);  // System's
    wil::unique_hfile pipe = Connect(agent.Pipe());
    CHECK(pipe.is_valid());
    CHECK(!Ask(pipe.get(), std::string(1, static_cast<char>(kAgentRequestIdentities))));
  }

  // One never admitted, the agent gone meanwhile: it doesn't wait out its 10 s.
  {
    const auto began = std::chrono::steady_clock::now();
    wil::unique_hfile pipe;
    {
      SshAgent agent(place);
      pipe = Connect(agent.Pipe());
      CHECK(pipe.is_valid());
      CHECK(Send(pipe.get(), std::string(1, static_cast<char>(kAgentRequestIdentities))));
    }
    CHECK(std::chrono::steady_clock::now() - began < std::chrono::seconds(5));
    CHECK(!Receive(pipe.get()));
  }
}

// A signature through the agent alone, checked: for the key in the TPM.
void TestSigning(const KeyPlace& place, const std::string& blob) {
  SshAgent agent(place);
  agent.Admit(GetCurrentProcessId());
  wil::unique_hfile pipe = Connect(agent.Pipe());
  const std::string data = "signed in the TPM";
  const auto answer = Ask(pipe.get(), SignRequest(blob, data));
  CHECK(answer && answer->size() > 1 && answer->front() == kAgentSignResponse);
  if (answer && answer->size() > 1) {
    std::string_view rest = std::string_view(*answer).substr(1);
    const auto signature = Take(rest);
    CHECK(signature && Verifies(blob, data, *signature));
  }
}

// OpenSSH's own tools through the agent, each admitted as it starts: ssh-add lists the key,
// ssh-keygen signs with it (it has only the public half) and checks the signature.
void TestOpenSsh(const KeyPlace& place, const std::string& blob) {
  const std::wstring sshAdd = OpenSshTool(L"ssh-add.exe");
  std::error_code error;
  if (!std::filesystem::is_regular_file(sshAdd, error)) {
    std::cout << "no OpenSSH in Windows here: ssh-add and ssh-keygen not tried\n";
    return;
  }
  const std::string line = AuthorizedKeyLine(blob);
  const std::string typeAndKey = line.substr(0, line.rfind(' '));
  const auto withAgent = [&place](const std::wstring& exe, const std::vector<std::string>& args, std::string_view input) {
    SshAgent agent(place);
    return RunProcess(exe, args, 30, input, {}, {{L"SSH_AUTH_SOCK", agent.Pipe()}},
                      [&agent](unsigned long processId) { agent.Admit(processId); });
  };

  const SshResult listed = withAgent(sshAdd, {"-L"}, {});
  CHECK(listed.exitCode == 0 && listed.output.find(typeAndKey + " Sovereign") != std::string::npos);
  if (listed.exitCode != 0) {
    std::cerr << "ssh-add -L: " << listed.exitCode << " " << listed.output << listed.error << "\n";
  }

  const std::filesystem::path folder =
      std::filesystem::temp_directory_path(error) / ("sov-agent-test-" + std::to_string(GetCurrentProcessId()));
  std::filesystem::remove_all(folder, error);
  std::filesystem::create_directories(folder, error);
  const std::filesystem::path pub = folder / "key.pub";
  const std::filesystem::path file = folder / "data.txt";
  const std::string data = "what was signed\n";
  std::ofstream(pub, std::ios::binary) << typeAndKey << " Sovereign\n";
  std::ofstream(file, std::ios::binary) << data;

  const SshResult signedFile = withAgent(OpenSshTool(L"ssh-keygen.exe"),
                                         {"-Y", "sign", "-f", pub.string(), "-n", "sovereign-test", file.string()}, {});
  std::filesystem::path sig = file;
  sig += ".sig";
  CHECK(signedFile.exitCode == 0 && std::filesystem::is_regular_file(sig, error));
  if (signedFile.exitCode != 0) {
    std::cerr << "ssh-keygen -Y sign: " << signedFile.exitCode << " " << signedFile.output << signedFile.error << "\n";
  }
  const SshResult checked = RunProcess(OpenSshTool(L"ssh-keygen.exe"),
                                       {"-Y", "check-novalidate", "-n", "sovereign-test", "-s", sig.string()}, 30, data);
  CHECK(checked.exitCode == 0 &&
        (checked.output + checked.error).find("Good \"sovereign-test\" signature") != std::string::npos);
  if (checked.exitCode != 0) {
    std::cerr << "ssh-keygen -Y check-novalidate: " << checked.exitCode << " " << checked.output << checked.error
              << "\n";
  }
  const SshResult forged = RunProcess(OpenSshTool(L"ssh-keygen.exe"),
                                      {"-Y", "check-novalidate", "-n", "sovereign-test", "-s", sig.string()}, 30,
                                      "what wasn't signed\n");
  CHECK(forged.exitCode != 0);
  std::filesystem::remove_all(folder, error);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  const KeyPlace place{.name = L"Sovereign SSH test " + std::to_wstring(GetCurrentProcessId()), .tpm = false};
  try {
    std::string blob;
    TestKey(place, blob);
    if (!blob.empty()) {
      TestAgent(place, blob);
      TestOpenSsh(place, blob);
    }
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    DeleteOwnKey(place);
    return 1;
  }
  CHECK(DeleteOwnKey(place));
  CHECK(OwnKeyBlob(place, false).empty() && !DeleteOwnKey(place));
  // The same in the TPM where there is one (else the software storage again): made, signing, gone.
  const KeyPlace tpm{.name = L"Sovereign SSH test TPM " + std::to_wstring(GetCurrentProcessId()), .tpm = true};
  try {
    std::string blob;
    TestKey(tpm, blob);
    if (!blob.empty()) {
      TestSigning(tpm, blob);
    }
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    DeleteOwnKey(tpm);
    return 1;
  }
  CHECK(DeleteOwnKey(tpm));
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
