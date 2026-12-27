#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ssh_run.h"

#include <windows.h>

#include <shellapi.h>
#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <mutex>
#include <optional>
#include <sstream>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "own_flow.h"
#include "settings.h"
#include "ssh_agent.h"
#include "ssh_wire.h"

namespace sovereign::tray {

namespace {

constexpr std::size_t kMaxOutput = std::size_t{256} * 1024;
constexpr std::size_t kMaxLine = std::size_t{64} * 1024;
constexpr wchar_t kAskpassVariable[] = L"SOVEREIGN_ASKPASS";

// Reads a pipe to its end on a thread of its own: two full pipes would stop the child.
// `into` keeps the first 256 KB; `onLine`, if any, gets every whole line however long it runs - not
// one the end cut off before its '\n' (the install counts lines to go on from after a cut).
void Drain(HANDLE pipe, std::string& into, const SshLine& onLine) {
  char buffer[4096];
  DWORD got = 0;
  std::string line;
  while (ReadFile(pipe, buffer, sizeof buffer, &got, nullptr) && got > 0) {
    const std::string_view chunk(buffer, got);
    if (into.size() < kMaxOutput) {
      into.append(chunk.substr(0, std::min<std::size_t>(chunk.size(), kMaxOutput - into.size())));
    }
    if (!onLine) {
      continue;
    }
    for (const char c : chunk) {
      if (c == '\n') {
        try {
          onLine(line);
        } catch (...) {  // that line's loss: out of this thread it would be the program's end
          LOG_CAUGHT_EXCEPTION_MSG("a line of ssh's was lost");
        }
        line.clear();
      } else if (line.size() < kMaxLine) {
        line.push_back(c);
      }
    }
  }
}

std::string Utf8(std::wstring_view text) {
  if (text.empty()) {
    return {};
  }
  const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  std::string out(static_cast<std::size_t>(std::max(size, 0)), '\0');
  if (size > 0) {
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
  }
  return out;
}

std::wstring ExePath() {
  std::wstring path(MAX_PATH, L'\0');
  for (;;) {
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (n == 0) {
      return {};
    }
    if (n < path.size()) {
      path.resize(n);
      return path;
    }
    path.resize(path.size() * 2);
  }
}

std::wstring Variable(const wchar_t* name) {
  const DWORD size = GetEnvironmentVariableW(name, nullptr, 0);
  if (size == 0) {
    return {};
  }
  std::wstring value(size, L'\0');
  const DWORD n = GetEnvironmentVariableW(name, value.data(), size);
  value.resize(n < size ? n : 0);
  return value;
}

// "NAME=value" -> "NAME" (a leading '=' is part of names like "=C:").
std::wstring_view NameOf(std::wstring_view entry) {
  const std::size_t equals = entry.find(L'=', 1);
  return entry.substr(0, equals);
}

bool SameName(std::wstring_view a, std::wstring_view b) {
  return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) ==
         CSTR_EQUAL;
}

// This process's environment with `changes` made, as CreateProcessW takes it: sorted, each ended by
// a zero, a zero after the last.
std::wstring EnvironmentBlock(const std::vector<EnvChange>& changes) {
  std::vector<std::wstring> entries;
  if (const wil::unique_environstrings_ptr own{GetEnvironmentStringsW()}) {
    for (const wchar_t* entry = own.get(); *entry != L'\0'; entry += wcslen(entry) + 1) {
      const std::wstring_view text(entry);
      const bool changed = std::any_of(changes.begin(), changes.end(),
                                       [&text](const EnvChange& change) { return SameName(NameOf(text), change.first); });
      if (!changed) {
        entries.emplace_back(text);
      }
    }
  }
  for (const auto& [name, value] : changes) {
    if (!value.empty()) {
      std::wstring entry;
      entry.reserve(name.size() + 1 + value.size());
      entry.append(name).append(L"=").append(value);
      entries.push_back(std::move(entry));
    }
  }
  std::sort(entries.begin(), entries.end(), [](const std::wstring& a, const std::wstring& b) {
    const std::wstring_view left = NameOf(a);
    const std::wstring_view right = NameOf(b);
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(), static_cast<int>(right.size()),
                                TRUE) == CSTR_LESS_THAN;
  });
  // A password may be among them: the block made in one piece (the caller zeroes it), the parts zeroed.
  std::size_t size = 1;
  for (const std::wstring& entry : entries) {
    size += entry.size() + 1;
  }
  std::wstring block;
  block.reserve(size);
  for (std::wstring& entry : entries) {
    block += entry;
    block.push_back(L'\0');
    SecureZeroMemory(entry.data(), entry.size() * sizeof(wchar_t));
  }
  block.push_back(L'\0');
  return block;
}

std::filesystem::path SshFolder() {
  std::error_code error;
  std::filesystem::path folder = DataDir() / L"ssh";
  std::filesystem::create_directories(folder, error);
  return folder;
}

std::string ReadText(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  if (!file) {
    return {};
  }
  std::ostringstream text;
  text << file.rdbuf();
  return text.str();
}

}  // namespace

std::wstring OpenSshTool(std::wstring_view name) {
  wchar_t system[MAX_PATH];
  const UINT n = GetSystemDirectoryW(system, MAX_PATH);
  return n > 0 && n < MAX_PATH ? std::wstring(system, n) + L"\\OpenSSH\\" + std::wstring(name) : std::wstring(name);
}

SshResult RunProcess(const std::wstring& exe, const std::vector<std::string>& args, int timeoutSeconds,
                     std::string_view input, const SshLine& onLine, const std::vector<EnvChange>& env,
                     const std::function<void(unsigned long)>& started) {
  SshResult result;
  SECURITY_ATTRIBUTES inherit{sizeof inherit, nullptr, TRUE};
  wil::unique_handle outRead;
  wil::unique_handle outWrite;
  wil::unique_handle errRead;
  wil::unique_handle errWrite;
  wil::unique_handle in;  // the child's stdin: NUL, or the read end of a pipe we write `input` into
  wil::unique_handle inWrite;
  if (!CreatePipe(outRead.put(), outWrite.put(), &inherit, 0) || !CreatePipe(errRead.put(), errWrite.put(), &inherit, 0)) {
    return result;
  }
  SetHandleInformation(outRead.get(), HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(errRead.get(), HANDLE_FLAG_INHERIT, 0);
  if (input.empty()) {
    // stdin on NUL: nothing for it to ask, and it can't wait on one.
    in.reset(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit, OPEN_EXISTING, 0, nullptr));
    if (in.get() == INVALID_HANDLE_VALUE) {
      in.release();
      return result;
    }
  } else if (!CreatePipe(in.put(), inWrite.put(), &inherit, 0)) {
    return result;
  } else {
    SetHandleInformation(inWrite.get(), HANDLE_FLAG_INHERIT, 0);
  }
  // Only these three go to the child: another thread's pipes, made inheritable at the same moment,
  // stay out of it (one held open by it would never end that thread's reads).
  SIZE_T listSize = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &listSize);
  std::vector<std::byte> listStorage(listSize);
  auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(listStorage.data());
  if (list == nullptr || !InitializeProcThreadAttributeList(list, 1, 0, &listSize)) {
    return result;
  }
  const auto deleteList = wil::scope_exit([list] { DeleteProcThreadAttributeList(list); });
  HANDLE handles[] = {in.get(), outWrite.get(), errWrite.get()};
  if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, static_cast<PVOID>(handles), sizeof handles,
                                 nullptr, nullptr)) {
    return result;
  }
  STARTUPINFOEXW startup{};
  startup.StartupInfo.cb = sizeof startup;
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdInput = in.get();
  startup.StartupInfo.hStdOutput = outWrite.get();
  startup.StartupInfo.hStdError = errWrite.get();
  startup.lpAttributeList = list;
  std::wstring block;
  DWORD flags = CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
  if (!env.empty()) {
    block = EnvironmentBlock(env);
    flags |= CREATE_UNICODE_ENVIRONMENT;
  }
  std::wstring line = BuildCommandLine(exe, args);
  wil::unique_process_information process;
  const BOOL created = CreateProcessW(exe.c_str(), line.data(), nullptr, nullptr, TRUE, flags,
                                      block.empty() ? nullptr : block.data(), nullptr, &startup.StartupInfo, &process);
  SecureZeroMemory(block.data(), block.size() * sizeof(wchar_t));  // a password may be in it
  if (!created) {
    return result;
  }
  result.started = true;
  if (started) {
    started(process.dwProcessId);
  }
  outWrite.reset();  // ours closed: the reads end when the child's do
  errWrite.reset();
  in.reset();
  // The input written and its end closed on a thread: a pipe holds 4 KB, the child reads it as it goes.
  std::jthread feed;
  std::jthread out;
  std::jthread err;
  // A thread that doesn't start throws: the child gone first, or the ones that did would wait for it.
  auto unread = wil::scope_exit([&process] { TerminateProcess(process.hProcess, 255); });
  feed = std::jthread([&inWrite, input] {
    std::string_view rest = input;
    DWORD put = 0;
    while (!rest.empty() &&
           WriteFile(inWrite.get(), rest.data(), static_cast<DWORD>(std::min<std::size_t>(rest.size(), 65536)), &put, nullptr)) {
      rest.remove_prefix(put);
    }
    inWrite.reset();
  });
  const SshLine none;
  out = std::jthread([&outRead, &result, &onLine] { Drain(outRead.get(), result.output, onLine); });
  err = std::jthread([&errRead, &result, &none] { Drain(errRead.get(), result.error, none); });
  unread.release();
  if (WaitForSingleObject(process.hProcess, static_cast<DWORD>(std::max(1, timeoutSeconds)) * 1000) == WAIT_TIMEOUT) {
    TerminateProcess(process.hProcess, 255);
    WaitForSingleObject(process.hProcess, 5000);
    result.timedOut = true;
  }
  out.join();
  err.join();
  feed.join();  // the child gone: the write fails and the thread ends
  DWORD code = 0;
  if (GetExitCodeProcess(process.hProcess, &code)) {
    result.exitCode = static_cast<int>(code);
  }
  return result;
}

SshResult RunSsh(const OwnServer& server, const SshAuth& auth, std::string_view remote, int timeoutSeconds,
                 std::string_view input, const SshLine& onLine, std::string_view password) {
  const std::vector<std::string> args = SshArguments(server, auth, remote);
  if (args.empty()) {
    return {};
  }
  std::vector<EnvChange> env;
  if (!password.empty()) {
    // ssh asks this exe for the password (AnswerAskpass), whatever else is set for that.
    env = {{L"SSH_ASKPASS", ExePath()},
           {L"SSH_ASKPASS_REQUIRE", L"force"},
           {L"DISPLAY", L""},
           {kAskpassVariable, WidenUtf8(password)}};
  }
  // With keys: the client's own through an agent of its own (ssh_agent.h), for this ssh alone.
  std::optional<SshAgent> agent;
  std::function<void(unsigned long)> started;
  if (!auth.password) {
    agent.emplace();
    if (!agent->Pipe().empty()) {
      env.emplace_back(L"SSH_AUTH_SOCK", agent->Pipe());
      started = [&agent](unsigned long processId) { agent->Admit(processId); };
    }
  }
  SshResult result = RunProcess(OpenSshTool(L"ssh.exe"), args, timeoutSeconds, input, onLine, env, started);
  for (EnvChange& change : env) {
    SecureZeroMemory(change.second.data(), change.second.size() * sizeof(wchar_t));
  }
  return result;
}

std::string SshProblem(const SshResult& result) {
  if (!result.started) {
    return "Не удалось запустить ssh.exe (в Windows он ставится как «Клиент OpenSSH») или адрес не подходит";
  }
  if (result.exitCode == 0 && !result.timedOut) {
    return {};
  }
  return SshFailure(WithoutDebug(result.error), result.exitCode, result.timedOut);
}

// The key the client kept as a file up to 0.6.61 (unencrypted): offered while it's there, replaced
// by the one in the key storage the first time a server takes it (own_flow.h AddKeyScript).
constexpr wchar_t kOldKeyName[] = L"sovereign_ed25519";

std::string KnownHostsPath() { return Utf8((SshFolder() / L"known_hosts").wstring()); }

std::vector<std::string> SshIdentities() {
  std::vector<std::string> keys;
  std::error_code error;
  if (const std::wstring home = Variable(L"USERPROFILE"); !home.empty()) {
    for (const wchar_t* name : {L"id_ed25519", L"id_ecdsa", L"id_rsa"}) {
      const std::filesystem::path path = std::filesystem::path(home) / L".ssh" / name;
      if (std::filesystem::is_regular_file(path, error)) {
        keys.push_back(Utf8(path.wstring()));
      }
    }
  }
  const std::filesystem::path old = SshFolder() / kOldKeyName;
  if (std::filesystem::is_regular_file(old, error)) {
    keys.push_back(Utf8(old.wstring()));
  }
  return keys;
}

std::string OwnPublicKey() { return AuthorizedKeyLine(OwnKeyBlob({}, true)); }

void DropOldKey() {
  const std::filesystem::path old = SshFolder() / kOldKeyName;
  std::error_code error;
  std::filesystem::remove(old, error);
  std::filesystem::remove(std::filesystem::path(old).concat(L".pub"), error);
}

std::string HostKeyScan(const OwnServer& server, int timeoutSeconds) {
  if (!IsOwnHost(server.host) || server.host.front() == '-') {
    return {};
  }
  // A file per meeting: two servers met at once don't share one.
  const std::filesystem::path file = SshFolder() / std::format(L"met-{}.tmp", GetCurrentThreadId());
  std::error_code error;
  std::filesystem::create_directories(SshFolder(), error);
  std::filesystem::remove(file, error);
  const std::vector<std::string> args = HostKeyArguments(server, Utf8(file.wstring()), timeoutSeconds);
  if (args.empty()) {
    return {};
  }
  // Its exit is 255 (no way in was offered): the file says whether the key came.
  RunProcess(OpenSshTool(L"ssh.exe"), args, timeoutSeconds + 10);
  std::string text = ReadText(file);
  std::filesystem::remove(file, error);
  return text;
}

std::string HostFingerprint(std::string_view hostLine) {
  const std::string line = std::string(hostLine) + "\n";
  return FingerprintFrom(RunProcess(OpenSshTool(L"ssh-keygen.exe"), {"-l", "-f", "-"}, 15, line).output);
}

std::string ReadKnownHosts() { return ReadText(SshFolder() / L"known_hosts"); }

bool TrustHostKey(std::string_view hostLine) {
  static std::mutex mutex;  // two servers trusted at once: each adds to what the other wrote
  const std::scoped_lock lock(mutex);
  try {
    const std::filesystem::path path = SshFolder() / L"known_hosts";
    const std::string known = ReadText(path);
    std::error_code error;
    // There and not read (held by another program): written over it would forget every other server.
    if (known.empty() && std::filesystem::exists(path, error) && std::filesystem::file_size(path, error) != 0) {
      return false;
    }
    if (error && error != std::errc::no_such_file_or_directory) {
      return false;
    }
    WriteWhole(path, WithHostKey(known, hostLine));
    return true;
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("known_hosts not written");
    return false;
  }
}

int AnswerAskpass() {
  std::wstring password = Variable(kAskpassVariable);
  if (password.empty()) {
    return -1;
  }
  SetEnvironmentVariableW(kAskpassVariable, nullptr);
  // ssh's prompt is the argument: a password's prompt only ("root@host's password:", "Password:").
  std::wstring prompt;
  int count = 0;
  if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &count); argv != nullptr) {
    for (int i = 1; i < count; ++i) {
      prompt += argv[i];
      prompt.push_back(L' ');
    }
    LocalFree(static_cast<HLOCAL>(argv));
  }
  // "New password:" (an expired one to be changed, PAM) isn't answered with the old one.
  const bool asksPassword =
      prompt.find(L"assword") != std::wstring::npos && prompt.find(L"ew password") == std::wstring::npos;
  std::string answer = asksPassword ? Utf8(password) + "\n" : std::string();
  SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
  if (!asksPassword) {
    return 1;  // a question that isn't the password's (a host key's yes/no): no
  }
  const HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD put = 0;
  const bool written = out != nullptr && out != INVALID_HANDLE_VALUE &&
                       WriteFile(out, answer.data(), static_cast<DWORD>(answer.size()), &put, nullptr) &&
                       put == answer.size();
  SecureZeroMemory(answer.data(), answer.size());
  return written ? 0 : 1;
}

}  // namespace sovereign::tray
