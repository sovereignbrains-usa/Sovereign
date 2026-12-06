#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ssh_run.h"

#include <windows.h>

#include <shellapi.h>
#include <wil/resource.h>

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <sstream>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "own_flow.h"
#include "settings.h"

namespace sovereign::tray {

namespace {

constexpr std::size_t kMaxOutput = std::size_t{256} * 1024;
constexpr std::size_t kMaxLine = std::size_t{64} * 1024;
constexpr wchar_t kAskpassVariable[] = L"SOVEREIGN_ASKPASS";

// Reads a pipe to its end on a thread of its own: two full pipes would stop the child.
// `into` keeps the first 256 KB; `onLine`, if any, gets every line however long it runs.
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
        onLine(line);
        line.clear();
      } else if (line.size() < kMaxLine) {
        line.push_back(c);
      }
    }
  }
  if (onLine && !line.empty()) {
    onLine(line);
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
      std::wstring entry = name;
      entry.append(L"=").append(value);
      entries.push_back(std::move(entry));
    }
  }
  std::sort(entries.begin(), entries.end(), [](const std::wstring& a, const std::wstring& b) {
    const std::wstring_view left = NameOf(a);
    const std::wstring_view right = NameOf(b);
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(), static_cast<int>(right.size()),
                                TRUE) == CSTR_LESS_THAN;
  });
  std::wstring block;
  for (const std::wstring& entry : entries) {
    block += entry;
    block.push_back(L'\0');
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
                     std::string_view input, const SshLine& onLine, const std::vector<EnvChange>& env) {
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
  outWrite.reset();  // ours closed: the reads end when the child's do
  errWrite.reset();
  in.reset();
  // The input written and its end closed on a thread: a pipe holds 4 KB, the child reads it as it goes.
  std::thread feed([&inWrite, input] {
    std::string_view rest = input;
    DWORD put = 0;
    while (!rest.empty() &&
           WriteFile(inWrite.get(), rest.data(), static_cast<DWORD>(std::min<std::size_t>(rest.size(), 65536)), &put, nullptr)) {
      rest.remove_prefix(put);
    }
    inWrite.reset();
  });
  const SshLine none;
  std::thread out([&outRead, &result, &onLine] { Drain(outRead.get(), result.output, onLine); });
  std::thread err([&errRead, &result, &none] { Drain(errRead.get(), result.error, none); });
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
  SshResult result = RunProcess(OpenSshTool(L"ssh.exe"), args, timeoutSeconds, input, onLine, env);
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

// Its own name, not id_ed25519: ssh -v names keys by their file (own_flow.h ParseAuthLog), and the
// user's ~\.ssh\id_ed25519 would read the same.
constexpr wchar_t kOwnKeyName[] = L"sovereign_ed25519";

std::string OwnKeyPath() { return Utf8((SshFolder() / kOwnKeyName).wstring()); }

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
  const std::filesystem::path own = SshFolder() / kOwnKeyName;
  if (std::filesystem::is_regular_file(own, error)) {
    keys.push_back(Utf8(own.wstring()));
  }
  return keys;
}

std::string OwnPublicKey() {
  const std::filesystem::path key = SshFolder() / kOwnKeyName;
  std::error_code error;
  if (!std::filesystem::is_regular_file(key, error)) {
    const SshResult made = RunProcess(OpenSshTool(L"ssh-keygen.exe"),
                                      {"-q", "-t", "ed25519", "-N", "", "-C", "sovereign", "-f", Utf8(key.wstring())}, 30);
    if (made.exitCode != 0 || !std::filesystem::is_regular_file(key, error)) {
      return {};
    }
  }
  std::string text = ReadText(std::filesystem::path(key).concat(L".pub"));
  if (text.empty()) {  // the public half lost: it comes out of the private one
    text = RunProcess(OpenSshTool(L"ssh-keygen.exe"), {"-y", "-f", Utf8(key.wstring())}, 30).output;
  }
  // "ssh-ed25519 AAAA..." whatever its comment: the comment is the client's.
  std::istringstream words(text);
  std::string type;
  std::string blob;
  words >> type >> blob;
  if (type != "ssh-ed25519" || blob.empty()) {
    return {};
  }
  return type + " " + blob + " sovereign";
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

bool WriteKnownHosts(std::string_view text) {
  const std::filesystem::path path = SshFolder() / L"known_hosts";
  std::filesystem::path temporary = path;
  temporary += L".new";
  {
    std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
    if (!file || !file.write(text.data(), static_cast<std::streamsize>(text.size()))) {
      return false;
    }
  }
  return MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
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
  const bool asksPassword = prompt.find(L"assword") != std::wstring::npos;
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
