#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ssh_agent.h"

#include <windows.h>

#include <bcrypt.h>
#include <ncrypt.h>
#include <sddl.h>
#include <wil/resource.h>
#include <wil/result.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "ssh_wire.h"

namespace sovereign::tray {

namespace {

constexpr DWORD kAdmitWaitMs = 10000;
constexpr std::wstring_view kPipePrefix = L"\\\\.\\pipe\\sovereign-agent-";
constexpr wchar_t kWindowsAgent[] = L"\\\\.\\pipe\\openssh-ssh-agent";

// A key and the storage it's in: the storage's handle kept while the key's is.
struct StoredKey {
  wil::unique_ncrypt_prov storage;
  wil::unique_ncrypt_key key;

  explicit operator bool() const { return key.is_valid(); }
};

std::vector<const wchar_t*> Storages(const KeyPlace& place) {
  if (place.tpm) {
    return {MS_PLATFORM_CRYPTO_PROVIDER, MS_KEY_STORAGE_PROVIDER};
  }
  return {MS_KEY_STORAGE_PROVIDER};
}

StoredKey OpenIn(const wchar_t* storage, const std::wstring& name) {
  StoredKey out;
  NCRYPT_PROV_HANDLE provider = 0;
  if (NCryptOpenStorageProvider(&provider, storage, 0) != ERROR_SUCCESS) {
    return {};
  }
  out.storage.reset(provider);
  NCRYPT_KEY_HANDLE key = 0;
  if (NCryptOpenKey(provider, &key, name.c_str(), 0, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) {
    return {};
  }
  out.key.reset(key);
  return out;
}

StoredKey MakeIn(const wchar_t* storage, const std::wstring& name) {
  StoredKey out;
  NCRYPT_PROV_HANDLE provider = 0;
  if (NCryptOpenStorageProvider(&provider, storage, 0) != ERROR_SUCCESS) {
    return {};
  }
  out.storage.reset(provider);
  NCRYPT_KEY_HANDLE key = 0;
  if (NCryptCreatePersistedKey(provider, &key, BCRYPT_ECDSA_P256_ALGORITHM, name.c_str(), 0, 0) != ERROR_SUCCESS) {
    return {};
  }
  out.key.reset(key);
  // Signing only, never out of the storage: what a new key is anyway, said so (a storage that
  // doesn't take one of these keeps its own default, which is the same).
  DWORD usage = NCRYPT_ALLOW_SIGNING_FLAG;
  (void)NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, reinterpret_cast<PBYTE>(&usage), sizeof usage, 0);
  DWORD exportPolicy = 0;
  (void)NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&exportPolicy),
                          sizeof exportPolicy, 0);
  if (NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) {
    return {};
  }
  return out;
}

StoredKey Find(const KeyPlace& place) {
  for (const wchar_t* storage : Storages(place)) {
    if (StoredKey found = OpenIn(storage, place.name)) {
      return found;
    }
  }
  return {};
}

std::mutex& MakeLock() {
  static std::mutex lock;
  return lock;
}

// The key, made when there's none and `make`: in the TPM if it takes it, else in the software storage.
StoredKey Get(const KeyPlace& place, bool make) {
  if (StoredKey found = Find(place)) {
    return found;
  }
  if (!make) {
    return {};
  }
  const std::scoped_lock lock(MakeLock());
  if (StoredKey found = Find(place)) {
    return found;
  }
  for (const wchar_t* storage : Storages(place)) {
    if (StoredKey made = MakeIn(storage, place.name)) {
      return made;
    }
  }
  return Find(place);  // another tray made it meanwhile
}

std::string BlobOf(NCRYPT_KEY_HANDLE key) {
  DWORD size = 0;
  if (NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, nullptr, 0, &size, 0) != ERROR_SUCCESS ||
      size < sizeof(BCRYPT_ECCKEY_BLOB)) {
    return {};
  }
  std::vector<BYTE> data(size);
  if (NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, data.data(), size, &size, 0) != ERROR_SUCCESS) {
    return {};
  }
  BCRYPT_ECCKEY_BLOB head{};
  std::memcpy(&head, data.data(), sizeof head);
  if (head.cbKey != 32 || size < sizeof head + 64) {
    return {};
  }
  std::string point(1, '\x04');
  point.append(reinterpret_cast<const char*>(data.data() + sizeof head), 64);
  return EcdsaKeyBlob(point);
}

// ecdsa-sha2-nistp256 signs SHA-256 of the data (RFC 5656 6.2.1).
std::string SignWith(NCRYPT_KEY_HANDLE key, std::string_view data) {
  std::string input(data);
  std::array<UCHAR, 32> hash{};
  if (!BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(input.data()),
                                 static_cast<ULONG>(input.size()), hash.data(), static_cast<ULONG>(hash.size())))) {
    return {};
  }
  std::array<BYTE, 64> rs{};
  DWORD got = 0;
  if (NCryptSignHash(key, nullptr, hash.data(), static_cast<DWORD>(hash.size()), rs.data(), static_cast<DWORD>(rs.size()),
                     &got, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS ||
      got != rs.size()) {
    return {};
  }
  return EcdsaSignatureBlob(std::string_view(reinterpret_cast<const char*>(rs.data()), rs.size()));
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

// "S-1-5-21-...": the user this process runs as.
std::wstring UserSid() {
  wil::unique_handle token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.put())) {
    return {};
  }
  DWORD size = 0;
  GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
  if (size < sizeof(TOKEN_USER)) {
    return {};
  }
  std::vector<std::byte> buffer(size);
  if (!GetTokenInformation(token.get(), TokenUser, buffer.data(), size, &size)) {
    return {};
  }
  TOKEN_USER user{};
  std::memcpy(&user, buffer.data(), sizeof user);
  LPWSTR text = nullptr;
  if (!ConvertSidToStringSidW(user.User.Sid, &text)) {
    return {};
  }
  std::wstring sid(text);
  LocalFree(text);
  return sid;
}

std::wstring RandomName() {
  std::array<UCHAR, 16> bytes{};
  if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
    return {};
  }
  std::wstring name(kPipePrefix);
  for (const UCHAR b : bytes) {
    name += std::format(L"{:02x}", b);
  }
  return name;
}

// Waits for the I/O or the stop: false when stopped (the I/O cancelled first) or failed.
bool Finish(HANDLE pipe, OVERLAPPED& overlapped, HANDLE stop, DWORD& done) {
  const std::array<HANDLE, 2> events = {overlapped.hEvent, stop};
  if (WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE, INFINITE) != WAIT_OBJECT_0) {
    CancelIoEx(pipe, &overlapped);
    GetOverlappedResult(pipe, &overlapped, &done, TRUE);
    return false;
  }
  return GetOverlappedResult(pipe, &overlapped, &done, FALSE) != FALSE;
}

// All of `size` read into `data` or written from it; false: the other end gone, or the stop.
bool Transfer(HANDLE pipe, HANDLE stop, bool write, char* data, DWORD size) {
  wil::unique_event_nothrow event;
  if (!event.try_create(wil::EventOptions::ManualReset, nullptr)) {
    return false;
  }
  DWORD at = 0;
  while (at < size) {
    OVERLAPPED overlapped{};
    overlapped.hEvent = event.get();
    event.ResetEvent();
    const BOOL begun = write ? WriteFile(pipe, data + at, size - at, nullptr, &overlapped)
                             : ReadFile(pipe, data + at, size - at, nullptr, &overlapped);
    if (!begun && GetLastError() != ERROR_IO_PENDING) {
      return false;
    }
    DWORD done = 0;
    if (!Finish(pipe, overlapped, stop, done) || done == 0) {
      return false;
    }
    at += done;
  }
  return true;
}

// A message as it comes: its length, then its type and body - those two returned.
std::optional<std::string> ReadMessage(HANDLE pipe, HANDLE stop) {
  std::array<char, 4> head{};
  if (!Transfer(pipe, stop, false, head.data(), static_cast<DWORD>(head.size()))) {
    return std::nullopt;
  }
  std::uint32_t size = 0;
  for (const char c : head) {
    size = (size << 8) | static_cast<std::uint8_t>(c);
  }
  if (size == 0 || size > kAgentMaxMessage) {
    return std::nullopt;
  }
  std::string message(size, '\0');
  if (!Transfer(pipe, stop, false, message.data(), size)) {
    return std::nullopt;
  }
  return message;
}

bool WriteMessage(HANDLE pipe, HANDLE stop, std::string_view message) {
  std::string framed = SshString(message);
  return Transfer(pipe, stop, true, framed.data(), static_cast<DWORD>(framed.size()));
}

// The user's own agent, for one connection of ssh's: met when first needed, held while it answers.
class Upstream {
 public:
  Upstream(const std::wstring& path, HANDLE stop) : path_(path), stop_(stop) {}

  std::optional<std::string> Ask(std::string_view message) {
    if (!tried_) {
      tried_ = true;
      if (!path_.empty()) {
        // Identification only: whoever holds that pipe can't act as the user through it.
        pipe_.reset(CreateFileW(path_.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
      }
    }
    if (!pipe_.is_valid()) {
      return std::nullopt;
    }
    std::optional<std::string> answer;
    if (WriteMessage(pipe_.get(), stop_, message)) {
      answer = ReadMessage(pipe_.get(), stop_);
    }
    if (!answer) {
      pipe_.reset();
    }
    return answer;
  }

 private:
  std::wstring path_;
  HANDLE stop_;
  bool tried_ = false;
  wil::unique_hfile pipe_;
};

}  // namespace

struct SshAgent::State {
  KeyPlace place;
  std::wstring pipe;
  std::wstring upstream;
  wil::unique_hlocal security;  // the pipe's: the user alone
  wil::unique_event_nothrow stop;
  wil::unique_event_nothrow admitted;
  std::atomic<DWORD> processId{0};
  std::thread listener;

  std::mutex keyLock;
  StoredKey key;
  std::string blob;
  bool looked = false;

  // The client's key's blob, looked for once: "" when there's none (it's made on the way in with a
  // password, OwnPublicKey - not here).
  std::string Blob() {
    const std::scoped_lock lock(keyLock);
    if (!looked) {
      looked = true;
      key = Get(place, false);
      blob = key ? BlobOf(key.key.get()) : std::string();
    }
    return blob;
  }

  std::string Sign(std::string_view data) {
    const std::scoped_lock lock(keyLock);
    return key ? SignWith(key.key.get(), data) : std::string();
  }

  wil::unique_hfile Instance(bool first) {
    SECURITY_ATTRIBUTES attributes{sizeof attributes, security.get(), FALSE};
    return wil::unique_hfile(CreateNamedPipeW(
        pipe.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, 65536,
        65536, 0, &attributes));
  }

  std::string Answer(Upstream& theirs, std::string_view message) {
    const auto type = static_cast<std::uint8_t>(message.front());
    if (type == kAgentRequestIdentities) {
      std::vector<AgentIdentity> identities;
      const std::string own = Blob();
      if (!own.empty()) {
        identities.push_back({own, std::string(kOwnKeyComment)});
      }
      if (const auto answer = theirs.Ask(message)) {
        if (auto list = ParseIdentitiesAnswer(*answer)) {
          for (AgentIdentity& identity : *list) {
            if (identity.blob != own) {
              identities.push_back(std::move(identity));
            }
          }
        }
      }
      return IdentitiesAnswer(identities);
    }
    if (type == kAgentSignRequest) {
      if (const auto request = ParseSignRequest(message); request && !request->blob.empty() && request->blob == Blob()) {
        const std::string signature = Sign(request->data);
        return signature.empty() ? AgentFailureMessage() : SignResponse(signature);
      }
    }
    const auto answer = theirs.Ask(message);
    return answer ? *answer : AgentFailureMessage();
  }

  // One connection: answered only when it's the admitted process's.
  void Serve(const wil::unique_hfile& connection) {
    ULONG client = 0;
    if (!GetNamedPipeClientProcessId(connection.get(), &client)) {
      return;
    }
    const std::array<HANDLE, 2> waits = {admitted.get(), stop.get()};
    if (WaitForMultipleObjects(static_cast<DWORD>(waits.size()), waits.data(), FALSE, kAdmitWaitMs) != WAIT_OBJECT_0 ||
        client != processId.load()) {
      return;
    }
    Upstream theirs(upstream, stop.get());
    while (const auto message = ReadMessage(connection.get(), stop.get())) {
      if (!WriteMessage(connection.get(), stop.get(), Answer(theirs, *message))) {
        break;
      }
    }
  }

  // Connections taken one after another, each served on a thread of its own, till the stop.
  void Listen(wil::unique_hfile next) {
    std::vector<std::thread> clients;
    try {
      wil::unique_event_nothrow connected;
      if (!connected.try_create(wil::EventOptions::ManualReset, nullptr)) {
        return;
      }
      while (next.is_valid()) {
        OVERLAPPED overlapped{};
        overlapped.hEvent = connected.get();
        connected.ResetEvent();
        if (!ConnectNamedPipe(next.get(), &overlapped)) {
          const DWORD error = GetLastError();
          DWORD done = 0;
          if (error == ERROR_IO_PENDING) {
            if (!Finish(next.get(), overlapped, stop.get(), done)) {
              break;
            }
          } else if (error != ERROR_PIPE_CONNECTED) {
            break;
          }
        }
        wil::unique_hfile taken = std::move(next);
        next = Instance(false);
        clients.emplace_back([this](wil::unique_hfile connection) { Serve(connection); }, std::move(taken));
      }
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("ssh agent: a connection's thread didn't start");
    }
    SetEvent(stop.get());  // whatever ended it, the connections end too
    for (std::thread& client : clients) {
      client.join();
    }
  }
};

std::string OwnKeyBlob(const KeyPlace& place, bool make) {
  const StoredKey key = Get(place, make);
  return key ? BlobOf(key.key.get()) : std::string();
}

bool DeleteOwnKey(const KeyPlace& place) {
  bool deleted = false;
  for (const wchar_t* storage : Storages(place)) {
    if (StoredKey found = OpenIn(storage, place.name)) {
      if (NCryptDeleteKey(found.key.get(), 0) == ERROR_SUCCESS) {
        static_cast<void>(found.key.release());  // the handle is freed by the deletion
        deleted = true;
      }
    }
  }
  return deleted;
}

SshAgent::SshAgent(KeyPlace place) : state_(std::make_unique<State>()) {
  State& s = *state_;
  s.place = std::move(place);
  s.upstream = Variable(L"SSH_AUTH_SOCK");
  if (s.upstream.empty()) {
    s.upstream = kWindowsAgent;
  } else if (s.upstream.starts_with(kPipePrefix)) {
    s.upstream.clear();  // never one of ours
  }
  if (!s.stop.try_create(wil::EventOptions::ManualReset, nullptr) ||
      !s.admitted.try_create(wil::EventOptions::ManualReset, nullptr)) {
    return;
  }
  const std::wstring sid = UserSid();
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (sid.empty() || !ConvertStringSecurityDescriptorToSecurityDescriptorW((L"D:P(A;;GA;;;" + sid + L")").c_str(),
                                                                           SDDL_REVISION_1, &descriptor, nullptr)) {
    return;
  }
  s.security.reset(descriptor);
  s.pipe = RandomName();
  if (s.pipe.empty()) {
    return;
  }
  wil::unique_hfile first = s.Instance(true);
  if (!first.is_valid()) {
    s.pipe.clear();
    return;
  }
  try {
    s.listener = std::thread([&s](wil::unique_hfile pipe) { s.Listen(std::move(pipe)); }, std::move(first));
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("ssh agent: its thread didn't start");
    s.pipe.clear();
  }
}

SshAgent::~SshAgent() {
  if (state_->stop) {
    SetEvent(state_->stop.get());
  }
  if (state_->listener.joinable()) {
    state_->listener.join();
  }
}

const std::wstring& SshAgent::Pipe() const { return state_->pipe; }

void SshAgent::Admit(unsigned long processId) {
  state_->processId.store(processId);
  if (state_->admitted) {
    SetEvent(state_->admitted.get());
  }
}

}  // namespace sovereign::tray
