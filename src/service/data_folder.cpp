#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "data_folder.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace sovereign::service {

namespace {

namespace fs = std::filesystem;

// How many names beside the folder are tried for what is moved out of it.
constexpr int kAsideNames = 1000;

std::string Failed(std::string_view what, DWORD error = GetLastError()) { return std::format("{}: error {}", what, error); }

// The rights to open, close and take over what another user made and shut us
// out of: an administrator's token has them, switched off. For this thread
// and this object's lifetime; without them (a test, run as a user) one's own
// files still open.
class FileRights {
 public:
  FileRights() : impersonating_(ImpersonateSelf(SecurityImpersonation) != FALSE) {
    wil::unique_handle token;
    if (!impersonating_ ||
        !OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, TRUE, &token)) {
      return;
    }
    for (const wchar_t* name : {L"SeBackupPrivilege", L"SeRestorePrivilege", L"SeTakeOwnershipPrivilege"}) {
      TOKEN_PRIVILEGES wanted{};
      wanted.PrivilegeCount = 1;
      wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
      if (LookupPrivilegeValueW(nullptr, name, &wanted.Privileges[0].Luid)) {
        AdjustTokenPrivileges(token.get(), FALSE, &wanted, 0, nullptr, nullptr);
      }
    }
  }
  ~FileRights() {
    if (impersonating_) {
      LOG_IF_WIN32_BOOL_FALSE(RevertToSelf());
    }
  }
  FileRights(const FileRights&) = delete;
  FileRights& operator=(const FileRights&) = delete;
  FileRights(FileRights&&) = delete;
  FileRights& operator=(FileRights&&) = delete;

 private:
  bool impersonating_;
};

// The file or folder itself: a link is opened, not followed.
wil::unique_hfile Open(const std::wstring& path, DWORD access) {
  return wil::unique_hfile(CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       nullptr, OPEN_EXISTING,
                                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
}

// One security for the folders - inherited by what is made in them - and the
// same for the files, where there's nothing to inherit.
class Security {
 public:
  explicit Security(const std::wstring& sddl) : folders_(Parse(sddl)), files_(Parse(sddl)) {
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    if (!files_ || !GetSecurityDescriptorDacl(files_.get(), &present, &dacl, &defaulted) || dacl == nullptr) {
      return;
    }
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
      void* ace = nullptr;
      if (GetAce(dacl, i, &ace)) {
        static_cast<ACE_HEADER*>(ace)->AceFlags = 0;
      }
    }
  }

  [[nodiscard]] bool Valid() const { return folders_ && files_; }
  [[nodiscard]] PSECURITY_DESCRIPTOR ForFolder() const { return folders_.get(); }

  // On the open object only: what is in a folder is visited one by one, and
  // Windows' own spreading of it would go wherever a link leads.
  [[nodiscard]] bool Apply(HANDLE object, bool folder, bool takeOwnership) const {
    PSECURITY_DESCRIPTOR descriptor = folder ? folders_.get() : files_.get();
    PSID owner = nullptr;
    BOOL defaulted = FALSE;
    if (takeOwnership && GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) && owner != nullptr &&
        !SetKernelObjectSecurity(object, OWNER_SECURITY_INFORMATION, descriptor)) {
      return false;
    }
    return SetKernelObjectSecurity(object, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   descriptor) != FALSE;
  }

 private:
  static wil::unique_hlocal Parse(const std::wstring& sddl) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr);
    return wil::unique_hlocal(descriptor);
  }

  wil::unique_hlocal folders_;
  wil::unique_hlocal files_;
};

struct Kind {
  bool folder = false;
  bool link = false;
  bool ours = false;  // to keep: the owner's one of ours, and it's no link
};

std::optional<std::wstring> OwnerOf(HANDLE object) {
  PSID owner = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetSecurityInfo(object, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr,
                      &descriptor) != ERROR_SUCCESS) {
    return std::nullopt;
  }
  const wil::unique_hlocal release(descriptor);
  wil::unique_hlocal_string text;
  if (owner == nullptr || !ConvertSidToStringSidW(owner, &text)) {
    return std::nullopt;
  }
  return std::wstring(text.get());
}

// nullopt - Windows didn't say: nothing is thrown out for that.
std::optional<Kind> KindOf(HANDLE object, const std::vector<std::wstring>& owners) {
  BY_HANDLE_FILE_INFORMATION file{};
  FILE_ATTRIBUTE_TAG_INFO tag{};
  const std::optional<std::wstring> owner = OwnerOf(object);
  if (!owner || !GetFileInformationByHandle(object, &file) ||
      !GetFileInformationByHandleEx(object, FileAttributeTagInfo, &tag, sizeof tag)) {
    return std::nullopt;
  }
  const bool link = (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && IsReparseTagNameSurrogate(tag.ReparseTag);
  const bool folder = (file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  // A second name of a file is a link too, and to one that has the owner of its own.
  const bool named = !folder && file.nNumberOfLinks > 1;
  return Kind{.folder = folder, .link = link, .ours = !link && !named && std::ranges::contains(owners, *owner)};
}

bool Rename(HANDLE object, const std::wstring& to) {
  const std::size_t bytes = to.size() * sizeof(wchar_t);
  std::vector<std::byte> buffer(sizeof(FILE_RENAME_INFO) + bytes);
  auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
  info->ReplaceIfExists = FALSE;
  info->FileNameLength = static_cast<DWORD>(bytes);
  std::memcpy(info->FileName, to.c_str(), bytes);
  return SetFileInformationByHandle(object, FileRenameInfo, info, static_cast<DWORD>(buffer.size())) != FALSE;
}

// Gone from where it is: deleted, or - a folder with something in it - moved
// to a name beside `root`. "" or why not.
std::string Evict(const std::wstring& path, const std::wstring& root) {
  const wil::unique_hfile object = Open(path, DELETE | FILE_READ_ATTRIBUTES);
  if (!object) {
    return Failed("opening what isn't ours");
  }
  FILE_DISPOSITION_INFO_EX deleted{.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
                                            FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE};
  if (SetFileInformationByHandle(object.get(), FileDispositionInfoEx, &deleted, sizeof deleted)) {
    return {};
  }
  for (int i = 1; i <= kAsideNames; ++i) {
    if (Rename(object.get(), std::format(L"{}.not-ours-{}", root, i))) {
      return {};
    }
    if (const DWORD error = GetLastError(); error != ERROR_ALREADY_EXISTS && error != ERROR_FILE_EXISTS) {
      return Failed("moving out what isn't ours", error);
    }
  }
  return "moving out what isn't ours: no name left for it";
}

// The first of what didn't work is told of: one cause makes many of them.
void Note(std::string& first, std::string error) {
  if (first.empty()) {
    first = std::move(error);
  }
}

// `folder` is ours and closed by now: nothing new comes into it meanwhile.
void CloseContents(const std::wstring& folder, const std::wstring& root, const Security& security,
                   const std::vector<std::wstring>& owners, std::string& error) {
  std::vector<std::wstring> paths;
  std::error_code ec;
  for (fs::directory_iterator it(folder, ec), end; !ec && it != end; it.increment(ec)) {
    paths.push_back(it->path().wstring());
  }
  if (ec) {
    Note(error, std::format("listing the data folder: error {}", ec.value()));
  }
  for (const std::wstring& path : paths) {
    wil::unique_hfile object = Open(path, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES);
    if (!object) {
      if (const DWORD failed = GetLastError(); failed != ERROR_FILE_NOT_FOUND) {
        Note(error, Failed("opening what is in the data folder", failed));
      }
      continue;
    }
    const std::optional<Kind> kind = KindOf(object.get(), owners);
    if (!kind) {
      Note(error, "whose a file in the data folder is couldn't be told");
      continue;
    }
    if (!kind->ours) {
      object.reset();
      Note(error, Evict(path, root));
      continue;
    }
    if (!security.Apply(object.get(), kind->folder, false)) {
      Note(error, Failed("closing what is in the data folder"));
      continue;
    }
    if (kind->folder) {
      CloseContents(path, root, security, owners, error);
    }
  }
}

}  // namespace

FolderSecurity ServiceFolderSecurity() {
  return {.sddl = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", .owners = {L"S-1-5-18", L"S-1-5-32-544"}};
}

std::wstring DataFolder() {
  wchar_t programData[MAX_PATH]{};
  const DWORD n = ExpandEnvironmentStringsW(L"%ProgramData%", programData, MAX_PATH);
  if (n == 0 || n > MAX_PATH || programData[0] == L'%') {
    return {};
  }
  return std::wstring(programData) + L"\\Sovereign";
}

std::string CloseFolder(const std::wstring& folder, const FolderSecurity& security) {
  if (folder.empty()) {
    return "no place for the data folder (%ProgramData%)";
  }
  const Security parsed(security.sddl);
  if (!parsed.Valid()) {
    return "the data folder's security isn't one";
  }
  const FileRights rights;
  SECURITY_ATTRIBUTES attributes{
      .nLength = sizeof(SECURITY_ATTRIBUTES), .lpSecurityDescriptor = parsed.ForFolder(), .bInheritHandle = FALSE};
  // Made closed, there's nothing in it to look at.
  const auto made = [&] { return CreateDirectoryW(folder.c_str(), &attributes) != FALSE; };
  if (made()) {
    return {};
  }
  if (const DWORD failed = GetLastError(); failed != ERROR_ALREADY_EXISTS) {
    return Failed("making the data folder", failed);
  }

  std::string error;
  constexpr DWORD kAccess = READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES;
  wil::unique_hfile object = Open(folder, kAccess);
  if (!object) {
    return Failed("opening the data folder");
  }
  std::optional<Kind> kind = KindOf(object.get(), security.owners);
  if (!kind) {
    return "whose the data folder is couldn't be told";
  }
  const bool taken = !kind->ours;
  if (taken) {
    // Made by another before us: out of the way whole, and one of our own.
    // Not possible with a file in it open: then it's taken over as it is.
    object.reset();
    const std::string evicted = Evict(folder, folder);
    if (evicted.empty() && made()) {
      return {};
    }
    Note(error, evicted);
    object = Open(folder, kAccess | WRITE_OWNER);
    if (!object) {
      return Failed("opening the data folder");
    }
    kind = KindOf(object.get(), security.owners);
    if (!kind || !kind->folder || kind->link) {
      return error.empty() ? "the data folder isn't one" : error;
    }
  }
  if (!parsed.Apply(object.get(), true, taken)) {
    return Failed("closing the data folder");
  }
  CloseContents(folder, folder, parsed, security.owners, error);
  return error;
}

bool OwnedBy(void* file, const std::vector<std::wstring>& owners) {
  const std::optional<std::wstring> owner = OwnerOf(file);
  return owner && std::ranges::contains(owners, *owner);
}

std::wstring ProcessUser() {
  wil::unique_handle token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return {};
  }
  alignas(TOKEN_USER) std::byte buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
  DWORD size = 0;
  wil::unique_hlocal_string text;
  if (!GetTokenInformation(token.get(), TokenUser, buffer, sizeof buffer, &size) ||
      !ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(buffer)->User.Sid, &text)) {
    return {};
  }
  return text.get();
}

}  // namespace sovereign::service
