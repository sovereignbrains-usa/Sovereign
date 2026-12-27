// The service's folder closed to other users (src/service/data_folder.h), on a
// folder of the test's own: what is ours stays and is closed, links go without
// what they lead to, another's folder is moved out whole. The service's own
// security would lock this test out - it runs as the user: the owner's rights
// instead. Files of another user can only be made with an administrator's
// rights (CI); without them that part is skipped, and said so.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <winioctl.h>

#include <wil/resource.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include "boot_store.h"
#include "check.h"
#include "data_folder.h"

namespace {

namespace fs = std::filesystem;
using sovereign::service::CloseFolder;
using sovereign::service::FolderSecurity;

constexpr wchar_t kOwnerOnly[] = L"D:P(A;OICI;FA;;;OW)";
constexpr wchar_t kGuests[] = L"S-1-5-32-546";

// Ours: made by this test, with an administrator's rights or without.
FolderSecurity Mine() {
  return {.sddl = kOwnerOnly, .owners = {sovereign::service::ProcessUser(), L"S-1-5-32-544"}};
}

void Write(const fs::path& path, const std::string& text) {
  std::ofstream(path, std::ios::binary) << text;
}

std::string Read(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// The DACL as SDDL.
std::wstring Dacl(const fs::path& path) {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr,
                            &descriptor) != ERROR_SUCCESS) {
    return {};
  }
  const wil::unique_hlocal owned(descriptor);
  wil::unique_hlocal_string text;
  if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
                                                            &text, nullptr)) {
    return {};
  }
  return text.get();
}

// A junction, which any user can make: `link` leads to `target`.
bool Junction(const fs::path& link, const fs::path& target) {
  const std::wstring to = L"\\??\\" + target.wstring();
  const auto bytes = static_cast<WORD>(to.size() * sizeof(wchar_t));
  // REPARSE_DATA_BUFFER's mount point (ntifs.h, not in the SDK's user headers):
  // tag, length of the rest, reserved, then four offsets and lengths and both names.
  constexpr std::size_t kHeader = 8;
  constexpr std::size_t kNames = 8;
  std::vector<std::byte> buffer(kHeader + kNames + bytes + (2 * sizeof(wchar_t)));
  const DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
  const auto rest = static_cast<WORD>(buffer.size() - kHeader);
  const WORD names[] = {0, bytes, static_cast<WORD>(bytes + sizeof(wchar_t)), 0};
  std::memcpy(buffer.data(), &tag, sizeof tag);
  std::memcpy(buffer.data() + sizeof tag, &rest, sizeof rest);
  std::memcpy(buffer.data() + kHeader, names, sizeof names);
  std::memcpy(buffer.data() + kHeader + kNames, to.data(), bytes);
  if (!CreateDirectoryW(link.c_str(), nullptr)) {
    return false;
  }
  const wil::unique_hfile folder(CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  DWORD returned = 0;
  return folder && DeviceIoControl(folder.get(), FSCTL_SET_REPARSE_POINT, buffer.data(),
                                   static_cast<DWORD>(buffer.size()), nullptr, 0, &returned, nullptr);
}

bool Closed(const fs::path& path) {
  const std::wstring dacl = Dacl(path);
  return dacl.starts_with(L"D:P") && dacl.find(L";;;OW)") != std::wstring::npos &&
         dacl.find(L')') == dacl.size() - 1;  // the one entry
}

// A folder that isn't there is made closed, and what comes into it is closed with it.
void TestMade(const fs::path& dir) {
  const fs::path folder = dir / "made";
  CHECK(CloseFolder(folder.wstring(), Mine()).empty());
  CHECK(Closed(folder));
  Write(folder / "cache.db", "x");
  CHECK(Dacl(folder / "cache.db").find(L";;;BU)") == std::wstring::npos);
  CHECK(Dacl(folder / "cache.db").find(L";;;OW)") != std::wstring::npos);
  // Again: nothing is lost, nothing is wrong.
  CHECK(CloseFolder(folder.wstring(), Mine()).empty());
  CHECK(Read(folder / "cache.db") == "x");

  CHECK(!CloseFolder(L"", Mine()).empty());
  CHECK(!CloseFolder((dir / "bad").wstring(), {.sddl = L"nonsense", .owners = {}}).empty());
  CHECK(!fs::exists(dir / "bad"));
}

// An install from before: open files, a folder in the folder - and links laid in it.
void TestThereAlready(const fs::path& dir) {
  const fs::path folder = dir / "there";
  const fs::path outside = dir / "outside";
  fs::create_directories(folder / "rules");
  fs::create_directories(outside);
  Write(folder / "cache.db", "cache");
  Write(folder / "rules" / "ads.srs", "rules");
  Write(outside / "keep.txt", "keep");
  Write(outside / "named.txt", "named");
  const std::wstring outsideDacl = Dacl(outside);
  const std::wstring keepDacl = Dacl(outside / "keep.txt");
  const std::wstring namedDacl = Dacl(outside / "named.txt");
  CHECK(Junction(folder / "link", outside));
  CHECK(Junction(folder / "rules" / "deeper", outside));
  CHECK(fs::exists(folder / "link" / "keep.txt"));  // it does lead there
  CHECK(CreateHardLinkW((folder / "smart-memory.json").c_str(), (outside / "named.txt").c_str(), nullptr) != FALSE);

  CHECK(CloseFolder(folder.wstring(), Mine()).empty());

  // Ours: as it was, and closed.
  CHECK(Read(folder / "cache.db") == "cache");
  CHECK(Read(folder / "rules" / "ads.srs") == "rules");
  for (const fs::path& path : {folder, folder / "cache.db", folder / "rules", folder / "rules" / "ads.srs"}) {
    CHECK(Closed(path));
  }
  // The links: gone. What they lead to: untouched, its security too.
  std::error_code ec;
  CHECK(!fs::exists(fs::symlink_status(folder / "link", ec)));
  CHECK(!fs::exists(fs::symlink_status(folder / "rules" / "deeper", ec)));
  CHECK(!fs::exists(folder / "smart-memory.json"));
  CHECK(Read(outside / "keep.txt") == "keep");
  CHECK(Read(outside / "named.txt") == "named");
  CHECK(Dacl(outside) == outsideDacl);
  CHECK(Dacl(outside / "keep.txt") == keepDacl);
  CHECK(Dacl(outside / "named.txt") == namedDacl);
}

// The folder itself is another's, or a link: one of ours takes its place.
void TestAnothersFolder(const fs::path& dir) {
  const fs::path folder = dir / "theirs";
  // Nobody here is the owner it asks for: whatever is there is another's.
  const FolderSecurity notMe{.sddl = kOwnerOnly, .owners = {L"S-1-5-18"}};
  fs::create_directories(folder / "rules");
  Write(folder / "boot-config.bin", "planted");
  CHECK(CloseFolder(folder.wstring(), notMe).empty());
  CHECK(fs::exists(folder) && fs::is_empty(folder));
  CHECK(Closed(folder));
  CHECK(Read(dir / "theirs.not-ours-1" / "boot-config.bin") == "planted");  // moved, not destroyed

  // Another time: the name beside it is taken, the next one isn't.
  Write(folder / "again.txt", "again");
  CHECK(CloseFolder(folder.wstring(), notMe).empty());
  CHECK(fs::is_empty(folder));
  CHECK(Read(dir / "theirs.not-ours-2" / "again.txt") == "again");

  // Held by a file open in it, it can't be moved: closed as it is, and said.
  Write(folder / "held.txt", "held");
  {
    const wil::unique_hfile held(CreateFileW((folder / "held.txt").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    CHECK(static_cast<bool>(held));
    CHECK(!CloseFolder(folder.wstring(), notMe).empty());
    CHECK(Closed(folder));
  }

  const fs::path outside = dir / "led-to";
  fs::create_directories(outside);
  Write(outside / "keep.txt", "keep");
  const std::wstring before = Dacl(outside);
  CHECK(Junction(dir / "linked", outside));
  CHECK(CloseFolder((dir / "linked").wstring(), Mine()).empty());
  CHECK(fs::is_directory(dir / "linked") && fs::is_empty(dir / "linked") && Closed(dir / "linked"));
  CHECK(Read(outside / "keep.txt") == "keep");
  CHECK(Dacl(outside) == before);
}

// Hands `path` to the Guests group; false without an administrator's rights.
bool GiveAway(const fs::path& path) {
  wil::unique_handle token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
    return false;
  }
  TOKEN_PRIVILEGES restore{};
  restore.PrivilegeCount = 1;
  restore.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  wil::unique_hlocal sid;
  std::wstring name = path.wstring();
  return LookupPrivilegeValueW(nullptr, L"SeRestorePrivilege", &restore.Privileges[0].Luid) &&
         AdjustTokenPrivileges(token.get(), FALSE, &restore, 0, nullptr, nullptr) && GetLastError() == ERROR_SUCCESS &&
         ConvertStringSidToSidW(kGuests, &sid) &&
         SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid.get(), nullptr, nullptr,
                               nullptr) == ERROR_SUCCESS;
}

// What another user put into a folder that is ours.
void TestAnothersFiles(const fs::path& dir) {
  const fs::path folder = dir / "mixed";
  fs::create_directories(folder / "rules");
  Write(folder / "cache.db", "ours");
  Write(folder / "boot-config.bin", "planted");
  Write(folder / "rules" / "ads.srs", "planted");
  if (!GiveAway(folder / "boot-config.bin")) {
    std::cout << "not an administrator: another user's files in the folder aren't tested\n";
    return;
  }
  CHECK(GiveAway(folder / "rules"));
  CHECK(CloseFolder(folder.wstring(), Mine()).empty());
  CHECK(Read(folder / "cache.db") == "ours");
  CHECK(!fs::exists(folder / "boot-config.bin"));
  CHECK(!fs::exists(folder / "rules"));
  CHECK(Read(dir / "mixed.not-ours-1" / "ads.srs") == "planted");

  // The boot's config on its own, should the folder not have been closed: only
  // the service's or an administrator's is one.
  const fs::path file = dir / "boot" / "boot-config.bin";
  sovereign::service::FileBootStore store(file.wstring(), L"D:P(A;;FA;;;WD)");
  CHECK(store.Save("{}").empty());
  CHECK(store.Load() == std::string("{}"));
  CHECK(GiveAway(file));
  CHECK(!store.Load());
  CHECK(store.Save(R"({"a":1})").empty());  // and doesn't stand in the way of ours
  CHECK(store.Load() == std::string(R"({"a":1})"));
}

void TestOwners() {
  const auto open = [](const wchar_t* path) {
    return wil::unique_hfile(CreateFileW(path, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                         nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
  };
  // Windows' own files are TrustedInstaller's: neither SYSTEM's nor the administrators'.
  const wil::unique_hfile system = open(L"C:\\Windows\\System32\\ntdll.dll");
  CHECK(static_cast<bool>(system));
  CHECK(!sovereign::service::OwnedBy(system.get(), sovereign::service::ServiceFolderSecurity().owners));
  CHECK(!sovereign::service::OwnedBy(system.get(), {}));
  CHECK(sovereign::service::ProcessUser().starts_with(L"S-1-5-"));
  CHECK(sovereign::service::DataFolder().ends_with(L"\\Sovereign"));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    const fs::path dir = fs::temp_directory_path() / ("sovereign-data-folder-" + std::to_string(GetCurrentProcessId()));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);
    TestMade(dir);
    TestThereAlready(dir);
    TestAnothersFolder(dir);
    TestAnothersFiles(dir);
    TestOwners();
    fs::remove_all(dir, ec);
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
