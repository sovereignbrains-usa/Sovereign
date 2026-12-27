#pragma once

#include <string>
#include <vector>

// %ProgramData%\Sovereign, where the service and the core keep theirs: the
// config for the boot, the core's cache, the rule lists it downloads, smart
// routing's memory, the logs. ProgramData lets every user create files and
// folders in what is made under it and read all of it. So any program could
// put a boot-config.bin there while none was kept, and SYSTEM started what it
// said at the next boot; lay a link where the core was to write; or read off
// cache.db where the user goes (27.12.2026, audit).
//
// The folder is therefore closed to everyone but SYSTEM and administrators,
// at the installation and at each start of the service (installs that are
// there already), before anything in it is read.

namespace sovereign::service {

struct FolderSecurity {
  std::wstring sddl;                 // the folder's and what is in it
  std::vector<std::wstring> owners;  // the SIDs that made what is ours
};

// SYSTEM and administrators, as the owners and as who may open it.
[[nodiscard]] FolderSecurity ServiceFolderSecurity();

// %ProgramData%\Sovereign; empty if %ProgramData% is unknown.
[[nodiscard]] std::wstring DataFolder();

// Makes `folder` if it isn't there and gives it and all in it the security.
// What isn't one of `owners`' - and any link, whoever made it - doesn't stay:
// a file or a link is deleted (the link, not what it leads to), a folder with
// something in it is moved out, beside `folder`, as it is. Nothing of it is
// walked into: SYSTEM deleting along another user's folders could be led
// anywhere by them.
// "" or what didn't work; the rest is done all the same.
[[nodiscard]] std::string CloseFolder(const std::wstring& folder, const FolderSecurity& security);

// Whether the open `file` (a HANDLE with READ_CONTROL) belongs to one of `owners`.
[[nodiscard]] bool OwnedBy(void* file, const std::vector<std::wstring>& owners);

// The SID this process runs as; empty if unknown.
[[nodiscard]] std::wstring ProcessUser();

}  // namespace sovereign::service
