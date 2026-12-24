#pragma once

// windows.h's min/max macros break std::min/max.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <oleidl.h>
#include <shlobj.h>

#include <wil/com.h>

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sovereign::tray {

// A program brought from Explorer over a window: its exe, by which the core knows it, and where that is.
struct BroughtProgram {
  std::wstring name;  // "Discord.exe", spelled as the file is
  std::wstring path;
  bool operator==(const BroughtProgram&) const = default;
};

// The program a file stands for: an .exe itself, or what a shortcut to one starts. Nullopt: neither.
std::optional<BroughtProgram> ProgramOf(const std::wstring& file);

// What a shortcut to a Squirrel app's Update.exe starts, by its arguments ("--processStart Discord.exe"): Discord's
// and the like have no other. Empty: nothing said there.
std::wstring SquirrelProgram(std::wstring_view arguments);

// What letting go here would do, said by the pointer.
struct DropAnswer {
  bool takes = false;
  std::wstring words;  // "Пустить %1"
  std::wstring where;  // ...in its place: "через VPN"
  bool operator==(const DropAnswer&) const = default;
};

// The window's side of it. `at` is on the screen; `programs` is empty when none of the files is a program.
struct DropHooks {
  std::function<DropAnswer(POINT at, const std::vector<BroughtProgram>& programs)> over;
  std::function<void()> leave;
  std::function<void(POINT at, const std::vector<BroughtProgram>& programs)> drop;
};

// What takes files dragged over a window (RegisterDragDrop). The files stay where they are: it never says "move".
wil::com_ptr<IDropTarget> MakeProgramDrop(HWND window, DropHooks hooks);

}  // namespace sovereign::tray
