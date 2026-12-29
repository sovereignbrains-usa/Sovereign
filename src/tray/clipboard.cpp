#include "clipboard.h"

#include <wil/resource.h>

#include <algorithm>
#include <cstring>
#include <cwchar>

namespace sovereign::tray {

namespace {


// `bytes` of `data` as the clipboard's `format`; the clipboard is open and emptied.
bool Put(UINT format, const void* data, std::size_t bytes) {
  wil::unique_hglobal memory(GlobalAlloc(GMEM_MOVEABLE, bytes));
  if (!memory) {
    return false;
  }
  void* locked = GlobalLock(memory.get());
  if (locked == nullptr) {
    return false;
  }
  std::memcpy(locked, data, bytes);
  GlobalUnlock(memory.get());
  if (SetClipboardData(format, memory.get()) == nullptr) {
    return false;
  }
  memory.release();  // the clipboard owns it now
  return true;
}

}  // namespace

bool OpenClipboardPatiently(HWND window, int tries) {
  while (!OpenClipboard(window)) {
    if (--tries <= 0) {
      return false;
    }
    Sleep(20);
  }
  return true;
}

bool PutOnClipboard(HWND owner, const std::wstring& text, bool secret) {
  if (!OpenClipboardPatiently(owner)) {
    return false;
  }
  const auto close = wil::scope_exit([] { CloseClipboard(); });
  if (!EmptyClipboard()) {
    return false;
  }
  if (secret) {
    // Windows' own names (learn.microsoft.com, "Clipboard Formats", "Cloud Clipboard and Clipboard History
    // Formats"): the first keeps it out of both whatever is in it, the two others are zero for "no".
    const DWORD no = 0;
    for (const wchar_t* name : {L"ExcludeClipboardContentFromMonitorProcessing", L"CanIncludeInClipboardHistory",
                                L"CanUploadToCloudClipboard"}) {
      if (const UINT format = RegisterClipboardFormatW(name); format != 0) {
        Put(format, &no, sizeof no);
      }
    }
  }
  return Put(CF_UNICODETEXT, text.c_str(), (text.size() + 1) * sizeof(wchar_t));
}

std::optional<std::wstring> ClipboardText(HWND window, std::size_t most, int tries) {
  if (!OpenClipboardPatiently(window, tries)) {
    return std::nullopt;
  }
  const auto close = wil::scope_exit([] { CloseClipboard(); });
  std::wstring text;
  if (HANDLE data = GetClipboardData(CF_UNICODETEXT); data != nullptr) {
    if (const auto* locked = static_cast<const wchar_t*>(GlobalLock(data)); locked != nullptr) {
      // Another program's: its zero at the end may not be there.
      text.assign(locked, wcsnlen(locked, (std::min)(GlobalSize(data) / sizeof(wchar_t), most)));
      GlobalUnlock(data);
    }
  }
  return text;
}

}  // namespace sovereign::tray
