#include "program_drop.h"

#include <shellapi.h>
#include <shlwapi.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <memory>
#include <system_error>
#include <utility>

namespace sovereign::tray {

namespace {

constexpr UINT kMostFiles = 24;  // of one drag: more is a folder's contents, not programs picked

bool EndsWith(std::wstring_view text, std::wstring_view end) {
  return text.size() >= end.size() &&
         CompareStringOrdinal(text.data() + (text.size() - end.size()), static_cast<int>(end.size()), end.data(),
                              static_cast<int>(end.size()), TRUE) == CSTR_EQUAL;
}

bool OnNetwork(const std::wstring& path) { return PathIsNetworkPathW(path.c_str()) != FALSE; }

std::wstring Leaf(const std::wstring& path) { return path.substr(path.find_last_of(L"\\/") + 1); }

BroughtProgram Program(const std::wstring& path) {
  BroughtProgram program{.name = Leaf(path), .path = path};
  // A shortcut may spell it its own way, and the core compares by the letter. (Not asked of another computer: it
  // may be a while answering, with the window waiting.)
  WIN32_FIND_DATAW found{};
  if (!OnNetwork(path)) {
    if (const wil::unique_hfind file(FindFirstFileW(path.c_str(), &found)); file) {
      program.name = static_cast<const wchar_t*>(found.cFileName);
    }
  }
  return program;
}

// The newest of a Squirrel app's versions beside its Update.exe: "app-1.0.9175\Discord.exe".
std::wstring NewestVersion(const std::filesystem::path& home, const std::wstring& exe) {
  std::filesystem::path newest;
  std::filesystem::file_time_type when;
  std::error_code failed;
  for (std::filesystem::directory_iterator it(home, failed), end; !failed && it != end; it.increment(failed)) {
    std::error_code none;
    const std::filesystem::path path = it->path() / exe;
    if (!it->path().filename().wstring().starts_with(L"app-") || !std::filesystem::is_regular_file(path, none)) {
      continue;
    }
    if (const auto written = std::filesystem::last_write_time(path, none); !none && (newest.empty() || written > when)) {
      newest = path;
      when = written;
    }
  }
  return newest.empty() ? (home / exe).wstring() : newest.wstring();
}

std::optional<BroughtProgram> Started(const std::wstring& shortcut) {
  const auto link = wil::CoCreateInstanceNoThrow<ShellLink, IShellLinkW>();
  const auto file = link ? link.try_query<IPersistFile>() : nullptr;
  if (!file || FAILED(file->Load(shortcut.c_str(), STGM_READ | STGM_SHARE_DENY_NONE))) {
    return std::nullopt;
  }
  std::array<wchar_t, MAX_PATH> target{};
  if (link->GetPath(target.data(), static_cast<int>(target.size()), nullptr, 0) != S_OK) {
    return std::nullopt;  // to a folder of the shell's, a Store app: no file
  }
  const std::wstring path = target.data();
  // An installer's shortcut names its icon there, not the program.
  if (!EndsWith(path, L".exe") || StrStrIW(path.c_str(), L"\\Windows\\Installer\\") != nullptr) {
    return std::nullopt;
  }
  if (CompareStringOrdinal(Leaf(path).c_str(), -1, L"Update.exe", -1, TRUE) == CSTR_EQUAL && !OnNetwork(path)) {
    std::array<wchar_t, 1024> arguments{};
    if (SUCCEEDED(link->GetArguments(arguments.data(), static_cast<int>(arguments.size())))) {
      if (const std::wstring exe = SquirrelProgram(arguments.data()); !exe.empty()) {
        return Program(NewestVersion(std::filesystem::path(path).parent_path(), exe));
      }
    }
  }
  return Program(path);
}

// The files in the hand; nullopt: it holds no files (text, a picture off a page).
std::optional<std::vector<BroughtProgram>> ProgramsIn(IDataObject* data) {
  FORMATETC format{CF_HDROP, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
  STGMEDIUM medium{};
  if (data == nullptr || FAILED(data->GetData(&format, &medium))) {
    return std::nullopt;
  }
  const auto done = wil::scope_exit([&] { ReleaseStgMedium(&medium); });
  const auto drop = static_cast<HDROP>(medium.hGlobal);
  std::vector<BroughtProgram> programs;
  const UINT files = std::min(DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0), kMostFiles);
  for (UINT i = 0; i < files; ++i) {
    std::wstring file(static_cast<std::size_t>(DragQueryFileW(drop, i, nullptr, 0)) + 1, L'\0');
    file.resize(DragQueryFileW(drop, i, file.data(), static_cast<UINT>(file.size())));
    if (auto program = ProgramOf(file); program && std::ranges::find(programs, *program) == programs.end()) {
      programs.push_back(std::move(*program));
    }
  }
  return programs;
}

// The words by the pointer: the source of the drag draws them with its picture (Explorer does).
void Say(IDataObject* data, const DropAnswer& answer, bool none) {
  const wil::unique_hglobal memory(GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DROPDESCRIPTION)));
  if (data == nullptr || !memory) {
    return;
  }
  if (auto* const said = static_cast<DROPDESCRIPTION*>(GlobalLock(memory.get())); said != nullptr) {
    said->type = none ? DROPIMAGE_INVALID : answer.takes ? DROPIMAGE_LINK : DROPIMAGE_NONE;
    if (!none) {
      wcsncpy_s(said->szMessage, answer.words.c_str(), _TRUNCATE);
      wcsncpy_s(said->szInsert, answer.where.c_str(), _TRUNCATE);
    }
    GlobalUnlock(memory.get());
  }
  // CFSTR_DROPDESCRIPTION, wide whether or not UNICODE is seen (the CI's clang-tidy reads this file without it).
  static const auto kDescription = static_cast<CLIPFORMAT>(RegisterClipboardFormatW(L"DropDescription"));
  FORMATETC format{kDescription, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
  STGMEDIUM medium{};
  medium.tymed = TYMED_HGLOBAL;
  medium.hGlobal = memory.get();
  // Not given away (fRelease): the source keeps a copy. One that takes none shows no words.
  static_cast<void>(data->SetData(&format, &medium, FALSE));
}

class ProgramDrop final : public IDropTarget {
 public:
  ProgramDrop(HWND window, DropHooks hooks)
      : window_(window), hooks_(std::move(hooks)), picture_(wil::CoCreateInstanceNoThrow<IDropTargetHelper>(CLSID_DragDropHelper)) {}
  ~ProgramDrop() = default;
  ProgramDrop(const ProgramDrop&) = delete;
  ProgramDrop& operator=(const ProgramDrop&) = delete;
  ProgramDrop(ProgramDrop&&) = delete;
  ProgramDrop& operator=(ProgramDrop&&) = delete;

  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** object) noexcept override {
    if (object == nullptr) {
      return E_POINTER;
    }
    if (riid != __uuidof(IUnknown) && riid != __uuidof(IDropTarget)) {
      *object = nullptr;
      return E_NOINTERFACE;
    }
    *object = static_cast<IDropTarget*>(this);
    AddRef();
    return S_OK;
  }
  ULONG STDMETHODCALLTYPE AddRef() noexcept override { return ++refs_; }
  ULONG STDMETHODCALLTYPE Release() noexcept override {
    const ULONG left = --refs_;
    if (left == 0) {
      delete this;
    }
    return left;
  }

  HRESULT STDMETHODCALLTYPE DragEnter(IDataObject* data, DWORD /*keys*/, POINTL at, DWORD* effect) noexcept override {
    try {
      RETURN_HR_IF_NULL(E_POINTER, effect);
      data_ = data;
      programs_ = ProgramsIn(data);
      said_.reset();
      *effect = Answer(at, *effect);
      POINT where{at.x, at.y};
      if (picture_) {
        picture_->DragEnter(window_, data, &where, *effect);
      }
      return S_OK;
    }
    CATCH_RETURN();
  }

  HRESULT STDMETHODCALLTYPE DragOver(DWORD /*keys*/, POINTL at, DWORD* effect) noexcept override {
    try {
      RETURN_HR_IF_NULL(E_POINTER, effect);
      *effect = Answer(at, *effect);
      POINT where{at.x, at.y};
      if (picture_) {
        picture_->DragOver(&where, *effect);
      }
      return S_OK;
    }
    CATCH_RETURN();
  }

  HRESULT STDMETHODCALLTYPE DragLeave() noexcept override {
    try {
      if (said_) {
        Say(data_.get(), {}, true);  // the next window's words are its own
      }
      if (picture_) {
        picture_->DragLeave();
      }
      hooks_.leave();
      Forget();
      return S_OK;
    }
    CATCH_RETURN();
  }

  HRESULT STDMETHODCALLTYPE Drop(IDataObject* data, DWORD /*keys*/, POINTL at, DWORD* effect) noexcept override {
    try {
      RETURN_HR_IF_NULL(E_POINTER, effect);
      *effect = Answer(at, *effect);
      POINT where{at.x, at.y};
      if (picture_) {
        picture_->Drop(data, &where, *effect);
      }
      const auto programs = std::exchange(programs_, std::nullopt);
      Forget();
      if (*effect != DROPEFFECT_NONE && programs) {
        hooks_.drop(where, *programs);
      } else {
        hooks_.leave();
      }
      return S_OK;
    }
    CATCH_RETURN();
  }

 private:
  // The effect here, out of those the source allows; the words by the pointer, if they are others now.
  DWORD Answer(POINTL at, DWORD allowed) {
    if (!programs_) {
      return DROPEFFECT_NONE;
    }
    const DropAnswer answer = hooks_.over({at.x, at.y}, *programs_);
    if (said_ != answer) {
      Say(data_.get(), answer, answer.words.empty());
      said_ = answer;
    }
    if (!answer.takes) {
      return DROPEFFECT_NONE;
    }
    // Never a move: a source told so may delete its file.
    return (allowed & DROPEFFECT_LINK) != 0 ? DROPEFFECT_LINK : allowed & DROPEFFECT_COPY;
  }
  void Forget() {
    data_.reset();
    programs_.reset();
    said_.reset();
  }

  std::atomic<ULONG> refs_{1};
  HWND window_;
  DropHooks hooks_;
  wil::com_ptr_nothrow<IDropTargetHelper> picture_;  // the source's picture over this window
  wil::com_ptr<IDataObject> data_;
  std::optional<std::vector<BroughtProgram>> programs_;
  std::optional<DropAnswer> said_;
};

}  // namespace

std::wstring SquirrelProgram(std::wstring_view arguments) {
  const std::wstring start = L"--processStart";
  const std::wstring line(arguments);
  const wchar_t* const at = StrStrIW(line.c_str(), start.c_str());
  if (at == nullptr) {
    return {};
  }
  std::wstring_view rest = std::wstring_view(at).substr(start.size());
  const std::size_t from = rest.find_first_not_of(L" =\t");
  if (from == 0 || from == std::wstring_view::npos) {
    return {};  // another word that starts so ("--processStartAndWait"), or nothing after it
  }
  rest.remove_prefix(from);
  const bool quoted = rest.front() == L'"';
  rest.remove_prefix(quoted ? 1 : 0);
  const std::wstring exe(rest.substr(0, rest.find_first_of(quoted ? L"\"" : L" \t")));
  // A name alone: it's looked for beside Update.exe, nowhere else.
  return EndsWith(exe, L".exe") && exe.find_first_of(L"\\/:") == std::wstring::npos ? exe : std::wstring();
}

std::optional<BroughtProgram> ProgramOf(const std::wstring& file) {
  if (EndsWith(file, L".exe")) {
    return Program(file);
  }
  return EndsWith(file, L".lnk") ? Started(file) : std::nullopt;
}

wil::com_ptr<IDropTarget> MakeProgramDrop(HWND window, DropHooks hooks) {
  wil::com_ptr<IDropTarget> drop;
  drop.attach(std::make_unique<ProgramDrop>(window, std::move(hooks)).release());  // counted from 1: this one
  return drop;
}

}  // namespace sovereign::tray
