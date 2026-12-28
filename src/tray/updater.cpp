#include "updater.h"

#include <shellapi.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <optional>
#include <string_view>
#include <utility>

#include "fetch.h"
#include "sha256.h"

namespace sovereign::tray {

namespace {

// Minutes, of UpdaterParts::minute. The clock is looked at every kLook: Windows counts a wait's time
// only while the computer is awake, and one that slept the night would look half a day after it woke.
constexpr std::chrono::minutes kFirstCheck{1};
constexpr std::chrono::minutes kLook{10};
constexpr std::size_t kMaxInstallerBytes = 512ULL * 1024 * 1024;
constexpr std::size_t kMaxSmallBytes = std::size_t{1024} * 1024;
// The places of update.json asked at most: the defaults and what the newest release names.
constexpr std::size_t kMaxSources = 8;

std::wstring Widen(const std::string& utf8) {
  if (utf8.empty()) {
    return {};
  }
  const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  std::wstring wide(static_cast<std::size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), n);
  return wide;
}

// %TEMP%\Sovereign-Update; empty when there is no %TEMP%.
std::wstring DownloadFolder() {
  wchar_t temp[MAX_PATH + 1]{};
  const DWORD length = GetTempPathW(MAX_PATH + 1, temp);
  return length == 0 || length > MAX_PATH ? std::wstring() : std::wstring(temp, length) + L"Sovereign-Update";
}

bool WriteFileAll(const std::wstring& path, const std::string& data) {
  const wil::unique_hfile file(
      CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
  if (!file) {
    return false;
  }
  std::size_t offset = 0;
  while (offset < data.size()) {
    const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - offset, 1U << 20));
    DWORD written = 0;
    if (!WriteFile(file.get(), data.data() + offset, chunk, &written, nullptr) || written == 0) {
      return false;
    }
    offset += written;
  }
  // The cache is renamed over the one before: not until its bytes are on the disk.
  return FlushFileBuffers(file.get()) != FALSE;
}

// A plain file of at most `limit` bytes, whole.
std::optional<std::string> ReadFileAll(const std::wstring& path, std::uint64_t limit) {
  const wil::unique_hfile file(
      CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
  LARGE_INTEGER size{};
  if (!file || !GetFileSizeEx(file.get(), &size) || size.QuadPart <= 0 ||
      static_cast<std::uint64_t>(size.QuadPart) > limit) {
    return std::nullopt;
  }
  std::string data(static_cast<std::size_t>(size.QuadPart), '\0');
  for (std::size_t offset = 0; offset < data.size();) {
    const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - offset, 1U << 20));
    DWORD read = 0;
    if (!ReadFile(file.get(), data.data() + offset, chunk, &read, nullptr) || read == 0) {
      return std::nullopt;
    }
    offset += read;
  }
  return data;
}

// Whether `bytes` are the installer `release` describes.
bool IsInstallerOf(const Release& release, const std::string& bytes) {
  try {
    return bytes.size() == release.installerSize && Sha256Hex(bytes) == release.sha256;
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("hashing the installer failed");
    return false;
  }
}

void ForgetInstaller(Updater::State& state) {
  state.installer.clear();
  state.signedRelease.clear();
  state.installerSha256.clear();
}

// `parts` with the empty ones filled in.
UpdaterParts Filled(UpdaterParts parts, const std::wstring& userAgent) {
  if (!parts.download) {
    parts.download = [agent = userAgent](const std::string& url, std::size_t maxBytes,
                                         const std::function<void(std::size_t)>& progress,
                                         const std::stop_token& stop) {
      return Download(Widen(url), agent, maxBytes, progress, stop);
    };
  }
  if (!parts.parse) {
    parts.parse = [](std::string_view text) { return ParseSignedRelease(text); };
  }
  if (parts.folder.empty()) {
    parts.folder = DownloadFolder();
  }
  return parts;
}

}  // namespace

Updater::Updater(Version current, const std::wstring& userAgent, bool automatic, std::wstring cache,
                 std::function<void()> changed, UpdaterParts parts)
    : current_(current),
      cache_(std::move(cache)),
      changed_(std::move(changed)),
      parts_(Filled(std::move(parts), userAgent)),
      automatic_(automatic),
      thread_([this](const std::stop_token& stop) { Run(stop); }) {}

Updater::~Updater() {
  thread_.request_stop();
  wake_.notify_all();
}

void Updater::Check() {
  {
    const std::scoped_lock lock(mutex_);
    checkRequested_ = true;
  }
  wake_.notify_all();
}

void Updater::SetAutomatic(bool automatic) {
  {
    const std::scoped_lock lock(mutex_);
    if (automatic_ == automatic) {
      return;
    }
    automatic_ = automatic;
    automaticChanged_ = true;
  }
  wake_.notify_all();
}

void Updater::Install(bool asked) {
  // Downloading from here on, not from when the thread gets to it: another ask meanwhile adds nothing.
  Set([&](State& s) {
    if (s.status == Status::Off) {
      return;
    }
    s.asked = s.asked || asked;
    if (s.status == Status::Ready || s.status == Status::Downloading) {
      return;
    }
    installRequested_ = true;
    s.status = Status::Downloading;
    s.error.clear();
    s.downloadFailed = false;
    s.downloaded = 0;
    s.total = 0;
    s.bytesPerSecond = 0;
  });
  wake_.notify_all();
}

void Updater::LaunchFailed(const std::string& why) {
  Set([&](State& s) {
    if (s.status != Status::Ready) {
      return;  // a newer version was found meanwhile: it isn't the one that failed
    }
    s.status = Status::Available;
    s.error = why;
    s.downloadFailed = false;
    s.asked = false;
    ForgetInstaller(s);
  });
}

Updater::State Updater::Get() const {
  const std::scoped_lock lock(mutex_);
  return state_;
}

void Updater::Set(const std::function<void(State&)>& change) {
  {
    const std::scoped_lock lock(mutex_);
    change(state_);
  }
  changed_();
}

void Updater::Run(const std::stop_token& stop) {
  if (IsDevelopmentBuild(current_)) {
    Set([](State& s) { s.status = Status::Off; });
    std::unique_lock lock(mutex_);
    wake_.wait(lock, stop, [] { return false; });  // asked or not: nothing to do till the end
    return;
  }
  const auto after = [this](std::chrono::minutes wait) {
    return std::chrono::steady_clock::now() + parts_.minute * wait.count();
  };
  auto next = after(kFirstCheck);
  int failures = 0;
  bool installFails = false;
  try {
    LoadCache();
    DropInstallers(current_);
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("the updater's files");
  }
  while (!stop.stop_requested()) {
    bool check = false;
    bool install = false;
    {
      // Not on its own: no time to wake at, only a request (or being put
      // back on its own, when the time it would have checked may be past).
      std::unique_lock lock(mutex_);
      const auto woken = [&] { return checkRequested_ || installRequested_ || automaticChanged_; };
      if (automatic_) {
        wake_.wait_until(lock, stop, std::min(next, after(kLook)), woken);
      } else {
        wake_.wait(lock, stop, woken);
      }
      if (stop.stop_requested()) {
        return;
      }
      automaticChanged_ = false;
      check = std::exchange(checkRequested_, false) || (automatic_ && std::chrono::steady_clock::now() >= next);
      install = std::exchange(installRequested_, false);
    }
    if (!check && !install) {
      continue;
    }
    bool failed = false;
    try {
      failed = !(install ? DoInstall(stop) : DoCheck(stop)).empty();  // the install checks first
    } catch (...) {
      // No memory for the installer, say: an update that waits, not the end of the tray.
      LOG_CAUGHT_EXCEPTION_MSG("the updater failed");
      failed = true;
      Set([this](State& s) {
        if (s.status == Status::Downloading || s.status == Status::Checking) {
          s.status = release_ ? Status::Available : Status::Failed;
          s.error = "не хватило памяти";
          s.downloadFailed = true;
          s.asked = false;
        }
      });
    }
    // A check that works says nothing of the installer that doesn't download: that one is counted
    // on, or 26 MB of a broken one would be fetched every five minutes.
    if (install) {
      installFails = failed;
    }
    if (failed) {
      ++failures;
    } else if (!installFails) {
      failures = 0;
    }
    next = after(failed ? RetryAfter(failures) : std::chrono::minutes(kCheckEvery));
  }
}

void Updater::LoadCache() {
  if (const auto text = cache_.empty() ? std::nullopt : ReadFileAll(cache_, kMaxSmallBytes)) {
    known_ = parts_.parse(*text);
  }
}

void Updater::DropInstallers(const Version& newest) const {
  if (parts_.folder.empty()) {
    return;
  }
  WIN32_FIND_DATAW found{};
  const wil::unique_hfind find(FindFirstFileW((parts_.folder + L"\\Sovereign-Setup-*.exe").c_str(), &found));
  if (!find) {
    return;
  }
  do {
    std::string name;
    for (const wchar_t c : std::wstring_view(found.cFileName)) {
      name.push_back(c < 0x80 ? static_cast<char>(c) : '?');
    }
    const auto version = InstallerVersion(name);
    if (!version || *version <= current_ || *version < newest) {
      DeleteFileW((parts_.folder + L"\\" + found.cFileName).c_str());  // one that still runs goes the next time
    }
  } while (FindNextFileW(find.get(), &found));
}

std::vector<std::string> Updater::Sources() const {
  std::vector<std::string> sources;
  const auto add = [&sources](std::string_view url) {
    if (sources.size() < kMaxSources && IsUpdateUrl(url) && std::ranges::find(sources, url) == sources.end()) {
      sources.emplace_back(url);
    }
  };
  std::ranges::for_each(kUpdateSources, add);
  if (known_) {
    std::ranges::for_each(known_->sources, add);
  }
  return sources;
}

std::string Updater::DoCheck(const std::stop_token& stop) {
  // A version found stays found while it's asked about again: its key in the
  // window doesn't blink, and an ask that fails doesn't lose it.
  Set([](State& s) {
    if (s.status != Status::Ready && s.status != Status::Downloading && s.status != Status::Available) {
      s.status = Status::Checking;
    }
  });
  // sing-box's newest, by the way: an ask that fails keeps what was known.
  if (const auto box = parts_.download(std::string(kSingBoxReleasesApi), kMaxSmallBytes, {}, stop)) {
    if (const auto version = ParseUpstreamRelease(*box)) {
      Set([&](State& s) { s.boxLatest = ToString(*version); });
    }
  }
  // Every place, not the first that answers: one that is behind (or made to be) can't hide a newer
  // release another one has. Whatever they serve, only what our keys signed counts. A release that
  // names a place we didn't know is asked in this same pass (up to kMaxSources).
  std::vector<std::string> sources = Sources();
  std::optional<Release> release;
  std::string networkError;
  bool badSignature = false;
  for (std::size_t i = 0; i < sources.size(); ++i) {
    const auto body = parts_.download(sources[i], kMaxSmallBytes, {}, stop);
    if (stop.stop_requested()) {
      return "остановлено";
    }
    if (!body) {
      if (networkError.empty()) {
        networkError = body.error();
      }
      continue;
    }
    auto found = parts_.parse(*body);
    if (!found) {
      badSignature = true;
      continue;
    }
    for (const std::string& extra : found->sources) {
      if (sources.size() >= kMaxSources) {
        break;
      }
      if (IsUpdateUrl(extra) && std::ranges::find(sources, extra) == sources.end()) {
        sources.push_back(extra);
      }
    }
    if (!release || found->version > release->version) {
      release = std::move(found);
    }
  }
  // The newest verified one is remembered, the places it names with it: a release can move the
  // updates somewhere new, and a restart doesn't forget it.
  if (release && (!known_ || release->version > known_->version ||
                  (release->version == known_->version && release->signedText != known_->signedText))) {
    known_ = release;
    if (!cache_.empty()) {
      const std::wstring next = cache_ + L".new";
      if (WriteFileAll(next, release->signedText)) {
        MoveFileExW(next.c_str(), cache_.c_str(), MOVEFILE_REPLACE_EXISTING);
      }
    }
  } else if (release && known_ && known_->version > release->version) {
    release = known_;  // the places that answered are behind one that said more before
  }
  if (!release) {
    const std::string error = badSignature           ? "описание релиза не прошло проверку подписи"
                              : networkError.empty() ? "негде узнать о новой версии"
                                                     : networkError;
    Set([&](State& s) {
      if (s.status == Status::Checking) {
        s.status = Status::Failed;
        s.error = error;
      }
    });
    return error;
  }
  const bool newer = release->version > current_;
  Set([&](State& s) {
    release_ = newer ? release : std::nullopt;
    const std::string latest = ToString(release->version);
    const bool another = s.latest != latest;
    if (s.status == Status::Ready && another) {
      // The installer that waits here isn't the newest's any more. The state is of one version, and
      // that is the new one: the old installer under its name the service refuses.
      s.status = Status::Available;
      s.error.clear();
      ForgetInstaller(s);
    } else if (s.status == Status::Checking ||
               (s.status == Status::Available && (!newer || another || s.downloadFailed))) {
      // A newer one than the one found: what failed with that one is over. So is a download that
      // failed: it may be tried again.
      s.status = newer ? Status::Available : Status::UpToDate;
      s.error.clear();
      s.downloadFailed = false;
    }
    s.latest = latest;
    // "обновлений нет" alone read as now, while it was said hours ago (11.11.2026).
    SYSTEMTIME local{};
    GetLocalTime(&local);
    wchar_t clock[16] = {};
    swprintf_s(clock, L"%u:%02u", static_cast<unsigned>(local.wHour), static_cast<unsigned>(local.wMinute));
    s.checkedAt = clock;
  });
  return {};
}

std::string Updater::DoInstall(const std::stop_token& stop) {
  // The release found by the last check may be hours old, and a newer one may
  // have come out since: ask again, so the click installs the latest, not the
  // one that was latest back then.
  std::string checkError = DoCheck(stop);
  std::optional<Release> release;
  bool here = false;
  Set([&](State& s) {
    release = release_;
    here = s.status == Status::Ready;  // and of this release: the check has seen to that
    if (here) {
      return;
    }
    if (!release) {
      s.status = checkError.empty() ? Status::UpToDate : Status::Failed;
      s.error = checkError;
      s.asked = false;
      return;
    }
    s.status = Status::Downloading;
    s.total = release->installerSize;
  });
  if (here || !release || stop.stop_requested()) {
    return checkError;
  }
  std::string why = "в описании релиза нет установщика";
  const auto fail = [&] {
    Set([&](State& s) {
      s.status = Status::Available;
      s.error = why;
      s.downloadFailed = true;
      s.asked = false;
    });
    return why;
  };
  if (parts_.folder.empty() ||
      (!CreateDirectoryW(parts_.folder.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)) {
    why = "не удалось создать временную папку";
    return fail();
  }
  // Downloaded before, and the tray was started again since, or UAC was declined: the same file,
  // not another 26 MB.
  const std::wstring path = parts_.folder + L"\\" + Widen(InstallerName(release->version));
  std::optional<std::string> installer = ReadFileAll(path, kMaxInstallerBytes);
  const bool saved = installer && IsInstallerOf(*release, *installer);
  if (!saved) {
    installer.reset();
    DownloadInstaller(*release, stop, installer, why);
  }
  if (stop.stop_requested()) {
    return "остановлено";
  }
  if (!installer) {
    return fail();
  }
  if (!saved && !WriteFileAll(path, *installer)) {
    why = "не удалось сохранить установщик во временную папку";
    return fail();
  }
  DropInstallers(release->version);
  Set([&](State& s) {
    s.status = Status::Ready;
    s.installer = path;
    s.signedRelease = release->signedText;
    s.installerSha256 = release->sha256;
  });
  return {};
}

void Updater::DownloadInstaller(const Release& release, const std::stop_token& stop,
                                std::optional<std::string>& installer, std::string& why) {
  // The places in order, the next one if a place fails or gives something else than what was signed.
  bool tried = false;
  for (const std::string& url : release.urls) {
    if (stop.stop_requested()) {
      return;
    }
    if (tried) {
      Set([](State& s) {
        s.downloaded = 0;
        s.bytesPerSecond = 0;
      });
    }
    tried = true;
    // The page shows it as it comes: told about a step of a percent (or of a second's quarter), not
    // about every piece of 64 KB.
    const auto began = std::chrono::steady_clock::now();
    auto lastTold = began;
    std::uint64_t lastPercent = 101;
    const auto progress = [&](std::size_t bytes) {
      const auto now = std::chrono::steady_clock::now();
      const std::uint64_t percent = release.installerSize > 0 ? bytes * 100 / release.installerSize : 0;
      if (percent == lastPercent && now - lastTold < std::chrono::milliseconds(500)) {
        return;
      }
      lastPercent = percent;
      lastTold = now;
      const double seconds = std::chrono::duration<double>(now - began).count();
      Set([&](State& s) {
        s.downloaded = bytes;
        s.bytesPerSecond = seconds > 0.2 ? static_cast<double>(bytes) / seconds : 0;
      });
    };
    auto got = parts_.download(url, kMaxInstallerBytes, progress, stop);
    if (!got) {
      why = "установщик не скачался: " + got.error();
      continue;
    }
    if (IsInstallerOf(release, *got)) {
      installer = std::move(*got);
      return;
    }
    why = "установщик не совпал с подписанной контрольной суммой — не запускаю";
  }
}

void RememberTried(const std::wstring& path, const std::string& version) {
  if (version.empty() || !WriteFileAll(path, version)) {
    DeleteFileW(path.c_str());
  }
}

std::optional<Version> TakeTried(const std::wstring& path) {
  const auto text = ReadFileAll(path, 32);
  DeleteFileW(path.c_str());
  return text ? ParseVersion(*text) : std::nullopt;
}

std::string LaunchInstaller(HWND owner, const std::wstring& path, const std::string& sha256) {
  // Held, shared for reading only: nothing can write, rename or delete it
  // while the check and the launch go (the system opens it for reading and
  // running all the same).
  const wil::unique_hfile file(
      CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
  LARGE_INTEGER size{};
  if (!file || !GetFileSizeEx(file.get(), &size) || size.QuadPart <= 0 ||
      static_cast<std::uint64_t>(size.QuadPart) > kMaxInstallerBytes || sha256.empty()) {
    return "установщик не найден или не проверен — не запускаю";
  }
  std::string bytes(static_cast<std::size_t>(size.QuadPart), '\0');
  for (std::size_t offset = 0; offset < bytes.size();) {
    const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(bytes.size() - offset, 1U << 20));
    DWORD read = 0;
    if (!ReadFile(file.get(), bytes.data() + offset, chunk, &read, nullptr) || read == 0) {
      return "установщик не прочитался — не запускаю";
    }
    offset += read;
  }
  bool matches = false;
  try {
    matches = Sha256Hex(bytes) == sha256;
  } catch (...) {
    LOG_CAUGHT_EXCEPTION_MSG("hashing the installer before its launch failed");
  }
  if (!matches) {
    return "установщик изменился после проверки — не запускаю";
  }
  SHELLEXECUTEINFOW info{};
  info.cbSize = sizeof info;
  info.fMask = SEE_MASK_NOASYNC;
  info.hwnd = owner;
  info.lpVerb = L"runas";
  info.lpFile = path.c_str();
  info.lpParameters = L"/SILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS";
  info.nShow = SW_SHOWNORMAL;
  if (ShellExecuteExW(&info)) {
    return {};
  }
  return GetLastError() == ERROR_CANCELLED ? std::string("установка отменена") : std::string("установщик не запустился");
}

}  // namespace sovereign::tray
