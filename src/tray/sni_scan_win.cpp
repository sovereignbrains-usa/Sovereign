// windows.h's min/max macros break std::min/max (clang-tidy in CI doesn't see
// the global NOMINMAX for every file).
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "sni_scan.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <wil/resource.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <system_error>

#include "ssh_run.h"

namespace sovereign::tray {

namespace {

using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;

constexpr std::size_t kMostDomains = 5;  // SOV_SNI: the script takes the first that fits
constexpr auto kProgressEvery = std::chrono::milliseconds(200);

std::wstring Widen(std::string_view text) {
  if (text.empty()) {
    return {};
  }
  const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
  std::wstring out(static_cast<std::size_t>(std::max(size, 0)), L'\0');
  if (size > 0) {
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
  }
  return out;
}

std::string Utf8(const fs::path& path) {
  const std::u8string text = path.u8string();
  return {text.begin(), text.end()};
}

fs::path ExeDir() {
  std::wstring path(MAX_PATH, L'\0');
  for (;;) {
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (n == 0) {
      return {};
    }
    if (n < path.size()) {
      path.resize(n);
      return fs::path(path).parent_path();
    }
    path.resize(path.size() * 2);
  }
}

// The server's IPv4: the address it's given by, or what its name resolves to.
std::optional<std::uint32_t> Resolve(std::string_view host) {
  if (const std::optional<std::uint32_t> ip = ParseIpv4(host)) {
    return ip;
  }
  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    return std::nullopt;
  }
  addrinfoW hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfoW* found = nullptr;
  std::optional<std::uint32_t> ip;
  if (GetAddrInfoW(Widen(host).c_str(), L"443", &hints, &found) == 0) {
    for (const addrinfoW* a = found; a != nullptr && !ip; a = a->ai_next) {
      if (a->ai_family == AF_INET) {
        ip = ntohl(reinterpret_cast<const sockaddr_in*>(a->ai_addr)->sin_addr.s_addr);
      }
    }
    FreeAddrInfoW(found);
  }
  WSACleanup();
  return ip;
}

bool WriteLines(const fs::path& path, const std::vector<std::string>& lines) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  for (const std::string& line : lines) {
    file << line << '\n';
  }
  return static_cast<bool>(file);
}

struct Pass {
  std::vector<ScanLine> lines;  // one per target
  bool stopped = false;
  std::string problem;
};

// One run of the scanner, its targets' lines as they come. `total`: how many targets it was given.
Pass RunScanner(const fs::path& exe, std::vector<std::string> args, const fs::path& out, int timeoutSeconds,
                int total, bool byName, int& seen, const std::function<bool(const SniProgress&)>& progress) {
  Pass pass;
  args.insert(args.end(), {"-port", "443", "-v", "-out", Utf8(out)});
  std::atomic<unsigned long> pid{0};
  int checked = 0;
  Clock::time_point told{};
  const auto tell = [&](bool always) {
    const Clock::time_point now = Clock::now();
    if (!always && now - told < kProgressEvery) {
      return true;
    }
    told = now;
    return progress(SniProgress{.checked = checked, .total = total, .seen = seen, .byName = byName});
  };
  if (!tell(true)) {
    pass.stopped = true;
    return pass;
  }
  const SshResult result = RunProcess(
      exe.wstring(), args, timeoutSeconds, {},
      [&](std::string_view text) {
        if (pass.stopped) {
          return;
        }
        if (text.ends_with('\r')) {
          text.remove_suffix(1);
        }
        ScanLine line = ReadScanLine(text);
        if (!line.target) {
          if (text.find("level=ERROR") != std::string_view::npos) {
            pass.problem = std::string(text);
          }
          return;
        }
        ++checked;
        if (line.feasible && !byName) {
          ++seen;
        }
        pass.lines.push_back(std::move(line));
        if (!tell(checked == total)) {
          pass.stopped = true;
          if (const unsigned long id = pid.load(); id != 0) {
            const wil::unique_handle process(OpenProcess(PROCESS_TERMINATE, FALSE, id));
            if (process) {
              TerminateProcess(process.get(), 1);
            }
          }
        }
      },
      {}, [&pid](unsigned long id) { pid = id; });
  if (!pass.stopped && !result.started) {
    pass.problem = "сканер не запустился";
  } else if (!pass.stopped && pass.lines.empty() && pass.problem.empty()) {
    pass.problem = result.timedOut ? "сканер не ответил вовремя" : std::format("сканер вышел с кодом {}", result.exitCode);
  }
  return pass;
}

std::size_t Good(const std::vector<SniPick>& picks) {
  return static_cast<std::size_t>(
      std::count_if(picks.begin(), picks.end(), [](const SniPick& pick) { return pick.sure && !pick.odd; }));
}

}  // namespace

SniScan ScanNeighbours(std::string_view host, std::size_t want,
                       const std::function<bool(const SniProgress&)>& progress) {
  SniScan scan;
  const std::optional<std::uint32_t> server = Resolve(host);
  if (!server) {
    scan.problem = std::format("адрес {} не узнать", host);
    return scan;
  }
  if (!PublicIpv4(*server)) {
    scan.problem = std::format("{} не публичный адрес, рядом не поискать", Ipv4Text(*server));
    return scan;
  }
  scan.net = Ipv4Text(*server) + "/22";
  const fs::path exe = ExeDir() / L"realitlscanner.exe";
  std::error_code error;
  if (!fs::exists(exe, error)) {
    scan.problem = "нет realitlscanner.exe рядом с программой";
    return scan;
  }
  const fs::path dir = fs::temp_directory_path(error) / std::format(L"Sovereign-Scan-{}", GetCurrentProcessId());
  fs::create_directories(dir, error);
  if (error) {
    scan.problem = "не создать временную папку";
    return scan;
  }
  const auto cleanup = wil::scope_exit([&dir] {
    std::error_code ignored;
    fs::remove_all(dir, ignored);
  });
  const fs::path out = dir / L"out.csv";
  scan.log.push_back(std::format("Сайт для REALITY: соседи {} (RealiTLScanner)", Ipv4Text(*server)));

  std::vector<ScanLine> checked;
  std::vector<std::string> asked;
  std::vector<SniPick> picks;
  for (const bool wide : {false, true}) {
    if (wide && Good(picks) >= want) {
      break;
    }
    const int prefix = wide ? 22 : 24;
    const std::vector<std::string> ranges = ScanRanges(*server, wide);
    scan.range = RangeText(*server, prefix);
    std::vector<std::string> args;
    if (ranges.size() == 1) {
      args = {"-addr", ranges.front()};
    } else {
      const fs::path list = dir / L"ranges.txt";
      if (!WriteLines(list, ranges)) {
        scan.log.emplace_back("  не записать список диапазонов");
        break;
      }
      args = {"-in", Utf8(list)};
    }
    args.insert(args.end(), {"-thread", wide ? "64" : "32", "-timeout", "3"});
    const Clock::time_point began = Clock::now();
    int seenHere = 0;
    Pass byAddress = RunScanner(exe, std::move(args), out, wide ? 180 : 90, static_cast<int>(ranges.size()) * 256,
                                false, seenHere, progress);
    if (byAddress.stopped) {
      scan.stopped = true;
      return scan;
    }
    scan.seen += seenHere;
    const auto seconds = [&began] {
      return std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - began).count();
    };
    scan.log.push_back(std::format("  {}: адресов {}, с TLS 1.3 и h2 {}, {} с{}", wide ? "рядом в /22" : RangeText(*server, 24),
                                   byAddress.lines.size(), seenHere, seconds(),
                                   byAddress.problem.empty() ? "" : " · " + byAddress.problem));
    if (!byAddress.problem.empty() && byAddress.lines.empty()) {
      if (!wide) {
        scan.problem = byAddress.problem;
      }
      break;
    }
    std::vector<std::string> names;
    for (std::string& name : NamesToCheck(byAddress.lines, *server)) {
      if (std::find(asked.begin(), asked.end(), name) == asked.end()) {
        asked.push_back(name);
        names.push_back(std::move(name));
      }
    }
    if (!names.empty()) {
      const fs::path list = dir / L"names.txt";
      if (!WriteLines(list, names)) {
        scan.log.emplace_back("  не записать список имён");
        break;
      }
      int unused = 0;
      Pass byName = RunScanner(exe, {"-in", Utf8(list), "-thread", "16", "-timeout", "4"}, out, 60,
                               static_cast<int>(names.size()), true, unused, progress);
      if (byName.stopped) {
        scan.stopped = true;
        return scan;
      }
      scan.log.push_back(std::format("  по имени: {}{}", names.size(),
                                     byName.problem.empty() ? "" : " · " + byName.problem));
      checked.insert(checked.end(), std::make_move_iterator(byName.lines.begin()),
                     std::make_move_iterator(byName.lines.end()));
    }
    picks = PickSni(checked, *server, prefix, kMostDomains);
  }
  for (const SniPick& pick : picks) {
    scan.log.push_back(std::format("  {} ({}){}{}", pick.name, pick.ip, pick.sure ? "" : " · адрес подменён VPN, не сверен",
                                   pick.odd ? " · имя похоже на VPN или адрес" : ""));
    scan.domains.push_back(pick.name);
  }
  if (picks.empty()) {
    scan.log.emplace_back("  подходящих нет");
  }
  return scan;
}

}  // namespace sovereign::tray
