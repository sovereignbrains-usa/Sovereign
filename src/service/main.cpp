#include <windows.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <array>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>

#include "autologger.h"
#include "boot_store.h"
#include "control.h"
#include "core.h"
#include "data_folder.h"
#include "go_core.h"
#include "kill_switch_wfp.h"
#include "log_ring.h"
#include "pipe_server.h"
#include "poll_filter.h"
#include "protocol.h"
#include "seal.h"
#include "self_update_win.h"
#include "trace.h"

namespace trace = sovereign::service::trace;

namespace {

constexpr wchar_t kServiceName[] = L"SovereignCore";
constexpr wchar_t kServiceDisplayName[] = L"Sovereign Core";

// How many of the core's recent log lines the service keeps for the tray.
constexpr std::size_t kCoreLogCapacity = 2000;

// How many seconds the service's own stop may take before the process ends
// without it: less than StopService below waits (30), or an update and an
// uninstall would give up on a service that was about to go.
constexpr DWORD kStopLimitSeconds = 25;

// The core's DLL at the service's start: tries, 2 s apart (ServiceMain).
constexpr DWORD kCoreLoadTries = 5;
constexpr DWORD kCoreLoadPauseMs = 2000;

// Живёт на весь процесс службы: ServiceCtrlHandler (обычный C-callback без
// контекста) должен куда-то дотянуться, поэтому состояние остановки хранится
// в объекте с статической длительностью, а не как локальная переменная.
class ServiceState {
 public:
  static ServiceState& Instance() {
    static ServiceState instance;
    return instance;
  }

  std::stop_source stopSource;
  SERVICE_STATUS_HANDLE statusHandle = nullptr;

  // The machine woke up: the SCM's thread sets it, RestartOnResume waits on it.
  wil::unique_event_nothrow resumed;

  // Declared before `core` so it is destroyed after it: the core's log sink
  // points into this ring, and ~GoCore is what guarantees no further calls.
  sovereign::service::LogRing coreLog{kCoreLogCapacity};

  // The engine behind the service (issue #8: an in-process ICore — GoCore
  // today, NativeCore later). Null if it failed to load.
  std::unique_ptr<sovereign::service::ICore> core;

  // Set on the last successful box_start; PBT_APMRESUMEAUTOMATIC replays it.
  // Cleared on an explicit box_stop, so a resume after the user turned the
  // box off on purpose does not silently turn it back on. Only `handler`
  // touches it, under its lock.
  std::optional<std::string> lastConfig;

  // The control protocol, shared by the pipe, the start at boot and the
  // restart after sleep, each on its thread. Declared after what it points
  // into, so it goes first.
  std::optional<sovereign::service::WfpKillSwitch> killSwitch;  // the handler's; holds only a path
  std::optional<sovereign::service::FileBootStore> bootStore;   // the handler's: the config started at boot
  std::optional<sovereign::service::SelfUpdate> selfUpdate;     // the handler's: update_install
  sovereign::service::PollFilter pollFilter;                    // the handler's: what the flight recorder leaves out
  sovereign::service::DpapiSealer sealer;                       // the handler's: seal/unseal
  sovereign::service::WfpLanGuard lanGuard;                     // the handler's: the local network's lock with the VPN off
  std::optional<sovereign::service::WfpLanGuard> restartHold;   // the handler's: the internet's over a restart of the box
  std::optional<sovereign::service::ControlHandler> handler;
};

// This process as something to wait on, for filters held as long as it runs: a
// real handle - a wait takes no GetCurrentProcess(). Null if there's none to be had.
sovereign::service::ProcessRef OwnProcess() {
  const HANDLE self = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
  return self == nullptr ? sovereign::service::ProcessRef()
                         : sovereign::service::ProcessRef(self, [](void* handle) { CloseHandle(handle); });
}

void ReportStatus(SERVICE_STATUS_HANDLE handle, DWORD state,
                   DWORD exitCode = NO_ERROR, DWORD waitHint = 0, DWORD checkPoint = 0) {
  SERVICE_STATUS status{};
  status.dwCheckPoint = checkPoint;
  status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  status.dwCurrentState = state;
  status.dwControlsAccepted = (state == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_POWEREVENT : 0;
  status.dwWin32ExitCode = exitCode;
  status.dwWaitHint = waitHint;
  SetServiceStatus(handle, &status);
}

// The way out of a core that never comes back (22.10.2026: the close of
// sing-box's wireguard endpoint hung after sleep, "take too much time to
// finish"): the thread in it can't be ended alone, it holds the control
// protocol's lock, every request of the tray waits behind it, and the TUN stays
// half-closed - no internet, dead buttons. The process goes with all of it. One
// that was asked to stop is stopped then; any other the SCM starts again
// (failure actions, --install), and StartAtBoot or the tray brings the VPN back.
void EndHungProcess(const char* what) {
  const auto& state = ServiceState::Instance();
  trace::Power(what);
  const bool stopping = state.stopSource.stop_requested();
  if (stopping && state.statusHandle != nullptr) {
    ReportStatus(state.statusHandle, SERVICE_STOPPED);
  }
  TerminateProcess(GetCurrentProcess(), stopping ? 0 : 1);
}

// The core is optional at this stage; if the DLL is missing or fails to
// load, the service still starts and the pipe still answers everything
// except the core commands — a missing dev-time artifact shouldn't take
// down the whole service.
void TryLoadCore(ServiceState& state) {
  try {
    state.core = std::make_unique<sovereign::service::GoCore>(
        sovereign::service::ResolveGoCoreDllPath(), EndHungProcess);
    // The ring feeds the tray (box_logs); ETW keeps them after the fact.
    state.core->SetLogSink(
        [&log = state.coreLog](sovereign::service::LogLevel reported, std::string_view message) {
          const auto level = sovereign::service::EffectiveLevel(reported, message);
          log.AppendCollapsed(level, message);
          trace::CoreLog(level, message);
        });
    trace::CoreLoaded();
  } catch (const wil::ResultException& e) {
    trace::CoreLoadFailed(e.GetErrorCode(), e.what());
  }
}

DWORD WINAPI ServiceCtrlHandler(DWORD control, DWORD eventType, LPVOID, LPVOID) {
  auto& state = ServiceState::Instance();
  switch (control) {
    case SERVICE_CONTROL_STOP:
      ReportStatus(state.statusHandle, SERVICE_STOP_PENDING, NO_ERROR, 3000);
      state.stopSource.request_stop();
      return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
      return NO_ERROR;
    case SERVICE_CONTROL_POWEREVENT:
      switch (eventType) {
        // Events, not a file here: the AutoLogger session (sovereign-core
        // --install) records them while nobody is watching the sleep.
        case PBT_APMSUSPEND:
          trace::Power("suspend");
          break;
        case PBT_APMRESUMEAUTOMATIC:
          trace::Power("resume");
          state.resumed.SetEvent();
          break;
        default:
          break;
      }
      return NO_ERROR;
    default:
      return ERROR_CALL_NOT_IMPLEMENTED;
  }
}

// This exe's full path: the kill switch lets its connections through (the
// core dials the proxies from here).
std::wstring OwnPath() {
  wchar_t path[MAX_PATH]{};
  const DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
  return n == 0 || n == MAX_PATH ? std::wstring() : std::wstring(path, n);
}

sovereign::service::ControlHandler& CreateHandler(ServiceState& state) {
  auto& killSwitch = state.killSwitch.emplace(OwnPath());
  auto& bootStore =
      state.bootStore.emplace(sovereign::service::BootStorePath(), sovereign::service::kBootStoreSddl);
  auto& selfUpdate = state.selfUpdate.emplace(
      sovereign::ParseVersion(SOVEREIGN_VERSION_A).value_or(sovereign::Version{}),
      sovereign::service::UpdateDirectory());
  auto& restartHold = state.restartHold.emplace(OwnPath());
  auto& handler = state.handler.emplace(
      state.core.get(), state.coreLog, state.lastConfig,
      [&filter = state.pollFilter](const sovereign::service::CommandRecord& record) {
        trace::Command(record, filter.Routine(record));
      },
      &killSwitch, &bootStore,
      &selfUpdate, &state.sealer, &state.lanGuard, &restartHold);
  return handler;
}

// The config kept for boot (boot_store.h), started without waiting for
// anyone to sign in. Early in the boot the network may not be there yet: a
// failed start is tried again every few seconds for two minutes, then once a
// minute (RetryPause) - until the tray, once it runs, takes over (StartAtBoot
// then does nothing). It used to give up after the two minutes: with a router
// that came up later than the machine there was no VPN till someone signed in.
void StartAtBoot(const std::stop_token& stop, sovereign::service::ControlHandler& handler) {
  for (int failed = 1; !stop.stop_requested(); ++failed) {
    const auto outcome = handler.StartAtBoot();
    if (!outcome.tried) {
      return;
    }
    trace::Power("boot_start", outcome.error);
    if (outcome.error.empty()) {
      return;
    }
    std::mutex mutex;
    std::condition_variable_any wake;
    std::unique_lock lock(mutex);
    wake.wait_for(lock, stop, sovereign::service::ControlHandler::RetryPause(failed), [] { return false; });
  }
}

// The box's restart after sleep (ControlHandler::ResumeAfterSleep), on a thread
// of its own: with the TUN it takes up to 30 s, and the SCM's thread - the
// power event's - has to take the stop meanwhile. A start or a stop of the box
// that never ends is GoCore's to notice.
//
// A start that failed is tried again as the one at boot is, till it's done, the
// tray takes over or the machine wakes up once more: there was one try, and a
// network that came back later than it left the machine without its VPN - till
// the tray's next ask, and with nobody signed in till the next sleep.
void RestartOnResume(const std::stop_token& stop, sovereign::service::ControlHandler& handler) {
  auto& state = ServiceState::Instance();
  const std::stop_callback wake(stop, [&state] { state.resumed.SetEvent(); });
  for (int failed = 0;;) {
    const DWORD pause =
        failed == 0 ? INFINITE
                    : static_cast<DWORD>(
                          std::chrono::milliseconds(sovereign::service::ControlHandler::RetryPause(failed)).count());
    const DWORD waited = WaitForSingleObject(state.resumed.get(), pause);
    if (stop.stop_requested() || (waited != WAIT_OBJECT_0 && waited != WAIT_TIMEOUT)) {
      return;
    }
    const bool woke = waited == WAIT_OBJECT_0;
    const auto outcome = woke ? handler.ResumeAfterSleep(OwnProcess()) : handler.RetryAfterSleep();
    if (!outcome.replayed) {
      // No core, no remembered config; or, of a retry, nothing to do any more.
      trace::Power(woke ? "restart_skipped" : "restart_over");
      failed = 0;
      continue;
    }
    if (woke) {
      trace::Power("restart_stop", outcome.stopError);
      failed = 0;
    }
    trace::Power(woke ? "restart_start" : "restart_again", outcome.startError);
    failed = outcome.startError.empty() ? 0 : failed + 1;
  }
}

// From the moment a stop is asked for till this is gone: tells the SCM every
// second that the service is on its way out (the core's stop takes longer than
// the 3 s promised once, and a service that says nothing is one that "did not
// respond"), and ends the process if it doesn't get there.
class StopWatch {
 public:
  StopWatch(const std::stop_token& stop, SERVICE_STATUS_HANDLE handle)
      : stopping_(wil::EventOptions::ManualReset),
        done_(wil::EventOptions::ManualReset),
        onStop_(stop, [this] { stopping_.SetEvent(); }),
        thread_([this, handle] { Run(handle); }) {}
  ~StopWatch() {
    done_.SetEvent();
    thread_.join();
  }
  StopWatch(const StopWatch&) = delete;
  StopWatch& operator=(const StopWatch&) = delete;
  StopWatch(StopWatch&&) = delete;
  StopWatch& operator=(StopWatch&&) = delete;

 private:
  void Run(SERVICE_STATUS_HANDLE handle) const {
    const std::array<HANDLE, 2> either{done_.get(), stopping_.get()};
    if (WaitForMultipleObjects(static_cast<DWORD>(either.size()), either.data(), FALSE, INFINITE) !=
        WAIT_OBJECT_0 + 1) {
      return;
    }
    for (DWORD second = 1; second <= kStopLimitSeconds; ++second) {
      ReportStatus(handle, SERVICE_STOP_PENDING, NO_ERROR, 3000, second);
      if (WaitForSingleObject(done_.get(), 1000) != WAIT_TIMEOUT) {
        return;
      }
    }
    EndHungProcess("stop_hung");
  }

  wil::unique_event stopping_;
  wil::unique_event done_;
  std::stop_callback<std::function<void()>> onStop_;
  std::thread thread_;
};

// `trustedClientImage`: see PipeServer. The service passes its tray; the
// console mode for development none - there the service is the developer's
// own process and the DACL is all there is.
void RunPipeServer(const std::stop_token& stopToken, sovereign::service::ControlHandler& handler,
                   std::optional<std::wstring> trustedClientImage) {
  sovereign::service::PipeServer server(
      sovereign::ipc::kPipeName,
      [&handler](const std::string& request, const sovereign::service::PipeClient& client) {
        return handler.Handle(request, client.sid, client.process);
      },
      std::move(trustedClientImage));
  server.Run(stopToken);
}

// Leaving a box running past the service's own shutdown would leave its TUN
// adapter and auto_route routes behind for the rest of the session — the
// machine's default route pointing at a dead interface. Stop it explicitly.
void StopCoreOnShutdown(ServiceState& state) {
  if (!state.core) {
    return;
  }
  const std::string error = state.core->Stop();
  if (!error.empty()) {
    trace::ShutdownStopFailed(error);
  }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
  auto& state = ServiceState::Instance();
  THROW_IF_FAILED(state.resumed.create(wil::EventOptions::None));  // before the SCM can set it
  state.statusHandle =
      RegisterServiceCtrlHandlerExW(kServiceName, ServiceCtrlHandler, nullptr);
  if (!state.statusHandle) {
    return;
  }

  ReportStatus(state.statusHandle, SERVICE_START_PENDING, NO_ERROR, 3000);
  trace::ProcessState("service", "starting");
  // Before the core and the boot's config: both take what is in there as
  // theirs. Not closed is said and no more - a VPN that doesn't start for it
  // would be worse.
  if (const std::string error = sovereign::service::CloseFolder(sovereign::service::DataFolder(),
                                                                sovereign::service::ServiceFolderSecurity());
      !error.empty()) {
    trace::DataFolderNotClosed(error);
  }
  TryLoadCore(state);
  // A core that didn't load is tried again a few times, still starting: the
  // handler takes it once, and without it nothing connects - neither at boot
  // nor for the tray - till the service restarts (11.11.2026, review: a DLL
  // held or half-written at boot meant no VPN all day). A few seconds, and
  // only when it failed.
  for (DWORD checkPoint = 1; !state.core && checkPoint < kCoreLoadTries; ++checkPoint) {
    ReportStatus(state.statusHandle, SERVICE_START_PENDING, NO_ERROR, 3000, checkPoint);
    Sleep(kCoreLoadPauseMs);
    TryLoadCore(state);
  }
  auto& handler = CreateHandler(state);
  {
    const StopWatch watch(state.stopSource.get_token(), state.statusHandle);
    ReportStatus(state.statusHandle, SERVICE_RUNNING);
    trace::ProcessState("service", "running");
    {
      // Beside the pipe, not before it: a start waits on the network up to
      // seconds, and the tray must get its answers meanwhile.
      std::jthread boot([&handler](const std::stop_token& stop) { StartAtBoot(stop, handler); });
      std::jthread resume([&handler](const std::stop_token& stop) { RestartOnResume(stop, handler); });
      RunPipeServer(state.stopSource.get_token(), handler, sovereign::service::TrayExecutable());
      boot.request_stop();
      resume.request_stop();
    }  // joined before the core is stopped
    trace::ProcessState("service", "stopping");
    StopCoreOnShutdown(state);
  }  // no more "stopping" after "stopped"

  trace::ProcessState("service", "stopped");
  ReportStatus(state.statusHandle, SERVICE_STOPPED);
}

// Registers the service to start with Windows, or - when it exists already, a
// reinstall or an update by the installer - points it at this exe again.
// Idempotent, like InstallAutoLogger. Doesn't start it: the installer does,
// and a developer runs --run or Start-Service.
void InstallService() {
  wil::unique_schandle scm(
      OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE));
  THROW_LAST_ERROR_IF(!scm);

  const std::wstring path = OwnPath();
  THROW_WIN32_IF(ERROR_INSUFFICIENT_BUFFER, path.empty());  // not half a path, for the SCM to run what's there
  const std::wstring quotedPath = L"\"" + path + L"\"";

  wil::unique_schandle service(CreateServiceW(
      scm.get(), kServiceName, kServiceDisplayName, SERVICE_ALL_ACCESS,
      SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
      quotedPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr));
  if (!service && GetLastError() == ERROR_SERVICE_EXISTS) {
    service.reset(OpenServiceW(scm.get(), kServiceName, SERVICE_ALL_ACCESS));
    THROW_LAST_ERROR_IF(!service);
    THROW_IF_WIN32_BOOL_FALSE(ChangeServiceConfigW(service.get(), SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                                   SERVICE_NO_CHANGE, quotedPath.c_str(), nullptr, nullptr,
                                                   nullptr, nullptr, nullptr, kServiceDisplayName));
    std::wcout << L"Служба " << kServiceName << L" уже была - обновлена.\n";
  } else {
    THROW_LAST_ERROR_IF(!service);
    std::wcout << L"Служба " << kServiceName << L" установлена.\n";
  }

  // A core that crashes comes back by itself: twice after 5 s, then once a
  // minute - a crash loop shouldn't spin. The last one is the SCM's for every
  // crash after it till the counter resets a day later: it was "none", and the
  // third crash in a day left the machine without its VPN till the next boot -
  // with the kill switch off, in the open.
  std::array<SC_ACTION, 3> actions{{{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 60000}}};
  SERVICE_FAILURE_ACTIONSW failure{};
  failure.dwResetPeriod = 24 * 60 * 60;
  failure.cActions = static_cast<DWORD>(actions.size());
  failure.lpsaActions = actions.data();
  THROW_IF_WIN32_BOOL_FALSE(ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_FAILURE_ACTIONS, &failure));

  // The service does it again at its start, and says so if it doesn't work.
  if (const std::string error = sovereign::service::CloseFolder(sovereign::service::DataFolder(),
                                                                sovereign::service::ServiceFolderSecurity());
      !error.empty()) {
    std::cerr << error << "\n";
  }
  sovereign::service::InstallAutoLogger();
  std::wcout << L"ETW flight recorder " << sovereign::service::kAutoLoggerName
             << L" -> %ProgramData%\\Sovereign\\Logs\\sovereign.etl (tools/trace/sovtrace.ps1).\n";
}

// Stops the service if it runs and waits for it (its exe and DLLs stay locked
// until it exits - the installer replaces them next).
void StopService(SC_HANDLE service) {
  SERVICE_STATUS status{};
  if (!ControlService(service, SERVICE_CONTROL_STOP, &status)) {
    const DWORD error = GetLastError();
    THROW_WIN32_IF(error, error != ERROR_SERVICE_NOT_ACTIVE && error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
  }
  for (int waited = 0; waited < 300; ++waited) {
    THROW_IF_WIN32_BOOL_FALSE(QueryServiceStatus(service, &status));
    if (status.dwCurrentState == SERVICE_STOPPED) {
      return;
    }
    Sleep(100);
  }
  THROW_WIN32(ERROR_SERVICE_REQUEST_TIMEOUT);
}

// Lifts the kill switch: for --unblock, and --uninstall - a machine without
// Sovereign mustn't keep its filters.
bool Unblock() {
  const std::string error = sovereign::service::RemoveKillSwitch();
  if (!error.empty()) {
    std::wcerr << L"Не удалось снять kill switch: " << std::wstring(error.begin(), error.end()) << L"\n";
    return false;
  }
  std::wcout << L"Kill switch снят: трафик идёт как обычно.\n";
  return true;
}

void UninstallService() {
  // First, so a service that's already gone doesn't leave the session behind.
  // The recorded .etl files stay.
  sovereign::service::UninstallAutoLogger();

  wil::unique_schandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  THROW_LAST_ERROR_IF(!scm);

  wil::unique_schandle service(
      OpenServiceW(scm.get(), kServiceName, DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS));
  if (!service && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
    std::wcout << L"Службы " << kServiceName << L" нет.\n";
    Unblock();
    sovereign::service::FileBootStore(sovereign::service::BootStorePath(), sovereign::service::kBootStoreSddl).Forget();
    return;
  }
  THROW_LAST_ERROR_IF(!service);
  // After the service is gone: nothing can put the filters back then, nor
  // the boot config - a machine without Sovereign keeps no servers' keys. And
  // whatever became of the service: the uninstaller goes on without looking,
  // and a service that didn't stop in time left the machine with the filters
  // and without the program that lifts them.
  const auto clean = wil::scope_exit([] {
    Unblock();
    sovereign::service::FileBootStore(sovereign::service::BootStorePath(), sovereign::service::kBootStoreSddl).Forget();
  });
  StopService(service.get());
  THROW_LAST_ERROR_IF(!DeleteService(service.get()));
  std::wcout << L"Служба " << kServiceName << L" удалена.\n";
}

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType) {
  if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
    ServiceState::Instance().stopSource.request_stop();
    return TRUE;
  }
  return FALSE;
}

// Режим для разработки: гоняет тот же pipe-сервер в консоли, без установки
// службы и без SCM control handler.
void RunInConsole() {
  SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
  auto& state = ServiceState::Instance();
  trace::ProcessState("console", "starting");
  TryLoadCore(state);
  auto& handler = CreateHandler(state);
  std::wcout << L"sovereign core: pipe " << sovereign::ipc::kPipeName
             << L", core " << (state.core ? L"loaded" : L"NOT loaded")
             << L", Ctrl+C для остановки.\n";
  trace::ProcessState("console", "running");
  RunPipeServer(state.stopSource.get_token(), handler, std::nullopt);
  trace::ProcessState("console", "stopping");
  StopCoreOnShutdown(state);
  trace::ProcessState("console", "stopped");
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
  // From here on a DLL is looked for in the folder of this exe (where the
  // installer put it, closed to non-administrators) and System32 only: never
  // in the current directory or along PATH, whatever loads it by a bare name.
  // The ones the loader mapped before this line are the system's already.
  LOG_IF_WIN32_BOOL_FALSE(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32));
  const trace::ProviderRegistration tracing;
  const std::wstring arg = (argc > 1) ? argv[1] : L"";

  try {
    if (arg == L"--install") {
      InstallService();
      return 0;
    }
    if (arg == L"--uninstall") {
      UninstallService();
      return 0;
    }
    if (arg == L"--unblock") {
      return Unblock() ? 0 : 1;
    }
    if (arg == L"--run") {
      RunInConsole();
      return 0;
    }
    if (arg == L"--check") {
      // The installer's (sovereign.iss, TryNewFiles), on the new files before
      // the old ones are stopped: whether the core loads and answers here.
      // Changes nothing, asks the service nothing.
      return sovereign::service::GoCore(sovereign::service::ResolveGoCoreDllPath()).Ping().empty() ? 1 : 0;
    }
    if (arg == L"--launch-tray" && argc > 2) {
      // The installer the service ran (SelfUpdate), done or failed: the tray back.
      const std::wstring session = argv[2];
      if (session.empty() || session.size() > 10 || session.find_first_not_of(L"0123456789") != std::wstring::npos) {
        return 1;
      }
      return sovereign::service::LaunchTray(static_cast<std::uint32_t>(std::stoull(session))) ? 0 : 1;
    }
  } catch (const wil::ResultException& e) {
    std::wcerr << L"Ошибка: " << e.what() << L"\n";
    return 1;
  }

  const SERVICE_TABLE_ENTRYW table[] = {
      {const_cast<LPWSTR>(kServiceName), ServiceMain}, {nullptr, nullptr}};
  if (!StartServiceCtrlDispatcherW(table)) {
    std::wcerr << L"Запускать без параметров можно только под SCM. "
                   L"Используйте --run для консоли.\n";
    return 1;
  }
  return 0;
}
