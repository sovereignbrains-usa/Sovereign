// Linked into every fuzz target: whichever way the runtime ends the program, it
// is SIGABRT, which libFuzzer handles - the input is saved, the stack is the one
// of the check that failed. By itself an invalid parameter of a CRT function is
// a fast fail that no handler sees, and a Debug build's abort() first shows a
// message box and waits for a button: a timeout to libFuzzer, with the stack of
// its own timer, and a window over whatever is on the screen.

#include <crtdbg.h>

#include <cstdint>
#include <cstdlib>
#include <initializer_list>

namespace {

bool MakeFailuresSignals() noexcept {
  _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
  _set_invalid_parameter_handler(
      [](const wchar_t*, const wchar_t*, const wchar_t*, unsigned int, std::uintptr_t) { std::abort(); });
#ifdef _DEBUG
  // A failed assert of the CRT's or the library's own: said on stderr.
  for (const int kind : {_CRT_WARN, _CRT_ERROR, _CRT_ASSERT}) {
    _CrtSetReportMode(kind, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(kind, _CRTDBG_FILE_STDERR);
  }
#endif
  return true;
}

const bool kFailuresAreSignals = MakeFailuresSignals();

}  // namespace
