#pragma once

// A deliberately tiny check helper: the unit tests here are small enough that
// a test framework dependency (vcpkg port, CI cache, ASan interplay) would
// cost more than it gives. Each test binary returns non-zero if any CHECK
// failed, which is all CTest needs.

#ifdef _WIN32
#include <crtdbg.h>
#endif

#include <cstdlib>
#include <iostream>
#include <source_location>

namespace sovereign::test {

#ifdef _WIN32
// A test that dies says so on stderr: the debug runtime's message box is a window over whatever
// the user has open, and the test waits for an answer behind it.
inline bool NoBoxes() noexcept {
  _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
  for (const int kind : {_CRT_WARN, _CRT_ERROR, _CRT_ASSERT}) {
    _CrtSetReportMode(kind, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(kind, _CRTDBG_FILE_STDERR);
  }
  return true;
}
inline const bool kNoBoxes = NoBoxes();
#endif

inline int& Failures() {
  static int failures = 0;
  return failures;
}

inline void Check(bool ok, const char* expression,
                  std::source_location location = std::source_location::current()) {
  if (!ok) {
    ++Failures();
    std::cerr << location.file_name() << ":" << location.line() << ": CHECK failed: " << expression
              << "\n";
  }
}

}  // namespace sovereign::test

#define CHECK(expression) ::sovereign::test::Check(static_cast<bool>(expression), #expression)
