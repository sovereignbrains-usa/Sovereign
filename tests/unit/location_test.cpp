// Windows' location switches (src/tray/location.h): when Sovereign warns of them, and whom it names.

#include <exception>
#include <iostream>

#include "check.h"
#include "location.h"

namespace {

using namespace sovereign::tray;

void TestJudge() {
  CHECK(JudgeLocation({.computer = L"Allow", .user = L"Allow", .desktop = L"Allow"}) == LocationAccess::Everyone);
  // Off for the whole computer, for the user, by policy: whatever the others say.
  CHECK(JudgeLocation({.computer = L"Deny", .user = L"Allow", .desktop = L"Allow"}) == LocationAccess::Off);
  CHECK(JudgeLocation({.computer = L"Allow", .user = L"Deny", .desktop = L"Allow"}) == LocationAccess::Off);
  CHECK(JudgeLocation({.computer = L"Allow", .user = L"Allow", .desktop = L"Allow", .policyOff = true}) ==
        LocationAccess::Off);
  // The desktop programs kept out: the Store's apps are left.
  CHECK(JudgeLocation({.computer = L"Allow", .user = L"Allow", .desktop = L"Deny"}) == LocationAccess::StoreApps);
  // No switch of the user's yet: on. None of the computer's: nothing is claimed.
  CHECK(JudgeLocation({.computer = L"Allow"}) == LocationAccess::Everyone);
  CHECK(JudgeLocation({}) == LocationAccess::Off);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestJudge();
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << '\n';
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
