#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "profiles.h"

// Getting into a server of the user's own by the system's ssh.exe (own_flow.h says what for):
// the arguments and the command line, apart from the process - unit-tested in
// tests/unit/ssh_probe_test.cpp; ssh_run.h starts the process.
//
// ssh never waits on a console the user can't see: BatchMode for keys, and for the one time
// a password goes, SSH_ASKPASS (ssh_run.h) with a single prompt.

namespace sovereign::tray {

// How ssh gets in.
struct SshAuth {
  std::vector<std::string> identities;  // -i for each: ~\.ssh's keys and the client's own
  std::string knownHosts;               // the client's known_hosts, strict; empty: accept-new (a first meeting taken)
  std::string hostKeyAlgorithms;        // the server key's algorithms (own_flow.h HostKeyAlgorithms); empty: ssh's
  bool password = false;                // by password only, through SSH_ASKPASS, one prompt
  bool verbose = false;                 // -v: which keys were offered and which got in (own_flow.h ParseAuthLog)
};

// ssh's arguments for `remote` on `server`. The host and the user are checked (IsOwnHost) - an
// empty list if they aren't: a name starting with '-' would be an option.
std::vector<std::string> SshArguments(const OwnServer& server, const SshAuth& auth, std::string_view remote);

// ssh's arguments for only meeting `server`: no way to log in offered, its host key taken
// (accept-new) into `knownHosts`, a file of that one meeting's own - which then holds the key.
// ssh-keyscan isn't used: OpenSSH for Windows 9.5's can't do the sntrup761 key exchange it offers,
// and every OpenSSH 9+ server picks it ("choose_kex: unsupported KEX method", 06.12.2026).
std::vector<std::string> HostKeyArguments(const OwnServer& server, std::string_view knownHosts, int timeoutSeconds);

// UTF-8 to UTF-16 by hand: this file and own_flow.cpp stay free of Win32.
std::wstring WidenUtf8(std::string_view text);

// One command line for CreateProcessW from an executable and its arguments, quoted
// the way CommandLineToArgvW reads them back (backslashes before quotes doubled).
std::wstring BuildCommandLine(std::wstring_view exe, const std::vector<std::string>& args);

// What ssh said when it couldn't connect (its stderr without the debug lines, `exitCode` 255): in words, UTF-8.
std::string SshFailure(std::string_view error, int exitCode, bool timedOut);

}  // namespace sovereign::tray
