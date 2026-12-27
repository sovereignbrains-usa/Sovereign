#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "profiles.h"
#include "ssh_probe.h"

// Runs Windows' own OpenSSH (System32\OpenSSH: ssh, ssh-keyscan, ssh-keygen) for "Свой сервер"
// (own_flow.h): what it printed, line by line as it comes if asked. ssh_probe.h makes the
// arguments and reads the answers. Blocks: for a thread of its own, never the UI's.
//
// The password, the one time it goes, goes through SSH_ASKPASS: ssh starts this very exe with the
// prompt, and the exe (AnswerAskpass, first thing in wWinMain) prints the password it found in its
// environment - put there for that one ssh and nothing else, never on a disk. With keys, ssh gets the
// client's own through an agent of the tray's (ssh_agent.h), made for that ssh and gone with it.

namespace sovereign::tray {

struct SshResult {
  bool started = false;    // the program could be run at all
  bool timedOut = false;   // killed after `timeoutSeconds`
  int exitCode = -1;       // its own: ssh's 255 = it couldn't connect
  std::string output;      // stdout, at most 256 KB (onLine gets all of it)
  std::string error;       // stderr, at most 256 KB
};

using SshLine = std::function<void(std::string_view)>;

// A variable for the child: set, or taken out of what it inherits when the value is empty.
using EnvChange = std::pair<std::wstring, std::wstring>;

// System32\OpenSSH\<name>.
std::wstring OpenSshTool(std::wstring_view name);

// Runs `exe` with `args` (UTF-8), no window. `input` goes to its stdin, which is then closed (none:
// stdin on NUL); `onLine` gets each whole line of its stdout as it comes (not a last one with no '\n'),
// on a thread of RunProcess's own;
// `started` its process id once it runs.
SshResult RunProcess(const std::wstring& exe, const std::vector<std::string>& args, int timeoutSeconds,
                     std::string_view input = {}, const SshLine& onLine = {}, const std::vector<EnvChange>& env = {},
                     const std::function<void(unsigned long)>& started = {});

// ssh to `server` running `remote` there. `password` set (auth.password then): answered through SSH_ASKPASS.
SshResult RunSsh(const OwnServer& server, const SshAuth& auth, std::string_view remote, int timeoutSeconds,
                 std::string_view input = {}, const SshLine& onLine = {}, std::string_view password = {});

// The words for a result that isn't an answer: "" when it is one (exit 0).
std::string SshProblem(const SshResult& result);

// The client's own: %LOCALAPPDATA%\Sovereign\ssh\known_hosts (a UTF-8 path).
std::string KnownHostsPath();

// The key files ssh tries, in order: ~\.ssh\id_ed25519, id_ecdsa, id_rsa that are there, then the
// client's old one (sovereign_ed25519, up to 0.6.61) while it is. The client's key comes by the agent.
std::vector<std::string> SshIdentities();

// The client's key's public line ("ecdsa-sha2-nistp256 AAAA... sovereign"), the key made first in
// Windows' key storage if there's none (ssh_agent.h); "" when it can't be.
std::string OwnPublicKey();

// The old key file and its .pub deleted: once the new key is on the server that took the old one.
void DropOldKey();

// The server's host key as a known_hosts line, from meeting it with ssh (HostKeyArguments); "" none:
// not up, or no SSH there.
std::string HostKeyScan(const OwnServer& server, int timeoutSeconds);

// "ED25519 SHA256:..." for a known_hosts line.
std::string HostFingerprint(std::string_view hostLine);

// known_hosts' text, "" when there's none yet.
std::string ReadKnownHosts();
// The server's key ("host alg blob") into known_hosts, its older ones out, the other servers' kept.
// False: it couldn't be read or written, and is as it was.
bool TrustHostKey(std::string_view hostLine);

// Started by ssh as its SSH_ASKPASS: answers and returns the exit code. -1: this isn't that, go on.
int AnswerAskpass();

}  // namespace sovereign::tray
