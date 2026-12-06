// How the tray talks to a server over ssh (ssh_probe.h): the arguments, the command line, the
// words for a failure.

#include <algorithm>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

#include "check.h"
#include "ssh_probe.h"

namespace {

using namespace sovereign::tray;

OwnServer Server() {
  OwnServer s;
  s.host = "203.0.113.7";
  return s;
}

bool Has(const std::vector<std::string>& args, const std::string& arg) {
  return std::find(args.begin(), args.end(), arg) != args.end();
}

void TestArguments() {
  const auto args = SshArguments(Server(), {}, "id -u");
  CHECK(!args.empty() && args.back() == "id -u");
  CHECK(args.size() >= 4 && args[0] == "-p" && args[1] == "22");
  // The host comes after "--": nothing after it is an option.
  const auto dashes = std::find(args.begin(), args.end(), "--");
  CHECK(dashes != args.end() && dashes + 1 != args.end() && *(dashes + 1) == "203.0.113.7");
  CHECK(Has(args, "BatchMode=yes"));
  CHECK(!Has(args, "-i") && !Has(args, "-v"));
  CHECK(Has(args, "StrictHostKeyChecking=accept-new"));

  SshAuth keyed;
  keyed.identities = {"C:\\keys\\home", "", "-oProxyCommand=calc", "C:\\keys\\two"};
  keyed.verbose = true;
  const auto withKeys = SshArguments(Server(), keyed, {});
  CHECK(std::count(withKeys.begin(), withKeys.end(), "-i") == 2);  // the empty one and the option-looking one left out
  CHECK(!Has(withKeys, "-oProxyCommand=calc"));
  CHECK(Has(withKeys, "-v"));
  CHECK(withKeys.back() == "203.0.113.7");  // no remote command: the host is last

  // The client's own known_hosts: only the key the user trusted.
  SshAuth pinned;
  pinned.knownHosts = "C:\\Users\\A B\\known_hosts";
  pinned.hostKeyAlgorithms = "ssh-ed25519";
  const auto strict = SshArguments(Server(), pinned, "true");
  CHECK(Has(strict, "StrictHostKeyChecking=yes") && !Has(strict, "StrictHostKeyChecking=accept-new"));
  CHECK(Has(strict, "UserKnownHostsFile=\"C:/Users/A B/known_hosts\""));
  CHECK(Has(strict, "GlobalKnownHostsFile=none") && Has(strict, "UpdateHostKeys=no"));
  CHECK(Has(strict, "HostKeyAlgorithms=ssh-ed25519"));

  // The password: no keys, one prompt, not batch.
  SshAuth password;
  password.password = true;
  const auto asked = SshArguments(Server(), password, "true");
  CHECK(Has(asked, "BatchMode=no") && !Has(asked, "BatchMode=yes"));
  CHECK(Has(asked, "PubkeyAuthentication=no") && Has(asked, "NumberOfPasswordPrompts=1"));

  OwnServer bad = Server();
  bad.host = "-oProxyCommand=calc";
  CHECK(SshArguments(bad, {}, "id").empty());

  // Meeting the server: its key into a file of its own, no way to log in offered.
  const auto met = HostKeyArguments(Server(), "C:\\Users\\A B\\met-1.tmp", 10);
  CHECK(Has(met, "StrictHostKeyChecking=accept-new") && Has(met, "UserKnownHostsFile=\"C:/Users/A B/met-1.tmp\""));
  CHECK(Has(met, "GlobalKnownHostsFile=none") && Has(met, "HashKnownHosts=no") && Has(met, "BatchMode=yes"));
  CHECK(Has(met, "PubkeyAuthentication=no") && Has(met, "PasswordAuthentication=no") &&
        Has(met, "KbdInteractiveAuthentication=no") && Has(met, "ConnectTimeout=10"));
  const auto metDashes = std::find(met.begin(), met.end(), "--");
  CHECK(metDashes != met.end() && metDashes + 1 != met.end() && *(metDashes + 1) == "203.0.113.7");
  CHECK(HostKeyArguments(bad, "C:\\met.tmp", 10).empty() && HostKeyArguments(Server(), {}, 10).empty());
  bad = Server();
  bad.sshUser = "a b";
  CHECK(SshArguments(bad, {}, "id").empty());
  bad = Server();
  bad.sshPort = 0;
  CHECK(SshArguments(bad, {}, "id").empty());
}

void TestCommandLine() {
  CHECK(BuildCommandLine(L"C:\\Windows\\ssh.exe", {"-p", "22"}) == L"C:\\Windows\\ssh.exe -p 22");
  CHECK(BuildCommandLine(L"C:\\Program Files\\ssh.exe", {"a b"}) == L"\"C:\\Program Files\\ssh.exe\" \"a b\"");
  CHECK(BuildCommandLine(L"x", {"say \"hi\""}) == L"x \"say \\\"hi\\\"\"");
  CHECK(BuildCommandLine(L"x", {"C:\\dir with space\\"}) == L"x \"C:\\dir with space\\\\\"");
  CHECK(BuildCommandLine(L"x", {""}) == L"x \"\"");
  // UTF-8 comes out as the same text in UTF-16.
  CHECK(BuildCommandLine(L"x", {"\xD1\x82\xD0\xB5\xD1\x81\xD1\x82"}) == L"x \x0442\x0435\x0441\x0442");
  CHECK(WidenUtf8("\xF0\x9F\x99\x82") == L"\xD83D\xDE42");
}

void TestFailure() {
  CHECK(SshFailure("root@h: Permission denied (publickey).", 255, false).find("не пустил") != std::string::npos);
  CHECK(SshFailure("ssh: connect to host h port 22: Connection timed out", 255, false).find("не ответил") !=
        std::string::npos);
  CHECK(SshFailure("", 255, true).find("не ответил") != std::string::npos);
  CHECK(SshFailure("ssh: connect to host h port 22: Connection refused", 255, false).find("отказал") !=
        std::string::npos);
  CHECK(SshFailure("Host key verification failed.", 255, false).find("отпечаток") != std::string::npos);
  CHECK(SshFailure("Connection closed by 203.0.113.7 port 22", 255, false).find("оборвал") != std::string::npos);
  CHECK(SshFailure("something new\nmore", 7, false) == "ssh завершился с кодом 7: something new");
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestArguments();
    TestCommandLine();
    TestFailure();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
