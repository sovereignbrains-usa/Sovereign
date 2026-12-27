// How the tray talks to a server over ssh (ssh_probe.h): the arguments, the command line, the
// words for a failure.

#include <algorithm>
#include <exception>
#include <initializer_list>
#include <iostream>
#include <string>
#include <vector>

#include "check.h"
#include "ssh_probe.h"
#include "ssh_wire.h"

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
  CHECK(Has(args, "IdentityAgent=SSH_AUTH_SOCK"));  // the client's agent, whatever ~\.ssh\config says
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
  CHECK(!Has(asked, "IdentityAgent=SSH_AUTH_SOCK"));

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
  // A hoster's one-time password, sshd wants another first: not "не пустил".
  CHECK(SshFailure("Password change required but no TTY available.\nroot@h: Permission denied (publickey).", 1, false)
            .find("сменить пароль") != std::string::npos);
  CHECK(SshFailure("something new\nmore", 7, false) == "ssh завершился с кодом 7: something new");
}

std::string Bytes(std::initializer_list<int> values) {
  std::string out;
  for (const int v : values) {
    out.push_back(static_cast<char>(v));
  }
  return out;
}

// RFC 4251 section 5's mpints, the key and signature blobs of RFC 5656, the authorized_keys line.
void TestWire() {
  CHECK(SshString("ab") == Bytes({0, 0, 0, 2, 'a', 'b'}));
  CHECK(SshString("") == Bytes({0, 0, 0, 0}));
  CHECK(SshMpint("") == Bytes({0, 0, 0, 0}));
  CHECK(SshMpint(Bytes({0, 0})) == Bytes({0, 0, 0, 0}));
  CHECK(SshMpint(Bytes({0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7})) ==
        Bytes({0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7}));
  CHECK(SshMpint(Bytes({0x80})) == Bytes({0, 0, 0, 2, 0, 0x80}));
  CHECK(SshMpint(Bytes({0, 0, 0x7f, 1})) == Bytes({0, 0, 0, 2, 0x7f, 1}));
  CHECK(SshMpint(Bytes({0, 0xff})) == Bytes({0, 0, 0, 2, 0, 0xff}));

  std::string point(65, '\x11');
  point[0] = '\x04';
  const std::string blob = EcdsaKeyBlob(point);
  CHECK(blob == SshString("ecdsa-sha2-nistp256") + SshString("nistp256") + SshString(point));
  CHECK(EcdsaKeyBlob(point.substr(1)).empty());
  std::string compressed = point;
  compressed[0] = '\x02';
  CHECK(EcdsaKeyBlob(compressed).empty());

  const std::string line = AuthorizedKeyLine(blob);
  CHECK(line == "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBERERERERERERERERERERERERERERER"
                "ERERERERERERERERERERERERERERERERERERERERERERERERERERERE= sovereign");
  CHECK(AuthorizedKeyLine("").empty() && AuthorizedKeyLine(blob + "x").empty() &&
        AuthorizedKeyLine(blob.substr(0, blob.size() - 1)).empty());
  CHECK(AuthorizedKeyLine(SshString("ssh-ed25519") + SshString(std::string(32, 'k'))).empty());

  // r with its high bit set gets a zero before it, s with leading zeros loses them.
  std::string rs(64, '\0');
  rs[0] = '\x80';
  rs[31] = '\x01';
  rs[63] = '\x05';
  const std::string signature = EcdsaSignatureBlob(rs);
  std::string r = rs.substr(0, 32);
  CHECK(signature == SshString("ecdsa-sha2-nistp256") + SshString(SshString(Bytes({0}) + r) + SshString(Bytes({5}))));
  CHECK(EcdsaSignatureBlob(rs.substr(1)).empty());
}

void TestAgentMessages() {
  const std::string request = Bytes({13}) + SshString("key") + SshString("data") + Bytes({0, 0, 0, 2});
  const auto parsed = ParseSignRequest(request);
  CHECK(parsed && parsed->blob == "key" && parsed->data == "data" && parsed->flags == 2);
  CHECK(!ParseSignRequest(request + "x") && !ParseSignRequest(request.substr(0, request.size() - 1)));
  CHECK(!ParseSignRequest(Bytes({11})) && !ParseSignRequest(""));
  CHECK(!ParseSignRequest(Bytes({13, 0, 0, 0, 9}) + "key"));  // a length past the end

  const std::vector<AgentIdentity> two = {{"blob one", "first"}, {"blob two", ""}};
  const std::string answer = IdentitiesAnswer(two);
  CHECK(answer.front() == 12);
  const auto back = ParseIdentitiesAnswer(answer);
  CHECK(back && back->size() == 2 && (*back)[0].blob == "blob one" && (*back)[0].comment == "first" &&
        (*back)[1].blob == "blob two" && (*back)[1].comment.empty());
  const auto none = ParseIdentitiesAnswer(IdentitiesAnswer({}));
  CHECK(none && none->empty());
  CHECK(!ParseIdentitiesAnswer(answer + "x") && !ParseIdentitiesAnswer(answer.substr(0, answer.size() - 1)));
  CHECK(!ParseIdentitiesAnswer(Bytes({12, 0x7f, 0xff, 0xff, 0xff})));  // a count no message holds
  CHECK(!ParseIdentitiesAnswer(AgentFailureMessage()));

  CHECK(SignResponse("sig") == Bytes({14}) + SshString("sig"));
  CHECK(AgentFailureMessage() == Bytes({5}));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestArguments();
    TestCommandLine();
    TestFailure();
    TestWire();
    TestAgentMessages();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
