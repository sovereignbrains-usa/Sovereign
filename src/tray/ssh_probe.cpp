#include "ssh_probe.h"

#include <algorithm>

namespace sovereign::tray {

namespace {

std::string Lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; });
  return out;
}

bool Contains(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

// A path for ssh's own option parser: forward slashes, quoted when it has a space.
std::string OptionPath(std::string_view path) {
  std::string out(path);
  std::replace(out.begin(), out.end(), '\\', '/');
  if (out.find(' ') != std::string::npos) {
    out = "\"" + out + "\"";
  }
  return out;
}

}  // namespace

std::vector<std::string> SshArguments(const OwnServer& server, const SshAuth& auth, std::string_view remote) {
  if (!IsOwnHost(server.host) || !IsOwnHost(server.sshUser) || server.sshPort < 1 || server.sshPort > 65535) {
    return {};
  }
  std::vector<std::string> args = {"-p", std::to_string(server.sshPort)};
  if (auth.verbose) {
    args.emplace_back("-v");
  }
  for (const std::string& identity : auth.identities) {
    if (!identity.empty() && identity.front() != '-') {
      args.insert(args.end(), {"-i", identity});
    }
  }
  if (auth.password) {
    // One prompt, answered by SSH_ASKPASS: no keys, no second try that would ask again.
    args.insert(args.end(), {"-o", "BatchMode=no", "-o", "PubkeyAuthentication=no", "-o",
                             "PreferredAuthentications=password,keyboard-interactive", "-o",
                             "NumberOfPasswordPrompts=1"});
  } else {
    // The agent is the one in ssh's environment (the client's, ssh_agent.h), whatever ~\.ssh\config names.
    args.insert(args.end(), {"-o", "BatchMode=yes", "-o", "IdentityAgent=SSH_AUTH_SOCK"});
  }
  if (auth.knownHosts.empty()) {
    args.insert(args.end(), {"-o", "StrictHostKeyChecking=accept-new"});
  } else {
    // The client's own known_hosts, the key the user said yes to: nothing else is taken, nothing added.
    args.insert(args.end(), {"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + OptionPath(auth.knownHosts),
                             "-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no"});
  }
  if (!auth.hostKeyAlgorithms.empty()) {
    args.insert(args.end(), {"-o", "HostKeyAlgorithms=" + auth.hostKeyAlgorithms});
  }
  args.insert(args.end(), {"-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
                           "-l", server.sshUser, "--", server.host});
  if (!remote.empty()) {
    args.emplace_back(remote);
  }
  return args;
}

std::vector<std::string> HostKeyArguments(const OwnServer& server, std::string_view knownHosts, int timeoutSeconds) {
  if (!IsOwnHost(server.host) || !IsOwnHost(server.sshUser) || server.sshPort < 1 || server.sshPort > 65535 ||
      knownHosts.empty()) {
    return {};
  }
  return {"-p", std::to_string(server.sshPort), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
          "-o", "UserKnownHostsFile=" + OptionPath(knownHosts), "-o", "GlobalKnownHostsFile=none", "-o",
          "HashKnownHosts=no", "-o", "UpdateHostKeys=no", "-o", "PubkeyAuthentication=no", "-o",
          "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no",
          "-o", "HostbasedAuthentication=no", "-o", "ConnectTimeout=" + std::to_string(std::max(1, timeoutSeconds)),
          "-l", server.sshUser, "--", server.host, "exit"};
}

std::wstring WidenUtf8(std::string_view s) {
  std::wstring out;
  out.reserve(s.size());
  std::size_t i = 0;
  while (i < s.size()) {
    const auto c = static_cast<unsigned char>(s[i]);
    unsigned cp = c;
    std::size_t more = 0;
    if (c >= 0xF0) {
      cp = c & 0x07;
      more = 3;
    } else if (c >= 0xE0) {
      cp = c & 0x0F;
      more = 2;
    } else if (c >= 0xC0) {
      cp = c & 0x1F;
      more = 1;
    }
    ++i;
    for (; more > 0 && i < s.size(); --more, ++i) {
      cp = (cp << 6) | (static_cast<unsigned char>(s[i]) & 0x3F);
    }
    if (cp >= 0x10000) {
      cp -= 0x10000;
      out.push_back(static_cast<wchar_t>(0xD800 + (cp >> 10)));
      out.push_back(static_cast<wchar_t>(0xDC00 + (cp & 0x3FF)));
    } else {
      out.push_back(static_cast<wchar_t>(cp));
    }
  }
  return out;
}

std::wstring BuildCommandLine(std::wstring_view exe, const std::vector<std::string>& args) {
  const auto quote = [](const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
      return arg;
    }
    std::wstring out = L"\"";
    std::size_t slashes = 0;
    for (const wchar_t c : arg) {
      if (c == L'\\') {
        ++slashes;
        continue;
      }
      if (c == L'"') {
        out.append(slashes * 2 + 1, L'\\');
        out.push_back(L'"');
      } else {
        out.append(slashes, L'\\');
        out.push_back(c);
      }
      slashes = 0;
    }
    out.append(slashes * 2, L'\\');  // before the closing quote
    out.push_back(L'"');
    return out;
  };
  std::wstring line = quote(std::wstring(exe));
  for (const std::string& arg : args) {
    line.push_back(L' ');
    line += quote(WidenUtf8(arg));
  }
  return line;
}

std::string SshFailure(std::string_view error, int exitCode, bool timedOut) {
  const std::string low = Lower(error);
  if (timedOut || Contains(low, "timed out")) {
    return "Сервер не ответил за отведённое время: адрес, порт SSH или файрвол";
  }
  if (Contains(low, "remote host identification has changed") || Contains(low, "host key verification failed") ||
      Contains(low, "host key for") || Contains(low, "no matching host key")) {
    return "Ключ сервера не тот, которому ты доверился: сервер переустановили или это не он. Войди заново — "
           "клиент покажет новый отпечаток";
  }
  // Many hosters hand the first password out expired: sshd lets it in and wants a new one, at a terminal.
  if (Contains(low, "password change required") || Contains(low, "password has expired") ||
      Contains(low, "required to change your password")) {
    return "Сервер требует сначала сменить пароль root: зайди один раз обычным ssh или через консоль хостера, "
           "задай новый и вернись";
  }
  if (Contains(low, "permission denied")) {
    return "Сервер не пустил: ни ключ, ни пароль не подошли";
  }
  if (Contains(low, "connection refused")) {
    return "Сервер отказал в соединении: SSH не слушает на этом порту";
  }
  if (Contains(low, "could not resolve") || Contains(low, "name or service not known")) {
    return "Адрес не находится: проверь, как он записан";
  }
  if (Contains(low, "no route to host") || Contains(low, "network is unreachable")) {
    return "До сервера нет пути: сеть или адрес";
  }
  if (Contains(low, "connection closed") || Contains(low, "connection reset")) {
    return "Сервер оборвал соединение: SSH на нём закрывает чужих (fail2ban?) или перегружен";
  }
  std::string text = "ssh завершился с кодом " + std::to_string(exitCode);
  std::string_view line = error.substr(0, error.find('\n'));
  while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
    line.remove_suffix(1);
  }
  if (!line.empty()) {
    text += ": " + std::string(line.substr(0, 160));
  }
  return text;
}

}  // namespace sovereign::tray
