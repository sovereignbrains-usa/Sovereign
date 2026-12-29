// The report for a GitHub issue (src/tray/problem_report.h): public, so
// nothing of where the user goes or through what may stay in it.

#include <exception>
#include <iostream>
#include <string>

#include "check.h"
#include "problem_report.h"

namespace {

using namespace sovereign::tray;

bool Has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

void TestAnonymize() {
  // The core's line, every way it names a place cut; its clock and its words kept.
  const std::string line =
      "13:42:38  ERROR  [2642219761 3ms] outbound/vless[🇩🇪 Мой сервер]: dial tcp 198.51.100.210:443: i/o timeout";
  const std::string cut = Anonymize(line);
  CHECK(cut == "13:42:38  ERROR  [2642219761 3ms] outbound/vless[…]: dial tcp <ip>: i/o timeout");

  CHECK(Anonymize("connection to [2606:4700::6810:84e5]:443 refused") == "connection to <ip> refused");
  CHECK(Anonymize("lookup 2a0c:4ac1:4:3e::a failed") == "lookup <ip> failed");
  CHECK(Anonymize("dns: exchange chatgpt.com: timeout") == "dns: exchange <домен>: timeout");
  CHECK(Anonymize("fetch https://sub.example.com/s?token=abc failed") == "fetch <ссылка> failed");
  CHECK(Anonymize("uuid 6a4e1c3b-5d2f-4b8e-9c7a-1f0e3d2b4a61 rejected") == "uuid <uuid> rejected");
  CHECK(Anonymize("key puc15Qa0uCjcB6PH3vPVU37xvBvlvo3o8IPcG/6Ete8= bad") == "key <ключ> bad");
  // A name with brackets of its own, one that ends nowhere, one with no colon after it.
  CHECK(Anonymize("outbound/vless[[RU] Мой]: dial tcp [2001:db8::1]:443: eof") == "outbound/vless[…]: dial tcp <ip>: eof");
  CHECK(Anonymize("start outbound/vless[a] Мой]: bad") == "start outbound/vless[…]: bad");
  CHECK(Anonymize("start endpoint/wireguard[Мой] now") == "start endpoint/wireguard[…] now");
  CHECK(Anonymize("outbound/vless[Мой длинный") == "outbound/vless[…]");
  CHECK(Anonymize("outbound/vless[Мой]: via outbound/tuic[Твой]: eof") == "outbound/vless[…]: via outbound/tuic[…]: eof");
  // No part of an address is left behind.
  CHECK(Anonymize("dial ::ffff:198.51.100.7 failed") == "dial <ip> failed");
  CHECK(Anonymize("lookup x on [fe80::1%Ethernet 2]:53: eof") == "lookup x on <ip>: eof");
  CHECK(Anonymize("lookup xn--e1afmkfd.xn--p1ai: eof") == "lookup <домен>: eof");
  CHECK(Anonymize("lookup _dns.resolver.arpa: eof") == "lookup <домен>: eof");
  CHECK(Anonymize(R"(open C:\Users\ivan petrov\AppData\x: Access is denied.)") ==
        R"(open C:\Users\<имя>\AppData\x: Access is denied.)");
  // Not addresses: a clock, a version, words.
  CHECK(Anonymize("13:42:02 sing-box 1.14.2 started") == "13:42:02 sing-box 1.14.2 started");
}

// The names known, cut wherever they stand.
void TestNames() {
  const std::vector<std::string> names{"NL", "NL · работа", "Мой сервер", "TUIC", "us", "работа"};
  CHECK(Anonymize("auto: NL · работа did not open in 3s", names) == "auto: <имя> did not open in 3s");
  CHECK(Anonymize("трей: «Мой сервер» не ответил", names) == "трей: «<имя>» не ответил");
  // A short one only as a word; the core's own words stay.
  CHECK(Anonymize("NL used ONLINE, tuic and us", names) == "<имя> used ONLINE, tuic and <имя>");
  CHECK(Anonymize("TUIC did not open", names) == "TUIC did not open");
  CHECK(Anonymize("nothing", {"", "x"}) == "nothing");
}

// A line made to exhaust the expressions is cut whole rather than thrown over.
void TestHardLines() {
  for (const char* part : {"a.", "a:", "1.", "[", "->", "::", "outbound/a[", "a-", "\xF0\x9F"}) {
    std::string line;
    while (line.size() < 4096) {
      line += part;
    }
    CHECK(!Anonymize(line + "198.51.100.7").ends_with("198.51.100.7"));
  }
}

void TestReport() {
  ProblemInput input;
  input.version = "0.5.18";
  input.windows = "Windows 11 24H2 (26100)";
  input.state = "подключено";
  input.selective = true;
  input.killSwitch = true;
  input.lanClosed = true;
  input.protocols = {"vless · REALITY", "anytls · REALITY", "vless · REALITY"};
  input.logLines = {"13:42:38  WARN  outbound/anytls[AnyTLS · aeza]: dial 198.51.100.210:443: timeout"};
  const std::string report = BuildProblemReport(input);
  CHECK(report.starts_with("Sovereign 0.5.18 · Windows 11 24H2 (26100)\n"));
  CHECK(Has(report, "Маршруты: через VPN только выбранное · Kill switch: вкл · Локальная сеть: закрыта · WARP: выкл"));
  CHECK(Has(report, "Серверы: vless · REALITY ×2, anytls · REALITY"));
  CHECK(Has(report, "outbound/anytls[…]: dial <ip>: timeout"));
  CHECK(!Has(report, "aeza") && !Has(report, "198.51.100.210"));
  // The error on the main screen is the core's words too.
  input.names = {"Дом"};
  input.state = "ошибка: start box: outbound/vless[Дом]: dial tcp 198.51.100.210:443: refused by Дом";
  CHECK(Has(BuildProblemReport(input), "Состояние: ошибка: start box: outbound/vless[…]: dial tcp <ip>: refused by <имя>\n"));
  input.lanClosedAlways = true;
  CHECK(Has(BuildProblemReport(input), " · Локальная сеть: закрыта и без VPN · "));
  input.logLines.clear();
  input.protocols.clear();
  const std::string quiet = BuildProblemReport(input);
  CHECK(Has(quiet, "Серверы: нет") && Has(quiet, "Предупреждений и ошибок ядра нет."));
}

void TestUrl() {
  ProblemInput input;
  input.version = "0.5.18";
  input.windows = "Windows 11";
  input.state = "подключено";
  input.logLines = {"first", "second"};
  const std::string url = IssueUrl(input, 3600);
  CHECK(url.starts_with("https://github.com/sovereignbrains-usa/Sovereign/issues/new?template=bug_report.yml&version=0.5.18&report="));
  CHECK(Has(url, "%0Afirst%0Asecond%0A") && !Has(url, " ") && !Has(url, "\n"));
  const std::string clipboard = "%D0%B1%D1%83%D1%84%D0%B5%D1%80%D0%B5";  // "буфере"
  CHECK(!Has(url, clipboard));

  // Too long for a link: the newest lines are the ones that stay, the whole said to be on the clipboard.
  input.logLines.clear();
  for (int i = 100; i < 200; ++i) {
    input.logLines.push_back("line" + std::to_string(i) + " отказал в подключении");
  }
  const std::string cut = IssueUrl(input, 3600);
  CHECK(cut.size() <= 3600 && cut.size() > 3300);
  CHECK(Has(cut, "line199") && Has(cut, "line198") && !Has(cut, "line100") && Has(cut, clipboard));

  // One line longer than the link: its start, cleaned before it was cut and cut between letters.
  input.logLines = {"open 198.51.100.210:443 " + std::string(400, 'z') + [] {
    std::string tail;
    for (int i = 0; i < 2000; ++i) {
      tail += "ы";
    }
    return tail;
  }()};
  const std::string one = IssueUrl(input, 3600);
  CHECK(one.size() <= 3600 && Has(one, "open%20%3Cip%3E%20") && !Has(one, "198"));
  CHECK(one.ends_with("%E2%80%A6%0A"));

  // The error itself longer than the link.
  input.state = "bad:";
  for (int i = 0; i < 1000; ++i) {
    input.state += " word";
  }
  const std::string state = IssueUrl(input, 3600);
  CHECK(state.size() <= 3600 && Has(state, "bad%3A%20word%20word") && Has(state, clipboard));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestAnonymize();
    TestNames();
    TestHardLines();
    TestReport();
    TestUrl();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
