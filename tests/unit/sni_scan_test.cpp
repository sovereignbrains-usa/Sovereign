// REALITY's site found next to the server (sni_scan.h): RealiTLScanner's log lines as v0.2.3 prints
// them (-v, Go's slog text), the ranges, the names and the pick.

#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "sni_scan.h"

namespace {

using namespace sovereign::tray;

constexpr std::uint32_t kServer = 0xCB007107U;  // 203.0.113.7

// A feasible line as the scanner prints it, by name (the second pass).
std::string Connected(std::string_view ip, std::string_view origin, std::string_view domain, bool feasible = true) {
  return "time=2026-12-11T01:07:27.870+03:00 level=INFO msg=\"Connected to target\" feasible=" +
         std::string(feasible ? "true" : "false") + " ip=" + std::string(ip) + " origin=" + std::string(origin) +
         " tls=\"TLS 1.3\" alpn=h2 curve=X25519 cert-length=\"3405(certs count: 4)\" cert-signature=ECDSA-SHA384"
         " cert-publickey=ECDSA cert-domain=" + std::string(domain) + " cert-issuer=\"Let's Encrypt\" geo=N/A";
}

std::vector<std::string> Names(const std::vector<SniPick>& picks) {
  std::vector<std::string> names;
  names.reserve(picks.size());
  for (const SniPick& pick : picks) {
    names.push_back(pick.name);
  }
  return names;
}

void TestLines() {
  const ScanLine byName = ReadScanLine(Connected("203.0.113.20", "shop.example.com", "shop.example.com"));
  CHECK(byName.target);
  CHECK(byName.feasible);
  CHECK(byName.ip == "203.0.113.20");
  CHECK(byName.origin == "shop.example.com");
  CHECK(byName.domain == "shop.example.com");

  const ScanLine byAddress = ReadScanLine(
      "time=2026-12-11T01:05:08.700+03:00 level=INFO msg=\"Connected to target\" feasible=false ip=203.0.113.2 "
      "origin=203.0.113.0/24 tls=\"TLS 1.2\" alpn=http/1.1 curve=X25519 cert-length=\"3404(certs count: 4)\" "
      "cert-signature=SHA256-RSA cert-publickey=RSA cert-domain=\"Plesk \\\"default\\\" cert\" "
      "cert-issuer=\"Plesk\" geo=N/A");
  CHECK(byAddress.target);
  CHECK(!byAddress.feasible);
  CHECK(byAddress.origin == "203.0.113.0/24");
  CHECK(byAddress.domain == "Plesk \"default\" cert");

  const ScanLine failed =
      ReadScanLine("time=2026-12-11T01:05:08.680+03:00 level=DEBUG msg=\"TLS handshake failed\" target=203.0.113.1:443");
  CHECK(failed.target);
  CHECK(!failed.feasible);

  const ScanLine unresolved = ReadScanLine(
      "time=2026-12-11T01:07:27.500+03:00 level=DEBUG msg=\"Failed to get IP from the origin\" origin=gone.example.com "
      "err=\"lookup gone.example.com: no such host\"");
  CHECK(unresolved.target);
  CHECK(!unresolved.feasible);

  CHECK(!ReadScanLine("time=2026-12-11T01:05:08.539+03:00 level=INFO msg=\"Started all scanning threads\" "
                      "time=2026-12-11T01:05:08.539+03:00")
             .target);
  CHECK(!ReadScanLine("time=2026-12-11T01:05:08.516+03:00 level=WARN msg=\"Cannot open Country.mmdb\" "
                      "err=\"open Country.mmdb: The system cannot find the file specified.\"")
             .target);
  CHECK(!ReadScanLine("time=2026-12-11T01:07:28.131+03:00 level=INFO msg=\"Scanning completed\" "
                      "time=2026-12-11T01:07:28.130+03:00 elapsed=662.9161ms")
             .target);
  CHECK(!ReadScanLine("").target);
  CHECK(!ReadScanLine("IP,ORIGIN,TLS,ALPN,CURVE").target);
}

void TestAddresses() {
  CHECK(ParseIpv4("203.0.113.7") == kServer);
  CHECK(ParseIpv4("0.0.0.0") == 0U);
  CHECK(ParseIpv4("255.255.255.255") == 0xFFFFFFFFU);
  CHECK(!ParseIpv4("203.0.113"));
  CHECK(!ParseIpv4("203.0.113.7.1"));
  CHECK(!ParseIpv4("203.0.113.256"));
  CHECK(!ParseIpv4("203.0..7"));
  CHECK(!ParseIpv4("203.0.113.7 "));
  CHECK(!ParseIpv4("vps.example.com"));
  CHECK(!ParseIpv4(""));
  CHECK(Ipv4Text(kServer) == "203.0.113.7");

  CHECK(PublicIpv4(*ParseIpv4("8.8.8.8")));
  CHECK(PublicIpv4(*ParseIpv4("172.32.0.1")));
  CHECK(!PublicIpv4(*ParseIpv4("10.1.2.3")));
  CHECK(!PublicIpv4(*ParseIpv4("100.64.0.1")));
  CHECK(!PublicIpv4(*ParseIpv4("127.0.0.1")));
  CHECK(!PublicIpv4(*ParseIpv4("169.254.1.1")));
  CHECK(!PublicIpv4(*ParseIpv4("172.16.5.5")));
  CHECK(!PublicIpv4(*ParseIpv4("192.168.31.1")));
  CHECK(!PublicIpv4(*ParseIpv4("198.18.0.12")));
  CHECK(!PublicIpv4(*ParseIpv4("198.19.255.1")));
  CHECK(!PublicIpv4(kServer));  // documentation
  CHECK(!PublicIpv4(*ParseIpv4("224.0.0.1")));

  CHECK(RangeText(kServer, 24) == "203.0.113.0/24");
  CHECK(RangeText(kServer, 22) == "203.0.112.0/22");
  CHECK(ScanRanges(kServer, false) == std::vector<std::string>{"203.0.113.0/24"});
  CHECK(ScanRanges(kServer, true) ==
        (std::vector<std::string>{"203.0.112.0/24", "203.0.114.0/24", "203.0.115.0/24"}));
}

void TestNames() {
  CHECK(UsableName("shop.example.com"));
  CHECK(UsableName("www.my-cafe.example"));
  CHECK(UsableName("a1.example"));
  CHECK(!UsableName("localhost"));
  CHECK(!UsableName("*.example.com"));
  CHECK(!UsableName("Shop.example.com"));
  CHECK(!UsableName("203.0.113.20"));
  CHECK(!UsableName("-a.example.com"));
  CHECK(!UsableName("a-.example.com"));
  CHECK(!UsableName("a..example.com"));
  CHECK(!UsableName("example.com."));
  CHECK(!UsableName(".example.com"));
  CHECK(!UsableName("Plesk \"default\" cert"));
  CHECK(!UsableName(""));

  CHECK(CertCovers("shop.example.com", "shop.example.com"));
  CHECK(CertCovers("Shop.Example.com", "shop.example.com"));
  CHECK(CertCovers("*.example.com", "shop.example.com"));
  CHECK(!CertCovers("*.example.com", "example.com"));
  CHECK(!CertCovers("*.example.com", "a.shop.example.com"));
  CHECK(!CertCovers("other.example.com", "shop.example.com"));
  CHECK(!CertCovers("*.example.com", ".example.com"));

  CHECK(LooksOdd("203-0-113-208.sslip.io"));
  CHECK(LooksOdd("203.0.113.208.nip.io"));
  CHECK(LooksOdd("server-203-0-113-1da.direct"));
  CHECK(LooksOdd("hy2.znull.top"));
  CHECK(LooksOdd("san.hiddify01.foshou.vip"));
  CHECK(LooksOdd("vpn.example.com"));
  CHECK(LooksOdd("my-reality.example"));
  CHECK(!LooksOdd("shop.example.com"));
  CHECK(!LooksOdd("web2.example.com"));
  CHECK(!LooksOdd("mgzx19.cnscholar.top"));
  CHECK(!LooksOdd("2024-sale.example.com"));
}

void TestNamesToCheck() {
  std::vector<ScanLine> found;
  for (const std::string& line : {
           Connected("203.0.113.20", "203.0.113.0/24", "shop.example.com"),
           Connected("203.0.113.21", "203.0.113.0/24", "shop.example.com"),   // the same name again
           Connected("203.0.113.7", "203.0.113.0/24", "own.example.com"),     // the server
           Connected("203.0.113.30", "203.0.113.0/24", "*.cdn.example"),      // a wildcard
           Connected("203.0.113.31", "203.0.113.0/24", "Cafe.Example"),       // lowercased
           Connected("203.0.113.40", "203.0.113.0/24", "old.example.org", false),
           std::string("time=2026-12-11T01:05:08.680+03:00 level=DEBUG msg=\"TLS handshake failed\" "
                       "target=203.0.113.1:443"),
       }) {
    found.push_back(ReadScanLine(line));
  }
  CHECK(NamesToCheck(found, kServer) == (std::vector<std::string>{"shop.example.com", "cafe.example"}));
}

void TestPick() {
  std::vector<ScanLine> checked;
  for (const std::string& line : {
           Connected("203.0.113.20", "shop.example.com", "shop.example.com"),
           Connected("203.0.113.20", "shop.example.com", "shop.example.com"),       // asked twice
           Connected("203.0.113.30", "www.cafe.example", "*.cafe.example"),         // fewer labels: first
           Connected("192.0.2.1", "big.example.net", "big.example.net"),            // points elsewhere
           Connected("203.0.113.40", "mismatch.example.org", "other.example.org"),  // not its certificate
           Connected("198.18.0.9", "fake.example.com", "fake.example.com"),         // a VPN's fake address
           Connected("203.0.113.50", "203-0-113-50.sslip.io", "203-0-113-50.sslip.io"),
           Connected("203.0.113.7", "own.example.com", "own.example.com"),          // the server itself
           Connected("203.0.112.9", "near.example.com", "near.example.com"),        // the /22, not the /24
           Connected("203.0.113.60", "slow.example.com", "slow.example.com", false),
       }) {
    checked.push_back(ReadScanLine(line));
  }
  checked.push_back(ReadScanLine("time=2026-12-11T01:07:27.500+03:00 level=DEBUG msg=\"Failed to get IP from the "
                                 "origin\" origin=gone.example.com err=\"no such host\""));

  const std::vector<SniPick> own = PickSni(checked, kServer, 24, 10);
  CHECK(Names(own) == (std::vector<std::string>{"www.cafe.example", "shop.example.com", "fake.example.com",
                                                "203-0-113-50.sslip.io"}));
  CHECK(own.size() == 4 && own[0].sure && own[1].sure && !own[2].sure && own[3].sure);
  CHECK(own.size() == 4 && !own[0].odd && own[3].odd);
  CHECK(!own.empty() && own[0].ip == "203.0.113.30");

  CHECK(Names(PickSni(checked, kServer, 22, 10)) ==
        (std::vector<std::string>{"www.cafe.example", "shop.example.com", "near.example.com", "fake.example.com",
                                  "203-0-113-50.sslip.io"}));
  CHECK(Names(PickSni(checked, kServer, 24, 2)) == (std::vector<std::string>{"www.cafe.example", "shop.example.com"}));
  CHECK(PickSni({}, kServer, 24, 5).empty());
}

void TestWords() {
  CHECK(ProgressText({.checked = 40, .total = 256, .seen = 3, .byName = false}) ==
        "адресов 40 из 256 · с TLS 1.3 и h2: 3");
  CHECK(ProgressText({.checked = 5, .total = 20, .seen = 0, .byName = true}) == "сверка имён: 5 из 20");

  SniScan scan;
  scan.range = "203.0.113.0/24";
  scan.seen = 25;
  scan.domains = {"www.cafe.example", "shop.example.com", "fake.example.com"};
  CHECK(ScanSummary(scan) == "из 25 сайтов с TLS 1.3 и h2 в 203.0.113.0/24: www.cafe.example, shop.example.com");
  scan.seen = 21;
  scan.domains = {"shop.example.com"};
  CHECK(ScanSummary(scan) == "из 21 сайта с TLS 1.3 и h2 в 203.0.113.0/24: shop.example.com");
  scan.domains.clear();
  CHECK(ScanSummary(scan) ==
        "в 203.0.113.0/24 нет сайта с TLS 1.3 и h2, чьё имя ведёт туда же: будет сайт packetlab по умолчанию");
  scan.problem = "нет realitlscanner.exe рядом с программой";
  CHECK(ScanSummary(scan) == "нет realitlscanner.exe рядом с программой: будет сайт packetlab по умолчанию");
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestLines();
    TestAddresses();
    TestNames();
    TestNamesToCheck();
    TestPick();
    TestWords();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  if (sovereign::test::Failures() != 0) {
    std::cerr << sovereign::test::Failures() << " check(s) failed\n";
    return 1;
  }
  std::cout << "sni scan: ok\n";
  return 0;
}
