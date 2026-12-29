// A host by the one name the box's rule and the wire both know it by, and where
// a redirect leads (src/tray/web_address.h).

#include <exception>
#include <iostream>
#include <string>
#include <string_view>

#include "check.h"
#include "web_address.h"

namespace {

using namespace sovereign::tray;

void TestHostName() {
  CHECK(HostName(L"Sub.Example.COM") == "sub.example.com");
  CHECK(HostName(L"sub.example.com.") == "sub.example.com");  // the root's dot: the same name
  CHECK(HostName(L"my_panel.example.com") == "my_panel.example.com");
  CHECK(HostName(L"xn--p1ai") == "xn--p1ai");
  CHECK(HostName(L"пример.рф") == "xn--e1afmkfd.xn--p1ai");
  CHECK(HostName(L"ПРИМЕР.РФ") == "xn--e1afmkfd.xn--p1ai");
  CHECK(HostName(L"\uFF45\uFF58.example") == "ex.example");  // fullwidth letters

  CHECK(HostName(L"203.0.113.7") == "203.0.113.7");
  CHECK(HostName(L"[2001:DB8::1]") == "2001:db8::1");
  CHECK(HostName(L"2001:db8::1") == "2001:db8::1");

  // What Windows takes for an address and a rule by that text wouldn't cover.
  for (const wchar_t* odd : {L"127.1", L"0x7f.0.0.1", L"0x7f000001", L"2130706433", L"010.0.0.1", L"1.2.3.256", L"1.2.3.4.5"}) {
    CHECK(HostName(odd).empty());
  }
  for (const wchar_t* bad : {L"", L".", L".example.com", L"a b", L"local%68ost", L"a.example\\b", L"[example.com]", L"[]",
                             L"fe80::1%eth0", L"a/b"}) {
    CHECK(HostName(bad).empty());
  }
  CHECK(HostName(std::wstring(300, L'a')).empty());
}

void TestReadableHosts() {
  CHECK(ReadableHosts("xn--80a1acny.xn--p1ai") == "почта.рф");
  CHECK(ReadableHosts("www.xn--80a1acny.xn--p1ai, a.test, ~ads, xn--p1ai") == "www.почта.рф, a.test, ~ads, рф");
  CHECK(ReadableHosts("Его взяло правило «xn--80a1acny.xn--p1ai».") == "Его взяло правило «почта.рф».");
  CHECK(ReadableHosts("xn--80a1acny.xn--p1ai.") == "почта.рф.");
  // Letters that only look like a Latin name's stay said as what they are, and so does what isn't a name.
  for (const char* same : {"", ".", "xn--pple-43d.com", "example.com", "xn--", "a.xn--", "xn--p1ai-.xn--99999999", "SSH Client.exe",
                           "10.0.0.0/8, 2001:db8::1", "почта.рф"}) {
    CHECK(ReadableHosts(same) == same);
  }
  CHECK(ReadableHosts(std::string(300, 'a') + ".xn--p1ai") == std::string(300, 'a') + ".xn--p1ai");
  // Typed back, it is the same host.
  CHECK(HostName(WideText(ReadableHosts("xn--e1afmkfd.xn--p1ai"))) == "xn--e1afmkfd.xn--p1ai");
}

void TestUrlHostName() {
  CHECK(UrlHostName(L"https://Sub.Example.com:8443/s/token?x=1") == "sub.example.com");
  CHECK(UrlHostName(L"https://user:pass@panel.example.ru/sub#frag") == "panel.example.ru");
  CHECK(UrlHostName(L"https://a.example@b.example/") == "b.example");
  CHECK(UrlHostName(L"https://[2001:db8::1]:443/sub") == "2001:db8::1");
  CHECK(UrlHostName(L"https://sub.example.com?x=@other.example") == "sub.example.com");
  CHECK(UrlHostName(L"https://[2001:db8::1").empty());
  CHECK(UrlHostName(L"not a link").empty());
  CHECK(UrlHostName(L"https:///path").empty());
  CHECK(UrlHostName(L"").empty());
}

void TestWithoutFragment() {
  CHECK(WithoutFragment(L"https://a.example/s?t=1#My VPN") == L"https://a.example/s?t=1");
  CHECK(WithoutFragment(L"https://a.example/s") == L"https://a.example/s");
  CHECK(WithoutFragment(L"").empty());
}

// Where `location` leads from an address in the middle of a site.
std::wstring Led(std::string_view location, std::wstring_view from = L"https://a.example:8443/sub/list?t=1#x") {
  return RedirectTarget(from, location).value_or(L"");
}

void TestRedirectTarget() {
  CHECK(Led("https://b.example/x?y=1") == L"https://b.example/x?y=1");
  CHECK(Led("HTTPS://b.example/x") == L"HTTPS://b.example/x");
  CHECK(Led("  https://b.example/x#part ") == L"https://b.example/x");
  CHECK(Led("//b.example/x") == L"https://b.example/x");
  CHECK(Led("/x/y") == L"https://a.example:8443/x/y");
  CHECK(Led("?t=2") == L"https://a.example:8443/sub/list?t=2");
  CHECK(Led("other") == L"https://a.example:8443/sub/other");
  CHECK(Led("./other/") == L"https://a.example:8443/sub/other/");
  CHECK(Led("../up?u=http://c.example") == L"https://a.example:8443/up?u=http://c.example");
  CHECK(Led("../../../top") == L"https://a.example:8443/top");
  CHECK(Led("a b") == L"https://a.example:8443/sub/a%20b");
  CHECK(Led("x", L"https://a.example") == L"https://a.example/x");
  CHECK(Led("?x=1", L"https://a.example") == L"https://a.example/?x=1");
  CHECK(Led("/путь") == L"https://a.example:8443/путь");

  CHECK(RedirectTarget(L"https://a.example/", "http://a.example/").error_or("").contains("без шифрования"));
  for (const char* nowhere : {"", " ", "#part", "ftp://b.example/", "javascript:alert(1)", "file:///C:/x", "https://", "https:x"}) {
    CHECK(!RedirectTarget(L"https://a.example/", nowhere));
  }
  CHECK(!RedirectTarget(L"http://a.example/", "/x"));
}

void TestAddresses() {
  for (const char* v4 : {"0.0.0.0", "172.16.0.2", "255.255.255.255"}) {
    CHECK(IsIpv4(v4) && !IsIpv6(v4));
  }
  for (const char* no : {"", "1.2.3", "1.2.3.4.5", "1.2.3.256", "01.2.3.4", "1.2.3.", ".1.2.3", "1..2.3", "1.2.3.4 ", "+1.2.3.4",
                         "1.2.3.-4", "1.2.3.0004", "a.b.c.d", "172.16.0.2/32", "::1"}) {
    CHECK(!IsIpv4(no));
  }
  for (const char* v6 : {"::", "::1", "1::", "2606:4700:110:87bf:c0a0:2c80:262b:5924", "2606:4700:d0::a29f:c002", "FE80::1",
                         "::ffff:1.2.3.4", "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7::"}) {
    CHECK(IsIpv6(v6) && !IsIpv4(v6));
  }
  for (const char* no : {"", ":", ":::", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", "12345::", "g::1", "[::1]", "::1/128",
                         "fe80::1%12", "1.2.3.4::", "::1.2.3", "1:2:3:4:5:6:7:1.2.3.4", "1:2:3:4:5:6:7:8::", "2606:4700:"}) {
    CHECK(!IsIpv6(no));
  }
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestAddresses();
    TestHostName();
    TestReadableHosts();
    TestUrlHostName();
    TestWithoutFragment();
    TestRedirectTarget();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
