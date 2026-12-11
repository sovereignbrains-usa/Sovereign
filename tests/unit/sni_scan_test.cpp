// REALITY's site found next to the server (sni_scan.h): the hellos as they come over the wire, the
// ranges, the names, the addresses a name is asked at, and the pick.

#include <array>
#include <cstdint>
#include <exception>
#include <initializer_list>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "check.h"
#include "sni_scan.h"

namespace {

using namespace sovereign::tray;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint32_t kServer = 0xCB007107U;  // 203.0.113.7
constexpr std::uint16_t kP256 = 0x0017;
constexpr std::uint16_t kTls12 = 0x0303;

// RFC 8446's HelloRetryRequest random.
constexpr std::array<std::uint8_t, 32> kRetryRandom = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                                       0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                                       0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

void Put(Bytes& out, std::uint32_t value, int bytes) {
  for (int i = bytes - 1; i >= 0; --i) {
    out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
  }
}

void Append(Bytes& out, const Bytes& more) { out.insert(out.end(), more.begin(), more.end()); }

// A vector<..> with a `lengthBytes`-long length in front.
Bytes Vector(const Bytes& body, int lengthBytes) {
  Bytes out;
  Put(out, static_cast<std::uint32_t>(body.size()), lengthBytes);
  Append(out, body);
  return out;
}

Bytes Extension(std::uint16_t type, const Bytes& data) {
  Bytes out;
  Put(out, type, 2);
  Append(out, Vector(data, 2));
  return out;
}

Bytes Numbers(std::initializer_list<std::uint16_t> values) {
  Bytes out;
  for (const std::uint16_t value : values) {
    Put(out, value, 2);
  }
  return out;
}

Bytes Message(std::uint8_t type, const Bytes& body) {
  Bytes out{type};
  Append(out, Vector(body, 3));
  return out;
}

Bytes Record(const Bytes& fragment, std::uint8_t type = 0x16) {
  Bytes out{type, 0x03, 0x03};
  Append(out, Vector(fragment, 2));
  return out;
}

// A ServerHello's body: `extensions` empty means none at all (TLS 1.2 may say nothing more).
Bytes ServerHelloBody(const Bytes& random, const Bytes& extensions, bool anyExtensions = true) {
  Bytes body;
  Put(body, kTls12, 2);
  Append(body, random);
  Append(body, Vector(Bytes(32, 0x5A), 1));  // legacy_session_id_echo
  Put(body, 0x1301, 2);                      // TLS_AES_128_GCM_SHA256
  body.push_back(0);                         // compression
  if (anyExtensions) {
    Append(body, Vector(extensions, 2));
  }
  return body;
}

Bytes KeyShare(std::uint16_t group) {
  Bytes share;
  Put(share, group, 2);
  Append(share, Vector(Bytes(32, 0x11), 2));
  return share;
}

Bytes Tls13X25519() {
  Bytes extensions = Extension(0x002b, Numbers({kTls13}));
  Append(extensions, Extension(0x0033, KeyShare(kX25519)));
  return Message(2, ServerHelloBody(Bytes(32, 0x42), extensions));
}

void TestServerHello() {
  const Bytes hello = Tls13X25519();
  const ServerHello ok = ReadServerHello(Record(hello));
  CHECK(ok.state == ServerHello::State::Ok);
  CHECK(ok.version == kTls13);
  CHECK(ok.group == kX25519);
  CHECK(!ok.retry);

  // What follows the hello (ChangeCipherSpec, the encrypted rest) is no matter.
  Bytes more = Record(hello);
  Append(more, Bytes{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3});
  CHECK(ReadServerHello(more).state == ServerHello::State::Ok);

  // In two records.
  Bytes split = Record(Bytes(hello.begin(), hello.begin() + 30));
  Append(split, Record(Bytes(hello.begin() + 30, hello.end())));
  const ServerHello joined = ReadServerHello(split);
  CHECK(joined.state == ServerHello::State::Ok && joined.version == kTls13 && joined.group == kX25519);

  // Not all of it yet.
  const Bytes whole = Record(hello);
  CHECK(ReadServerHello({}).state == ServerHello::State::Incomplete);
  CHECK(ReadServerHello(Bytes{0x16, 0x03}).state == ServerHello::State::Incomplete);
  CHECK(ReadServerHello(Bytes(whole.begin(), whole.begin() + 20)).state == ServerHello::State::Incomplete);
  CHECK(ReadServerHello(Bytes(whole.begin(), whole.end() - 1)).state == ServerHello::State::Incomplete);
  CHECK(ReadServerHello(Bytes(split.begin(), split.begin() + 40)).state == ServerHello::State::Incomplete);

  // TLS 1.2, without any extension.
  const ServerHello old = ReadServerHello(Record(Message(2, ServerHelloBody(Bytes(32, 0x42), {}, false))));
  CHECK(old.state == ServerHello::State::Ok && old.version == kTls12 && old.group == 0);

  // TLS 1.3 with P-256.
  Bytes p256 = Extension(0x002b, Numbers({kTls13}));
  Append(p256, Extension(0x0033, KeyShare(kP256)));
  const ServerHello nist = ReadServerHello(Record(Message(2, ServerHelloBody(Bytes(32, 0x42), p256))));
  CHECK(nist.state == ServerHello::State::Ok && nist.version == kTls13 && nist.group == kP256);

  // A HelloRetryRequest: its key_share is a group alone.
  Bytes retry = Extension(0x002b, Numbers({kTls13}));
  Append(retry, Extension(0x0033, Numbers({kP256})));
  const Bytes retryRandom(kRetryRandom.begin(), kRetryRandom.end());
  const ServerHello hrr = ReadServerHello(Record(Message(2, ServerHelloBody(retryRandom, retry))));
  CHECK(hrr.state == ServerHello::State::Ok && hrr.retry && hrr.group == kP256);

  // An alert, also before it's all here; not TLS at all; another message first.
  CHECK(ReadServerHello(Bytes{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46}).state == ServerHello::State::NotHello);
  CHECK(ReadServerHello(Bytes{0x15, 0x03}).state == ServerHello::State::NotHello);
  const std::string_view http = "HTTP/1.1 400 Bad Request\r\n\r\n";
  CHECK(ReadServerHello(Bytes(http.begin(), http.end())).state == ServerHello::State::NotHello);
  CHECK(ReadServerHello(Record(Message(11, Bytes(40, 0)))).state == ServerHello::State::NotHello);
  CHECK(ReadServerHello(Record(hello, 0x17)).state == ServerHello::State::NotHello);

  // A hello that doesn't add up: an extension longer than what's left, bytes after the extensions.
  Bytes broken = Extension(0x002b, Numbers({kTls13}));
  broken.back() = 0x05;
  broken[3] = 0x09;
  CHECK(ReadServerHello(Record(Message(2, ServerHelloBody(Bytes(32, 0x42), broken)))).state ==
        ServerHello::State::NotHello);
  Bytes trailing = ServerHelloBody(Bytes(32, 0x42), Extension(0x002b, Numbers({kTls13})));
  trailing.push_back(0);
  CHECK(ReadServerHello(Record(Message(2, trailing))).state == ServerHello::State::NotHello);
}

struct Offer {
  std::vector<std::uint16_t> versions;
  std::vector<std::uint16_t> groups;
  std::vector<std::uint16_t> shares;
  std::vector<std::string> alpn;
};

Bytes ClientHello(const Offer& offer) {
  Bytes body;
  Put(body, kTls12, 2);
  Append(body, Bytes(32, 0x24));
  Append(body, Vector(Bytes(32, 0x33), 1));
  Append(body, Vector(Numbers({0x1302, 0x1301}), 2));
  Append(body, Vector(Bytes{0}, 1));
  const std::string_view host = "example.com";
  Bytes name{0};
  Append(name, Vector(Bytes(host.begin(), host.end()), 2));
  Bytes extensions = Extension(0x0000, Vector(name, 2));
  Bytes versions;
  for (const std::uint16_t version : offer.versions) {
    Put(versions, version, 2);
  }
  Append(extensions, Extension(0x002b, Vector(versions, 1)));
  Bytes groups;
  for (const std::uint16_t group : offer.groups) {
    Put(groups, group, 2);
  }
  Append(extensions, Extension(0x000a, Vector(groups, 2)));
  Bytes shares;
  for (const std::uint16_t group : offer.shares) {
    Append(shares, KeyShare(group));
  }
  Append(extensions, Extension(0x0033, Vector(shares, 2)));
  Bytes alpn;
  for (const std::string& protocol : offer.alpn) {
    Append(alpn, Vector(Bytes(protocol.begin(), protocol.end()), 1));
  }
  Append(extensions, Extension(0x0010, Vector(alpn, 2)));
  Append(body, Vector(extensions, 2));
  return Record(Message(1, body));
}

void TestClientHello() {
  const ClientOffer good = ReadClientHello(ClientHello({{kTls13}, {kX25519}, {kX25519}, {"h2", "http/1.1"}}));
  CHECK(good.ok);
  CHECK(good.sni);
  CHECK(good.versions == std::vector<std::uint16_t>{kTls13});
  CHECK(good.groups == std::vector<std::uint16_t>{kX25519});
  CHECK(good.shares == std::vector<std::uint16_t>{kX25519});
  CHECK(good.alpn == (std::vector<std::string>{"h2", "http/1.1"}));
  CHECK(OffersOnlyTls13X25519(good));

  // GREASE is no offer.
  CHECK(OffersOnlyTls13X25519(
      ReadClientHello(ClientHello({{0x1A1A, kTls13}, {0x0A0A, kX25519}, {0x2A2A, kX25519}, {"h2"}}))));

  CHECK(!OffersOnlyTls13X25519(ReadClientHello(ClientHello({{kTls13, kTls12}, {kX25519}, {kX25519}, {"h2"}}))));
  CHECK(!OffersOnlyTls13X25519(ReadClientHello(ClientHello({{kTls13}, {kX25519, kP256}, {kX25519}, {"h2"}}))));
  CHECK(!OffersOnlyTls13X25519(ReadClientHello(ClientHello({{kTls13}, {kX25519}, {kX25519, kP256}, {"h2"}}))));
  CHECK(!OffersOnlyTls13X25519(ReadClientHello(ClientHello({{kTls13}, {kX25519}, {}, {"h2"}}))));
  CHECK(!OffersOnlyTls13X25519(ReadClientHello(ClientHello({{kTls13}, {kX25519}, {kX25519}, {"http/1.1"}}))));
  CHECK(!OffersOnlyTls13X25519(ReadClientHello(ClientHello({{}, {kX25519}, {kX25519}, {"h2"}}))));

  const Bytes whole = ClientHello({{kTls13}, {kX25519}, {kX25519}, {"h2"}});
  CHECK(!ReadClientHello(Bytes(whole.begin(), whole.end() - 3)).ok);
  CHECK(!ReadClientHello(Record(Tls13X25519())).ok);
  CHECK(!OffersOnlyTls13X25519(ClientOffer{}));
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

  CHECK(FakeIpv4(*ParseIpv4("198.18.0.9")));
  CHECK(FakeIpv4(*ParseIpv4("198.19.255.255")));
  CHECK(!FakeIpv4(*ParseIpv4("198.20.0.1")));
  CHECK(!FakeIpv4(kServer));

  CHECK(RangeText(kServer, 24) == "203.0.113.0/24");
  CHECK(RangeText(kServer, 22) == "203.0.112.0/22");
  CHECK(ScanRanges(kServer, false) == std::vector<std::string>{"203.0.113.0/24"});
  CHECK(ScanRanges(kServer, true) ==
        (std::vector<std::string>{"203.0.112.0/24", "203.0.114.0/24", "203.0.115.0/24"}));

  const std::vector<std::uint32_t> block = RangeAddresses("203.0.113.0/24");
  CHECK(block.size() == 256);
  CHECK(!block.empty() && block.front() == 0xCB007100U && block.back() == 0xCB0071FFU);
  CHECK(RangeAddresses("203.0.113.7/24") == block);
  CHECK(RangeAddresses("203.0.113.7/32") == std::vector<std::uint32_t>{kServer});
  CHECK(RangeAddresses("203.0.112.0/22").size() == 1024);
  CHECK(RangeAddresses("203.0.0.0/15").empty());
  CHECK(RangeAddresses("203.0.113.0/33").empty());
  CHECK(RangeAddresses("203.0.113.0").empty());
  CHECK(RangeAddresses("203.0.113.0/").empty());
  CHECK(RangeAddresses("203.0.113.0/24x").empty());
  CHECK(RangeAddresses("shop.example.com/24").empty());
  CHECK(RangeAddresses("").empty());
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

std::uint32_t Ip(std::string_view text) { return ParseIpv4(text).value_or(0); }

void TestAddressToAsk() {
  const std::uint32_t a = Ip("203.0.113.20");
  const std::uint32_t b = Ip("203.0.113.21");
  CHECK(AddressToAsk({a}, kServer, a) == a);
  CHECK(AddressToAsk({a, b}, kServer, b) == b);              // where the first pass met it
  CHECK(AddressToAsk({a, b}, kServer, Ip("203.0.113.99")) == a);
  CHECK(AddressToAsk({Ip("203.0.112.9")}, kServer, a) == Ip("203.0.112.9"));  // the /22
  CHECK(!AddressToAsk({a, Ip("192.0.2.1")}, kServer, a));   // partly elsewhere: a CDN's
  CHECK(!AddressToAsk({Ip("203.0.116.1")}, kServer, a));    // past the /22
  CHECK(!AddressToAsk({a, kServer}, kServer, a));            // the server itself
  CHECK(AddressToAsk({Ip("198.18.0.9")}, kServer, a) == Ip("198.18.0.9"));     // a VPN's fake one
  CHECK(AddressToAsk({Ip("198.18.0.9"), b}, kServer, a) == b);
  CHECK(!AddressToAsk({Ip("198.18.0.9"), Ip("192.0.2.1")}, kServer, a));
  CHECK(!AddressToAsk({}, kServer, a));
}

// A site the first pass met at `ip`.
Probe Site(std::string_view ip, std::vector<std::string> names, Reached reached = Reached::Trusted) {
  Probe probe;
  probe.origin = std::string(ip);
  probe.ip = std::string(ip);
  probe.reached = reached;
  probe.names = std::move(names);
  return probe;
}

void TestNamesToCheck() {
  const std::vector<Probe> found = {
      Site("203.0.113.1", {}, Reached::Nothing),
      Site("203.0.113.20", {"shop.example.com"}),
      Site("203.0.113.21", {"shop.example.com"}),       // the same name again
      Site("203.0.113.7", {"own.example.com"}),         // the server
      Site("203.0.113.30", {"*.cdn.example"}),          // a wildcard alone
      Site("203.0.113.31", {"Cafe.Example"}),           // lowercased
      Site("203.0.113.40", {"old.example.org"}, Reached::H2),
      Site("203.0.113.41", {"a.x.example", "b.x.example", "*.x.example", "c.x.example", "d.x.example", "e.x.example"}),
  };
  const std::vector<NameToAsk> names = NamesToCheck(found, kServer);
  std::vector<std::string> asked;
  asked.reserve(names.size());
  for (const NameToAsk& name : names) {
    asked.push_back(name.name);
  }
  CHECK(asked == (std::vector<std::string>{"shop.example.com", "cafe.example", "a.x.example", "b.x.example",
                                           "c.x.example", "d.x.example"}));
  CHECK(names.size() == 6 && names[0].found == Ip("203.0.113.20") && names[1].found == Ip("203.0.113.31") &&
        names[5].found == Ip("203.0.113.41"));

  std::vector<Probe> many;
  many.reserve(20);
  for (int site = 0; site < 20; ++site) {
    std::vector<std::string> certNames;
    certNames.reserve(4);
    for (int n = 0; n < 4; ++n) {
      certNames.push_back("n" + std::to_string(site) + "-" + std::to_string(n) + ".example");
    }
    many.push_back(Site("203.0.113." + std::to_string(100 + site), certNames));
  }
  CHECK(NamesToCheck(many, kServer).size() == 64);
  CHECK(NamesToCheck({}, kServer).empty());
}

// A name asked at `ip`; `resolved`: all its addresses (none: `ip` alone).
Probe ByName(std::string_view origin, std::string_view ip, std::vector<std::string> names,
             std::vector<std::string> resolved = {}, Reached reached = Reached::Trusted) {
  Probe probe = Site(ip, std::move(names), reached);
  probe.origin = std::string(origin);
  probe.resolved = std::move(resolved);
  return probe;
}

std::vector<std::string> Names(const std::vector<SniPick>& picks) {
  std::vector<std::string> names;
  names.reserve(picks.size());
  for (const SniPick& pick : picks) {
    names.push_back(pick.name);
  }
  return names;
}

void TestPick() {
  std::vector<Probe> checked = {
      ByName("shop.example.com", "203.0.113.20", {"shop.example.com"}, {"203.0.113.20"}),
      ByName("shop.example.com", "203.0.113.20", {"shop.example.com"}, {"203.0.113.20"}),  // asked twice
      ByName("www.shop.example.com", "203.0.113.20", {"shop.example.com", "www.shop.example.com"}),  // the same site
      ByName("www.cafe.example", "203.0.113.30", {"*.cafe.example"}),                       // fewer labels: first
      ByName("big.example.net", "192.0.2.1", {"big.example.net"}),                           // points elsewhere
      ByName("split.example.com", "203.0.113.22", {"split.example.com"}, {"203.0.113.22", "192.0.2.5"}),
      ByName("mismatch.example.org", "203.0.113.40", {"other.example.org"}),  // not its certificate
      ByName("fake.example.com", "198.18.0.9", {"fake.example.com"}, {"198.18.0.9"}),  // a VPN's fake address
      ByName("203-0-113-50.sslip.io", "203.0.113.50", {"203-0-113-50.sslip.io"}),
      ByName("own.example.com", "203.0.113.7", {"own.example.com"}),      // the server itself
      ByName("near.example.com", "203.0.112.9", {"near.example.com"}),    // the /22, not the /24
      ByName("slow.example.com", "203.0.113.60", {"slow.example.com"}, {}, Reached::H2),
      ByName("gone.example.com", "", {}, {}, Reached::Nothing),
      ByName("203.0.113.70", "203.0.113.70", {"web.example.com"}),        // an address, not a name
  };

  const std::vector<SniPick> own = PickSni(checked, kServer, 24, 10);
  // A second name of a site after one of every other.
  CHECK(Names(own) == (std::vector<std::string>{"www.cafe.example", "shop.example.com", "fake.example.com",
                                                "203-0-113-50.sslip.io", "www.shop.example.com"}));
  CHECK(own.size() == 5 && own[0].sure && own[1].sure && !own[2].sure && own[3].sure && own[4].sure);
  CHECK(own.size() == 5 && !own[0].odd && own[3].odd && !own[4].odd);
  CHECK(!own.empty() && own[0].ip == "203.0.113.30");

  CHECK(Names(PickSni(checked, kServer, 22, 10)) ==
        (std::vector<std::string>{"www.cafe.example", "shop.example.com", "near.example.com", "fake.example.com",
                                  "203-0-113-50.sslip.io", "www.shop.example.com"}));
  CHECK(Names(PickSni(checked, kServer, 24, 2)) == (std::vector<std::string>{"www.cafe.example", "shop.example.com"}));
  CHECK(Names(PickSni(checked, kServer, 24, 4)) == (std::vector<std::string>{"www.cafe.example", "shop.example.com",
                                                                             "fake.example.com", "203-0-113-50.sslip.io"}));
  CHECK(PickSni({}, kServer, 24, 5).empty());
}

void TestWords() {
  CHECK(ProgressText({.checked = 40, .total = 256, .seen = 3, .byName = false}) == "адресов 40 из 256 · подходят: 3");
  CHECK(ProgressText({.checked = 5, .total = 20, .seen = 0, .byName = true}) == "сверка имён: 5 из 20");

  SniScan scan;
  scan.range = "203.0.113.0/24";
  scan.seen = 25;
  scan.domains = {"www.cafe.example", "shop.example.com", "fake.example.com"};
  CHECK(ScanSummary(scan) == "из 25 подходящих сайтов в 203.0.113.0/24: www.cafe.example, shop.example.com");
  scan.seen = 21;
  scan.domains = {"shop.example.com"};
  CHECK(ScanSummary(scan) == "из 21 подходящего сайта в 203.0.113.0/24: shop.example.com");
  scan.seen = 11;
  CHECK(ScanSummary(scan) == "из 11 подходящих сайтов в 203.0.113.0/24: shop.example.com");
  scan.domains.clear();
  CHECK(ScanSummary(scan) ==
        "в 203.0.113.0/24 нет подходящего сайта, чьё имя ведёт туда же: будет сайт packetlab по умолчанию");
  scan.problem = "в этой Windows нет TLS 1.3 с X25519 (есть с Windows 11)";
  CHECK(ScanSummary(scan) ==
        "в этой Windows нет TLS 1.3 с X25519 (есть с Windows 11): будет сайт packetlab по умолчанию");
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestServerHello();
    TestClientHello();
    TestAddresses();
    TestNames();
    TestAddressToAsk();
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
