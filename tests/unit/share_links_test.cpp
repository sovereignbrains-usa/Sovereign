// Share links and what the user pastes (src/tray/share_links.h). The keys
// here are made up: UUIDs, passwords and REALITY keys of no server.

#include <nlohmann/json.hpp>

#include <exception>
#include <format>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "check.h"
#include "share_links.h"

namespace {

using nlohmann::json;
using namespace nlohmann::literals;  // _json_pointer
using sovereign::tray::BuildConfigFromLinks;
using sovereign::tray::ConfigFromSubscription;
using sovereign::tray::DecodeBase64;
using sovereign::tray::EncodeBase64;
using sovereign::tray::ExtractShareLinks;
using sovereign::tray::ParseShareLink;
using sovereign::tray::RecognizeImport;

constexpr std::string_view kVless =
    "vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?type=tcp&security=reality&sni=www.microsoft.com"
    "&fp=chrome&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision"
    "#%F0%9F%87%B3%F0%9F%87%B1%20Netherlands";
constexpr std::string_view kTrojan = "trojan://p%40ss@de.example.com:8443?type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.com#DE";
constexpr std::string_view kSs = "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#SS";
constexpr std::string_view kHy2 = "hy2://pass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=ob&insecure=1#HY";
constexpr std::string_view kTuic =
    "tuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443?congestion_control=bbr&alpn=h3#TUIC";

json Outbound(std::string_view link) {
  const auto parsed = ParseShareLink(link);
  if (!parsed.outbound) {
    std::cerr << "  " << link << ": " << parsed.error << "\n";
    return json::object();
  }
  return json::parse(*parsed.outbound);
}

void TestBase64() {
  CHECK(DecodeBase64("aGVsbG8=") == std::optional<std::string>("hello"));
  CHECK(DecodeBase64("aGVsbG8") == std::optional<std::string>("hello"));  // no padding
  CHECK(DecodeBase64("a GVs\nbG8=") == std::optional<std::string>("hello"));
  CHECK(DecodeBase64("-_8") == DecodeBase64("+/8"));  // URL-safe
  CHECK(!DecodeBase64("not base64!"));
  CHECK(!DecodeBase64(""));
  CHECK(EncodeBase64("hello") == "aGVsbG8=");
  CHECK(EncodeBase64("hi") == "aGk=");
  CHECK(DecodeBase64(EncodeBase64("\x01\xFF\x80xyz")) == std::optional<std::string>("\x01\xFF\x80xyz"));
}

void TestVless() {
  const json o = Outbound(kVless);
  CHECK(o["type"] == "vless");
  CHECK(o["server"] == "nl.example.com");
  CHECK(o["server_port"] == 443);
  CHECK(o["uuid"] == "11111111-2222-3333-4444-555555555555");
  CHECK(o["flow"] == "xtls-rprx-vision");
  CHECK(o["tls"]["server_name"] == "www.microsoft.com");
  CHECK(o["tls"]["reality"]["public_key"] == "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE");
  CHECK(o["tls"]["reality"]["short_id"] == "6ba85179e30d4fc2");
  CHECK(o["tls"]["utls"]["fingerprint"] == "chrome");
  CHECK(!o.contains("transport"));
  CHECK(ParseShareLink(kVless).name == "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Netherlands");

  const json grpc = Outbound("vless://id@[2001:db8::1]:443?type=grpc&serviceName=svc&security=tls&sni=a.b");
  CHECK(grpc["server"] == "2001:db8::1");
  CHECK(grpc["transport"]["type"] == "grpc");
  CHECK(grpc["transport"]["service_name"] == "svc");
  CHECK(grpc["tls"]["enabled"] == true);
  CHECK(ParseShareLink("vless://id@[2001:db8::1]:443").name == "[2001:db8::1]:443");  // no name: the address

  CHECK(!ParseShareLink("vless://id@host:443?type=xhttp").outbound);  // sing-box has no xhttp
  CHECK(!ParseShareLink("vless://id@host").outbound);                 // no port
  CHECK(!ParseShareLink("vless://@host:443").outbound);               // no UUID
}

void TestTrojanWs() {
  const json o = Outbound(kTrojan);
  CHECK(o["type"] == "trojan");
  CHECK(o["password"] == "p@ss");
  CHECK(o["tls"]["enabled"] == true);  // trojan is TLS unless it says otherwise
  CHECK(o["transport"]["type"] == "ws");
  CHECK(o["transport"]["path"] == "/ws");
  CHECK(o["transport"]["max_early_data"] == 2048);
  CHECK(o["transport"]["headers"]["Host"] == "cdn.example.com");
}

void TestShadowsocks() {
  const json sip002 = Outbound(kSs);
  CHECK(sip002["method"] == "aes-256-gcm");
  CHECK(sip002["password"] == "secret");
  CHECK(sip002["server"] == "1.2.3.4");
  // 2022 methods: plain, percent-encoded userinfo (the key is base64 itself).
  const json plain = Outbound("ss://2022-blake3-aes-128-gcm:a2V5MTIzNDU2Nzg5MDEyMw%3D%3D@h.example.com:443");
  CHECK(plain["method"] == "2022-blake3-aes-128-gcm");
  CHECK(plain["password"] == "a2V5MTIzNDU2Nzg5MDEyMw==");
  // The old form: all of it base64.
  const json legacy = Outbound("ss://" + EncodeBase64("chacha20-ietf-poly1305:pw@5.6.7.8:9000") + "#old");
  CHECK(legacy["method"] == "chacha20-ietf-poly1305");
  CHECK(legacy["server_port"] == 9000);
  const json plugin = Outbound("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dx.com");
  CHECK(plugin["plugin"] == "obfs-local");
  CHECK(plugin["plugin_opts"] == "obfs=http;obfs-host=x.com");
}

void TestVmess() {
  const std::string body =
      R"({"v":"2","ps":"VM","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555",)"
      R"("aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/v","tls":"tls","sni":"vm.example.com"})";
  const auto parsed = ParseShareLink("vmess://" + EncodeBase64(body));
  CHECK(parsed.outbound.has_value());
  CHECK(parsed.name == "VM");
  const json o = json::parse(parsed.outbound.value_or("{}"));
  CHECK(o["type"] == "vmess");
  CHECK(o["server_port"] == 443);
  CHECK(o["transport"]["path"] == "/v");
  CHECK(o["tls"]["server_name"] == "vm.example.com");
  CHECK(!o.contains("tag"));
  CHECK(!ParseShareLink("vmess://" + EncodeBase64(R"({"add":"x","port":"1"})")).outbound);  // no id
}

void TestHysteria2AndTuic() {
  const json hy = Outbound(kHy2);
  CHECK(hy["type"] == "hysteria2");
  CHECK(hy["password"] == "pass");
  CHECK(hy["obfs"]["type"] == "salamander");
  CHECK(hy["tls"]["insecure"] == true);
  const json hop = Outbound("hysteria2://p@h.example.com:443?mport=20000-30000");
  CHECK(hop["server_ports"] == "20000:30000");  // a list of one: the item, as sing-box writes it
  const json multi = Outbound("hysteria2://p@h.example.com:443,5000-6000");
  CHECK(multi["server_ports"] == json::array({"443:443", "5000:6000"}));

  // Our own parameters: the hop pace and the server key's SHA-256.
  const std::string key = EncodeBase64(std::string(32, '\x07'));
  const json own = Outbound("hy2://p@1.2.3.4:443?mport=20000-20100&hop-interval=20s&hop-interval-max=60&insecure=1&pubkey-sha256=" + key);
  CHECK(own["hop_interval"] == "20s");
  CHECK(own["hop_interval_max"] == "1m0s");
  CHECK(own["tls"]["certificate_public_key_sha256"] == key);
  CHECK(!own["tls"].contains("insecure"));  // the key is checked: nothing taken on trust
  const json hexPin = Outbound("hy2://p@1.2.3.4:443?pubkey-sha256=" + std::string(32, 'a') + std::string(32, '0'));
  CHECK(hexPin["tls"]["certificate_public_key_sha256"] == EncodeBase64(std::string(16, '\xAA') + std::string(16, '\0')));
  CHECK(!ParseShareLink("hy2://p@1.2.3.4:443?pubkey-sha256=abc").outbound);       // not 32 bytes
  CHECK(!ParseShareLink("hy2://p@1.2.3.4:443?hop-interval=soon").outbound);       // not a duration
  CHECK(!ParseShareLink("hy2://p@1.2.3.4:443?pinSHA256=ab:cd&insecure=1").outbound);  // a certificate pin: not checked
  CHECK(ParseShareLink("hy2://p@h.example.com:443?pinSHA256=ab:cd").outbound);    // the name is checked still

  const json tuic = Outbound(kTuic);
  CHECK(tuic["uuid"] == "11111111-2222-3333-4444-555555555555");
  CHECK(tuic["password"] == "pw");
  CHECK(tuic["congestion_control"] == "bbr");
  CHECK(tuic["tls"]["alpn"] == "h3");
}

// However the keys come, each comes out whole.
void TestExtraction() {
  const std::vector<std::string> all = {std::string(kVless), std::string(kTrojan), std::string(kSs),
                                        std::string(kHy2), std::string(kTuic)};
  std::string lines;
  std::string spaced;
  std::string glued;
  std::string commas;
  for (const auto& link : all) {
    lines += link + "\r\n";
    spaced += link + " ";
    glued += link;
    commas += link + ",";
  }
  CHECK(ExtractShareLinks(lines) == all);
  CHECK(ExtractShareLinks(glued) == all);
  CHECK(ExtractShareLinks(commas) == all);
  CHECK(ExtractShareLinks(EncodeBase64(lines)) == all);  // a subscription's base64 list
  CHECK(ExtractShareLinks("вот ключи: " + spaced + " пользуйся").size() == all.size());

  // A name with spaces survives; the next key ends it.
  const auto named = ExtractShareLinks("trojan://pw@a.com:443#My Server 1 trojan://pw@b.com:443#Two");
  CHECK(named.size() == 2);
  CHECK(!named.empty() && ParseShareLink(named[0]).name == "My Server 1");
  // A web link inside a key's parameter is part of the key.
  const auto inner = ExtractShareLinks("vless://id@h.com:443?spx=https://x.com/a#N");
  CHECK(inner.size() == 1 && inner[0] == "vless://id@h.com:443?spx=https://x.com/a#N");
}

void TestRecognize() {
  const auto config = RecognizeImport("\xEF\xBB\xBF  {\"outbounds\":[{\"type\":\"direct\"}]}\n");
  CHECK(config.json.has_value());
  CHECK(config.urls.empty() && config.links.empty());

  const auto broken = RecognizeImport("{\"outbounds\": [\n}");
  CHECK(!broken.json && !broken.jsonError.empty());

  const auto mixed = RecognizeImport("https://sub.example.com/abc?x=1\n" + std::string(kVless) + "\nhttps://other.example.com/s");
  CHECK(mixed.urls == std::vector<std::string>({"https://sub.example.com/abc?x=1", "https://other.example.com/s"}));
  CHECK(mixed.links == std::vector<std::string>({std::string(kVless)}));

  CHECK(RecognizeImport("просто текст").Empty());
  CHECK(RecognizeImport("").Empty());
}

// What the first screen says the clipboard holds - a link's host, never its token.
void TestDescribeImport() {
  using sovereign::tray::DescribeImport;
  CHECK(DescribeImport(RecognizeImport("https://packetlab.tech/sub/0123456789abcdef0123456789abcdef")) ==
        "подписку с packetlab.tech");
  CHECK(DescribeImport(RecognizeImport("https://user@Panel.Example.com:8443/api/sub?token=s3cr3t#x")) ==
        "подписку с panel.example.com");
  CHECK(DescribeImport(RecognizeImport("https://a.example.com/s\nhttps://b.example.com/s")) == "2 подписки");
  CHECK(DescribeImport(RecognizeImport(std::string(kVless))) == "ключ VLESS");
  CHECK(DescribeImport(RecognizeImport(std::string(kHy2))) == "ключ Hysteria2");
  CHECK(DescribeImport(RecognizeImport(std::string(kVless) + "\n" + std::string(kTrojan) + "\n" + std::string(kSs))) ==
        "3 ключа");
  CHECK(DescribeImport(RecognizeImport(R"({"outbounds":[{"type":"direct"}]})")) == "конфиг sing-box");
  CHECK(DescribeImport(RecognizeImport("просто текст")).empty());
  const std::string five = std::string(kVless) + "\n" + std::string(kTrojan) + "\n" + std::string(kSs) + "\n" +
                           std::string(kHy2) + "\n" + std::string(kTuic);
  CHECK(DescribeImport(RecognizeImport(five)) == "5 ключей");
  // A link beside the keys: the keys are what the button brings, the link is asked about.
  CHECK(DescribeImport(RecognizeImport("https://site.example.com/free\n" + std::string(kVless))) == "ключ VLESS");
  CHECK(DescribeImport(RecognizeImport(five + "\nhttps://site.example.com/free")) == "5 ключей");
}

void TestBuildConfig() {
  const auto built = BuildConfigFromLinks({std::string(kVless), std::string(kTrojan), "vless://id@host:1?type=xhttp", std::string(kVless)});
  CHECK(built.servers == 3);
  CHECK(built.errors.size() == 1 && built.errors[0].starts_with("ключ 3:"));
  const json config = json::parse(built.config.value_or("{}"));
  const json& outbounds = config["outbounds"];
  CHECK(outbounds[0]["tag"] == "proxy" && outbounds[0]["default"] == "auto");
  CHECK(outbounds[1]["tag"] == "auto" && outbounds[1]["outbounds"].size() == 3);
  // The same name twice: numbered.
  CHECK(outbounds[4]["tag"] == "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Netherlands 2");
  CHECK(config["route"]["final"] == "proxy");

  const auto one = BuildConfigFromLinks({std::string(kSs)});
  const json single = json::parse(one.config.value_or("{}"));
  CHECK(single["outbounds"][0]["outbounds"] == json::array({"SS"}));  // no "auto" for one server

  CHECK(!BuildConfigFromLinks({"vless://x"}).config);
  CHECK(!BuildConfigFromLinks({}).config);
}

// The own server's links for "Поделиться": `packetlab sub` then `packetlab link uri`, as the
// server prints them (packetlab's modules' formats), with a warning and a repeat among them.
void TestServerLinks() {
  using Kind = sovereign::tray::ServerLink::Kind;
  const std::string output =
      "https://vpn.example.com/sub/0123456789abcdef\n"
      "hysteria2://pa%2Bss@vpn.example.com:9445?sni=vpn.example.com&obfs=salamander&obfs-password=ob#vpn-hy2\n"
      "tg://proxy?server=vpn.example.com&port=443&secret=ee00112233445566778899aabbccddeeff\r\n"
      "! внимание: что-то не так\n"
      "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?security=reality&sni=www.microsoft.com"
      "&fp=chrome&pbk=AbCd&sid=6b&flow=xtls-rprx-vision&type=tcp#vpn-%D1%80%D0%B5%D0%B0%D0%BB%D0%B8%D1%82%D0%B8\n"
      "anytls://secretpass@vpn.example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=AbCd&sid=6b#vpn-anytls\n"
      "mierus://user:pw@vpn.example.com?multiplexing=MULTIPLEXING_HIGH&port=2999&profile=p&protocol=TCP#vpn-mieru\n"
      "tg://webproxy?server=vpn.example.com%2Fsecretpath&secret=cN0AESIzRFVmd4iZqrvM3e7_\n"
      "vless://22222222-2222-3333-4444-555555555555@[2001:db8::1]:443?security=reality&pbk=x#second\n"
      "hysteria2://pa%2Bss@vpn.example.com:9445?sni=vpn.example.com&obfs=salamander&obfs-password=ob#vpn-hy2\n";
  const auto links = sovereign::tray::ServerLinks(output);
  CHECK(links.size() == 9);
  if (links.size() != 9) {
    return;
  }
  CHECK(links[0].kind == Kind::Subscription && links[0].label == "Подписка" && links[0].where == "vpn.example.com");
  CHECK(links[0].link == "https://vpn.example.com/sub/0123456789abcdef");
  CHECK(links[1].kind == Kind::SingBox && links[1].where == "vpn.example.com" &&
        links[1].link ==
            "sing-box://import-remote-profile?url=https%3A%2F%2Fvpn.example.com%2Fsub%2F0123456789abcdef#vpn.example.com");
  CHECK(links[2].kind == Kind::Vpn && links[2].label == "Hysteria2" && links[2].name == "vpn-hy2" &&
        links[2].where == "vpn.example.com:9445");
  CHECK(links[3].label == "VLESS + REALITY" && links[3].name == "vpn-реалити" && links[3].where == "vpn.example.com:443");
  CHECK(links[4].label == "AnyTLS + REALITY" && links[4].where == "vpn.example.com:443");
  CHECK(links[5].label == "Mieru" && links[5].where == "vpn.example.com:2999");
  CHECK(links[6].label == "VLESS + REALITY 2" && links[6].where == "[2001:db8::1]:443");
  CHECK(links[7].kind == Kind::Telegram && links[7].label == "Telegram" && links[7].where == "vpn.example.com:443");
  CHECK(links[7].link.ends_with("eeff"));  // as it came, the line's \r off
  CHECK(links[8].label == "Telegram, веб-прокси" && links[8].where == "vpn.example.com");
  // What the page shows holds no secret: no key, password, token or the web proxy's path.
  for (const auto& link : links) {
    for (const std::string_view secret : {"0123456789abcdef", "pa%2Bss", "pa+ss", "11111111", "secretpass", "secretpath", "ee00", "pw@"}) {
      CHECK(link.label.find(secret) == std::string::npos && link.where.find(secret) == std::string::npos);
    }
  }
  // packetlab without a domain prints "https:///sub/<token>": nothing serves it.
  CHECK(sovereign::tray::ServerLinks("https:///sub/0123\n").empty());
  CHECK(sovereign::tray::ServerLinks("").empty());
  CHECK(sovereign::tray::ServerLinks("packetlab: команда не найдена\n").empty());
}

// Why a link was turned down ("" if it wasn't).
std::string Refusal(std::string_view link) { return ParseShareLink(link).error; }

bool Has(std::string_view text, std::string_view part) { return text.find(part) != std::string_view::npos; }

// What different apps write into their links, and mean by it.
void TestLinkFields() {
  // A ':' inside the user's name comes encoded; the halves are parted before
  // anything is decoded.
  const json socks = Outbound("socks5://us%3Aer:p%3Aw@1.2.3.4:1080#S");
  CHECK(socks["username"] == "us:er");
  CHECK(socks["password"] == "p:w");
  const json whole = Outbound("socks5://user%3Apass@1.2.3.4:1080#S");  // encoded as one
  CHECK(whole["username"] == "user");
  CHECK(whole["password"] == "pass");
  const json tuic = Outbound("tuic://11111111-2222-3333-4444-555555555555:p%3Aw%40@t.example.com:443");
  CHECK(tuic["uuid"] == "11111111-2222-3333-4444-555555555555");
  CHECK(tuic["password"] == "p:w@");
  // SOCKS with the names resolved by the proxy: what sing-box does anyway.
  CHECK(Outbound("socks5h://u:p@1.2.3.4:1080#S").value("type", "") == "socks");

  // vmess's JSON with REALITY, and with a certificate not to be checked.
  const json reality = Outbound(
      "vmess://" +
      EncodeBase64(R"({"v":"2","ps":"R","add":"h.example.com","port":443,"id":"11111111-2222-3333-4444-555555555555",)"
                   R"("net":"tcp","tls":"reality","sni":"a.example.com","fp":"firefox",)"
                   R"("pbk":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE","sid":"6ba8"})"));
  CHECK(reality.value("/tls/reality/public_key"_json_pointer, "") == "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE");
  CHECK(reality.value("/tls/reality/short_id"_json_pointer, "") == "6ba8");
  for (const std::string flag :
       {R"("allowInsecure":true)", R"("insecure":"1")", R"("skip-cert-verify":true)", R"("allowInsecure":1)"}) {
    const json open = Outbound(
        "vmess://" +
        EncodeBase64(R"({"add":"h.example.com","port":"443","id":"i","net":"tcp","tls":"tls",)" + flag + "}"));
    CHECK(open.value("/tls/insecure"_json_pointer, false));
  }

  // Shadowsocks over anything of V2Ray's isn't Shadowsocks: sing-box would
  // speak the bare protocol to a server that doesn't.
  CHECK(Refusal("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388?type=tcp&security=none#SS").empty());
  CHECK(Has(Refusal("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388?type=ws&path=%2Fx#SS"), "ws"));
  CHECK(Has(Refusal("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388?type=tcp&security=tls#SS"), "TLS"));
  CHECK(!Refusal("ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388?type=tcp&headerType=http#SS").empty());

  // Hysteria's bandwidth, with its unit.
  const auto up = [](const std::string& value) {
    return Outbound("hysteria://h.example.com:443?auth=a&upmbps=" + value).value("up_mbps", -1);
  };
  CHECK(up("30") == 30);
  CHECK(up("30%20Mbps") == 30);
  CHECK(up("1%20Gbps") == 1000);
  CHECK(up("2gbps") == 2000);
  CHECK(up("20MBps") == 160);  // bytes
  CHECK(up("5000%20Kbps") == 5);
  CHECK(up("0") == 10);
  CHECK(up("100%20bps") == 10);
  CHECK(up("99999999999") == 10);

  // VLESS's own encryption, which sing-box doesn't have.
  CHECK(Refusal("vless://i@h.example.com:443?encryption=none").empty());
  CHECK(Refusal("vless://i@h.example.com:443?encryption=").empty());
  CHECK(Has(Refusal("vless://i@h.example.com:443?encryption=mlkem768x25519plus.native.0rtt.abc"), "encryption"));

  // No SNI: the host of the transport, if it's a name (v2rayN does the same).
  const auto sni = [](const std::string& link) { return Outbound(link).value("/tls/server_name"_json_pointer, std::string()); };
  CHECK(sni("vless://i@1.2.3.4:443?security=tls&type=ws&host=cdn.example.com") == "cdn.example.com");
  CHECK(sni("vless://i@1.2.3.4:443?security=tls&type=ws&host=cdn.example.com&sni=") == "cdn.example.com");
  CHECK(sni("trojan://p@1.2.3.4:443?type=h2&host=a.example.com,b.example.com") == "a.example.com");
  CHECK(sni("trojan://p@h.example.com:443?sni=&peer=p.example.com") == "p.example.com");
  CHECK(sni("vless://i@1.2.3.4:443?security=tls&type=ws&host=1.2.3.4&insecure=1").empty());
  CHECK(sni("vless://i@1.2.3.4:443?security=reality&host=cdn.example.com&pbk="
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE")
            .empty());
  CHECK(sni("vmess://" + EncodeBase64(R"({"add":"1.2.3.4","port":443,"id":"i","net":"ws","tls":"tls",)"
                                      R"("host":"cdn.example.com","sni":""})")) == "cdn.example.com");

  // A pinned certificate sing-box can't check, with the check off: nothing
  // would be checked at all.
  const std::string pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  for (const std::string link :
       {"hy2://p@h.example.com:443?insecure=1&pinSHA256=", "tuic://i:p@h.example.com:443?insecure=1&pinSHA256=",
        "anytls://p@h.example.com:443?insecure=1&pcs=", "trojan://p@h.example.com:443?allowInsecure=1&pcs=",
        "vless://i@h.example.com:443?security=tls&allowInsecure=1&pcs="}) {
    CHECK(Has(Refusal(link + pin), "сертификат"));
  }
  CHECK(Refusal("trojan://p@h.example.com:443?pcs=" + pin).empty());
}

// The keys of protocols sing-box doesn't have are named and turned down, not
// lost without a word.
void TestForeignSchemes() {
  for (const std::string link : {"ssr://YWJj", "mieru://YWJj", "mierus://u:p@1.2.3.4?port=1", "juicity://u:p@1.2.3.4:1",
                                 "vpn://AAAAAHicq1YqSy0qzszPU7JSUFIqSi0uAQAWkQQN"}) {
    const auto items = RecognizeImport("Вот ключ: " + link + "\n");
    CHECK(items.links == std::vector<std::string>{link});
    CHECK(!Refusal(link).empty());
    CHECK(!Has(Refusal(link), "схема"));
    CHECK(sovereign::tray::DescribeImport(items).empty());  // nothing to offer
  }
  const auto mixed = RecognizeImport("mieru://YWJj\n" + std::string(kTrojan));
  CHECK(mixed.links.size() == 2);
  CHECK(sovereign::tray::DescribeImport(mixed) == "ключ Trojan");
  // "wss://" ends with "ss" and isn't a key.
  CHECK(RecognizeImport("wss://example.com/socket").Empty());
  CHECK(RecognizeImport("openvpn://x").Empty());
}

// Where a link ends: the text around it isn't a part of it.
void TestLinkEnds() {
  const auto links = [](const std::string& text) { return RecognizeImport(text).links; };
  const auto urls = [](const std::string& text) { return RecognizeImport(text).urls; };
  const std::string key = "trojan://p@h.example.com:443?sni=a.example.com";
  const std::string sub = "https://s.example.com/sub/abc";
  using List = std::vector<std::string>;
  for (const auto& [before, after] : std::vector<std::pair<std::string, std::string>>{
           {"", "."}, {"", "!"}, {"", ":"}, {"(", ")"}, {"[ключ](", ")"}, {"`", "`"}, {"`", "` и текст"},
           {"**", "**"}, {"«", "»"}, {"«", "», и дальше"}, {"“", "”"}, {"(вот ", ")."}, {"[", "]"},
           {"", "\xC2\xA0текст"}, {"\xE2\x80\x8B", "\xE2\x80\x8B"}, {"\xE2\x81\xA0", "\xE2\x81\xA0"},
           {"\xE2\x80\x8E", "\xE2\x80\x8E"}}) {
    const bool found = links(std::format("{}{}{}", before, key, after)) == List{key} &&
                       urls(std::format("{}{}{}", before, sub, after)) == List{sub};
    CHECK(found);
    if (!found) {
      std::cerr << "  around it: '" << before << "' and '" << after << "'\n";
    }
  }
  // With a name, the pair the link stands in ends it.
  CHECK(links("`" + key + "#My Key` скопируй") == List{key + "#My Key"});
  CHECK(links("«" + key + "#My Key» скопируй") == List{key + "#My Key"});
  CHECK(links("[ключ](" + key + "#Key (1)) скопируй") == List{key + "#Key (1)"});
  CHECK(links(key + "#Key (1)") == List{key + "#Key (1)"});
  CHECK(links(key + "#Fast!") == List{key + "#Fast!"});
  const std::string coder = key + "#\xF0\x9F\x91\xA8\xE2\x80\x8D\xF0\x9F\x92\xBB dev";  // a joiner inside an emoji
  CHECK(links(coder) == List{coder});
  CHECK(links("ss://YWVzLTI1Ni1nY206c2VjcmV0@[2001:db8::1]:8388") ==
        List{"ss://YWVzLTI1Ni1nY206c2VjcmV0@[2001:db8::1]:8388"});
  CHECK(links("socks5://[2001:db8::1]") == List{"socks5://[2001:db8::1]"});
  // Zero-width characters some pages put into long lines.
  CHECK(links("trojan://p@h.example.com:443?\xE2\x80\x8Bsni=a.example.com") == List{key});

  // A web link right after a word or a colon.
  CHECK(urls("Подписка:" + sub) == List{sub});
  CHECK(urls("Подписка:" + sub + ", а вот вторая—" + sub + "2") == (List{sub, sub + "2"}));
  CHECK(urls("url=" + sub) == List{sub});
  CHECK(urls("vless://id@h.com:443?spx=https://x.com/a#N").empty());
  CHECK(urls("trojan://p@h.example.com:443#https://x.com/a").empty());
  // The channel's address beside the key: never a subscription.
  const auto channel = RecognizeImport(key + "#Free https://t.me/channel\nhttps://telegram.me/x\nhttp://t.me\n");
  CHECK(channel.links == List{key + "#Free"});
  CHECK(channel.urls.empty());
  CHECK(urls("https://t.me.example.com/sub") == List{"https://t.me.example.com/sub"});
}

// A config as people write it by hand: sing-box takes comments and a comma
// too many, and so does the import.
void TestLooseJson() {
  const std::string loose =
      "// мой конфиг\n{\n  # сервер\n  \"outbounds\": [\n    {\"type\": \"direct\", \"tag\": \"d // # ,]\",}, /* всё\n */\n"
      "  ],\n  \"inbounds\": [{\"type\": \"tun\"}],\n}\n";
  const auto items = RecognizeImport(loose);
  CHECK(items.jsonError.empty());
  CHECK(items.json.has_value());
  if (items.json) {
    const json config = json::parse(*items.json, nullptr, false);
    CHECK(!config.is_discarded());
    CHECK(config["outbounds"][0]["tag"] == "d // # ,]");
  }
  // Copied off a web page: its spaces are not JSON's.
  const auto web = RecognizeImport(
      "{\n\xC2\xA0\xC2\xA0\"outbounds\": [{\"type\": \"direct\", \"tag\": \"a\xC2\xA0-b\"}], \"inbounds\": [{\"type\": "
      "\"tun\"}]\n}");
  CHECK(web.jsonError.empty());
  CHECK(web.json && json::parse(*web.json, nullptr, false)["outbounds"][0]["tag"] == "a\xC2\xA0-b");
  // What it says of a config with a mistake: the place, and in Russian.
  const auto broken = RecognizeImport("{\n  \"outbounds\": [}\n}");
  CHECK(Has(broken.jsonError, "строка 2"));
  CHECK(!Has(broken.jsonError, "parse_error"));
}

// What could be sent to hang or fell the window: the text is anybody's.
// A subscription that can't be used says why.
void TestSubscriptionTrouble() {
  const auto refused = ConfigFromSubscription("vless://" + std::string("00000000-0000-4000-8000-000000000001") +
                                              "@x.example.com:443?type=xhttp#One");
  CHECK(!refused.config && refused.found == 1);
  CHECK(refused.errors.size() == 1 && refused.errors[0].starts_with("One: "));
  const auto broken = ConfigFromSubscription("{\"outbounds\": [\n  {\"type\": \"direct\"]\n}");
  CHECK(!broken.config && broken.found == 0 && broken.errors.size() == 1);
  const auto providers =
      ConfigFromSubscription("proxy-providers:\n  one:\n    type: http\n    url: https://sub.example.com/x\n");
  CHECK(!providers.config && providers.errors.size() == 1);
  // A login page: nothing is known of it.
  CHECK(ConfigFromSubscription("<html><a href=\"https://example.com/login\">login</a></html>").errors.empty());
}

// A file saved as "Unicode": UTF-16 behind a BOM.
void TestUtf16() {
  const std::string text = "trojan://p@x.example.com:443#Мой сервер 🚀";
  std::string little = "\xFF\xFE";
  std::string big = "\xFE\xFF";
  for (const char16_t c : std::u16string_view(u"trojan://p@x.example.com:443#Мой сервер 🚀")) {
    const auto low = static_cast<char>(c & 0xFF);
    const auto high = static_cast<char>(c >> 8);
    little += {low, high};
    big += {high, low};
  }
  for (const std::string& file : {little, big, little + "\n"}) {
    const auto items = RecognizeImport(file);
    CHECK(items.links.size() == 1 && ParseShareLink(items.links[0]).name == ParseShareLink(text).name);
  }
  CHECK(RecognizeImport("\xFF\xFE").Empty());
  CHECK(RecognizeImport(std::string("\xFF\xFE\x00\xD8", 4)).Empty());  // half a character
}

// The configuration is named after the first server that is in it.
void TestFirstServer() {
  const auto built = BuildConfig(RecognizeImport("vless://00000000-0000-4000-8000-000000000001@x:443?type=xhttp#Bad\n"
                                                 "trojan://p@x.example.com:443#Good\n"
                                                 "trojan://p@y.example.com:443#Next\n"));
  CHECK(built.servers == 2 && built.first == "Good");
  CHECK(BuildConfig(RecognizeImport("trojan://p@x.example.com:443")).first == "x.example.com:443");
}

void TestHostileText() {
  const std::string deep = R"({"type":"vless","server":"a","server_port":1,"x":)" + std::string(200000, '[') +
                           std::string(200000, ']') + "}";
  CHECK(!RecognizeImport(deep).jsonError.empty());
  CHECK(RecognizeImport("[" + deep + "]").outbounds.empty());
  CHECK(RecognizeImport(R"({"outbounds":)" + std::string(200000, '[') + std::string(200000, ']') + "}").outbounds.empty());

  std::string wide = "{\"outbounds\":[],\"m\":{";
  for (int i = 0; i < 300000; ++i) {
    wide += "\"" + std::to_string(1000000 + i) + "\":0,";
  }
  wide += "\"z\":0}}";
  CHECK(!RecognizeImport(wide).jsonError.empty());

  std::string many;
  std::string amps = "https://s.example.com/?";
  for (int i = 0; i < 60000; ++i) {
    many += "trojan://p@h.example.com:443#" + std::to_string(i) + "\n";
    amps += "&amp;";
  }
  CHECK(RecognizeImport(many + many).links.size() == 60000);
  CHECK(RecognizeImport(amps + "a").urls ==
        std::vector<std::string>{"https://s.example.com/?" + std::string(60000, '&') + "a"});

  std::string glued;
  for (int i = 0; i < 300000; ++i) {
    glued += "\xD1\x8Ahttps://";
  }
  CHECK(RecognizeImport(glued).urls.size() <= 1);
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestBase64();
    TestVless();
    TestTrojanWs();
    TestShadowsocks();
    TestVmess();
    TestHysteria2AndTuic();
    TestExtraction();
    TestRecognize();
    TestBuildConfig();
    TestDescribeImport();
  TestSubscriptionTrouble();
  TestUtf16();
  TestFirstServer();
    TestServerLinks();
    TestLinkFields();
    TestForeignSchemes();
    TestLinkEnds();
    TestLooseJson();
    TestHostileText();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
