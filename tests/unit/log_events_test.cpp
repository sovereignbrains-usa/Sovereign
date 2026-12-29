// The log page's events: the core's lines in Russian (src/tray/log_events.h).

#include <exception>
#include <iostream>
#include <string>
#include <vector>

#include "check.h"
#include "log_events.h"

namespace {

using namespace sovereign::tray;

const std::vector<LogWay>& Ways() {
  static const std::vector<LogWay> ways = {
      {L"AnyTLS-ECH", L"AnyTLS + ECH", L"198.51.100.210 · Германия"},
      {L"Naive", L"NaiveProxy", L""},
  };
  return ways;
}

LogEvent Of(const wchar_t* line) { return EventOf(line, Ways()); }

void TestAServersWayThatTimedOut() {
  const LogEvent event = Of(
      L"19:22:40  ERROR  outbound/anytls[AnyTLS-ECH]: open connection to youtube.com:443: dial tcp "
      L"198.51.100.210:443: i/o timeout");
  CHECK(event.time == L"19:22");
  CHECK(event.tone == LogTone::Bad);
  CHECK(event.topic == LogTopic::Server);
  CHECK(event.title == L"AnyTLS + ECH: не ответил вовремя");
  CHECK(event.detail == L"198.51.100.210 · Германия · к youtube.com");
  CHECK(event.way == L"AnyTLS-ECH");
  CHECK(!event.hidden);
  // The same again: the same key, one row with a count.
  const LogEvent again = Of(
      L"19:22:41  ERROR  outbound/anytls[AnyTLS-ECH]: open connection to youtube.com:443: dial tcp "
      L"198.51.100.210:443: i/o timeout");
  CHECK(again.key == event.key);
}

void TestIpv6ThatIsNotThere() {
  const LogEvent event = Of(
      L"19:22:40  ERROR  outbound/naive[Naive]: open UDP connection to [2001:4860:4860::8888]:443: dial udp "
      L"[2001:4860:4860::8888]:443: An invalid argument was supplied.");
  CHECK(event.tone == LogTone::Warn);
  CHECK(event.title == L"NaiveProxy: IPv6 недоступен");
  CHECK(event.detail == L"к 2001:4860:4860::8888");
}

void TestTheWayNamedInside() {
  const LogEvent event = Of(
      L"19:22:40  ERROR  [3843 30s] connection: open connection to discord.com:443 using outbound/naive[Naive]: "
      L"dial tcp 1.2.3.4:443: connectex: No connection could be made because the target machine actively "
      L"refused it.");
  CHECK(event.topic == LogTopic::Server);
  CHECK(event.title == L"NaiveProxy: отказал в подключении");
  CHECK(event.detail == L"к discord.com");
}

void TestADirectSite() {
  const LogEvent event =
      Of(L"19:22:40  INFO   [7 0ms] outbound/direct[direct]: outbound connection to sberbank.ru:443");
  CHECK(event.topic == LogTopic::Site);
  CHECK(event.title == L"sberbank.ru");
  CHECK(event.detail == L"напрямую, мимо VPN");
  const LogEvent proxied =
      Of(L"19:22:40  INFO   [8 0ms] outbound/anytls[AnyTLS-ECH]: outbound connection to youtube.com:443");
  CHECK(proxied.detail == L"через VPN · AnyTLS + ECH");
  CHECK(proxied.key != event.key);
  // Which branch of the routing page's each went by: its "сейчас:" line.
  CHECK(event.route == LogRoute::Direct);
  CHECK(proxied.route == LogRoute::Proxy);
  const LogEvent warp =
      Of(L"19:22:40  INFO   [9 0ms] endpoint/wireguard[warp]: outbound connection to gemini.google.com:443");
  CHECK(warp.title == L"gemini.google.com");
  CHECK(warp.route == LogRoute::Warp);
  CHECK(Of(L"19:20:01  INFO   ads: blocked mc.yandex.ru").route == LogRoute::Block);
  CHECK(Of(L"19:20:01  INFO   sing-box started (0.31s)").route == LogRoute::None);
}

// Steam's numbered caches, one row: the same kind in the key, each its own title.
void TestNumberedSitesTogether() {
  const LogEvent one =
      Of(L"19:22:40  INFO   [7 0ms] outbound/direct[direct]: outbound connection to cache12-iad1.steamcontent.com:443");
  const LogEvent two =
      Of(L"19:22:41  INFO   [8 0ms] outbound/direct[direct]: outbound connection to cache3-iad1.steamcontent.com:443");
  CHECK(one.title == L"cache12-iad1.steamcontent.com");
  CHECK(one.kin == L"cache*-iad*.steamcontent.com");
  CHECK(one.key == two.key);
  const LogEvent elsewhere =
      Of(L"19:22:41  INFO   [8 0ms] outbound/direct[direct]: outbound connection to cache3-fra1.steamcontent.com:443");
  CHECK(elsewhere.key != one.key);
  // Through another way: another row.
  CHECK(Of(L"19:22:41  INFO   [9 0ms] outbound/anytls[AnyTLS-ECH]: outbound connection to cache3-iad1.steamcontent.com:443")
            .key != one.key);
  // Not numbered, a site of two labels, an address: each its own.
  CHECK(Of(L"19:22:40  INFO   [7 0ms] outbound/direct[direct]: outbound connection to store.steampowered.com:443")
            .kin.empty());
  CHECK(Of(L"19:22:40  INFO   [7 0ms] outbound/direct[direct]: outbound connection to example1.com:443").kin.empty());
  CHECK(Of(L"19:22:40  INFO   [7 0ms] outbound/direct[direct]: outbound connection to 203.0.113.7:443").kin.empty());
  CHECK(Of(L"19:22:40  INFO   [7 0ms] outbound/direct[direct]: outbound connection to [2001:db8::1]:443").kin.empty());
}
void TestWhatSaysNothingOfItsOwn() {
  CHECK(Of(L"19:22:40  INFO   [3712645 1ms] dns: match[9] rule_set=[sov-ads sov-ads-adguard] => "
           L"predefined(rcode=NOERROR)")
            .hidden);
  CHECK(Of(L"19:22:40  INFO   [7 0ms] router: match[4] rule_set=sov-ads => reject").hidden);
  CHECK(Of(L"19:22:40  INFO   [8 0ms] router: failed to search process: process not found for 172.19.0.1:53412").hidden);
  CHECK(Of(L"19:22:40  INFO   [7 0ms] inbound/tun[tun-in]: inbound connection to 1.1.1.1:443").hidden);
  CHECK(Of(L"19:22:40  INFO   [7 0ms] outbound/dns[dns-out]: outbound packet connection to 172.19.0.2:53").hidden);
  // A failed query's "respond" (routing.cpp AnswerTyposAtOnce), twice: why it failed is the line before.
  CHECK(Of(L"16:33:00  ERROR  [2069487292 2ms] dns: exchange failed for www.msftconnecttest.com. IN A: respond action "
           L"requires an evaluated response from a preceding evaluate action")
            .hidden);
  CHECK(Of(L"16:33:00  ERROR  [2069487292 3ms] router: process DNS packet: respond action requires an evaluated "
           L"response from a preceding evaluate action")
            .hidden);
  // A network's change after its row, a way no rule uses, a rejected connection's end, a target-less one.
  CHECK(Of(L"16:33:04  INFO   network: updated network environment: gateway 192.168.1.1, gateway_mac 00:00:5e:00:53:01")
            .hidden);
  CHECK(Of(L"16:36:57  DEBUG  reference: outbound/hysteria2[Hysteria2] is unreferenced, closing idle connections").hidden);
  CHECK(Of(L"16:33:15  DEBUG  [3904667577 1ms] router: connection closed: rejected").hidden);
  CHECK(Of(L"16:33:04  INFO   outbound/direct[direct]: outbound packet connection").hidden);
  const LogEvent uot = Of(L"16:33:04  INFO   outbound/anytls[AnyTLS-ECH]: outbound UoT packet connection to "
                          L"stun.l.google.com:19302");
  CHECK(!uot.hidden && uot.topic == LogTopic::Site && uot.title == L"stun.l.google.com" && uot.way == L"AnyTLS-ECH");
  CHECK(!Of(L"16:33:00  ERROR  [2069487292 2ms] dns: exchange failed for www.msftconnecttest.com. IN A: dial tcp "
            L"203.0.113.7:443: no route to internet")
             .hidden);
}

void TestPlainEvents() {
  const LogEvent started = Of(L"19:20:01  INFO   sing-box started (0.31s)");
  CHECK(started.tone == LogTone::Ok && started.title == L"VPN включён");
  const LogEvent nonet = Of(L"19:20:01  ERROR  network: missing default interface");
  CHECK(nonet.tone == LogTone::Warn && nonet.title == L"Нет сети");
  const LogEvent blocked = Of(L"19:20:01  INFO   ads: blocked mc.yandex.ru");
  CHECK(blocked.topic == LogTopic::Site && blocked.title == L"mc.yandex.ru");
  const LogEvent tray = Of(L"19:20:01  ERROR  трей: служба не отвечает");
  CHECK(tray.tone == LogTone::Bad && tray.title == L"служба не отвечает");
  const LogEvent dns = Of(L"19:20:01  ERROR  dns: exchange failed for example.org. IN A: context deadline exceeded");
  CHECK(dns.title == L"DNS не ответил вовремя" && dns.detail == L"example.org");
}

// "×766 ...": the service's folded repeats - the count, and the line as one.
void TestRepeatsFolded() {
  const wchar_t* const plain =
      L"19:22:40  ERROR  outbound/anytls[AnyTLS-ECH]: open connection to youtube.com:443: dial tcp "
      L"198.51.100.210:443: i/o timeout";
  const LogEvent folded = Of(
      L"19:22:40  ERROR  ×766 outbound/anytls[AnyTLS-ECH]: open connection to youtube.com:443: dial tcp "
      L"198.51.100.210:443: i/o timeout");
  CHECK(folded.count == 766);
  CHECK(folded.key == Of(plain).key);
  CHECK(folded.title == L"AnyTLS + ECH: не ответил вовремя");
  CHECK(Of(plain).count == 1);
  CHECK(Of(L"19:22:40  ERROR  ×99999999999999 трей: служба не отвечает").count == 1'000'000'000);
  // Not a count: "×" with no number, or no space after it.
  CHECK(Of(L"19:22:40  INFO   ×abc").count == 1);
  CHECK(Of(L"19:22:40  INFO   ×12abc").count == 1);
}

// What the adapter took and how a connection ended as usual: hidden.
void TestTheAdaptersLinesAndEndings() {
  CHECK(Of(L"19:22:40  INFO   [7 0ms] inbound/tun[tun-in]: inbound DNS packet from 172.19.0.1:5353").hidden);
  CHECK(Of(L"19:22:40  INFO   [7 0ms] inbound/tun[tun-in]: inbound redirect to 172.19.0.2:53").hidden);
  const LogEvent up = Of(L"19:22:40  INFO   inbound/tun[tun-in]: started at tun0");
  CHECK(!up.hidden && up.tone == LogTone::Ok);
  CHECK(Of(L"19:22:40  INFO   [7 1m2s] connection: connection upload finished").hidden);
  CHECK(Of(L"19:22:40  INFO   [7 1m2s] connection: packet download closed").hidden);
  // Ended with an error: closed or cancelled is a site done with it; a timeout is a problem.
  const LogEvent reset = Of(
      L"19:22:40  ERROR  [7 1m2s] connection: connection download closed: wsarecv: An existing connection was "
      L"forcibly closed by the remote host.");
  CHECK(!reset.hidden && reset.tone == LogTone::Neutral);
  CHECK(reset.title == L"Соединение оборвалось" && reset.detail == L"закрыл соединение");
  CHECK(Of(L"19:22:40  ERROR  [7 1m2s] connection: connection upload closed: EOF").tone == LogTone::Neutral);
  CHECK(Of(L"19:22:40  ERROR  [7 1m2s] connection: connection upload closed: context canceled").tone ==
        LogTone::Neutral);
  const LogEvent timeout = Of(L"19:22:40  ERROR  [7 1m2s] connection: connection download closed: i/o timeout");
  CHECK(timeout.tone == LogTone::Warn && timeout.detail == L"не ответил вовремя");
}

// 403 is the far end's no, not the server's key; "eof" only as a word.
void TestReasons() {
  const LogEvent forbidden = Of(
      L"19:22:40  ERROR  outbound/naive[Naive]: open connection to x.com:443: unexpected HTTP response status: "
      L"403 Forbidden");
  CHECK(forbidden.title == L"NaiveProxy: доступ запрещён");
  CHECK(forbidden.tone == LogTone::Warn);
  CHECK(Of(L"19:22:40  ERROR  outbound/naive[Naive]: open connection to a.com:443: EOF").title ==
        L"NaiveProxy: закрыл соединение");
  CHECK(Of(L"19:22:40  ERROR  outbound/naive[Naive]: open connection to a.com:443: geofeed stale").title ==
        L"NaiveProxy: ошибка");
  // What Windows says of the same, in its own words.
  const auto windows = [](std::wstring_view said) {
    const std::wstring line = L"19:22:40  ERROR  outbound/naive[Naive]: open connection to a.com:443: " + std::wstring(said);
    return Of(line.c_str()).title;
  };
  CHECK(windows(L"wsarecv: A connection attempt failed because the connected party did not properly respond after a "
                L"period of time, or established connection failed because connected host has failed to respond.") ==
        L"NaiveProxy: не ответил вовремя");
  CHECK(windows(L"wsarecv: An established connection was aborted by the software in your host machine.") ==
        L"NaiveProxy: закрыл соединение");
  CHECK(windows(L"connectex: A socket operation encountered a dead network.") == L"NaiveProxy: сеть недоступна");
  CHECK(windows(L"connectex: A socket operation was attempted to an unreachable network.") ==
        L"NaiveProxy: сеть недоступна");
  CHECK(windows(L"dial tcp [2a00:1450::8a]:443: connectex: A socket operation was attempted to an unreachable "
                L"network.") == L"NaiveProxy: IPv6 недоступен");
}

// A server's tag with brackets of its own; the site gocore named after a bare address.
void TestTagsAndNames() {
  const LogEvent bracketed =
      Of(L"19:22:40  INFO   [8 0ms] outbound/vless[VLESS [2001:db8::1]]: outbound connection to youtube.com:443");
  CHECK(bracketed.way == L"VLESS [2001:db8::1]");
  CHECK(bracketed.title == L"youtube.com");
  CHECK(bracketed.detail == L"через VPN");
  const LogEvent named = Of(
      L"19:22:40  INFO   [8 0ms] outbound/anytls[AnyTLS-ECH]: outbound connection to 142.250.1.1:443 (youtube.com)");
  CHECK(named.title == L"youtube.com");
  CHECK(named.detail == L"через VPN · AnyTLS + ECH");
  CHECK(Of(L"19:22:40  INFO   [8 0ms] outbound/direct[direct]: outbound connection to 142.250.1.1:443").title ==
        L"142.250.1.1");
}

// What "В обход блокировок" and "Авто" decided by themselves (gocore/smart.go, auto.go).
void TestSmartAndAuto() {
  const LogEvent none = Of(
      L"19:22:40  INFO   [5 2s] outbound/sov-smart[smart]: smart: youtube.com answered by no way (dial, silent, dial)");
  CHECK(none.title == L"youtube.com" && none.tone == LogTone::Warn && none.topic == LogTopic::Site);
  CHECK(none.detail == L"не открылся ни напрямую, ни через VPN: не подключился, не ответил");
  const LogEvent cut = Of(
      L"19:22:40  INFO   outbound/sov-smart[smart]: smart: youtube.com ip:142.250.1.1 hoster:google cut after the "
      L"handshake on direct, now via AnyTLS-ECH");
  CHECK(cut.title == L"youtube.com" && cut.tone == LogTone::Neutral);
  CHECK(cut.detail == L"напрямую: обрыв после рукопожатия — теперь через VPN · AnyTLS + ECH");
  const LogEvent dial = Of(
      L"19:22:40  INFO   [6 1s] outbound/sov-smart[smart]: smart: 142.250.1.1 did not connect on direct (silent), now "
      L"via AnyTLS-ECH");
  CHECK(dial.title == L"142.250.1.1");
  CHECK(dial.detail == L"напрямую: не ответил — теперь через VPN · AnyTLS + ECH");
  const LogEvent via =
      Of(L"19:22:40  INFO   [6 1s] outbound/sov-smart[smart]: smart: host:discord.com via AnyTLS-ECH: dial");
  CHECK(via.title == L"discord.com");
  CHECK(via.detail == L"через VPN · AnyTLS + ECH (напрямую не подключился)");
  const LogEvent next = Of(
      L"19:22:40  INFO   outbound/sov-auto[Авто]: auto: Naive did not open a tcp connection (dial: i/o timeout), the "
      L"next way takes them");
  CHECK(next.title == L"NaiveProxy: не открыл соединение");
  CHECK(next.topic == LogTopic::Server && next.tone == LogTone::Neutral && next.way == L"Naive");
}

void TestWhatItCannotRead() {
  const LogEvent event = Of(L"--:--:--  WARN   something new happened");
  CHECK(event.time.empty());
  CHECK(event.tone == LogTone::Warn);
  CHECK(event.title == L"something new happened");
  CHECK(!event.hidden);
  CHECK(EventOf(L"", {}).title.empty());
}

// The card's "Подробнее" and its time: the line as the core wrote it, less what the card says itself.
void TestTheLineUnderTheCard() {
  CHECK(ReadableLine(L"19:22:40  ERROR  ×766 [3712645 1ms] outbound/anytls[AnyTLS-ECH]: i/o timeout") ==
        L"19:22:40  ERROR  outbound/anytls[AnyTLS-ECH]: i/o timeout");
  CHECK(ReadableLine(L"19:22:40  INFO   [3712645 12ms] dns: exchanged youtube.com") ==
        L"19:22:40  INFO   dns: exchanged youtube.com");
  CHECK(ReadableLine(L"19:22:40  WARN   ×2 router: something") == L"19:22:40  WARN   router: something");
  // Not a count, not a context: as it is.
  CHECK(ReadableLine(L"19:22:40  INFO   ×-ray [not an id] says") == L"19:22:40  INFO   ×-ray [not an id] says");
  CHECK(ReadableLine(L"a line of no format") == L"a line of no format");
  CHECK(ReadableLine(L"").empty());
  CHECK(LineClock(L"19:22:40  ERROR  x") == L"19:22:40");
  CHECK(LineClock(L"--:--:--  WARN   x").empty());
  CHECK(LineClock(L"19:22").empty());
  CHECK(LineClock(L"").empty());
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape)
  try {
    TestAServersWayThatTimedOut();
    TestIpv6ThatIsNotThere();
    TestTheWayNamedInside();
    TestADirectSite();
    TestNumberedSitesTogether();
    TestWhatSaysNothingOfItsOwn();
    TestPlainEvents();
    TestRepeatsFolded();
    TestTheAdaptersLinesAndEndings();
    TestReasons();
    TestTagsAndNames();
    TestSmartAndAuto();
    TestWhatItCannotRead();
    TestTheLineUnderTheCard();
  } catch (const std::exception& e) {
    std::cerr << "exception: " << e.what() << "\n";
    return 1;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
