#include "log_events.h"

#include <algorithm>
#include <cstddef>
#include <initializer_list>

namespace sovereign::tray {

namespace {

constexpr std::size_t kNone = std::wstring_view::npos;

bool Has(std::wstring_view text, std::wstring_view what) { return text.find(what) != kNone; }

bool Starts(std::wstring_view text, std::wstring_view what) { return text.substr(0, what.size()) == what; }

// Go's errors are ASCII: lower-cased to look for words in them.
std::wstring Lower(std::wstring_view text) {
  std::wstring out(text);
  for (wchar_t& c : out) {
    if (c >= L'A' && c <= L'Z') {
      c = static_cast<wchar_t>(c - L'A' + L'a');
    }
  }
  return out;
}

std::wstring_view Trim(std::wstring_view text) {
  while (!text.empty() && (text.front() == L' ' || text.front() == L'\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == L' ' || text.back() == L'\t' || text.back() == L'\r' ||
                           text.back() == L'\n')) {
    text.remove_suffix(1);
  }
  return text;
}

// "[3712645 1ms] dns: ..." -> "dns: ...": the connection's id and age the
// core puts before its info lines.
std::wstring_view StripContext(std::wstring_view message) {
  if (message.size() < 3 || message[0] != L'[' || message[1] < L'0' || message[1] > L'9') {
    return message;
  }
  const std::size_t close = message.find(L"] ");
  if (close == kNone || close > 48) {  // "[4294967295 1h23m45.678s] " fits
    return message;
  }
  return message.substr(close + 2);
}

// Who said it: "outbound/naive[Naive]: rest" (kind, type, tag) or "dns: rest" (kind).
struct Who {
  std::wstring_view kind;
  std::wstring_view type;
  std::wstring_view tag;
  std::wstring_view rest;
};

// "naive[Naive]: rest" after "outbound/": type, tag and what follows.
bool TypeTag(std::wstring_view text, Who& who) {
  const std::size_t open = text.find(L'[');
  const std::size_t space = text.find(L' ');
  if (open == kNone || open == 0 || (space != kNone && space < open)) {
    return false;
  }
  // The tag's own ']' is the one the colon or the end follows: a tag may hold
  // brackets ("[2001:db8::1]" in a server's name), the rest may too.
  std::size_t close = text.find(L']', open);
  while (close != kNone && close + 1 < text.size() && text[close + 1] != L':' && text[close + 1] != L' ') {
    close = text.find(L']', close + 1);
  }
  if (close == kNone) {
    return false;
  }
  who.type = text.substr(0, open);
  who.tag = text.substr(open + 1, close - open - 1);
  std::wstring_view rest = text.substr(close + 1);
  if (Starts(rest, L":")) {
    rest.remove_prefix(1);
  }
  who.rest = Trim(rest);
  return true;
}

Who WhoOf(std::wstring_view message) {
  Who who;
  const std::size_t slash = message.find(L'/');
  const std::size_t space = message.find(L' ');
  if (slash != kNone && slash > 0 && (space == kNone || slash < space)) {
    Who typed;
    typed.kind = message.substr(0, slash);
    if (TypeTag(message.substr(slash + 1), typed)) {
      return typed;
    }
  }
  const std::size_t colon = message.find(L": ");
  if (colon != kNone && colon > 0 && colon <= 24 && !Has(message.substr(0, colon), L" ")) {
    who.kind = message.substr(0, colon);
    who.rest = Trim(message.substr(colon + 2));
    return who;
  }
  who.rest = message;
  return who;
}

// The way named inside a line: "... using outbound/naive[Naive]: ...".
Who OutboundIn(std::wstring_view text) {
  Who who;
  for (const std::wstring_view said : {L"outbound/", L"endpoint/"}) {
    if (const std::size_t at = text.find(said); at != kNone) {
      who.kind = said.substr(0, said.size() - 1);
      if (TypeTag(text.substr(at + said.size()), who)) {
        return who;
      }
      who = {};
    }
  }
  return who;
}

// "youtube.com:443", "[2001:db8::1]:443", "1.2.3.4:443" -> the host without the port.
std::wstring HostOf(std::wstring_view text) {
  text = Trim(text);
  if (Starts(text, L"[")) {
    const std::size_t close = text.find(L']');
    return close == kNone ? std::wstring(text) : std::wstring(text.substr(1, close - 1));
  }
  std::size_t end = 0;
  while (end < text.size() && text[end] != L' ' && text[end] != L',' && text[end] != L'/') {
    ++end;
  }
  text = text.substr(0, end);
  while (!text.empty() && text.back() == L':') {  // "youtube.com:443: dial tcp ..."
    text.remove_suffix(1);
  }
  if (const std::size_t colon = text.rfind(L':'); colon != kNone && text.find(L':') == colon) {
    text = text.substr(0, colon);
  }
  while (!text.empty() && text.back() == L'.') {  // "youtube.com." as DNS writes it
    text.remove_suffix(1);
  }
  return std::wstring(text);
}

// A host numbered among its kind ("cache12-iad1.steamcontent.com",
// "rr3---sn-4g5e6nzl.googlevideo.com"): its first label with each run of
// digits as "*" ("cache*-iad*.steamcontent.com") - the kin together, one row.
// Empty: not numbered, an address, or a name of two labels (a site of its own).
std::wstring KinOf(std::wstring_view host) {
  const std::size_t dot = host.find(L'.');
  const std::size_t last = host.rfind(L'.');
  if (dot == kNone || dot == 0 || dot == last || host.find(L':') != kNone ||
      host.find_first_not_of(L"0123456789", last + 1) == kNone) {  // "1.2.3.4": no top level of digits
    return {};
  }
  std::wstring kin;
  bool numbered = false;
  for (std::size_t i = 0; i < dot; ++i) {
    if (host[i] < L'0' || host[i] > L'9') {
      kin += host[i];
    } else if (i == 0 || host[i - 1] < L'0' || host[i - 1] > L'9') {
      kin += L'*';
      numbered = true;
    }
  }
  if (!numbered) {
    return {};
  }
  kin += host.substr(dot);
  return kin;
}
// The host a line is about: the site it went to, else (dialled) the address dialled.
std::wstring TargetOf(std::wstring_view text, bool dialled) {
  for (const std::wstring_view said :
       {L"connection to ", L"exchange failed for ", L"lookup failed for ", L"lookup ", L"dial tcp ", L"dial udp "}) {
    if (!dialled && Starts(said, L"dial")) {
      continue;
    }
    if (const std::size_t at = text.find(said); at != kNone) {
      std::wstring host = HostOf(text.substr(at + said.size()));
      if (!host.empty()) {
        return host;
      }
    }
  }
  return {};
}

bool Alnum(wchar_t c) { return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9'); }

// `word` in `text` on its own, not inside another ("eof", not "geofeed").
bool Word(std::wstring_view text, std::wstring_view word) {
  for (std::size_t at = text.find(word); at != kNone; at = text.find(word, at + 1)) {
    const std::size_t end = at + word.size();
    if ((at == 0 || !Alnum(text[at - 1])) && (end == text.size() || !Alnum(text[end]))) {
      return true;
    }
  }
  return false;
}

struct Reason {
  std::wstring_view text;
  LogTone tone = LogTone::Bad;
};

// What went wrong, in a word or two; empty text: not known.
Reason ReasonOf(std::wstring_view message) {
  const std::wstring lower = Lower(message);
  const auto any = [&lower](std::initializer_list<std::wstring_view> words) {
    for (const std::wstring_view word : words) {
      if (Has(lower, word)) {
        return true;
      }
    }
    return false;
  };
  // Windows has words of its own for most of these: "A socket operation was attempted to an unreachable network."
  if (any({L"invalid argument", L"network is unreachable", L"no route to host", L"unreachable network",
           L"unreachable host"}) &&
      Has(lower, L"]:") && Has(lower, L"::")) {
    return {L"IPv6 недоступен", LogTone::Warn};
  }
  if (any({L"context canceled", L"operation was canceled"})) {
    return {L"соединение отменено", LogTone::Neutral};
  }
  if (any({L"i/o timeout", L"timed out", L"timeout", L"deadline exceeded", L"failed to send handshake",
           L"did not properly respond", L"failed to respond"})) {
    return {L"не ответил вовремя"};
  }
  if (any({L"refused"})) {
    return {L"отказал в подключении"};
  }
  if (any({L"x509", L"certificate"})) {
    return {L"сертификат не подошёл"};
  }
  if (any({L"no such host", L"server misbehaving", L"nxdomain"})) {
    return {L"не нашёл адрес"};
  }
  if (any({L"authentication", L"auth failed", L"unauthorized", L"invalid user", L"bad password", L"wrong password"})) {
    return {L"не принял ключ"};
  }
  // A site's (or a CDN's) 403 is not the server's key: the key let it in, the far end said no.
  if (any({L"forbidden"})) {
    return {L"доступ запрещён", LogTone::Warn};
  }
  if (any({L"connection reset", L"forcibly closed", L"closed network connection", L"broken pipe",
           L"connection aborted", L"connection was aborted", L"connection has been broken"}) ||
      Word(lower, L"eof")) {
    return {L"закрыл соединение"};
  }
  if (any({L"no route", L"unreachable", L"network is down", L"dead network", L"host was down"})) {
    return {L"сеть недоступна"};
  }
  if (any({L"handshake", L"tls:", L"failed to create session"})) {
    return {L"не договорились о шифровании"};
  }
  return {};
}

// The end of a Go error chain, "a: b: c" -> "c": what really happened.
std::wstring_view Tail(std::wstring_view text) {
  const std::size_t colon = text.rfind(L": ");
  return colon == kNone ? text : text.substr(colon + 2);
}

struct WayName {
  std::wstring title;
  std::wstring where;
  bool proxy = true;   // a server's way, not direct / block / dns
  bool direct = false;
};

WayName NameOf(std::wstring_view type, std::wstring_view tag, const std::vector<LogWay>& ways) {
  WayName name;
  for (const LogWay& way : ways) {
    if (way.tag == tag) {
      name.title = way.title.empty() ? way.tag : way.title;
      name.where = way.where;
      return name;
    }
  }
  if (type == L"direct" || tag == L"direct") {
    name.proxy = false;
    name.direct = true;
    name.title = L"напрямую";
    return name;
  }
  if (type == L"block" || type == L"dns" || tag == L"block" || tag == L"dns-out") {
    name.proxy = false;
    name.title = std::wstring(tag);
    return name;
  }
  name.title = tag == L"warp" ? std::wstring(L"WARP") : std::wstring(tag);
  return name;
}

std::wstring Join(std::wstring_view a, std::wstring_view b) {
  if (a.empty()) {
    return std::wstring(b);
  }
  if (b.empty()) {
    return std::wstring(a);
  }
  std::wstring out(a);
  out += L" · ";
  out += b;
  return out;
}

std::wstring Concat(std::initializer_list<std::wstring_view> parts) {
  std::wstring out;
  for (const std::wstring_view part : parts) {
    out += part;
  }
  return out;
}

// Which way a site went, as the log says it: "напрямую", "через WARP",
// "через VPN · TUIC" (a server of the profile), "через VPN" (a group of them).
std::wstring Via(std::wstring_view type, std::wstring_view tag, const std::vector<LogWay>& ways) {
  const WayName name = NameOf(type, tag, ways);
  if (name.direct) {
    return L"напрямую";
  }
  if (!name.proxy) {
    return L"в блок";
  }
  if (tag == L"warp" || (type == L"wireguard" && Starts(tag, L"warp"))) {
    return L"через WARP";
  }
  for (const LogWay& way : ways) {
    if (way.tag == tag) {
      return Concat({L"через VPN · ", name.title});
    }
  }
  return L"через VPN";
}

// What the smart way (gocore/smart.go) says went wrong on a way: "dial",
// "silent", ... - one or a list "dial, silent".
std::wstring SmartWhy(std::wstring_view whys) {
  std::wstring out;
  while (!whys.empty()) {
    const std::size_t comma = whys.find(L',');
    const std::wstring_view why = Trim(whys.substr(0, comma));
    whys = comma == kNone ? std::wstring_view() : whys.substr(comma + 1);
    std::wstring_view said = why;
    if (why == L"dial") {
      said = L"не подключился";
    } else if (why == L"silent") {
      said = L"не ответил";
    } else if (why == L"reset") {
      said = L"сбросил соединение";
    } else if (why == L"alert" || why == L"not tls") {
      said = L"подменил ответ";
    } else if (why == L"cut") {
      said = L"оборвал";
    } else if (why == L"slow") {
      said = L"замедлил";
    } else if (why == L"panic") {
      said = L"сбой";
    }
    if (said.empty() || out.find(said) != std::wstring::npos) {
      continue;
    }
    out += out.empty() ? L"" : L", ";
    out += said;
  }
  return out;
}

// A site's name as the smart way keeps it: "ip:1.2.3.4" is 1.2.3.4.
std::wstring_view SmartName(std::wstring_view key) {
  for (const std::wstring_view prefix : {L"ip:", L"host:", L"hoster:"}) {
    if (Starts(key, prefix)) {
      return key.substr(prefix.size());
    }
  }
  return key;
}

// What the smart way decided by itself ("В обход блокировок", gocore/smart.go):
//   "youtube.com answered by no way (dial, silent)"
//   "youtube.com ip:1.2.3.4 hoster:x cut after the handshake on direct, now via proxy"
//   "ip:1.2.3.4 did not connect on direct (silent), now via proxy"
//   "youtube.com via proxy: dial, silent"
bool Smart(LogEvent& event, std::wstring_view text, const std::vector<LogWay>& ways) {
  event.topic = LogTopic::Site;
  event.tone = LogTone::Neutral;
  if (const std::size_t at = text.find(L" answered by no way ("); at != kNone) {
    const std::wstring_view name = SmartName(text.substr(0, at));
    std::wstring_view whys = text.substr(at + 21);
    if (!whys.empty() && whys.back() == L')') {
      whys.remove_suffix(1);
    }
    event.tone = LogTone::Warn;
    event.title = std::wstring(name);
    event.detail = Concat({L"не открылся ни напрямую, ни через VPN: ", SmartWhy(whys)});
    event.key = Concat({L"smart|none|", name});
    return true;
  }
  const std::size_t nowVia = text.find(L", now via ");
  if (const std::size_t at = text.find(L" after the handshake on "); at != kNone && nowVia != kNone && nowVia > at) {
    const std::wstring_view head = Trim(text.substr(0, at));
    const std::wstring_view name = SmartName(head.substr(0, head.find(L' ')));
    const std::size_t lastSpace = head.rfind(L' ');
    const std::wstring_view why = lastSpace == kNone ? std::wstring_view() : head.substr(lastSpace + 1);
    const std::wstring_view from = text.substr(at + 24, nowVia - at - 24);
    const std::wstring_view next = Trim(text.substr(nowVia + 10));
    event.title = std::wstring(name);
    const std::wstring said = why == L"cut"    ? std::wstring(L"обрыв после рукопожатия")
                              : why == L"slow" ? std::wstring(L"замедление после рукопожатия")
                                               : SmartWhy(why);
    event.detail = Concat({Via({}, from, ways), L": ", said, L" — теперь ", Via({}, next, ways)});
    event.key = Concat({L"smart|moved|", name, L"|", next});
    return true;
  }
  if (const std::size_t at = text.find(L" did not connect on "); at != kNone && nowVia != kNone && nowVia > at) {
    const std::wstring_view name = SmartName(text.substr(0, at));
    std::wstring_view on = text.substr(at + 20, nowVia - at - 20);  // "direct (silent)"
    std::wstring_view why;
    if (const std::size_t open = on.find(L" ("); open != kNone) {
      why = on.substr(open + 2);
      if (!why.empty() && why.back() == L')') {
        why.remove_suffix(1);
      }
      on = on.substr(0, open);
    }
    const std::wstring_view next = Trim(text.substr(nowVia + 10));
    event.title = std::wstring(name);
    const std::wstring said = why.empty() ? std::wstring(L"не подключился") : SmartWhy(why);
    event.detail = Concat({Via({}, on, ways), L": ", said, L" — теперь ", Via({}, next, ways)});
    event.key = Concat({L"smart|moved|", name, L"|", next});
    return true;
  }
  if (const std::size_t at = text.find(L" via "); at != kNone) {
    const std::wstring_view name = SmartName(text.substr(0, at));
    std::wstring_view tag = text.substr(at + 5);
    std::wstring_view whys;
    if (const std::size_t colon = tag.find(L": "); colon != kNone) {
      whys = tag.substr(colon + 2);
      tag = tag.substr(0, colon);
    }
    event.title = std::wstring(name);
    const std::wstring why = SmartWhy(whys);
    event.detail = why.empty() ? Via({}, tag, ways) : Concat({Via({}, tag, ways), L" (напрямую ", why, L")"});
    event.key = Concat({L"smart|via|", name, L"|", tag});
    return true;
  }
  return false;
}

LogTone ToneOf(std::wstring_view level) {
  if (level == L"ERROR" || level == L"FATAL" || level == L"PANIC") {
    return LogTone::Bad;
  }
  if (level == L"WARN") {
    return LogTone::Warn;
  }
  return LogTone::Neutral;
}

// An error or a warning about a connection: a server's way that failed, or a site.
bool Trouble(LogEvent& event, std::wstring_view message, const Who& who, const std::vector<LogWay>& ways) {
  Who way = who;
  if (way.kind != L"outbound" && way.kind != L"endpoint") {
    way = OutboundIn(message);
  }
  const Reason reason = ReasonOf(message);
  const std::wstring host = TargetOf(message, way.tag.empty() || !NameOf(way.type, way.tag, ways).proxy);
  const std::wstring_view said = reason.text.empty() ? std::wstring_view(L"ошибка") : reason.text;
  if (!reason.text.empty()) {
    event.tone = reason.tone == LogTone::Bad ? event.tone : reason.tone;
  }
  const std::wstring_view tail = reason.text.empty() ? Trim(Tail(message)) : std::wstring_view();
  if (!way.tag.empty()) {
    WayName name = NameOf(way.type, way.tag, ways);
    event.way = std::wstring(way.tag);
    if (name.proxy) {
      event.topic = LogTopic::Server;
      event.title = Concat({name.title, L": ", said});
      event.detail = Join(name.where, host.empty() ? std::wstring() : Concat({L"к ", host}));
      event.detail = Join(event.detail, tail);
      event.key = Concat({L"server|", way.tag, L"|", said, L"|", tail});
      return true;
    }
    if (!host.empty()) {
      event.topic = LogTopic::Site;
      event.title = Concat({host, L": ", said});
      event.detail = Join(name.direct ? std::wstring_view(L"напрямую, мимо VPN") : std::wstring_view(), tail);
      event.key = Concat({L"site|", host, L"|", said, L"|", tail});
      return true;
    }
  }
  if (!host.empty() && !reason.text.empty()) {
    event.topic = LogTopic::Site;
    event.title = Concat({host, L": ", reason.text});
    event.key = Concat({L"site|", host, L"|", reason.text});
    return true;
  }
  return false;
}

}  // namespace

LogEvent EventOf(std::wstring_view line, const std::vector<LogWay>& ways) {
  LogEvent event;
  std::wstring_view level;
  std::wstring_view message = line;
  if (line.size() >= 17 && line[2] == L':' && line[8] == L' ' && line[9] == L' ') {
    if (line[0] != L'-') {
      event.time = std::wstring(line.substr(0, 5));
    }
    level = Trim(line.substr(10, 5));
    message = line.substr(17);
  }
  message = Trim(message);
  // "×766 dial ...": the service folded the repeats into one line.
  if (Starts(message, L"×") && message.size() > 2 && message[1] >= L'0' && message[1] <= L'9') {
    std::size_t end = 1;
    long long times = 0;
    while (end < message.size() && message[end] >= L'0' && message[end] <= L'9') {
      times = std::min<long long>(times * 10 + (message[end] - L'0'), 1'000'000'000);
      ++end;
    }
    if (end < message.size() && message[end] == L' ') {
      event.count = static_cast<int>(std::max<long long>(times, 1));
      message = Trim(message.substr(end + 1));
    }
  }
  event.tone = ToneOf(level);
  const bool trouble = event.tone != LogTone::Neutral;

  // The tray's own: already in Russian.
  if (Starts(message, L"трей: ")) {
    event.tone = LogTone::Bad;
    event.title = std::wstring(message.substr(6));
    event.key = std::wstring(message);
    return event;
  }
  message = StripContext(message);
  if (Starts(message, L"sing-box started")) {
    event.tone = LogTone::Ok;
    event.title = L"VPN включён";
    event.key = L"started";
    return event;
  }
  const Who who = WhoOf(message);
  const std::wstring_view rest = who.rest;

  if (who.kind == L"ads" && Starts(rest, L"blocked ")) {  // gocore/blocked.go
    const std::wstring name = HostOf(rest.substr(8));
    event.tone = LogTone::Neutral;
    event.topic = LogTopic::Site;
    event.title = name;
    event.detail = L"заблокирован: реклама или слежка";
    event.key = Concat({L"blocked|", name});
    event.route = LogRoute::Block;
    return event;
  }
  // A query that failed under AnswerTyposAtOnce (routing.cpp): its "respond" has no answer to give and says so
  // twice ("dns: exchange failed for X: respond action requires an evaluated response ...", "router: process DNS
  // packet: ..."). Why it failed - no network, no answer in time - is the line before.
  if (Has(message, L"requires an evaluated response")) {
    event.hidden = true;
    return event;
  }
  if (Has(message, L"missing default interface")) {
    event.tone = LogTone::Warn;
    event.title = L"Нет сети";
    event.detail = L"Windows не видит подключения к интернету";
    event.key = L"no network";
    return event;
  }
  if (Has(message, L"no route to internet")) {
    event.tone = LogTone::Warn;
    event.title = L"Нет сети";
    event.detail = L"интернет ещё не появился";
    event.key = L"no network";
    return event;
  }
  if (who.kind == L"network" && Starts(rest, L"updated default interface ")) {
    std::wstring_view name = rest.substr(26);
    if (const std::size_t comma = name.find(L", index"); comma != kNone) {
      name = name.substr(0, comma);
    }
    event.tone = LogTone::Neutral;
    event.title = Concat({L"Сеть: ", name});
    event.key = Concat({L"network|", name});
    return event;
  }
  // What follows a network's change ("updated network environment: gateway ..., gateway_mac ..."), and a way
  // no rule uses any more closing its idle connections ("reference: outbound/... is unreferenced"): nothing
  // of their own - the network's row says the change.
  if (!trouble && ((who.kind == L"network" && Starts(rest, L"updated network environment")) ||
                   (who.kind == L"reference" && Has(rest, L" is unreferenced")))) {
    event.hidden = true;
    return event;
  }
  if (who.kind == L"inbound" && !trouble) {
    if (Has(rest, L"started at")) {
      event.tone = LogTone::Ok;
      event.title = L"Виртуальный адаптер VPN поднят";
      event.key = L"tun";
      return event;
    }
    // Every connection and DNS question the adapter took ("inbound DNS packet
    // from", "inbound connection to", "inbound redirect ..."): what came of
    // it is said by the way it went.
    event.hidden = true;
    return event;
  }
  if (who.kind == L"smart" || (Starts(rest, L"smart: ") && (who.kind == L"outbound" || who.kind == L"endpoint"))) {
    if (Smart(event, who.kind == L"smart" ? rest : rest.substr(7), ways)) {
      return event;
    }
  }
  if (Starts(rest, L"auto: ") || who.kind == L"auto") {
    // gocore/auto.go: "auto: TUIC did not open a tcp connection (dial: ...), the next way takes them".
    const std::wstring_view text = who.kind == L"auto" ? rest : rest.substr(6);
    if (const std::size_t at = text.find(L" did not open a "); at != kNone) {
      const std::wstring_view tag = text.substr(0, at);
      event.tone = LogTone::Neutral;
      event.topic = LogTopic::Server;
      event.way = std::wstring(tag);
      event.title = Concat({NameOf({}, tag, ways).title, L": не открыл соединение"});
      event.detail = L"«Авто» взял следующий сервер";
      event.key = Concat({L"auto|", tag});
      return event;
    }
  }
  if (!trouble && (who.kind == L"router" || who.kind == L"dns")) {
    // Which rule a name or connection met, what DNS answered, whose it is (or
    // that no program owns it - the adapter's own address, a blocked name's
    // answer): the connection's other lines, nothing of their own.
    if (Has(rest, L"match[") || Has(rest, L"found process") || Has(rest, L"found package") ||
        Has(rest, L"exchanged ") || Has(rest, L"cached ") || Has(rest, L"lookup succeed") ||
        Has(rest, L"strategy") || Has(rest, L"sniffed") || Has(rest, L"exchange ") || Has(rest, L"resolved") ||
        Has(rest, L"lookup domain") || Has(rest, L"failed to search process") ||
        Starts(rest, L"connection closed")) {
      event.hidden = true;
      return event;
    }
  }
  if (who.kind == L"dns" && trouble) {
    const Reason reason = ReasonOf(rest);
    const std::wstring host = TargetOf(rest, false);
    const std::wstring_view said = reason.text.empty() ? Trim(Tail(rest)) : reason.text;
    event.topic = LogTopic::Site;
    event.title = reason.text == L"не ответил вовремя" ? std::wstring(L"DNS не ответил вовремя")
                                                         : Concat({L"DNS: ", said});
    event.detail = host;
    event.key = Concat({L"dns|", said});
    return event;
  }
  if ((who.kind == L"outbound" || who.kind == L"endpoint") && !trouble) {
    // A connection with no target named (direct's "outbound packet connection" - the target comes per packet):
    // the adapter's and the sites' lines say it.
    if (rest == L"outbound packet connection") {
      event.hidden = true;
      return event;
    }
    // "outbound UoT packet connection to": AnyTLS carrying UDP over its TCP stream - a site all the same.
    for (const std::wstring_view said :
         {L"outbound connection to ", L"outbound packet connection to ", L"outbound UoT packet connection to "}) {
      if (Starts(rest, said)) {
        const WayName name = NameOf(who.type, who.tag, ways);
        if (who.type == L"dns" || who.tag == L"dns-out") {
          event.hidden = true;
          return event;
        }
        // "1.2.3.4:443 (youtube.com)": gocore names the site an address was
        // for (what the core sniffed), the site is the row.
        const std::wstring_view target = rest.substr(said.size());
        std::wstring host = HostOf(target);
        if (const std::size_t open = target.rfind(L" ("); open != kNone && target.back() == L')' &&
                                                          target.size() > open + 3) {
          host = std::wstring(target.substr(open + 2, target.size() - open - 3));
        }
        event.topic = LogTopic::Site;
        event.title = host;
        event.way = std::wstring(who.tag);
        // WARP's endpoint: "warp", or "warp 2" by a config's own "warp" (routing.cpp).
        const bool warp = who.tag == L"warp" || (who.type == L"wireguard" && Starts(who.tag, L"warp"));
        if (name.direct) {
          event.detail = L"напрямую, мимо VPN";
          event.route = LogRoute::Direct;
        } else if (!name.proxy) {
          event.detail = L"заблокирован";
          event.route = LogRoute::Block;
        } else {
          event.detail = Via(who.type, who.tag, ways);
          event.route = warp ? LogRoute::Warp : LogRoute::Proxy;
        }
        event.kin = KinOf(host);
        event.key = Concat({L"site|", event.kin.empty() ? host : event.kin, L"|", who.tag});
        return event;
      }
    }
  }
  if (who.kind == L"connection" &&
      (Starts(rest, L"connection upload ") || Starts(rest, L"connection download ") ||
       Starts(rest, L"packet upload ") || Starts(rest, L"packet download ") || Starts(rest, L"connection closed"))) {
    // An ending as usual ("upload finished", a stream closed with no error):
    // only in the lines as they are.
    if (!trouble) {
      event.hidden = true;
      return event;
    }
    // Ended with an error: a problem only when the far end could not be
    // reached or talked to; closed or cancelled - a site done with it.
    const Reason reason = ReasonOf(rest);
    const bool ordinary =
        reason.text.empty() || reason.text == L"закрыл соединение" || reason.text == L"соединение отменено";
    event.tone = ordinary ? LogTone::Neutral : LogTone::Warn;
    event.title = L"Соединение оборвалось";
    event.detail = reason.text.empty() ? std::wstring(Trim(Tail(rest))) : std::wstring(reason.text);
    event.key = Concat({L"closed|", event.detail});
    return event;
  }
  if (trouble && Trouble(event, message, who, ways)) {
    return event;
  }
  event.title = std::wstring(message);
  event.key = std::wstring(message);
  return event;
}

std::wstring ReadableLine(std::wstring_view line) {
  std::wstring head;
  std::wstring_view message = line;
  if (line.size() >= 17 && line[2] == L':' && line[8] == L' ' && line[9] == L' ') {
    head = std::wstring(line.substr(0, 17));
    message = line.substr(17);
  }
  message = Trim(message);
  if (Starts(message, L"×") && message.size() > 2 && message[1] >= L'0' && message[1] <= L'9') {
    std::size_t end = 1;
    while (end < message.size() && message[end] >= L'0' && message[end] <= L'9') {
      ++end;
    }
    if (end < message.size() && message[end] == L' ') {
      message = Trim(message.substr(end + 1));
    }
  }
  return head + std::wstring(StripContext(message));
}

std::wstring LineClock(std::wstring_view line) {
  if (line.size() >= 8 && line[2] == L':' && line[5] == L':' && line[0] != L'-') {
    return std::wstring(line.substr(0, 8));
  }
  return {};
}

}  // namespace sovereign::tray
