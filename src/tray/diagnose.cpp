#include "diagnose.h"

// windows.h's min/max macros break std::min/max (clang-tidy in CI doesn't see
// the global NOMINMAX for every file).
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windns.h>

#include <wil/resource.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <format>
#include <functional>
#include <mutex>
#include <optional>
#include <random>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "fetch.h"

namespace sovereign::tray {

namespace {

using Status = CheckResult::Status;

std::wstring Widen(std::string_view text) {
  if (text.empty()) {
    return {};
  }
  const int n = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
  std::wstring out(static_cast<std::size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), n);
  return out;
}

// A name looked up the way programs do (the system's resolver, its cache
// skipped): through the TUN, the core's DNS rules. What came of it.
DNS_STATUS Resolve(const std::string& name) {
  PDNS_RECORD records = nullptr;
  const DNS_STATUS status =
      DnsQuery_W(Widen(name).c_str(), DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE, nullptr, &records, nullptr);
  if (records != nullptr) {
    DnsRecordListFree(records, DnsFreeRecordList);
  }
  return status;
}

// The addresses `host` resolves to (getaddrinfo, as programs do), and what the
// DNS said if there are none: getaddrinfo's own error is one for a name that
// has no address and for a server that never answered.
std::pair<NameAnswer, std::vector<std::string>> Addresses(const std::string& host) {
  std::vector<std::string> out;
  addrinfoW hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfoW* found = nullptr;
  if (GetAddrInfoW(Widen(host).c_str(), L"443", &hints, &found) != 0) {
    const DNS_STATUS said = Resolve(host);
    const bool none = said == DNS_ERROR_RCODE_NAME_ERROR || said == DNS_INFO_NO_RECORDS ||
                      said == static_cast<DNS_STATUS>(ERROR_INVALID_NAME) || said == DNS_ERROR_INVALID_NAME_CHAR;
    return {none ? NameAnswer::NoAddress : NameAnswer::Failed, std::move(out)};
  }
  for (addrinfoW* a = found; a != nullptr; a = a->ai_next) {
    std::array<char, INET6_ADDRSTRLEN> text{};
    const void* address = a->ai_family == AF_INET
                              ? static_cast<const void*>(&reinterpret_cast<sockaddr_in*>(a->ai_addr)->sin_addr)
                              : static_cast<const void*>(&reinterpret_cast<sockaddr_in6*>(a->ai_addr)->sin6_addr);
    if (inet_ntop(a->ai_family, address, text.data(), text.size()) != nullptr) {
      out.emplace_back(text.data());
    }
  }
  FreeAddrInfoW(found);
  return {out.empty() ? NameAnswer::Failed : NameAnswer::Found, std::move(out)};
}

// What a STUN server sees of us - a browser's WebRTC would tell a site the same.
struct StunAnswer {
  std::optional<std::string> mapped{};  // nullopt: no answer (UDP doesn't get through)
  std::vector<std::string> asked{};     // the one that answered, by its name and address: how the request went is asked of them
};
StunAnswer StunMappedAddress(const std::stop_token& stop) {
  struct Server {
    const char* host;
    const wchar_t* port;
  };
  for (const Server& server : {Server{"stun.l.google.com", L"19302"}, Server{"stun.cloudflare.com", L"3478"}}) {
    if (stop.stop_requested()) {
      break;
    }
    addrinfoW hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfoW* found = nullptr;
    if (GetAddrInfoW(Widen(server.host).c_str(), server.port, &hints, &found) != 0 || found == nullptr) {
      continue;
    }
    std::array<char, INET_ADDRSTRLEN> address{};
    inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(found->ai_addr)->sin_addr, address.data(), address.size());
    wil::unique_socket sock(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    DWORD timeout = 2500;
    setsockopt(sock.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    StunId id{};
    std::random_device device;
    for (auto& b : id) {
      b = static_cast<std::uint8_t>(device() & 0xFF);
    }
    const std::string request = StunRequest(id);
    std::optional<std::string> mapped;
    for (int attempt = 0; attempt < 2 && !mapped && !stop.stop_requested(); ++attempt) {
      sendto(sock.get(), request.data(), static_cast<int>(request.size()), 0, found->ai_addr,
             static_cast<int>(found->ai_addrlen));
      std::array<char, 512> buffer{};
      const int got = recvfrom(sock.get(), buffer.data(), static_cast<int>(buffer.size()), 0, nullptr, nullptr);
      if (got > 0) {
        mapped = ParseStunResponse(std::string_view(buffer.data(), static_cast<std::size_t>(got)), id);
      }
    }
    FreeAddrInfoW(found);
    if (mapped) {
      return {.mapped = std::move(mapped), .asked = {server.host, address.data()}};
    }
  }
  return {};
}

using Ipv6Prefixes = std::vector<std::array<unsigned char, 8>>;

// The first 64 bits of every global IPv6 address of the computer's own
// adapters (not the tunnel's: its are private) - where IPv6 could leave
// without the VPN. Empty: there is no way out but the tunnel. Nullopt:
// Windows didn't say.
std::optional<Ipv6Prefixes> NativeIpv6Prefixes() {
  Ipv6Prefixes prefixes;
  ULONG size = 16 * 1024;
  std::vector<std::byte> buffer(size);
  constexpr ULONG kFlags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
  ULONG result = GetAdaptersAddresses(AF_INET6, kFlags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
  if (result == ERROR_BUFFER_OVERFLOW) {
    buffer.resize(size);
    result = GetAdaptersAddresses(AF_INET6, kFlags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
  }
  if (result == ERROR_NO_DATA || result == ERROR_ADDRESS_NOT_ASSOCIATED) {
    return prefixes;  // no IPv6 address at all
  }
  if (result != NO_ERROR) {
    return std::nullopt;
  }
  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); a != nullptr; a = a->Next) {
    const std::wstring_view description = a->Description != nullptr ? a->Description : L"";
    if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
        description.find(L"sing-tun") != std::wstring_view::npos ||
        description.find(L"Wintun") != std::wstring_view::npos) {
      continue;
    }
    for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
      if (u->Address.lpSockaddr == nullptr || u->Address.lpSockaddr->sa_family != AF_INET6) {
        continue;
      }
      const auto& bytes = reinterpret_cast<const sockaddr_in6*>(u->Address.lpSockaddr)->sin6_addr.u.Byte;
      if ((bytes[0] & 0xE0) != 0x20) {
        continue;  // not 2000::/3: link-local, private, the rest aren't routed out
      }
      std::array<unsigned char, 8> prefix{};
      std::copy_n(bytes, 8, prefix.begin());
      prefixes.push_back(prefix);
    }
  }
  return prefixes;
}

// Whether `address` (text) is in one of `prefixes`' /64.
bool InPrefixes(const std::string& address, const Ipv6Prefixes& prefixes) {
  in6_addr parsed{};
  if (inet_pton(AF_INET6, address.c_str(), &parsed) != 1) {
    return false;
  }
  return std::any_of(prefixes.begin(), prefixes.end(), [&](const std::array<unsigned char, 8>& prefix) {
    return std::equal(prefix.begin(), prefix.end(), parsed.u.Byte);
  });
}

// A number of the firewall's settings; nullopt: not set.
std::optional<DWORD> FirewallValue(const std::wstring& key, const wchar_t* name) {
  DWORD value = 0;
  DWORD size = sizeof(value);
  return RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), name, RRF_RT_REG_DWORD, nullptr, &value, &size) == ERROR_SUCCESS
             ? std::optional(value)
             : std::nullopt;
}

// Whether a service runs; nullopt: it can't be asked, or there's none such.
std::optional<bool> ServiceRuns(SC_HANDLE scm, const wchar_t* name) {
  const wil::unique_schandle service{OpenServiceW(scm, name, SERVICE_QUERY_STATUS)};
  SERVICE_STATUS status{};
  if (!service || QueryServiceStatus(service.get(), &status) == 0) {
    return std::nullopt;
  }
  return status.dwCurrentState == SERVICE_RUNNING;
}

// The Exposure check's facts, off the registry, the service manager and the
// TCP table.
ExposureFacts CollectExposure() {
  ExposureFacts facts;
  // The private profile is "Standard" in the computer's own settings, and may be either in a policy's.
  struct Profile {
    const wchar_t* own;
    const wchar_t* policy;
    const wchar_t* olderPolicy;
  };
  constexpr std::array<Profile, 3> kProfiles = {{{L"DomainProfile", L"DomainProfile", nullptr},
                                                 {L"StandardProfile", L"PrivateProfile", L"StandardProfile"},
                                                 {L"PublicProfile", L"PublicProfile", nullptr}}};
  for (std::size_t i = 0; i < kProfiles.size(); ++i) {
    // A policy's word goes before the computer's own; absent everywhere: the default, which is on and block.
    const auto value = [&profile = kProfiles[i]](const wchar_t* name) -> std::optional<DWORD> {
      static const std::wstring kPolicies = L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\";
      auto set = FirewallValue(kPolicies + profile.policy, name);
      if (!set && profile.olderPolicy != nullptr) {
        set = FirewallValue(kPolicies + profile.olderPolicy, name);
      }
      return set ? set
                 : FirewallValue(std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\") +
                                     profile.own,
                                 name);
    };
    facts.profiles[i].firewallOn = value(L"EnableFirewall").value_or(1) != 0;
    facts.profiles[i].inboundBlocked = value(L"DefaultInboundAction").value_or(1) != 0;
  }
  if (const wil::unique_schandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)}; scm) {
    facts.firewallRuns = ServiceRuns(scm.get(), L"mpssvc").value_or(true);
    struct Named {
      const wchar_t* service;
      const char* shown;
    };
    for (const Named& named : {Named{L"LanmanServer", "общий доступ к файлам"},
                               Named{L"RemoteRegistry", "удалённый реестр"},
                               Named{L"TermService", "удалённый рабочий стол"}}) {
      if (ServiceRuns(scm.get(), named.service).value_or(false)) {
        facts.sharingServices.emplace_back(named.shown);
      }
    }
  }
  // A buffer that is already big enough for the header (the analyzer wants it); too small: asked again, with the size it said.
  std::vector<unsigned char> buffer(16384);
  DWORD bytes = static_cast<DWORD>(buffer.size());
  DWORD got = GetExtendedTcpTable(buffer.data(), &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
  if (got == ERROR_INSUFFICIENT_BUFFER) {
    buffer.resize(static_cast<std::size_t>(bytes) + 4096);
    bytes = static_cast<DWORD>(buffer.size());
    got = GetExtendedTcpTable(buffer.data(), &bytes, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
  }
  if (got == NO_ERROR) {
    const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
      if ((table->table[i].dwLocalAddr & 0xFF) != 127) {  // network order: the first octet is the low byte
        ++facts.openPorts;
      }
    }
  }
  return facts;
}

// What the route check asks about: the address typed, or the program.
std::string RouteAsked(const DiagnoseInput& input) { return input.program ? input.program->name : input.host; }

// The sites the checks ask, each as the core sees it (its name in the TLS hello).
constexpr const char* kTraceHost = "www.cloudflare.com";
constexpr const char* kOwnAddressHost = "ipv4-internet.yandex.net";
// Cloudflare's addresses for NAT64 networks: its site answers there as well. The ones of its DNS
// (2606:4700:4700::1111) are closed with the others' DNS by our own rules (routing.cpp closeDoh): asked
// there, the check never saw IPv6 at all.
constexpr const wchar_t* kIpv6Trace = L"https://[2606:4700:4700::64]/cdn-cgi/trace";

struct Run {
  const DiagnoseInput& input;
  std::stop_token stop;
  ExitFacts facts;

  // Waits `time` out, unless the run is stopped: false then.
  bool Pause(std::chrono::milliseconds time) const {
    std::mutex mutex;
    std::condition_variable_any never;
    std::unique_lock lock(mutex);
    never.wait_for(lock, stop, time, [] { return false; });
    return !stop.stop_requested();
  }

  // What the core knows now of the VPN's exit, if it knows more than it did.
  void RefreshVpn() {
    if (!input.vpnNow) {
      return;
    }
    const auto [ip, country] = input.vpnNow();
    if (!ip.empty()) {
      facts.vpnIp = ip;
      facts.vpnCountry = country;
    }
  }

  std::optional<std::string> Fetch(const std::wstring& url, std::size_t maxBytes) const {
    auto body = Download(url, input.userAgent, maxBytes, {}, stop);
    return body ? std::optional(std::move(*body)) : std::nullopt;
  }

  // How the request just made to `host` went, as the core says.
  std::optional<RouteWay> WayOf(const std::string& host) const {
    if (!input.routeOf) {
      return std::nullopt;
    }
    std::vector<std::string> targets = Addresses(host).second;
    targets.push_back(host);
    return input.routeOf(targets);
  }

  // The user's own address: what a Russian site sees, if it's asked directly - it's the VPN's, WARP's or
  // nothing where the rules send it otherwise, and the core is asked for it then.
  CheckResult OwnAddress() {
    CheckResult r;
    const auto body = Fetch(Widen(std::format("https://{}/api/v0/ip", kOwnAddressHost)), 4096);
    if (const auto seen = body ? ParseQuotedIp(*body) : std::nullopt; seen) {
      const auto way = WayOf(kOwnAddressHost);
      if (!input.on || (way && way->type == "direct")) {
        facts.ownIp = *seen;
      }
    }
    if (facts.ownIp.empty() && input.on && input.ownNow && !stop.stop_requested()) {
      facts.ownIp = input.ownNow();
    }
    r.status = facts.ownIp.empty() ? Status::Warn : Status::Ok;
    r.summary = facts.ownIp.empty() ? "не узнать" : facts.ownIp;
    return r;
  }

  CheckResult Exit() {
    const auto ask = [this] {
      const auto body = Fetch(Widen(std::format("https://{}/cdn-cgi/trace", kTraceHost)), std::size_t{64} * 1024);
      return std::pair(body ? ParseTrace(*body) : std::nullopt, WayOf(kTraceHost));
    };
    auto [trace, way] = ask();
    CheckResult r = JudgeExit(trace, way, facts);
    // A moment after a connect, a change of server or the box restarting
    // (09.12.2026: a configuration turned on) the core's address and the
    // site's answer may be of different moments: both asked again after a
    // pause before it's called a leak.
    if (trace && r.status != Status::Ok && Pause(std::chrono::seconds(3))) {
      RefreshVpn();
      if (auto [again, wayAgain] = ask(); again) {
        trace = std::move(again);
        way = std::move(wayAgain);
      }
      r = JudgeExit(trace, way, facts);
    }
    // The core hasn't found the VPN's exit, but the site saw it: the others are judged against that.
    if (trace && way && facts.vpnIp.empty() && r.status == Status::Ok && trace->ip.find(':') == std::string::npos) {
      facts.vpnIp = trace->ip;
      facts.vpnCountry = trace->loc;
    }
    return r;
  }

  CheckResult DnsLeak() const {
    const auto id = Fetch(L"https://bash.ws/id", 256);
    const std::string token = id ? id->substr(0, id->find_first_of("\r\n ")) : std::string();
    if (token.empty() || token.size() > 64 ||
        !std::all_of(token.begin(), token.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); })) {
      CheckResult r;
      r.status = Status::Warn;
      r.summary = "сервис проверки недоступен";
      r.detail = "bash.ws не ответил — попробуй позже.";
      return r;
    }
    for (int i = 1; i <= 8 && !stop.stop_requested(); ++i) {
      (void)Resolve(std::format("{}.{}.bash.ws", i, token));
    }
    Pause(std::chrono::milliseconds(1500));
    const auto report = Fetch(Widen(std::format("https://bash.ws/dnsleak/test/{}?json", token)), std::size_t{64} * 1024);
    return JudgeDnsLeak(report ? ParseDnsLeak(*report) : std::vector<DnsResolverSeen>{}, facts.vpnCountry,
                        input.routing.remoteDns == RoutingSettings::RemoteDns::Custom);
  }

  CheckResult WebRtc() const {
    const StunAnswer answer = StunMappedAddress(stop);
    return JudgeWebRtc(answer.mapped, answer.mapped && input.routeOf ? input.routeOf(answer.asked) : std::nullopt, facts);
  }

  CheckResult Ipv6() const {
    const auto body = Fetch(kIpv6Trace, std::size_t{64} * 1024);
    const auto trace = body ? ParseTrace(*body) : std::nullopt;
    return JudgeIpv6(trace, trace && InPrefixes(trace->ip, NativeIpv6Prefixes().value_or(Ipv6Prefixes{})), facts);
  }

  // A real request to `host` - the core sees the name (TLS SNI) and routes
  // it as any program's - and where the core says it went.
  SiteWay Visit(const std::string& host) const {
    SiteWay site{.host = host};
    std::tie(site.name, site.addresses) = Addresses(host);
    if (site.name == NameAnswer::Found) {
      const bool bare6 = host.find(':') != std::string::npos;
      (void)Fetch(Widen(bare6 ? "https://[" + host + "]/" : "https://" + host + "/"), std::size_t{64} * 1024);
    }
    std::vector<std::string> targets = site.addresses;
    targets.push_back(host);
    auto seen = input.routeOf ? input.routeOf(targets) : std::nullopt;
    if (seen && !seen->blocked.empty()) {
      site.blocked = std::move(seen->blocked);
    } else if (site.name == NameAnswer::Found) {  // without an address, a connection kept by the name is an old one
      site.way = std::move(seen);
    }
    return site;
  }

  // The address typed, or the program.
  CheckResult Route() const {
    if (!input.on) {
      // Nothing to ask the core: everything goes directly, as without the client.
      CheckResult r;
      r.status = Status::Warn;
      r.site = RouteAsked(input);  // it can still be sent a way of its own under the result
      r.summary = r.site + " пойдёт напрямую";
      r.detail = "VPN выключен: всё идёт напрямую, маршруты не действуют. Включи его и проверь снова.";
      r.siteWay = static_cast<int>(RouteRule::Action::Direct);
      r.siteEnd = SiteEnd::Went;
      r.program = input.program.has_value();
      r.exe = input.program ? input.program->path : std::string();
      return r;
    }
    if (input.program) {  // no address to try: the rules say, and what it has open now
      ProgramWay program = *input.program;
      if (const auto seen = input.routeOf ? input.routeOf({program.name}) : std::nullopt) {
        program.open = seen->program;
      }
      return JudgeProgram(program, input.routing, input.up, input.held);
    }
    return JudgeSite(Visit(input.host), input.routing, input.up, input.held);
  }
};

// A check's result before it has any: of what was asked about, if anything was.
CheckResult Blank(CheckId id, const DiagnoseInput& input) {
  CheckResult r;
  if (id == CheckId::Route) {
    r.site = RouteAsked(input);
    r.program = input.program.has_value();
    r.exe = input.program ? input.program->path : std::string();
  }
  return r;
}

// Windows' word that an address or an adapter came, went or changed: what was
// read of them before is old. Registered once and for as long as the process
// runs. `heard` false: it couldn't be, and nothing will be said.
struct NetworkNews {
  NetworkNews() {
    HANDLE addresses = nullptr;
    HANDLE adapters = nullptr;
    heard = NotifyUnicastIpAddressChange(
                AF_INET6, [](PVOID, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) { changed.store(true); }, nullptr,
                FALSE, &addresses) == NO_ERROR &&
            NotifyIpInterfaceChange(
                AF_UNSPEC, [](PVOID, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) { changed.store(true); }, nullptr, FALSE,
                &adapters) == NO_ERROR;
  }
  bool heard = false;
  static inline std::atomic<bool> changed{true};
};

}  // namespace

bool HasNativeIpv6() {
  // The adapters' list costs Windows some thirty reads of the registry: every
  // second of a day on end, for an answer that changes with the network.
  using Clock = std::chrono::steady_clock;
  static const NetworkNews news;
  static std::mutex mutex;
  static bool last = false;
  static std::optional<Clock::time_point> asked;
  const std::scoped_lock lock(mutex);
  const auto now = Clock::now();
  const bool changed = NetworkNews::changed.exchange(false);  // before the reading: what changes during it is read next time
  if (news.heard && !changed && asked && now - *asked < std::chrono::seconds(30)) {
    return last;
  }
  if (const auto prefixes = NativeIpv6Prefixes()) {
    last = !prefixes->empty();
    asked = now;
  } else {
    asked.reset();  // not "none": as it was, and asked again
  }
  return last;
}

void RunChecks(const std::stop_token& stop, const std::vector<CheckId>& which, const DiagnoseInput& input,
               const DiagnoseProgress& progress) {
  WSADATA wsa{};
  if (const int failed = WSAStartup(MAKEWORD(2, 2), &wsa); failed != 0) {
    for (const CheckId id : which) {
      CheckResult r = Blank(id, input);
      r.status = Status::Fail;
      r.summary = "сеть недоступна";
      r.detail = std::format("Winsock не запустился (ошибка {}).", failed);
      r.siteEnd = SiteEnd::Silent;
      progress(id, r);
    }
    return;
  }
  // All of them at once: the leaks are one line of three, and it isn't done while one hasn't started.
  for (const CheckId id : which) {
    CheckResult r = Blank(id, input);
    r.status = Status::Running;
    r.summary = "проверяю…";
    progress(id, r);
  }
  Run run{.input = input,
          .stop = stop,
          .facts = {.vpnIp = input.vpnIp,
                    .vpnCountry = input.vpnCountry,
                    .serverExits = input.serverExits,
                    .ownIp = {},
                    .selective = input.selective,
                    .nativeIpv6 = HasNativeIpv6()}};
  for (const CheckId id : which) {
    if (stop.stop_requested()) {
      break;
    }
    if (id == CheckId::Exit || id == CheckId::WebRtc || id == CheckId::Ipv6) {
      run.RefreshVpn();  // the ones that compare with the VPN's exit: its address as it is now
    }
    CheckResult result;
    switch (id) {
      case CheckId::OwnAddress: result = run.OwnAddress(); break;
      case CheckId::Exit: result = run.Exit(); break;
      case CheckId::DnsLeak: result = run.DnsLeak(); break;
      case CheckId::WebRtc: result = run.WebRtc(); break;
      case CheckId::Ipv6: result = run.Ipv6(); break;
      case CheckId::Route: result = run.Route(); break;
      case CheckId::Exposure: {
        ExposureFacts facts = CollectExposure();
        facts.lanClosed = input.lanClosed;
        facts.lanClosedAlways = input.lanClosedAlways;
        facts.lanAllowed = input.lanAllowed;
        result = JudgeExposure(facts);
        break;
      }
    }
    if (stop.stop_requested()) {
      break;  // broken off: what it says is of that, not of what was checked
    }
    progress(id, result);
  }
  WSACleanup();
}

}  // namespace sovereign::tray
