#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// How long each DNS server the user can pick takes to answer (23.12.2026, his: "замер днсов с задержкой
// будет полезна"): the core asks every one by the way its pick would take (gocore/dnsping.go), the figures
// stand by the names in the two DNS menus, and one is offered instead of the one in use only where the
// difference is felt. Never a switch by itself for being slow: a few milliseconds between two are nothing to
// a person, and who hears the names asked for is theirs to pick. One silent is another thing (dns_fallback.h).

namespace sovereign::tray {

// One server as the service's box_dns reports it; `id` is routing.h's (RemoteDnsId, LocalDnsId).
struct DnsTime {
  std::string id;     // "remote:google", "local:yandex"
  int ms = 0;         // the middle answer's, at least 1; 0: none came
  std::string error;  // the core's words
};

struct DnsTimes {
  bool pending = false;  // the rest still being asked
  std::vector<DnsTime> results{};
  std::string error{};  // why there is nothing
};

// The service's answer; nullopt if it isn't a box_dns's. Results of the wrong shape are left out.
std::optional<DnsTimes> ParseDnsResponse(std::string_view response);

// A server's figure for the menu: "24 мс", "не отвечает", "…" while its first is on the way; empty: not
// asked. `fresh` is the run going, `known` the last one over: the old figure stays till the new one comes.
std::wstring DnsTimeText(const DnsTimes& known, const DnsTimes& fresh, std::string_view id);

// A server worth taking instead of the one in use.
struct DnsAdvice {
  std::string take;  // its id
  int takeMs = 0;
  int nowMs = 0;  // the one in use; 0: it's silent
};

// By a run that is over: the one in use silent while another of its kind answers, or so much slower that
// sites open later for it. All of them silent is the way's trouble, not theirs: nothing to offer.
std::optional<DnsAdvice> AdviseDns(const DnsTimes& known, std::string_view inUse);

}  // namespace sovereign::tray
