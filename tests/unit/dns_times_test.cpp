// How long the DNS servers take (src/tray/dns_times.h): the service's answer, the menu's figures, what is offered.

#include <exception>
#include <initializer_list>
#include <iostream>
#include <string>
#include <utility>

#include "check.h"
#include "dns_times.h"

namespace {

using namespace sovereign::tray;

DnsTimes Times(std::initializer_list<std::pair<const char*, int>> results, bool pending = false) {
  DnsTimes times{.pending = pending};
  for (const auto& [id, ms] : results) {
    times.results.push_back({.id = id, .ms = ms, .error = ms > 0 ? "" : "i/o timeout"});
  }
  return times;
}

void TestParses() {
  const auto times = ParseDnsResponse(
      R"({"cmd":"box_dns","pending":true,"results":[{"id":"remote:google","ms":31},{"id":"local:quad9","error":"i/o timeout"}]})");
  CHECK(times && times->pending && times->error.empty() && times->results.size() == 2);
  if (times && times->results.size() == 2) {
    CHECK(times->results[0].id == "remote:google" && times->results[0].ms == 31);
    CHECK(times->results[1].ms == 0 && times->results[1].error == "i/o timeout");
  }
  CHECK(!ParseDnsResponse("not json"));
  CHECK(!ParseDnsResponse("[]"));
  CHECK(!ParseDnsResponse(R"({"cmd":"error","message":"box not running"})"));
  const auto failed = ParseDnsResponse(R"({"cmd":"box_dns","error":"box not running"})");
  CHECK(failed && !failed->pending && failed->results.empty() && failed->error == "box not running");
  const auto odd = ParseDnsResponse(
      R"({"cmd":"box_dns","results":["junk",7,null,{"ms":5},{"id":4},{"id":"a","ms":-3},{"id":"b","ms":99999999999}]})");
  CHECK(odd && odd->results.size() == 2);
  if (odd && odd->results.size() == 2) {
    CHECK(odd->results[0].ms == 0 && odd->results[1].ms == 60'000);
  }
}

void TestMenuFigures() {
  const DnsTimes known = Times({{"remote:cloudflare", 24}, {"remote:quad9", 0}});
  CHECK(DnsTimeText(known, {}, "remote:cloudflare") == L"24\u00A0мс");
  CHECK(DnsTimeText(known, {}, "remote:quad9") == L"не отвечает");
  CHECK(DnsTimeText(known, {}, "remote:google").empty());
  CHECK(DnsTimeText({}, {}, "remote:cloudflare").empty());
  // A run going: its figures as they come, the last run's till then.
  const DnsTimes fresh = Times({{"remote:quad9", 40}}, true);
  CHECK(DnsTimeText(known, fresh, "remote:quad9") == L"40\u00A0мс");
  CHECK(DnsTimeText(known, fresh, "remote:cloudflare") == L"24\u00A0мс");
  CHECK(DnsTimeText(known, fresh, "remote:google") == L"…");
}

void TestAdvice() {
  // Silent, others answer: the quickest of its own kind.
  const auto silent = AdviseDns(
      Times({{"remote:cloudflare", 0}, {"remote:google", 45}, {"remote:quad9", 31}, {"local:cloudflare", 5}}),
      "remote:cloudflare");
  CHECK(silent && silent->take == "remote:quad9" && silent->takeMs == 31 && silent->nowMs == 0);
  // All of them silent: not theirs, the way's.
  CHECK(!AdviseDns(Times({{"remote:cloudflare", 0}, {"remote:google", 0}, {"local:google", 9}}), "remote:cloudflare"));
  // Slower, but nobody would see it: by a little, or by many times of next to nothing.
  CHECK(!AdviseDns(Times({{"remote:cloudflare", 34}, {"remote:google", 24}}), "remote:cloudflare"));
  CHECK(!AdviseDns(Times({{"remote:cloudflare", 90}, {"remote:google", 9}}), "remote:cloudflare"));
  CHECK(!AdviseDns(Times({{"remote:cloudflare", 390}, {"remote:google", 260}}), "remote:cloudflare"));
  const auto slow = AdviseDns(Times({{"remote:cloudflare", 240}, {"remote:google", 31}}), "remote:cloudflare");
  CHECK(slow && slow->take == "remote:google" && slow->takeMs == 31 && slow->nowMs == 240);
  // Yandex isn't offered for being near; it is where nothing else answers.
  const auto direct = Times({{"local:cloudflare", 0}, {"local:google", 60}, {"local:yandex", 4}});
  const auto taken = AdviseDns(direct, "local:cloudflare");
  CHECK(taken && taken->take == "local:google");
  CHECK(!AdviseDns(Times({{"local:cloudflare", 140}, {"local:yandex", 4}}), "local:cloudflare"));
  const auto last = AdviseDns(Times({{"local:cloudflare", 0}, {"local:google", 0}, {"local:yandex", 4}}), "local:cloudflare");
  CHECK(last && last->take == "local:yandex");
  // The system's and the user's own are judged, never offered.
  const auto own = AdviseDns(Times({{"local:system", 3}, {"local:custom", 0}, {"local:google", 60}}), "local:custom");
  CHECK(own && own->take == "local:google");
  CHECK(!AdviseDns(Times({{"local:system", 3}, {"local:cloudflare", 0}}), "local:cloudflare"));
  // Not measured, or no such thing.
  CHECK(!AdviseDns(Times({{"remote:google", 31}}), "remote:cloudflare"));
  CHECK(!AdviseDns({}, "remote:cloudflare"));
  CHECK(!AdviseDns(Times({{"odd", 0}}), "odd"));
}

}  // namespace

int main() {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    TestParses();
    TestMenuFigures();
    TestAdvice();
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 2;
  }
  return sovereign::test::Failures() == 0 ? 0 : 1;
}
