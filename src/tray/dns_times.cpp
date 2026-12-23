#include "dns_times.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <utility>

#include <nlohmann/json.hpp>

#include "json_field.h"

namespace sovereign::tray {

namespace {

constexpr std::size_t kMaxResults = 16;  // the core takes no more (gocore/dnsping.go)
constexpr int kSlowerTimes = 2;          // so many times the other's time...
constexpr int kSlowerMs = 100;           // ...and by so much: a wait that is seen

// What may be offered. Yandex, near and so mostly the quickest from Russia, only where none of these
// answers: a few milliseconds are no reason to hand it the names.
constexpr std::array<std::string_view, 3> kOffered = {"cloudflare", "google", "quad9"};
constexpr std::string_view kLastOffered = "yandex";

const DnsTime* TimeOf(const DnsTimes& times, std::string_view id) {
  const auto it = std::ranges::find(times.results, id, &DnsTime::id);
  return it == times.results.end() ? nullptr : &*it;
}

}  // namespace

std::optional<DnsTimes> ParseDnsResponse(std::string_view response) {
  const auto json = nlohmann::json::parse(response, nullptr, /*allow_exceptions=*/false);
  if (Field<std::string>(json, "cmd", {}) != "box_dns") {
    return std::nullopt;
  }
  DnsTimes times;
  times.pending = Field<bool>(json, "pending", false);
  times.error = Field<std::string>(json, "error", {});
  if (const auto results = json.find("results"); results != json.end() && results->is_array()) {
    for (const auto& item : *results) {
      DnsTime time{.id = Field<std::string>(item, "id", {}),
                   .ms = static_cast<int>(std::clamp<std::int64_t>(Field<std::int64_t>(item, "ms", 0), 0, 60'000)),
                   .error = Field<std::string>(item, "error", {})};
      if (!time.id.empty() && times.results.size() < kMaxResults) {
        times.results.push_back(std::move(time));
      }
    }
  }
  return times;
}

std::wstring DnsTimeText(const DnsTimes& known, const DnsTimes& fresh, std::string_view id) {
  const DnsTime* time = TimeOf(fresh, id);
  if (time == nullptr) {
    time = TimeOf(known, id);
  }
  if (time == nullptr) {
    return fresh.pending ? L"…" : L"";
  }
  return time->ms > 0 ? std::format(L"{}\u00A0мс", time->ms) : std::wstring(L"не отвечает");
}

std::optional<DnsAdvice> AdviseDns(const DnsTimes& known, std::string_view inUse) {
  const std::size_t colon = inUse.find(':');
  const DnsTime* now = TimeOf(known, inUse);
  if (now == nullptr || colon == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string side(inUse.substr(0, colon + 1));  // "remote:"
  const auto answering = [&](std::string_view name) {
    const DnsTime* time = TimeOf(known, side + std::string(name));
    return time != nullptr && time != now && time->ms > 0 ? time : nullptr;
  };
  const DnsTime* best = nullptr;
  for (const std::string_view name : kOffered) {
    if (const DnsTime* time = answering(name); time != nullptr && (best == nullptr || time->ms < best->ms)) {
      best = time;
    }
  }
  if (best == nullptr && now->ms == 0) {
    best = answering(kLastOffered);
  }
  if (best == nullptr ||
      (now->ms > 0 && (now->ms < best->ms * kSlowerTimes || now->ms - best->ms < kSlowerMs))) {
    return std::nullopt;
  }
  return DnsAdvice{.take = best->id, .takeMs = best->ms, .nowMs = now->ms};
}

}  // namespace sovereign::tray
