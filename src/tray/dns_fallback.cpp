#include "dns_fallback.h"

#include <algorithm>
#include <string>
#include <utility>

namespace sovereign::tray {

std::optional<DnsFallback::LocalDns> DnsFallback::Instead(std::span<const LocalDns> order) const {
  return instead_ && std::ranges::find(order, *instead_) != order.end() ? instead_ : std::nullopt;
}

void DnsFallback::Failed(std::uint64_t times, Clock::time_point now) {
  std::erase_if(failures_, [&](const auto& at) { return now - at > kWindow; });
  for (std::uint64_t i = 0; i < times && failures_.size() < kFailures; ++i) {
    failures_.push_back(now);
  }
  if (failures_.size() >= kFailures) {
    failures_.clear();
    silent_ = true;
  }
}

void DnsFallback::NetworkChanged() {
  failures_.clear();  // the other network's
  silent_ = false;
  onlySystem_ = false;
  pickAnswers_ = false;
  newNetwork_ = instead_.has_value();
  asked_.reset();
}

bool DnsFallback::WantsRun(Clock::time_point now) const {
  if (!silent_ && !instead_) {
    return false;
  }
  if (!asked_) {
    return true;
  }
  const auto since = now - *asked_;
  if (silent_) {
    return since >= kRunGap;
  }
  if (newNetwork_) {
    return since >= kAskOnNewNetwork;
  }
  return since >= (*instead_ == LocalDns::System ? kAskFromSystem : kAskFromOther);
}

std::optional<DnsFallback::Move> DnsFallback::Judge(std::span<const LocalDns> order, const DnsTimes& times,
                                                    Clock::time_point now) {
  if (order.empty()) {
    return std::nullopt;
  }
  const auto answers = [&](LocalDns dns) {
    return std::ranges::any_of(times.results,
                               [id = LocalDnsId(dns)](const DnsTime& t) { return t.id == id && t.ms > 0; });
  };
  const bool silent = std::exchange(silent_, false);
  const LocalDns pick = order.front();
  const LocalDns on = Instead(order).value_or(pick);
  const auto first = std::ranges::find_if(order, answers);
  pickAnswers_ = first == order.begin();
  if (first == order.end()) {
    onlySystem_ = false;
    return std::nullopt;  // the user's own network; a new one is asked on again
  }
  const bool newNetwork = std::exchange(newNetwork_, false);
  const auto move = [&](bool said) {
    const Move done{.from = on, .to = *first, .silent = said};
    if (*first == pick) {
      GoBack();
    } else {
      instead_ = *first;
      pickAnswers_ = false;
    }
    failures_.clear();
    onlySystem_ = false;
    moved_ = now;
    return done;
  };
  if (answers(on)) {
    onlySystem_ = false;
    failures_.clear();
    if (on == pick) {
      GoBack();  // what ran instead is out of the order: nothing to come back from
      return std::nullopt;
    }
    // Off the system's resolver at once, to any encrypted one; to the pick where the network is new too.
    if ((on == LocalDns::System && *first != on) || (newNetwork && *first == pick)) {
      return move(false);
    }
    return std::nullopt;
  }
  if (newNetwork && *first == pick && on != pick) {
    return move(false);
  }
  if (!silent || (moved_ && now - *moved_ < kMoveGap)) {
    return std::nullopt;  // no program has missed it; or it has only just been moved to
  }
  if (*first == LocalDns::System && !onlySystem_) {
    // A router answers what it remembers with its internet gone: the
    // encrypted ones are asked once more before their questions go in the open.
    onlySystem_ = true;
    silent_ = true;
    return std::nullopt;
  }
  return move(true);
}

void DnsFallback::GoBack() {
  instead_.reset();
  pickAnswers_ = false;
}

}  // namespace sovereign::tray