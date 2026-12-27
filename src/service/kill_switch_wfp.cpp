#include "kill_switch_wfp.h"

// windows.h before fwpmu.h, which leans on its types; initguid.h makes this
// file define the FWPM_LAYER_*/FWPM_CONDITION_* GUIDs fwpmu.h declares (as
// selectany: no clash with another file doing the same).
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <objbase.h>

#include <wil/resource.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <mutex>
#include <string>
#include <utility>

namespace sovereign::service {

namespace {

// Sovereign's WFP objects. The filters' keys are the base with the last byte
// the filter's index, so they can be deleted without enumerating.
constexpr GUID kProviderKey = {0xd8c802c7, 0x0bdf, 0x4b20, {0xa6, 0x30, 0x7e, 0xd6, 0x5f, 0x46, 0xc3, 0xc7}};
constexpr GUID kSublayerKey = {0xaf699ec7, 0xb73e, 0x4d82, {0xa2, 0x42, 0xa0, 0xf3, 0xe6, 0xcb, 0x34, 0x24}};
constexpr GUID kFilterKeyBase = {0x7057ae37, 0xbeab, 0x4dc5, {0xb5, 0x43, 0x87, 0x87, 0x89, 0x9b, 0x37, 0x00}};
constexpr std::size_t kMaxFilters = 64;

GUID FilterKey(std::size_t index) {
  GUID key = kFilterKeyBase;
  key.Data4[7] = static_cast<unsigned char>(index);
  return key;
}

std::string Failed(const char* what, DWORD code) { return std::format("{}: 0x{:08X}", what, code); }

// How long what a session adds lives: till it's deleted, or as the session
// does (FWPM_SESSION_FLAG_DYNAMIC).
enum class Lifetime : std::uint8_t { TillDeleted, OfSession };

// An engine session, closed with the object; transactions abort unless
// committed.
class Engine {
 public:
  explicit Engine(Lifetime lifetime = Lifetime::TillDeleted) {
    FWPM_SESSION0 session{};
    session.flags = lifetime == Lifetime::OfSession ? FWPM_SESSION_FLAG_DYNAMIC : 0;
    session.txnWaitTimeoutInMSec = 5000;
    status_ = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &handle_);
  }
  ~Engine() {
    if (inTransaction_) {
      FwpmTransactionAbort0(handle_);
    }
    if (handle_ != nullptr) {
      FwpmEngineClose0(handle_);
    }
  }
  Engine(const Engine&) = delete;
  Engine& operator=(const Engine&) = delete;
  Engine(Engine&&) = delete;
  Engine& operator=(Engine&&) = delete;

  DWORD Status() const { return status_; }
  HANDLE Handle() const { return handle_; }

  DWORD Begin() {
    const DWORD result = FwpmTransactionBegin0(handle_, 0);
    inTransaction_ = result == ERROR_SUCCESS;
    return result;
  }
  DWORD Commit() {
    const DWORD result = FwpmTransactionCommit0(handle_);
    inTransaction_ = false;
    return result;
  }

 private:
  HANDLE handle_ = nullptr;
  DWORD status_ = ERROR_SUCCESS;
  bool inTransaction_ = false;
};

// Every filter of ours, gone; what isn't there is fine.
DWORD DeleteFilters(HANDLE engine) {
  for (std::size_t i = 0; i < kMaxFilters; ++i) {
    const GUID key = FilterKey(i);
    const DWORD result = FwpmFilterDeleteByKey0(engine, &key);
    if (result != ERROR_SUCCESS && result != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) {
      return result;
    }
  }
  return ERROR_SUCCESS;
}

std::string RemoveAll(Engine& engine) {
  if (const DWORD result = DeleteFilters(engine.Handle()); result != ERROR_SUCCESS) {
    return Failed("deleting the kill switch's filters", result);
  }
  const DWORD sublayer = FwpmSubLayerDeleteByKey0(engine.Handle(), &kSublayerKey);
  if (sublayer != ERROR_SUCCESS && sublayer != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND)) {
    return Failed("deleting the kill switch's sublayer", sublayer);
  }
  const DWORD provider = FwpmProviderDeleteByKey0(engine.Handle(), &kProviderKey);
  if (provider != ERROR_SUCCESS && provider != static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) {
    return Failed("deleting the kill switch's provider", provider);
  }
  return {};
}

std::uint32_t V4Address(const Prefix& p) {
  return (static_cast<std::uint32_t>(p.bytes[0]) << 24) | (static_cast<std::uint32_t>(p.bytes[1]) << 16) |
         (static_cast<std::uint32_t>(p.bytes[2]) << 8) | static_cast<std::uint32_t>(p.bytes[3]);
}

std::uint32_t V4Mask(int bits) { return bits <= 0 ? 0 : 0xFFFFFFFFU << (32 - bits); }

// The conditions of one filter, and the values they point at.
class Conditions {
 public:
  explicit Conditions(FWP_BYTE_BLOB* appId) : appId_(appId) {}

  void Add(const KillSwitchRule& rule) {
    if (rule.coreApp) {
      FWPM_FILTER_CONDITION0& c = Next(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL);
      c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
      c.conditionValue.byteBlob = appId_;
    }
    if (rule.loopback) {
      FWPM_FILTER_CONDITION0& c = Next(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET);
      c.conditionValue.type = FWP_UINT32;
      c.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    }
    for (const Prefix& p : rule.localPrefixes) {
      AddPrefix(FWPM_CONDITION_IP_LOCAL_ADDRESS, p);
    }
    for (const Prefix& p : rule.remotePrefixes) {
      AddPrefix(FWPM_CONDITION_IP_REMOTE_ADDRESS, p);
    }
    if (rule.remotePort) {
      FWPM_FILTER_CONDITION0& c = Next(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL);
      c.conditionValue.type = FWP_UINT16;
      c.conditionValue.uint16 = *rule.remotePort;
    }
    // For ICMP the local port's field is its type (FWPM_CONDITION_ICMP_TYPE).
    for (const std::uint16_t port : rule.localPorts) {
      FWPM_FILTER_CONDITION0& c = Next(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL);
      c.conditionValue.type = FWP_UINT16;
      c.conditionValue.uint16 = port;
    }
    if (rule.protocol) {
      FWPM_FILTER_CONDITION0& c = Next(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL);
      c.conditionValue.type = FWP_UINT8;
      c.conditionValue.uint8 = *rule.protocol;
    }
  }

  bool Ok() const { return ok_; }
  UINT32 Count() const { return count_; }
  FWPM_FILTER_CONDITION0* Data() { return count_ == 0 ? nullptr : conditions_.data(); }

 private:
  static constexpr std::size_t kMax = 16;

  FWPM_FILTER_CONDITION0& Next(const GUID& field, FWP_MATCH_TYPE match) {
    if (count_ == kMax) {
      ok_ = false;
      return conditions_[kMax - 1];
    }
    FWPM_FILTER_CONDITION0& c = conditions_[count_++];
    c = {};
    c.fieldKey = field;
    c.matchType = match;
    return c;
  }

  void AddPrefix(const GUID& field, const Prefix& p) {
    FWPM_FILTER_CONDITION0& c = Next(field, FWP_MATCH_EQUAL);
    if (!ok_) {
      return;
    }
    const std::size_t slot = count_ - 1;
    if (p.v6) {
      FWP_V6_ADDR_AND_MASK& mask = v6_[slot];
      std::copy(p.bytes.begin(), p.bytes.end(), mask.addr);
      mask.prefixLength = static_cast<UINT8>(p.bits);
      c.conditionValue.type = FWP_V6_ADDR_MASK;
      c.conditionValue.v6AddrMask = &mask;
    } else {
      FWP_V4_ADDR_AND_MASK& mask = v4_[slot];
      mask.addr = V4Address(p);
      mask.mask = V4Mask(p.bits);
      c.conditionValue.type = FWP_V4_ADDR_MASK;
      c.conditionValue.v4AddrMask = &mask;
    }
  }

  FWP_BYTE_BLOB* appId_;
  std::array<FWPM_FILTER_CONDITION0, kMax> conditions_{};
  std::array<FWP_V4_ADDR_AND_MASK, kMax> v4_{};
  std::array<FWP_V6_ADDR_AND_MASK, kMax> v6_{};
  UINT32 count_ = 0;
  bool ok_ = true;
};

// Whose a set of filters is, and how its filters are made.
struct FilterSet {
  GUID provider{};
  GUID sublayer{};
  const wchar_t* prefix = L"";     // of the filters' display names
  bool persistent = false;         // under FilterKey's keys; else the session's, the keys WFP's to give
  FWP_BYTE_BLOB* appId = nullptr;  // the core's, for the rules that name it
  FWP_BYTE_BLOB kept{};            // the first filter's provider data
};

// Why `rules` can't be a set of filters; empty when they can.
std::string Refused(const std::vector<KillSwitchRule>& rules) {
  if (rules.size() > kMaxFilters) {
    return "too many kill switch filters";
  }
  // An FWP_UINT8 weight past 15 fails the whole transaction (FWP_E_INVALID_WEIGHT).
  if (std::any_of(rules.begin(), rules.end(), [](const KillSwitchRule& r) { return r.weight > 15; })) {
    return "a kill switch filter's weight is past 15";
  }
  return {};
}

// The filters of `rules`, in the engine's current transaction. Empty on success.
std::string AddFilters(HANDLE engine, const std::vector<KillSwitchRule>& rules, FilterSet& set) {
  for (std::size_t i = 0; i < rules.size(); ++i) {
    const KillSwitchRule& rule = rules[i];
    if (rule.coreApp && set.appId == nullptr) {
      return "a filter for the core in a set that doesn't know it";
    }
    Conditions conditions(set.appId);
    conditions.Add(rule);
    if (!conditions.Ok()) {
      return "a kill switch filter with too many conditions";
    }
    std::wstring name = set.prefix;
    name.append(rule.name.begin(), rule.name.end());
    FWPM_FILTER0 filter{};
    filter.displayData.name = name.data();
    if (set.persistent) {
      filter.filterKey = FilterKey(i);
      filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    }
    filter.providerKey = &set.provider;
    if (i == 0) {
      filter.providerData = set.kept;
    }
    filter.layerKey = rule.inbound ? (rule.v6 ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
                                   : (rule.v6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4);
    filter.subLayerKey = set.sublayer;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = rule.weight;
    filter.numFilterConditions = conditions.Count();
    filter.filterCondition = conditions.Data();
    filter.action.type = rule.permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    if (const DWORD added = FwpmFilterAdd0(engine, &filter, nullptr, nullptr); added != ERROR_SUCCESS) {
      return Failed(("adding the kill switch filter \"" + rule.name + "\"").c_str(), added);
    }
  }
  return {};
}

}  // namespace

WfpKillSwitch::WfpKillSwitch(std::wstring corePath) : corePath_(std::move(corePath)) {}

std::string WfpKillSwitch::Apply(const std::vector<KillSwitchRule>& rules, const std::string& kept) {
  if (std::string refused = Refused(rules); !refused.empty()) {
    return refused;
  }
  Engine engine;
  if (engine.Status() != ERROR_SUCCESS) {
    return Failed("opening the filtering engine", engine.Status());
  }
  if (const DWORD begun = engine.Begin(); begun != ERROR_SUCCESS) {
    return Failed("starting a filtering transaction", begun);
  }
  if (rules.empty()) {
    if (std::string error = RemoveAll(engine); !error.empty()) {
      return error;
    }
    const DWORD committed = engine.Commit();
    return committed == ERROR_SUCCESS ? std::string() : Failed("committing", committed);
  }

  if (const DWORD result = DeleteFilters(engine.Handle()); result != ERROR_SUCCESS) {
    return Failed("deleting the kill switch's filters", result);
  }
  FWPM_PROVIDER0 provider{};
  provider.providerKey = kProviderKey;
  wchar_t providerName[] = L"Sovereign";
  provider.displayData.name = providerName;
  provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
  if (const DWORD added = FwpmProviderAdd0(engine.Handle(), &provider, nullptr);
      added != ERROR_SUCCESS && added != static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) {
    return Failed("adding the kill switch's provider", added);
  }
  GUID providerKey = kProviderKey;
  FWPM_SUBLAYER0 sublayer{};
  sublayer.subLayerKey = kSublayerKey;
  wchar_t sublayerName[] = L"Sovereign kill switch";
  sublayer.displayData.name = sublayerName;
  sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
  sublayer.providerKey = &providerKey;
  // The top weight, as the core's own sublayer (sing-tun's strict_route: a
  // random key every start, so which of the two is asked first is chance).
  // It doesn't matter: a filter's block is hard (WFP's default), and a
  // permit the other sublayer made hard (sing-tun's for the core's own
  // process, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT) is vetoed by it - blocked,
  // whichever sublayer comes first. Tried on Windows 11 (11.11.2026, review
  // "закрыть от локальной сети"): a hard permit in a sublayer of weight
  // 0xFFFF and a plain block of the same traffic in one of weight 1 - the
  // connection refused (WSAEACCES); the permit alone - through. So the closed
  // network's "no DNS" and "closed" hold for the core too.
  sublayer.weight = 0xFFFF;
  if (const DWORD added = FwpmSubLayerAdd0(engine.Handle(), &sublayer, nullptr);
      added != ERROR_SUCCESS && added != static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) {
    return Failed("adding the kill switch's sublayer", added);
  }

  FWP_BYTE_BLOB* appId = nullptr;
  if (const DWORD got = FwpmGetAppIdFromFileName0(corePath_.c_str(), &appId); got != ERROR_SUCCESS) {
    return Failed("the core's app id", got);
  }
  // What the filters are, for a restarted service (Kept): the first one's
  // provider data, written in this same transaction.
  std::string keptCopy = kept;
  FilterSet set{.provider = kProviderKey,
                .sublayer = kSublayerKey,
                .prefix = L"Sovereign: ",
                .persistent = true,
                .appId = appId,
                .kept = {.size = static_cast<UINT32>(keptCopy.size()),
                         .data = keptCopy.empty() ? nullptr : reinterpret_cast<UINT8*>(keptCopy.data())}};
  std::string error = AddFilters(engine.Handle(), rules, set);
  FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
  if (!error.empty()) {
    return error;
  }
  const DWORD committed = engine.Commit();
  return committed == ERROR_SUCCESS ? std::string() : Failed("committing the kill switch", committed);
}

std::optional<bool> WfpKillSwitch::Active() {
  Engine engine;
  if (engine.Status() != ERROR_SUCCESS) {
    return std::nullopt;
  }
  // Not there, or not known: only "not found" is the first.
  const auto absent = [](DWORD result, HRESULT notFound) -> std::optional<bool> {
    return result == static_cast<DWORD>(notFound) ? std::optional(false) : std::nullopt;
  };
  FWPM_SUBLAYER0* sublayer = nullptr;
  if (const DWORD got = FwpmSubLayerGetByKey0(engine.Handle(), &kSublayerKey, &sublayer); got != ERROR_SUCCESS) {
    return absent(got, FWP_E_SUBLAYER_NOT_FOUND);
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
  // The sublayer alone is no kill switch: a sweep of the filters (an
  // administrator's, a tool's) leaves it behind, and the service would take
  // the empty sublayer for protection after a restart. The first filter is
  // always there when Apply put any (Kept reads it too).
  const GUID first = FilterKey(0);
  FWPM_FILTER0* filter = nullptr;
  if (const DWORD got = FwpmFilterGetByKey0(engine.Handle(), &first, &filter); got != ERROR_SUCCESS) {
    return absent(got, FWP_E_FILTER_NOT_FOUND);
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
  return true;
}

std::optional<std::string> WfpKillSwitch::Kept() {
  Engine engine;
  if (engine.Status() != ERROR_SUCCESS) {
    return std::nullopt;
  }
  const GUID key = FilterKey(0);
  FWPM_FILTER0* filter = nullptr;
  if (FwpmFilterGetByKey0(engine.Handle(), &key, &filter) != ERROR_SUCCESS || filter == nullptr) {
    return std::nullopt;
  }
  std::optional<std::string> kept;
  if (filter->providerData.size > 0 && filter->providerData.data != nullptr) {
    kept.emplace(reinterpret_cast<const char*>(filter->providerData.data), filter->providerData.size);
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
  return kept;
}

namespace {

// `limit` from now, as a threadpool wait takes it: negative, in 100 ns.
FILETIME FromNow(std::chrono::milliseconds limit) {
  ULARGE_INTEGER due{};
  due.QuadPart = static_cast<ULONGLONG>(-(limit.count() * 10'000));
  return {.dwLowDateTime = due.LowPart, .dwHighDateTime = due.HighPart};
}

void FreeAppId(FWP_BYTE_BLOB* appId) { FwpmFreeMemory0(reinterpret_cast<void**>(&appId)); }

}  // namespace

// One lock in force: its engine session, and the wait for its holder's end.
struct WfpLanGuard::Session {
  std::mutex mutex;  // engine, between Holding() and the wait's callback
  std::optional<Engine> engine;
  GUID sublayer{};
  ProcessRef holder;
  // Last, so the first to go: its destructor waits for a callback under way,
  // which touches all of the above.
  wil::unique_threadpool_wait wait;

  // The holder's end, or the limit's: whichever came, the lock is over.
  static void CALLBACK Over(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WAIT, TP_WAIT_RESULT) {
    auto* session = static_cast<Session*>(context);
    const std::scoped_lock lock(session->mutex);
    session->engine.reset();
  }
};

WfpLanGuard::WfpLanGuard(std::wstring corePath) : corePath_(std::move(corePath)) {}
WfpLanGuard::~WfpLanGuard() = default;

std::string WfpLanGuard::Hold(const std::vector<KillSwitchRule>& rules, ProcessRef holder,
                              std::optional<std::chrono::milliseconds> limit) {
  if (!holder) {
    return "whose the lock is to be isn't known";
  }
  if (std::string refused = Refused(rules); !refused.empty()) {
    return refused;
  }
  auto next = std::make_unique<Session>();
  next->holder = std::move(holder);
  Engine& engine = next->engine.emplace(Lifetime::OfSession);
  if (engine.Status() != ERROR_SUCCESS) {
    return Failed("opening the filtering engine", engine.Status());
  }
  // Keys of its own every time: the session before is still there with its.
  const bool restart = !corePath_.empty();
  FilterSet set{.prefix = restart ? L"Sovereign restarting: " : L"Sovereign without VPN: "};
  if (FAILED(CoCreateGuid(&set.provider)) || FAILED(CoCreateGuid(&set.sublayer))) {
    return "no keys for the lock's filters";
  }
  wil::unique_any<FWP_BYTE_BLOB*, decltype(&FreeAppId), FreeAppId> appId;
  if (restart) {
    if (const DWORD got = FwpmGetAppIdFromFileName0(corePath_.c_str(), &appId); got != ERROR_SUCCESS) {
      return Failed("the core's app id", got);
    }
    set.appId = appId.get();
  }
  next->sublayer = set.sublayer;
  if (const DWORD begun = engine.Begin(); begun != ERROR_SUCCESS) {
    return Failed("starting a filtering transaction", begun);
  }
  FWPM_PROVIDER0 provider{};
  provider.providerKey = set.provider;
  wchar_t providerName[] = L"Sovereign";
  provider.displayData.name = providerName;
  if (const DWORD added = FwpmProviderAdd0(engine.Handle(), &provider, nullptr); added != ERROR_SUCCESS) {
    return Failed("adding the lock's provider", added);
  }
  FWPM_SUBLAYER0 sublayer{};
  sublayer.subLayerKey = set.sublayer;
  std::wstring sublayerName = restart ? L"Sovereign restart hold" : L"Sovereign local network lock";
  sublayer.displayData.name = sublayerName.data();
  sublayer.providerKey = &set.provider;
  sublayer.weight = 0xFFFF;  // as the kill switch's: a block holds in any
  if (const DWORD added = FwpmSubLayerAdd0(engine.Handle(), &sublayer, nullptr); added != ERROR_SUCCESS) {
    return Failed("adding the lock's sublayer", added);
  }
  if (std::string error = AddFilters(engine.Handle(), rules, set); !error.empty()) {
    return error;
  }
  if (const DWORD committed = engine.Commit(); committed != ERROR_SUCCESS) {
    return Failed("committing the lock", committed);
  }
  // From here the session may end by itself: a holder already gone answers
  // the wait at once.
  next->wait.reset(CreateThreadpoolWait(&Session::Over, next.get(), nullptr));
  if (!next->wait) {
    return Failed("watching for the client's end", GetLastError());
  }
  FILETIME due = FromNow(limit.value_or(std::chrono::milliseconds{0}));
  SetThreadpoolWait(next->wait.get(), next->holder.get(), limit ? &due : nullptr);
  session_ = std::move(next);  // the old one goes now, the new one in force
  return {};
}

void WfpLanGuard::Release() { session_.reset(); }

bool WfpLanGuard::Holding() {
  if (!session_) {
    return false;
  }
  const std::scoped_lock lock(session_->mutex);
  const std::optional<Engine>& engine = session_->engine;
  if (!engine) {
    return false;
  }
  const HANDLE handle = engine->Handle();
  // Asked of Windows, not remembered: the filtering service restarted takes
  // the session's filters with it.
  FWPM_SUBLAYER0* sublayer = nullptr;
  if (FwpmSubLayerGetByKey0(handle, &session_->sublayer, &sublayer) != ERROR_SUCCESS) {
    return false;
  }
  FwpmFreeMemory0(reinterpret_cast<void**>(&sublayer));
  return true;
}

std::string RemoveKillSwitch() {
  Engine engine;
  if (engine.Status() != ERROR_SUCCESS) {
    return Failed("opening the filtering engine", engine.Status());
  }
  if (const DWORD begun = engine.Begin(); begun != ERROR_SUCCESS) {
    return Failed("starting a filtering transaction", begun);
  }
  if (std::string error = RemoveAll(engine); !error.empty()) {
    return error;
  }
  const DWORD committed = engine.Commit();
  return committed == ERROR_SUCCESS ? std::string() : Failed("committing", committed);
}

}  // namespace sovereign::service
