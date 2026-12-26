#include "fetch.h"

// windows.h's min/max macros break std::min/max (clang-tidy in CI doesn't see
// the global NOMINMAX for every file).
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <format>
#include <functional>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string_view>
#include <utility>
#include <vector>

#include "profiles.h"
#include "relay.h"
#include "subscription.h"

namespace sovereign::tray {

namespace {

std::string Failure(std::string_view what, DWORD code) { return std::format("{} (код {})", what, code); }

std::string Failure(std::string_view what) { return Failure(what, GetLastError()); }

}  // namespace

namespace {

struct Response {
  DWORD status = 0;
  std::string body;
  std::vector<std::optional<std::string>> headers;  // per name asked for: its value, if sent
};

// What a request shares with WinHTTP, whose threads tell of each step and
// read and write the buffers: they live for as long as it may touch them,
// until its word that the handle is closed, whoever left earlier.
struct Call {
  std::string sent;      // the request's body
  std::wstring headers;  // its own headers
  std::vector<char> piece;  // what's read of the answer

  std::mutex mutex;  // of all below
  std::condition_variable_any changed;
  bool over = false;    // the step asked for last: done, or failed with `error`
  bool closed = false;  // the handle: nothing more goes out, nothing comes back
  DWORD error = ERROR_SUCCESS;
  DWORD bytes = 0;             // the step's: come, or read
  std::shared_ptr<Call> self;  // WinHTTP's share
};

void CALLBACK Heard(HINTERNET /*handle*/, DWORD_PTR context, DWORD status, LPVOID info, DWORD length) noexcept {
  auto* call = reinterpret_cast<Call*>(context);  // NOLINT(performance-no-int-to-ptr): the way WinHTTP hands it back
  if (call == nullptr) {
    return;
  }
  std::shared_ptr<Call> last;  // let go of after the lock
  const std::scoped_lock lock(call->mutex);
  switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
      call->over = true;
      break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
      call->bytes = *static_cast<const DWORD*>(info);
      call->over = true;
      break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
      call->bytes = length;
      call->over = true;
      break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
      call->error = static_cast<const WINHTTP_ASYNC_RESULT*>(info)->dwError;
      if (call->error == ERROR_SUCCESS) {
        call->error = ERROR_WINHTTP_INTERNAL_ERROR;
      }
      call->over = true;
      break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
      call->closed = true;
      last = std::move(call->self);
      break;
    default:
      return;
  }
  call->changed.notify_all();
}

// A request opened, not sent: its handles, the request's last (it goes first).
struct Opened {
  wil::unique_winhttp_hinternet session;
  wil::unique_winhttp_hinternet connection;
  wil::unique_winhttp_hinternet request;
  std::shared_ptr<Call> call;

  Opened() = default;
  Opened(Opened&&) = default;
  Opened& operator=(Opened&&) = delete;
  Opened(const Opened&) = delete;
  Opened& operator=(const Opened&) = delete;

  // Closing the handle is what breaks a step off. Waited for: when the fetch
  // is over nothing of it goes out any more, not even a name looked up - the
  // VPN may be off the moment after.
  ~Opened() {
    if (!request || !call) {
      return;
    }
    request.reset();
    try {
      std::unique_lock lock(call->mutex);
      call->changed.wait_for(lock, std::chrono::seconds(3), [&] { return call->closed; });
    } catch (...) {
      LOG_CAUGHT_EXCEPTION_MSG("a request's end wasn't waited for");  // closed all the same
    }
  }
};

// Longer than WinHTTP's own timeouts allow any one step.
constexpr std::chrono::seconds kStepLimit{120};

// One step of a request, `start` asking WinHTTP for it, waited for until it's
// done or `stop` is asked for: its bytes, or the code of what went wrong.
std::expected<DWORD, DWORD> Step(Call& call, const std::stop_token& stop, const std::function<BOOL()>& start) {
  if (stop.stop_requested()) {
    return std::unexpected(DWORD{ERROR_WINHTTP_OPERATION_CANCELLED});
  }
  {
    const std::scoped_lock lock(call.mutex);
    call.over = false;
    call.error = ERROR_SUCCESS;
    call.bytes = 0;
  }
  // Not under the lock: WinHTTP may call back from inside of it.
  if (!start()) {
    const DWORD error = GetLastError();
    return std::unexpected(error != ERROR_SUCCESS ? error : DWORD{ERROR_WINHTTP_INTERNAL_ERROR});
  }
  std::unique_lock lock(call.mutex);
  if (!call.changed.wait_for(lock, stop, kStepLimit, [&] { return call.over; })) {
    return std::unexpected(stop.stop_requested() ? DWORD{ERROR_WINHTTP_OPERATION_CANCELLED} : DWORD{ERROR_WINHTTP_TIMEOUT});
  }
  if (call.error != ERROR_SUCCESS) {
    return std::unexpected(call.error);
  }
  return call.bytes;
}

std::expected<Opened, std::string> Open(const std::wstring& url, const std::wstring& userAgent, const wchar_t* method,
                                        std::string_view what) {
  if (!IsHttpsUrl(url)) {
    return std::unexpected("ссылка должна быть https://");
  }

  URL_COMPONENTS parts{};
  parts.dwStructSize = sizeof parts;
  parts.dwHostNameLength = static_cast<DWORD>(-1);
  parts.dwUrlPathLength = static_cast<DWORD>(-1);
  parts.dwExtraInfoLength = static_cast<DWORD>(-1);
  if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts) || parts.nScheme != INTERNET_SCHEME_HTTPS) {
    return std::unexpected("ссылка не разбирается как https-адрес");
  }
  const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
  std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
  path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);

  Opened opened;
  // Asynchronous: the only kind whose handle may be closed while a step of it
  // waits - a synchronous one held its thread until the server's timeout.
  opened.session.reset(WinHttpOpen(userAgent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                   WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC));
  if (!opened.session) {
    return std::unexpected(Failure("WinHTTP не открылся"));
  }
  WinHttpSetTimeouts(opened.session.get(), 10'000, 10'000, 15'000, 30'000);

  opened.connection.reset(WinHttpConnect(opened.session.get(), host.c_str(), parts.nPort, 0));
  if (!opened.connection) {
    return std::unexpected(Failure(std::format("не удалось подключиться: {}", what)));
  }
  opened.request.reset(WinHttpOpenRequest(opened.connection.get(), method, path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
  if (!opened.request) {
    return std::unexpected(Failure("запрос не создался"));
  }
  auto call = std::make_shared<Call>();
  auto context = reinterpret_cast<DWORD_PTR>(call.get());
  if (WinHttpSetStatusCallback(opened.request.get(), &Heard,
                               WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES,
                               0) == WINHTTP_INVALID_STATUS_CALLBACK) {
    return std::unexpected(Failure("запрос не создался"));
  }
  call->self = call;
  if (!WinHttpSetOption(opened.request.get(), WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof context)) {
    const DWORD error = GetLastError();
    call->self.reset();
    return std::unexpected(Failure("запрос не создался", error));
  }
  opened.call = std::move(call);
  return opened;
}

// One GET over https; `what` names the server in errors ("сервер подписки").
// Redirects are followed https to https only (WinHTTP's default policy).
// `stop` breaks it off at once, wherever it waits.
std::expected<Response, std::string> HttpsGet(const std::wstring& url, const std::wstring& userAgent,
                                              std::size_t maxBytes, std::initializer_list<const wchar_t*> headerNames,
                                              std::string_view what, const std::stop_token& stop,
                                              const wchar_t* method = L"GET", std::string_view body = {},
                                              const std::wstring& extraHeaders = {},
                                              const std::function<void(std::size_t)>& progress = {}) {
  const auto opened = Open(url, userAgent, method, what);
  if (!opened) {
    return std::unexpected(opened.error());
  }
  const wil::unique_winhttp_hinternet& request = opened->request;
  Call& call = *opened->call;
  call.sent = body;
  call.headers = extraHeaders;
  auto step = Step(call, stop, [&] {
    return WinHttpSendRequest(request.get(), call.headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : call.headers.c_str(),
                              call.headers.empty() ? 0 : static_cast<DWORD>(-1),
                              call.sent.empty() ? WINHTTP_NO_REQUEST_DATA : call.sent.data(),
                              static_cast<DWORD>(call.sent.size()), static_cast<DWORD>(call.sent.size()),
                              reinterpret_cast<DWORD_PTR>(&call));
  });
  if (step) {
    step = Step(call, stop, [&] { return WinHttpReceiveResponse(request.get(), nullptr); });
  }
  if (!step) {
    return std::unexpected(Failure(std::format("{} не ответил", what), step.error()));
  }

  Response response;
  DWORD statusSize = sizeof response.status;
  if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                           WINHTTP_HEADER_NAME_BY_INDEX, &response.status, &statusSize, WINHTTP_NO_HEADER_INDEX)) {
    return std::unexpected(Failure("нет кода ответа"));
  }
  for (const wchar_t* name : headerNames) {
    // WinHTTP widens the header's bytes one by one (ISO-8859-1): narrowed
    // back the same way, UTF-8 in it (Profile-Title) comes out whole.
    std::array<wchar_t, 1024> header{};
    DWORD headerSize = static_cast<DWORD>(header.size() * sizeof(wchar_t));
    std::optional<std::string> value;
    if (WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_CUSTOM, name, header.data(), &headerSize,
                            WINHTTP_NO_HEADER_INDEX)) {
      std::string bytes;
      for (std::size_t i = 0; i < headerSize / sizeof(wchar_t); ++i) {
        bytes.push_back(static_cast<char>(header[i] & 0xFF));
      }
      value = std::move(bytes);
    }
    response.headers.push_back(std::move(value));
  }
  if (response.status != 200) {
    return response;
  }

  for (;;) {
    const auto available = Step(call, stop, [&] { return WinHttpQueryDataAvailable(request.get(), nullptr); });
    if (!available) {
      return std::unexpected(Failure("обрыв при чтении ответа", available.error()));
    }
    if (*available == 0) {
      break;
    }
    if (response.body.size() + *available > maxBytes) {
      return std::unexpected(std::format("ответ больше {} МБ", maxBytes / (std::size_t{1024} * 1024)));
    }
    call.piece.resize(std::max<std::size_t>(call.piece.size(), *available));
    const auto read =
        Step(call, stop, [&] { return WinHttpReadData(request.get(), call.piece.data(), *available, nullptr); });
    if (!read) {
      return std::unexpected(Failure("обрыв при чтении ответа", read.error()));
    }
    response.body.append(call.piece.data(), *read);
    if (progress) {
      progress(response.body.size());
    }
  }
  return response;
}

}  // namespace

namespace {

std::string SubscriptionStatusError(DWORD status) {
  return status == 404 ? std::string("сервер не знает такую подписку (404) — ссылку сменили?")
                       : std::format("сервер ответил {}", status);
}

// What a subscription answer's headers say about it, kSubscriptionHeaders'
// order at `at`.
void ReadSubscriptionHeaders(const Response& response, std::size_t at, FetchResult& result) {
  const auto header = [&](std::size_t i) -> const std::optional<std::string>& {
    static const std::optional<std::string> kNone;
    return response.headers.size() > at + i ? response.headers[at + i] : kNone;
  };
  if (header(0)) {
    result.updateInterval = ParseUpdateInterval(*header(0));
  }
  if (header(1)) {
    result.title = ParseProfileTitle(*header(1));
  }
  if (header(2)) {
    result.supportUrl = ParseLinkHeader(*header(2));
  }
  if (header(3)) {
    result.webPageUrl = ParseLinkHeader(*header(3));
  }
  if (header(4)) {
    result.usage = ParseSubscriptionUserinfo(*header(4));
  }
}

std::string Utf8(const std::wstring& text) {
  if (text.empty()) {
    return {};
  }
  const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  if (size <= 0) {
    return {};
  }
  std::string out(static_cast<std::size_t>(size), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
  return out;
}

std::wstring Wide(std::string_view text) { return {text.begin(), text.end()}; }  // ASCII: relay URLs, keys, paths

}  // namespace

std::expected<FetchResult, std::string> FetchSubscription(const std::wstring& url, const std::wstring& userAgent,
                                                          std::string_view hwid, const std::stop_token& stop) {
  // Only x-hwid: no OS version, no device model - nothing of the machine's.
  const std::wstring headers = IsHwid(hwid) ? L"x-hwid: " + std::wstring(hwid.begin(), hwid.end()) : std::wstring();
  auto response = HttpsGet(url, userAgent, kMaxSubscriptionBytes,
                           {L"Profile-Update-Interval", L"Profile-Title", L"Support-Url", L"Profile-Web-Page-Url",
                            L"Subscription-Userinfo"},
                           "сервер подписки", stop, L"GET", {}, headers);
  if (!response) {
    return std::unexpected(response.error());
  }
  if (response->status != 200) {
    return std::unexpected(SubscriptionStatusError(response->status));
  }
  FetchResult result;
  result.body = std::move(response->body);
  ReadSubscriptionHeaders(*response, 0, result);
  return result;
}

std::expected<FetchResult, std::string> FetchSubscriptionViaRelay(const std::string& relayUrl, const std::string& relayKey,
                                                                  const std::wstring& url, const std::wstring& userAgent,
                                                                  std::string_view hwid, const std::stop_token& stop) {
  if (!IsRelayUrl(relayUrl) || !IsRelayKey(relayKey)) {
    return std::unexpected(std::string("пересыльщик настроен неверно (Подписки → «Обновлять без VPN»)"));
  }
  if (!IsHttpsUrl(url)) {
    return std::unexpected(std::string("ссылка должна быть https://"));
  }
  const std::string base = RelayBase(relayUrl);
  const std::wstring key = L"X-Relay-Key: " + Wide(relayKey);
  auto response = HttpsGet(Wide(base), userAgent, kMaxSubscriptionBytes,
                           {L"X-Relay-Status", L"X-Relay-Job", L"X-Relay-Size", L"X-Relay-Chunk", L"Profile-Update-Interval",
                            L"Profile-Title", L"Support-Url", L"Profile-Web-Page-Url", L"Subscription-Userinfo"},
                           "пересыльщик", stop, L"POST", RelayRequestBody(Utf8(url), Utf8(userAgent), hwid),
                           key + L"\r\nContent-Type: application/json");
  if (!response) {
    return std::unexpected(response.error());
  }
  const auto header = [&](std::size_t i) -> std::string_view {
    return response->headers.size() > i && response->headers[i] ? std::string_view(*response->headers[i]) : std::string_view();
  };
  // The subscription server's own answer carries X-Relay-Status; without it
  // the relay itself refused (a wrong key or address: a bare 404).
  if (header(0).empty()) {
    return std::unexpected(response->status == 404
                               ? std::string("пересыльщик не принял запрос — проверь адрес и ключ (Подписки → «Обновлять без VPN»)")
                               : std::format("пересыльщик не смог скачать подписку ({})", response->status));
  }
  if (response->status != 200) {
    return std::unexpected(SubscriptionStatusError(response->status));
  }
  FetchResult result;
  ReadSubscriptionHeaders(*response, 4, result);
  if (header(1).empty()) {
    result.body = std::move(response->body);
    return result;
  }
  const auto plan = ParseRelayPlan(header(1), header(2), header(3), kMaxSubscriptionBytes);
  if (!plan) {
    return std::unexpected(std::string("пересыльщик ответил непонятно"));
  }
  // Each piece over a session - a connection - of its own (HttpsGet opens one).
  result.body.reserve(plan->size);
  for (std::size_t n = 0; n < plan->count; ++n) {
    auto piece =
        HttpsGet(Wide(base + RelayChunkPath(*plan, n)), userAgent, plan->chunk, {}, "пересыльщик", stop, L"GET", {}, key);
    if (!piece) {
      return std::unexpected(piece.error());
    }
    if (piece->status != 200) {
      return std::unexpected(std::format("пересыльщик не отдал часть {} из {} ({})", n + 1, plan->count, piece->status));
    }
    result.body += piece->body;
  }
  if (result.body.size() != plan->size) {
    return std::unexpected(std::string("подписка пришла не целиком"));
  }
  return result;
}

std::expected<std::string, std::string> Download(const std::wstring& url, const std::wstring& userAgent,
                                                 std::size_t maxBytes,
                                                 const std::function<void(std::size_t)>& progress,
                                                 const std::stop_token& stop) {
  auto response = HttpsGet(url, userAgent, maxBytes, {}, "сервер", stop, L"GET", {}, {}, progress);
  if (!response) {
    return std::unexpected(response.error());
  }
  if (response->status != 200) {
    return std::unexpected(std::format("сервер ответил {}", response->status));
  }
  return std::move(response->body);
}

std::expected<HttpsAnswer, std::string> HttpsSend(const std::wstring& url, const std::wstring& userAgent,
                                                  const wchar_t* method, std::string_view body,
                                                  const std::wstring& headers, std::size_t maxBytes,
                                                  const std::stop_token& stop) {
  auto response = HttpsGet(url, userAgent, maxBytes, {}, "сервер", stop, method, body, headers);
  if (!response) {
    return std::unexpected(response.error());
  }
  return HttpsAnswer{.status = static_cast<int>(response->status), .body = std::move(response->body)};
}

namespace {

constexpr std::size_t kPiece = std::size_t{64} * 1024;

// The answer's status, as an error for anything but a 200.
std::expected<void, std::string> Status200(HINTERNET request) {
  DWORD status = 0;
  DWORD statusSize = sizeof status;
  if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                           &status, &statusSize, WINHTTP_NO_HEADER_INDEX)) {
    return std::unexpected(Failure("нет кода ответа"));
  }
  if (status != 200) {
    return std::unexpected(std::format("сервер ответил {}", status));
  }
  return {};
}

}  // namespace

struct SpeedServer::Handles {
  wil::unique_winhttp_hinternet session;
  wil::unique_winhttp_hinternet connection;

  std::expected<wil::unique_winhttp_hinternet, std::string> Request(const wchar_t* method, const std::wstring& path) const {
    wil::unique_winhttp_hinternet request(WinHttpOpenRequest(connection.get(), method, path.c_str(), nullptr,
                                                             WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                             WINHTTP_FLAG_SECURE));
    if (!request) {
      return std::unexpected(Failure("запрос не создался"));
    }
    return request;
  }
};

SpeedServer::SpeedServer(std::unique_ptr<Handles> handles) : handles_(std::move(handles)) {}
SpeedServer::SpeedServer(SpeedServer&&) noexcept = default;
SpeedServer& SpeedServer::operator=(SpeedServer&&) noexcept = default;
SpeedServer::~SpeedServer() = default;

std::expected<SpeedServer, std::string> SpeedServer::Open(const std::wstring& host, const std::wstring& userAgent) {
  auto handles = std::make_unique<Handles>();
  handles->session.reset(
      WinHttpOpen(userAgent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
  if (!handles->session) {
    return std::unexpected(Failure("WinHTTP не открылся"));
  }
  WinHttpSetTimeouts(handles->session.get(), 10'000, 10'000, 15'000, 30'000);
  handles->connection.reset(WinHttpConnect(handles->session.get(), host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0));
  if (!handles->connection) {
    return std::unexpected(Failure("не удалось подключиться: сервер"));
  }
  return SpeedServer(std::move(handles));
}

std::expected<std::uint64_t, std::string> SpeedServer::Stream(const std::wstring& path,
                                                              const std::function<bool(std::uint64_t)>& onBytes) const {
  auto opened = handles_->Request(L"GET", path);
  if (!opened) {
    return std::unexpected(opened.error());
  }
  HINTERNET request = opened->get();
  // A stall is the end of this stream, not half a minute of the test: the
  // caller starts another (Cloudflare holds a request back now and then).
  WinHttpSetTimeouts(request, 10'000, 10'000, 3'000, 3'000);
  std::uint64_t moved = 0;
  if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
      !WinHttpReceiveResponse(request, nullptr)) {
    return std::unexpected(Failure("сервер не ответил"));
  }
  if (auto ok = Status200(request); !ok) {
    return std::unexpected(ok.error());
  }
  std::vector<char> buffer(kPiece);
  for (;;) {
    DWORD read = 0;
    if (!WinHttpReadData(request, buffer.data(), static_cast<DWORD>(buffer.size()), &read)) {
      return moved > 0 ? std::expected<std::uint64_t, std::string>(moved)
                       : std::unexpected(Failure("обрыв при чтении ответа"));
    }
    if (read == 0) {
      break;
    }
    moved += read;
    if (!onBytes(moved)) {
      break;
    }
  }
  return moved;
}

// The body written 64 KB at a time: handed to WinHttpSendRequest whole it
// went at 11 Mbit/s on a line that takes 150 so (the adapter's counter of
// bytes sent, 24.10.2026).
std::expected<void, std::string> SpeedServer::Upload(const std::wstring& path, std::string_view body) const {
  auto opened = handles_->Request(L"POST", path);
  if (!opened) {
    return std::unexpected(opened.error());
  }
  HINTERNET request = opened->get();
  if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0,
                          static_cast<DWORD>(body.size()), 0)) {
    return std::unexpected(Failure("сервер не ответил"));
  }
  for (std::size_t offset = 0; offset < body.size();) {
    const auto piece = static_cast<DWORD>(std::min(kPiece, body.size() - offset));
    DWORD written = 0;
    if (!WinHttpWriteData(request, body.data() + offset, piece, &written) || written == 0) {
      return std::unexpected(Failure("обрыв при отправке"));
    }
    offset += written;
  }
  if (!WinHttpReceiveResponse(request, nullptr)) {
    return std::unexpected(Failure("сервер не ответил"));
  }
  if (auto ok = Status200(request); !ok) {
    return std::unexpected(ok.error());
  }
  // Read to its end, so the connection goes back to the session for the next.
  std::array<char, 4096> drain{};
  for (DWORD read = 1; read > 0;) {
    if (!WinHttpReadData(request, drain.data(), static_cast<DWORD>(drain.size()), &read)) {
      break;
    }
  }
  return {};
}

}  // namespace sovereign::tray