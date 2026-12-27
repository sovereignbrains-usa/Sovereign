#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include "subscription.h"

namespace sovereign::tray {

struct FetchResult {
  std::string body;
  std::vector<std::string> redirectHosts;            // where the link's address sent it on to (HostName's)
  std::optional<std::chrono::hours> updateInterval;  // Profile-Update-Interval, if sent
  std::optional<std::string> title;                  // Profile-Title, if sent (profiles.h)
  std::optional<std::string> supportUrl;             // Support-Url, if sent and a sane link
  std::optional<std::string> webPageUrl;             // Profile-Web-Page-Url, the same
  std::optional<SubscriptionUsage> usage;            // Subscription-Userinfo, if sent
};

// Whether a host (web_address.h HostName's; empty: none a rule could name) may be asked.
using HostGate = std::function<bool(const std::string& host)>;

// GET over https with WinHTTP (system proxy settings, 10-30 s timeouts, all of
// it within two minutes, the body capped at kMaxSubscriptionBytes), with `hwid` as x-hwid when it is
// one (profiles.h IsHwid). The error is for the user and never contains the
// URL - it carries the subscription token. Blocking: call it off the UI thread.
//
// Redirects are followed, https to https. `mayAsk` is asked about the link's own
// host and each one it's redirected to before anything goes out to it: a fetch
// that is to go through the VPN mustn't leave for a host no rule sends there.
// Empty: any host.
//
// `stop`, here and below, breaks a fetch off within moments wherever it waits
// (it comes back with an error), and nothing of it goes out after it returned:
// one meant to go through the VPN is stopped before the VPN is.
[[nodiscard]] std::expected<FetchResult, std::string> FetchSubscription(const std::wstring& url, const std::wstring& userAgent,
                                                          std::string_view hwid, const HostGate& mayAsk = {},
                                                          const std::stop_token& stop = {});

// The same through the subscription relay (relay.h): the subscription's server
// sees the relay's address (Cloudflare's), never the user's. A big answer is
// fetched piece by piece, a connection each, one that was cut asked for again. The errors never carry the URL
// or the key.
[[nodiscard]] std::expected<FetchResult, std::string> FetchSubscriptionViaRelay(const std::string& relayUrl, const std::string& relayKey,
                                                                  const std::wstring& url, const std::wstring& userAgent,
                                                                  std::string_view hwid,
                                                                  const std::stop_token& stop = {});

// Any other GET over https, same client, redirects followed (https to https),
// the body capped at maxBytes; an answer cut short is an error, and an
// error for anything but a 200. Blocking: call it off the UI thread.
[[nodiscard]] std::expected<std::string, std::string> Download(const std::wstring& url, const std::wstring& userAgent,
                                                 std::size_t maxBytes,
                                                 const std::function<void(std::size_t)>& progress = {},
                                                 const std::stop_token& stop = {});

// Any request over https with `headers` ("Name: value", CRLF between),
// same client; the answer, whatever its status (the body only of a 200, a
// redirect as it is: the headers may carry a key), an error when there's none. Blocking: call it off the UI thread.
struct HttpsAnswer {
  int status = 0;
  std::string body;
};
[[nodiscard]] std::expected<HttpsAnswer, std::string> HttpsSend(const std::wstring& url, const std::wstring& userAgent,
                                                  const wchar_t* method, std::string_view body,
                                                  const std::wstring& headers, std::size_t maxBytes,
                                                  const std::stop_token& stop = {});

// A speed test's server: one WinHTTP session and connection to `host` for
// all of the test, the requests after the first going over the TCP and TLS
// it opened while it stays up - a handshake for each request was a part of
// what got measured. Requests may run at once from threads, each over a
// connection of its own. Blocking: off the UI thread.
class SpeedServer {
 public:
  [[nodiscard]] static std::expected<SpeedServer, std::string> Open(const std::wstring& host, const std::wstring& userAgent);
  SpeedServer(SpeedServer&&) noexcept;
  SpeedServer& operator=(SpeedServer&&) noexcept;
  ~SpeedServer();

  // A GET of `path` read through piece by piece, nothing kept; `onBytes` is
  // told how many came so far after each piece and says whether to go on.
  // The bytes that came; an error only if none did (a server cutting a long
  // stream off, a 3 s stall, is the end of it).
  [[nodiscard]] std::expected<std::uint64_t, std::string> Stream(const std::wstring& path,
                                                   const std::function<bool(std::uint64_t)>& onBytes) const;

  // A POST of `body` to `path`, written piece by piece, done when the server
  // has answered; an error for anything but a 200. The upload is these timed
  // to the answer: written pieces are counted before they leave.
  [[nodiscard]] std::expected<void, std::string> Upload(const std::wstring& path, std::string_view body) const;

 private:
  struct Handles;
  explicit SpeedServer(std::unique_ptr<Handles> handles);
  std::unique_ptr<Handles> handles_;
};

}  // namespace sovereign::tray