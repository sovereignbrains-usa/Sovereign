// windows.h's min/max macros break std::min/max (clang-tidy in CI doesn't see
// the global NOMINMAX for every file).
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS             // SCH_CREDENTIALS: TLS 1.3, and what to leave out of it
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS    // CERT_CHAIN_PARA::dwUrlRetrievalTimeout
#include "sni_scan.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <subauth.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>

#include <wil/resource.h>
#include <wil/result.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <format>
#include <iterator>
#include <system_error>
#include <thread>

namespace sovereign::tray {

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::size_t kMostDomains = 5;  // SOV_SNI: the script takes the first that fits
constexpr auto kProgressEvery = 200ms;
constexpr auto kTick = 50ms;              // how often the scan looks at its workers
constexpr auto kSlice = 200ms;            // a wait's slice: a stop is heard this soon
constexpr auto kConnectTimeout = 3s;
constexpr auto kHandshakeTimeout = 4s;
constexpr DWORD kFetchTimeoutMs = 3000;   // a missing root from Windows Update, at most this long
constexpr std::size_t kMostHandshakeBytes = std::size_t{256} * 1024;
constexpr std::size_t kThreadsNarrow = 64;   // the /24: 255 addresses, four rounds of the timeout at worst
constexpr std::size_t kThreadsWide = 128;    // the rest of the /22: 768
constexpr std::size_t kThreadsByName = 16;
constexpr DWORD kAnyName = 0x00001000;  // SECURITY_FLAG_IGNORE_CERT_CN_INVALID (winhttp.h, wininet.h)

std::wstring Widen(std::string_view text) {
  if (text.empty()) {
    return {};
  }
  const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
  std::wstring out(static_cast<std::size_t>(std::max(size, 0)), L'\0');
  if (size > 0) {
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
  }
  return out;
}

std::string Narrow(std::wstring_view text) {
  if (text.empty()) {
    return {};
  }
  const int size =
      WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  std::string out(static_cast<std::size_t>(std::max(size, 0)), '\0');
  if (size > 0) {
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
  }
  return out;
}

std::string LowerAscii(std::string text) {
  for (char& c : text) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return text;
}

class Winsock {
 public:
  Winsock() {
    WSADATA data{};
    ok_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }
  ~Winsock() {
    if (ok_) {
      WSACleanup();
    }
  }
  Winsock(const Winsock&) = delete;
  Winsock& operator=(const Winsock&) = delete;
  explicit operator bool() const { return ok_; }

 private:
  bool ok_ = false;
};

// A name's IPv4 addresses, once each, in the resolver's order.
std::vector<std::uint32_t> ResolveAll(std::string_view host) {
  addrinfoW hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfoW* found = nullptr;
  std::vector<std::uint32_t> addresses;
  if (GetAddrInfoW(Widen(host).c_str(), L"443", &hints, &found) != 0) {
    return addresses;
  }
  for (const addrinfoW* a = found; a != nullptr; a = a->ai_next) {
    if (a->ai_family == AF_INET && a->ai_addrlen >= sizeof(sockaddr_in)) {
      sockaddr_in address{};
      std::memcpy(&address, a->ai_addr, sizeof(address));
      const std::uint32_t ip = ntohl(address.sin_addr.s_addr);
      if (std::find(addresses.begin(), addresses.end(), ip) == addresses.end()) {
        addresses.push_back(ip);
      }
    }
  }
  FreeAddrInfoW(found);
  return addresses;
}

// The server's IPv4: the address it's given by, or the first its name resolves to.
std::optional<std::uint32_t> Resolve(std::string_view host) {
  if (const std::optional<std::uint32_t> ip = ParseIpv4(host)) {
    return ip;
  }
  const std::vector<std::uint32_t> addresses = ResolveAll(host);
  if (addresses.empty()) {
    return std::nullopt;
  }
  return addresses.front();
}

// Schannel's client credentials that can only say TLS 1.3 with X25519: every other protocol is off,
// and so are the NIST curves (P-256 is what Windows offers first otherwise). A handshake that comes
// off with them is TLS 1.3 with X25519 - REALITY's own handshake, which a site has to agree to.
class Credentials {
 public:
  Credentials() {
    std::array<CRYPTO_SETTINGS, 3> curves{};
    constexpr std::array<const wchar_t*, 3> kCurves = {BCRYPT_ECDH_P256_ALGORITHM, BCRYPT_ECDH_P384_ALGORITHM,
                                                      BCRYPT_ECDH_P521_ALGORITHM};
    for (std::size_t i = 0; i < curves.size(); ++i) {
      const std::size_t bytes = std::wcslen(kCurves.at(i)) * sizeof(wchar_t);
      curves.at(i).eAlgorithmUsage = TlsParametersCngAlgUsageKeyExchange;
      curves.at(i).strCngAlgId.Buffer = const_cast<PWSTR>(kCurves.at(i));
      curves.at(i).strCngAlgId.Length = static_cast<USHORT>(bytes);
      curves.at(i).strCngAlgId.MaximumLength = static_cast<USHORT>(bytes + sizeof(wchar_t));
    }
    TLS_PARAMETERS tls{};
    tls.grbitDisabledProtocols = ~static_cast<DWORD>(SP_PROT_TLS1_3_CLIENT);
    tls.cDisabledCrypto = static_cast<DWORD>(curves.size());
    tls.pDisabledCrypto = curves.data();
    SCH_CREDENTIALS credentials{};
    credentials.dwVersion = SCH_CREDENTIALS_VERSION;
    credentials.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
    credentials.cTlsParameters = 1;
    credentials.pTlsParameters = &tls;
    TimeStamp expiry{};
    ok_ = AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND, nullptr,
                                    &credentials, nullptr, nullptr, &handle_, &expiry) == SEC_E_OK;
  }
  ~Credentials() {
    if (ok_) {
      FreeCredentialsHandle(&handle_);
    }
  }
  Credentials(const Credentials&) = delete;
  Credentials& operator=(const Credentials&) = delete;
  explicit operator bool() const { return ok_; }
  CredHandle* Get() const { return &handle_; }

 private:
  mutable CredHandle handle_{};
  bool ok_ = false;
};

// SEC_APPLICATION_PROTOCOLS for ALPN: h2 first, http/1.1 so a site that has only it still says so.
std::vector<std::uint8_t> AlpnBuffer() {
  constexpr std::string_view kList = "\x02h2\x08http/1.1";
  const auto listSize = static_cast<std::uint16_t>(kList.size());
  const std::uint32_t listsSize = 4 + 2 + listSize;
  const std::uint32_t extension = SecApplicationProtocolNegotiationExt_ALPN;
  std::vector<std::uint8_t> bytes(4 + listsSize);
  std::memcpy(bytes.data(), &listsSize, 4);
  std::memcpy(bytes.data() + 4, &extension, 4);
  std::memcpy(bytes.data() + 8, &listSize, 2);
  std::memcpy(bytes.data() + 10, kList.data(), kList.size());
  return bytes;
}

constexpr DWORD kContextFlags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION |
                                ISC_REQ_USE_SUPPLIED_CREDS;

// A security context that's deleted when done with, once it was made.
struct Context {
  CtxtHandle handle{};
  bool made = false;
  Context() = default;
  ~Context() {
    if (made) {
      DeleteSecurityContext(&handle);
    }
  }
  Context(const Context&) = delete;
  Context& operator=(const Context&) = delete;
};

// A token Schannel allocated, freed when done with.
struct Token {
  SecBuffer buffer{0, SECBUFFER_TOKEN, nullptr};
  Token() = default;
  ~Token() {
    if (buffer.pvBuffer != nullptr) {
      FreeContextBuffer(buffer.pvBuffer);
    }
  }
  Token(const Token&) = delete;
  Token& operator=(const Token&) = delete;
  [[nodiscard]] std::span<const std::uint8_t> Bytes() const {
    return {static_cast<const std::uint8_t*>(buffer.pvBuffer), buffer.cbBuffer};
  }
};

// The first call: the ClientHello to send.
SECURITY_STATUS Hello(const Credentials& credentials, Context& context, const std::wstring& name, Token& out) {
  std::vector<std::uint8_t> alpn = AlpnBuffer();
  SecBuffer alpnBuffer{static_cast<unsigned long>(alpn.size()), SECBUFFER_APPLICATION_PROTOCOLS, alpn.data()};
  SecBufferDesc input{SECBUFFER_VERSION, 1, &alpnBuffer};
  SecBufferDesc output{SECBUFFER_VERSION, 1, &out.buffer};
  ULONG got = 0;
  const SECURITY_STATUS status = InitializeSecurityContextW(
      credentials.Get(), nullptr, name.empty() ? nullptr : const_cast<SEC_WCHAR*>(name.c_str()), kContextFlags, 0, 0,
      &input, 0, &context.handle, &output, &got, nullptr);
  context.made = status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK;
  return status;
}

// Waits until the socket is ready for `events` (POLLWRNORM, POLLRDNORM): false on a timeout, a stop,
// or an error (a refused connect).
bool WaitFor(SOCKET socket, short events, Clock::time_point deadline, const std::atomic<bool>& stop) {
  for (;;) {
    if (stop.load(std::memory_order_relaxed)) {
      return false;
    }
    const Clock::time_point now = Clock::now();
    if (now >= deadline) {
      return false;
    }
    const auto slice = std::chrono::ceil<std::chrono::milliseconds>(std::min<Clock::duration>(deadline - now, kSlice));
    WSAPOLLFD poll{};
    poll.fd = socket;
    poll.events = events;
    const int ready = WSAPoll(&poll, 1, static_cast<INT>(slice.count()));
    if (ready < 0) {
      return false;
    }
    if (ready > 0) {
      return (poll.revents & events) != 0;
    }
  }
}

wil::unique_socket Connect(std::uint32_t ip, Clock::time_point deadline, const std::atomic<bool>& stop) {
  wil::unique_socket socket(
      WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
  if (!socket) {
    return {};
  }
  u_long nonBlocking = 1;
  if (ioctlsocket(socket.get(), FIONBIO, &nonBlocking) != 0) {
    return {};
  }
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(443);
  to.sin_addr.s_addr = htonl(ip);
  sockaddr address{};
  std::memcpy(&address, &to, sizeof(to));
  if (connect(socket.get(), &address, sizeof(to)) == 0) {
    return socket;
  }
  if (WSAGetLastError() != WSAEWOULDBLOCK || !WaitFor(socket.get(), POLLWRNORM, deadline, stop)) {
    return {};
  }
  int error = 0;
  int size = sizeof(error);
  if (getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size) != 0 || error != 0) {
    return {};
  }
  return socket;
}

bool SendAll(SOCKET socket, std::span<const std::uint8_t> data, Clock::time_point deadline,
             const std::atomic<bool>& stop) {
  while (!data.empty()) {
    const int sent = send(socket, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), 0);
    if (sent > 0) {
      data = data.subspan(static_cast<std::size_t>(sent));
      continue;
    }
    if (sent == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK && WaitFor(socket, POLLWRNORM, deadline, stop)) {
      continue;
    }
    return false;
  }
  return true;
}

// Some more of what the site sends, after what's in `in`.
bool ReceiveMore(SOCKET socket, std::vector<std::uint8_t>& in, Clock::time_point deadline,
                 const std::atomic<bool>& stop) {
  constexpr std::size_t kChunk = 16384;
  for (;;) {
    const std::size_t had = in.size();
    in.resize(had + kChunk);
    const int got = recv(socket, reinterpret_cast<char*>(in.data() + had), static_cast<int>(kChunk), 0);
    in.resize(had + static_cast<std::size_t>(std::max(got, 0)));
    if (got > 0) {
      return in.size() <= kMostHandshakeBytes;
    }
    if (got == 0 || WSAGetLastError() != WSAEWOULDBLOCK || !WaitFor(socket, POLLRDNORM, deadline, stop)) {
      return false;
    }
  }
}

// The certificate's DNS names (subjectAltName), lowercase; the subject's CN first when it's one of
// them, or alone when there are none (an old certificate).
std::vector<std::string> CertNames(PCCERT_CONTEXT cert) {
  std::vector<std::string> names;
  const CERT_INFO* info = cert->pCertInfo;
  if (const CERT_EXTENSION* extension = CertFindExtension(szOID_SUBJECT_ALT_NAME2, info->cExtension, info->rgExtension)) {
    CERT_ALT_NAME_INFO* alt = nullptr;
    DWORD size = 0;
    if (CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, extension->Value.pbData, extension->Value.cbData,
                            CRYPT_DECODE_ALLOC_FLAG, nullptr, static_cast<void*>(&alt), &size) &&
        alt != nullptr) {
      const wil::unique_hlocal freeAlt(alt);
      for (const CERT_ALT_NAME_ENTRY& entry : std::span(alt->rgAltEntry, alt->cAltEntry)) {
        if (entry.dwAltNameChoice == CERT_ALT_NAME_DNS_NAME && entry.pwszDNSName != nullptr) {
          names.push_back(LowerAscii(Narrow(entry.pwszDNSName)));
        }
      }
    }
  }
  std::array<wchar_t, 256> common{};
  const DWORD length = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char*>(szOID_COMMON_NAME),
                                          common.data(), static_cast<DWORD>(common.size()));
  if (length > 1) {
    const std::string cn = LowerAscii(Narrow(std::wstring_view(common.data(), length - 1)));
    const auto it = std::find(names.begin(), names.end(), cn);
    if (it != names.end()) {
      std::rotate(names.begin(), it, it + 1);
    } else if (names.empty()) {
      names.push_back(cn);
    }
  }
  return names;
}

// Does Windows trust the site's chain, for `name` ("": any name), the way a browser would, and did
// the site send every intermediate itself? The install script checks the site again from the
// server with openssl, which fetches no missing intermediate: such a site would fail there.
std::string ChainProblem(PCCERT_CONTEXT cert, const std::wstring& name) {
  std::array<LPSTR, 1> usages = {const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH)};
  CERT_CHAIN_PARA para{};
  para.cbSize = sizeof(para);
  para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
  para.RequestedUsage.Usage.cUsageIdentifier = static_cast<DWORD>(usages.size());
  para.RequestedUsage.Usage.rgpszUsageIdentifier = usages.data();
  para.dwUrlRetrievalTimeout = kFetchTimeoutMs;
  PCCERT_CHAIN_CONTEXT built = nullptr;
  if (!CertGetCertificateChain(nullptr, cert, nullptr, cert->hCertStore, &para, 0, nullptr, &built) ||
      built == nullptr) {
    return "цепочку сертификатов не построить";
  }
  const wil::unique_cert_chain_context chain(built);
  SSL_EXTRA_CERT_CHAIN_POLICY_PARA https{};
  https.cbSize = sizeof(https);
  https.dwAuthType = AUTHTYPE_SERVER;
  https.fdwChecks = name.empty() ? kAnyName : 0;
  https.pwszServerName = name.empty() ? nullptr : const_cast<wchar_t*>(name.c_str());
  CERT_CHAIN_POLICY_PARA policy{};
  policy.cbSize = sizeof(policy);
  policy.pvExtraPolicyPara = &https;
  CERT_CHAIN_POLICY_STATUS status{};
  status.cbSize = sizeof(status);
  if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain.get(), &policy, &status)) {
    return "цепочку сертификатов не проверить";
  }
  switch (static_cast<HRESULT>(status.dwError)) {
    case S_OK:
      break;
    case CERT_E_EXPIRED:
      return "сертификат просрочен";
    case CERT_E_CN_NO_MATCH:
      return "сертификат не на это имя";
    case CERT_E_UNTRUSTEDROOT:
      return "корень сертификата не доверенный";
    case CERT_E_CHAINING:
      return "цепочка сертификатов не доходит до корня";
    case CERT_E_WRONG_USAGE:
      return "сертификат не для сайта";
    default:
      return std::format("сертификат не принят ({:08X})", status.dwError);
  }
  if (built->cChain == 0) {
    return "цепочка сертификатов пустая";
  }
  const CERT_SIMPLE_CHAIN* simple = std::span(built->rgpChain, built->cChain).front();
  const std::span elements(simple->rgpElement, simple->cElement);
  // Between the site's own certificate and the root: each sent by the site (by its key - a
  // cross-signed twin of it is as good).
  for (std::size_t i = 1; i + 1 < elements.size(); ++i) {
    const PCCERT_CONTEXT issuer = elements[i]->pCertContext;
    const wil::unique_cert_context sent(CertFindCertificateInStore(cert->hCertStore,
                                                                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                                    CERT_FIND_PUBLIC_KEY,
                                                                    &issuer->pCertInfo->SubjectPublicKeyInfo, nullptr));
    if (!sent) {
      return "сайт не присылает промежуточный сертификат";
    }
  }
  return {};
}

// One site at `ip`, `name` its SNI and the name its certificate is checked for ("": none).
void Ask(Probe& probe, std::uint32_t ip, const std::wstring& name, const Credentials& credentials,
         const std::atomic<bool>& stop) {
  probe.ip = Ipv4Text(ip);
  const wil::unique_socket socket = Connect(ip, Clock::now() + kConnectTimeout, stop);
  if (!socket) {
    probe.why = "TCP 443 не открывается";
    return;
  }
  probe.reached = Reached::Tcp;
  const Clock::time_point deadline = Clock::now() + kHandshakeTimeout;
  Context context;
  SECURITY_STATUS status = SEC_E_INTERNAL_ERROR;
  {
    Token hello;
    status = Hello(credentials, context, name, hello);
    if (status != SEC_I_CONTINUE_NEEDED || !SendAll(socket.get(), hello.Bytes(), deadline, stop)) {
      probe.why = std::format("TLS не начать ({:08X})", static_cast<unsigned long>(status));
      return;
    }
  }
  const wchar_t* target = name.empty() ? nullptr : name.c_str();
  std::vector<std::uint8_t> in;
  bool needMore = true;
  bool helloSeen = false;
  for (int round = 0; round < 32 && (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_INCOMPLETE_MESSAGE); ++round) {
    if (needMore && !ReceiveMore(socket.get(), in, deadline, stop)) {
      probe.why = helloSeen ? "рукопожатие оборвалось" : "нет ответа на TLS 1.3";
      return;
    }
    if (!helloSeen) {
      // The site's own answer, before Schannel: what it chose, seen in its bytes.
      const ServerHello hello = ReadServerHello(in);
      if (hello.state == ServerHello::State::Incomplete) {
        needMore = true;
        continue;
      }
      if (hello.state == ServerHello::State::NotHello) {
        probe.why = "нет TLS 1.3 с X25519";
        return;
      }
      if (hello.version != kTls13 || hello.retry || hello.group != kX25519) {
        probe.why = std::format("ответ не TLS 1.3 с X25519 (версия {:04x}, группа {:04x}{})", hello.version,
                                hello.group, hello.retry ? ", повтор" : "");
        return;
      }
      helloSeen = true;
    }
    std::array<SecBuffer, 2> inBuffers{{{static_cast<unsigned long>(in.size()), SECBUFFER_TOKEN, in.data()},
                                        {0, SECBUFFER_EMPTY, nullptr}}};
    SecBufferDesc input{SECBUFFER_VERSION, static_cast<unsigned long>(inBuffers.size()), inBuffers.data()};
    Token out;
    SecBufferDesc output{SECBUFFER_VERSION, 1, &out.buffer};
    ULONG got = 0;
    status = InitializeSecurityContextW(credentials.Get(), &context.handle, const_cast<SEC_WCHAR*>(target),
                                        kContextFlags, 0, 0, &input, 0, nullptr, &output, &got, nullptr);
    if (status == SEC_E_INCOMPLETE_MESSAGE) {
      needMore = true;
      continue;
    }
    if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED) {
      break;
    }
    if (!out.Bytes().empty() && !SendAll(socket.get(), out.Bytes(), deadline, stop)) {
      probe.why = "рукопожатие оборвалось";
      return;
    }
    const SecBuffer& extra = inBuffers[1];
    if (extra.BufferType == SECBUFFER_EXTRA && extra.cbBuffer > 0 && extra.cbBuffer <= in.size()) {
      in.erase(in.begin(), in.end() - static_cast<std::ptrdiff_t>(extra.cbBuffer));
      needMore = false;
    } else {
      in.clear();
      needMore = true;
    }
  }
  if (status != SEC_E_OK) {
    probe.why = status == SEC_I_INCOMPLETE_CREDENTIALS
                    ? "просит сертификат клиента"
                    : std::format("TLS не сложился ({:08X})", static_cast<unsigned long>(status));
    return;
  }
  SecPkgContext_ConnectionInfo connection{};
  if (QueryContextAttributesW(&context.handle, SECPKG_ATTR_CONNECTION_INFO, &connection) != SEC_E_OK ||
      (connection.dwProtocol & SP_PROT_TLS1_3_CLIENT) == 0) {
    probe.why = "Schannel говорит, что не TLS 1.3";
    return;
  }
  probe.reached = Reached::Tls13;
  SecPkgContext_ApplicationProtocol protocol{};
  if (QueryContextAttributesW(&context.handle, SECPKG_ATTR_APPLICATION_PROTOCOL, &protocol) != SEC_E_OK ||
      protocol.ProtoNegoStatus != SecApplicationProtocolNegotiationStatus_Success ||
      protocol.ProtoNegoExt != SecApplicationProtocolNegotiationExt_ALPN ||
      std::string_view(reinterpret_cast<const char*>(protocol.ProtocolId),
                       std::min<std::size_t>(protocol.ProtocolIdSize, sizeof(protocol.ProtocolId))) != "h2") {
    probe.why = "нет h2";
    return;
  }
  probe.reached = Reached::H2;
  PCCERT_CONTEXT remote = nullptr;
  if (QueryContextAttributesW(&context.handle, SECPKG_ATTR_REMOTE_CERT_CONTEXT, static_cast<void*>(&remote)) !=
          SEC_E_OK ||
      remote == nullptr) {
    probe.why = "сайт не показал сертификат";
    return;
  }
  const wil::unique_cert_context cert(remote);
  probe.names = CertNames(cert.get());
  if (std::string problem = ChainProblem(cert.get(), name); !problem.empty()) {
    probe.why = std::move(problem);
    return;
  }
  if (probe.names.empty()) {
    probe.why = "в сертификате нет имён";
    return;
  }
  probe.reached = Reached::Trusted;
}

// A name from the first pass, at an address it points to in the server's network.
Probe AskName(const NameToAsk& asked, std::uint32_t server, const Credentials& credentials,
              const std::atomic<bool>& stop) {
  Probe probe;
  probe.origin = asked.name;
  const std::vector<std::uint32_t> resolved = ResolveAll(asked.name);
  for (const std::uint32_t ip : resolved) {
    probe.resolved.push_back(Ipv4Text(ip));
  }
  if (resolved.empty()) {
    probe.why = "имя не находится в DNS";
    return probe;
  }
  const std::optional<std::uint32_t> ip = AddressToAsk(resolved, server, asked.found);
  if (!ip) {
    probe.why = "имя ведёт за пределы /22 или на сам сервер";
    return probe;
  }
  Ask(probe, *ip, Widen(asked.name), credentials, stop);
  return probe;
}

// Schannel's own ClientHello, before any is sent: only TLS 1.3, only X25519, h2. Windows 10 has no
// TLS 1.3 for a client: there the scan can't see what REALITY needs.
std::string SelfCheck() {
  constexpr std::string_view kNoTls13 = "в этой Windows нет TLS 1.3 с X25519 (есть с Windows 11)";
  const Credentials credentials;
  if (!credentials) {
    return std::string(kNoTls13);
  }
  Context context;
  Token hello;
  if (Hello(credentials, context, {}, hello) != SEC_I_CONTINUE_NEEDED) {
    return std::string(kNoTls13);
  }
  const ClientOffer offer = ReadClientHello(hello.Bytes());
  if (!OffersOnlyTls13X25519(offer)) {
    return offer.ok ? "Schannel предлагает не только TLS 1.3 с X25519" : std::string(kNoTls13);
  }
  return {};
}

struct PoolResult {
  std::vector<Probe> probes;  // in the targets' order
  bool stopped = false;
  std::string problem;
};

// `ask(i, credentials, stop)` for i in [0, count) on up to `threads` threads, each with Schannel
// credentials of its own; `tell(checked, seen)` every so often on this thread, and the scan stops
// when it says false.
template <class AskFn, class TellFn>
PoolResult RunPool(std::size_t count, std::size_t threads, const AskFn& ask, const TellFn& tell) {
  PoolResult result;
  result.probes.resize(count);
  std::atomic<std::size_t> next{0};
  std::atomic<int> done{0};
  std::atomic<int> seen{0};
  std::atomic<bool> stop{false};
  std::atomic<std::size_t> alive{0};
  const auto work = [&] {
    const auto leave = wil::scope_exit([&alive] { alive.fetch_sub(1); });
    const Credentials credentials;
    if (!credentials) {
      return;
    }
    for (;;) {
      const std::size_t i = next.fetch_add(1);
      if (i >= count || stop.load()) {
        return;
      }
      try {
        result.probes[i] = ask(i, credentials, stop);  // each index by one thread only
        if (result.probes[i].reached == Reached::Trusted) {
          seen.fetch_add(1);
        }
      } catch (...) {  // one site not looked at (a thread's exception would end the client)
        LOG_CAUGHT_EXCEPTION_MSG("a site's check failed");
      }
      done.fetch_add(1);
    }
  };
  std::vector<std::jthread> workers;
  const std::size_t wanted = std::min(threads, count);
  workers.reserve(wanted);
  // `tell` may throw: the threads are told to stop before their vector waits for them.
  const auto halt = wil::scope_exit([&stop] { stop = true; });
  for (std::size_t i = 0; i < wanted; ++i) {
    alive.fetch_add(1);
    try {
      workers.emplace_back(work);
    } catch (const std::system_error&) {
      alive.fetch_sub(1);
      break;
    }
  }
  if (!tell(0, 0)) {
    stop = true;
  }
  Clock::time_point told = Clock::now();
  while (!stop.load() && static_cast<std::size_t>(done.load()) < count && alive.load() > 0) {
    std::this_thread::sleep_for(kTick);
    if (Clock::now() - told >= kProgressEvery) {
      told = Clock::now();
      if (!tell(done.load(), seen.load())) {
        stop = true;
      }
    }
  }
  for (std::jthread& worker : workers) {
    worker.join();
  }
  result.stopped = stop.load();
  if (!result.stopped) {
    if (static_cast<std::size_t>(done.load()) < count) {
      result.problem = workers.empty() ? "потоки для проверки не запустились" : "Schannel не дал ключей для TLS";
    } else if (!tell(done.load(), seen.load())) {
      result.stopped = true;
    }
  }
  return result;
}

std::size_t Good(const std::vector<SniPick>& picks) {
  return static_cast<std::size_t>(
      std::count_if(picks.begin(), picks.end(), [](const SniPick& pick) { return pick.sure && !pick.odd; }));
}

std::size_t CountReached(const std::vector<Probe>& probes, Reached least) {
  return static_cast<std::size_t>(std::count_if(probes.begin(), probes.end(), [least](const Probe& probe) {
    return static_cast<int>(probe.reached) >= static_cast<int>(least);
  }));
}

}  // namespace

SniScan ScanNeighbours(std::string_view host, std::size_t want,
                       const std::function<bool(const SniProgress&)>& progress) {
  SniScan scan;
  const Winsock winsock;
  if (!winsock) {
    scan.problem = "сеть Windows не отвечает";
    return scan;
  }
  const std::optional<std::uint32_t> server = Resolve(host);
  if (!server) {
    scan.problem = std::format("адрес {} не узнать", host);
    return scan;
  }
  if (!PublicIpv4(*server)) {
    scan.problem = std::format("{} не публичный адрес, рядом не поискать", Ipv4Text(*server));
    return scan;
  }
  scan.net = Ipv4Text(*server) + "/22";
  if (std::string problem = SelfCheck(); !problem.empty()) {
    scan.problem = std::move(problem);
    return scan;
  }
  scan.log.push_back(std::format(
      "Сайт для REALITY: соседи {} · TLS 1.3 только с X25519, h2, сертификат, которому верит Windows", Ipv4Text(*server)));

  std::vector<Probe> checked;
  std::vector<std::string> asked;
  std::vector<SniPick> picks;
  for (const bool wide : {false, true}) {
    if (wide && Good(picks) >= want) {
      break;
    }
    const int prefix = wide ? 22 : 24;
    scan.range = RangeText(*server, prefix);
    std::vector<std::uint32_t> addresses;
    for (const std::string& range : ScanRanges(*server, wide)) {
      for (const std::uint32_t ip : RangeAddresses(range)) {
        if (ip != *server) {
          addresses.push_back(ip);
        }
      }
    }
    const Clock::time_point began = Clock::now();
    const int seenBefore = scan.seen;
    const int total = static_cast<int>(addresses.size());
    PoolResult byAddress = RunPool(
        addresses.size(), wide ? kThreadsWide : kThreadsNarrow,
        [&addresses](std::size_t i, const Credentials& credentials, const std::atomic<bool>& stop) {
          Probe probe;
          probe.origin = Ipv4Text(addresses[i]);
          Ask(probe, addresses[i], {}, credentials, stop);
          return probe;
        },
        [&](int done, int seen) {
          return progress(SniProgress{.checked = done, .total = total, .seen = seenBefore + seen, .byName = false});
        });
    if (byAddress.stopped) {
      scan.stopped = true;
      return scan;
    }
    const std::size_t trusted = CountReached(byAddress.probes, Reached::Trusted);
    scan.seen += static_cast<int>(trusted);
    scan.log.push_back(std::format(
        "  {}: адресов {} · TCP 443 {} · TLS 1.3 с X25519 {} · h2 {} · с верным сертификатом {} · {} с{}",
        wide ? "рядом в /22" : RangeText(*server, 24), addresses.size(), CountReached(byAddress.probes, Reached::Tcp),
        CountReached(byAddress.probes, Reached::Tls13), CountReached(byAddress.probes, Reached::H2), trusted,
        std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - began).count(),
        byAddress.problem.empty() ? "" : " · " + byAddress.problem));
    if (!byAddress.problem.empty()) {
      if (!wide) {
        scan.problem = byAddress.problem;
      }
      break;
    }
    std::vector<NameToAsk> names;
    for (NameToAsk& name : NamesToCheck(byAddress.probes, *server)) {
      if (std::find(asked.begin(), asked.end(), name.name) == asked.end()) {
        asked.push_back(name.name);
        names.push_back(std::move(name));
      }
    }
    if (!names.empty()) {
      const int count = static_cast<int>(names.size());
      PoolResult byName = RunPool(
          names.size(), kThreadsByName,
          [&names, &server](std::size_t i, const Credentials& credentials, const std::atomic<bool>& stop) {
            return AskName(names[i], *server, credentials, stop);
          },
          [&](int done, int /*seen*/) {
            return progress(SniProgress{.checked = done, .total = count, .seen = scan.seen, .byName = true});
          });
      if (byName.stopped) {
        scan.stopped = true;
        return scan;
      }
      scan.log.push_back(std::format("  по имени: {} · годны {}{}", names.size(),
                                     CountReached(byName.probes, Reached::Trusted),
                                     byName.problem.empty() ? "" : " · " + byName.problem));
      for (const Probe& probe : byName.probes) {
        scan.log.push_back(std::format("    {}{}: {}", probe.origin, probe.ip.empty() ? "" : " → " + probe.ip,
                                       probe.reached == Reached::Trusted ? "годен" : probe.why));
      }
      checked.insert(checked.end(), std::make_move_iterator(byName.probes.begin()),
                     std::make_move_iterator(byName.probes.end()));
    }
    picks = PickSni(checked, *server, prefix, kMostDomains);
  }
  for (const SniPick& pick : picks) {
    scan.log.push_back(std::format("  {} ({}){}{}", pick.name, pick.ip, pick.sure ? "" : " · адрес подменён VPN, не сверен",
                                   pick.odd ? " · имя похоже на VPN или адрес" : ""));
    scan.domains.push_back(pick.name);
  }
  if (picks.empty()) {
    scan.log.emplace_back("  подходящих нет");
  }
  return scan;
}

Probe ProbeSite(std::string_view address, std::string_view name) {
  Probe probe;
  probe.origin = name.empty() ? std::string(address) : std::string(name);
  const Winsock winsock;
  if (!winsock) {
    probe.why = "сеть Windows не отвечает";
    return probe;
  }
  std::optional<std::uint32_t> ip = ParseIpv4(address);
  if (!ip) {
    const std::vector<std::uint32_t> resolved = ResolveAll(address);
    for (const std::uint32_t each : resolved) {
      probe.resolved.push_back(Ipv4Text(each));
    }
    if (resolved.empty()) {
      probe.why = "имя не находится в DNS";
      return probe;
    }
    ip = resolved.front();
  }
  if (std::string problem = SelfCheck(); !problem.empty()) {
    probe.why = std::move(problem);
    return probe;
  }
  const Credentials credentials;
  const std::atomic<bool> stop{false};
  Ask(probe, *ip, Widen(name), credentials, stop);
  return probe;
}

}  // namespace sovereign::tray
