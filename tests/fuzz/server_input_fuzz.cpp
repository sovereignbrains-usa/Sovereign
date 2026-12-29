// libFuzzer target: what the tray reads off servers and programs that aren't
// Sovereign's - "Свой сервер" (ssh's stderr, ssh-keyscan's lines, the look's and
// the install's output, the hellos and the certificates' names of the sites next
// to the server), the ssh agents' messages, a relay's headers and file, a panel's
// Profile-Title, Cloudflare's answer about WARP. Nothing may throw or crash, and:
//   - the line root's shell runs has nothing in it a shell would read;
//   - the client's config, with its keys, never comes back as a line for the log;
//   - what is read is what was said: an agent's message is put together again
//     from its parts, byte for byte;
//   - a verdict on a hello stays when more bytes come.

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "own_flow.h"
#include "profiles.h"
#include "relay.h"
#include "sni_scan.h"
#include "ssh_wire.h"
#include "warp.h"

namespace {

using namespace sovereign::tray;

constexpr std::int64_t kNow = 1'800'000'000;

void Require(bool holds) {
  if (!holds) {
    std::abort();
  }
}

std::vector<std::string_view> Split(std::string_view text, char by) {
  std::vector<std::string_view> parts;
  while (true) {
    const std::size_t at = text.find(by);
    parts.push_back(text.substr(0, at));
    if (at == std::string_view::npos) {
      return parts;
    }
    text.remove_prefix(at + 1);
  }
}

// Nothing but what an assignment's plain value is made of: no quote, no '$', no ';', no new line.
bool PlainForShell(std::string_view line) {
  constexpr std::string_view kPlain =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 =.,:-_/";
  return line.find_first_not_of(kPlain) == std::string_view::npos;
}

void CheckHellos(std::span<const std::uint8_t> bytes) {
  const ServerHello whole = ReadServerHello(bytes);
  for (const std::size_t size : {bytes.size() / 2, bytes.size() - std::min<std::size_t>(bytes.size(), 1)}) {
    const ServerHello part = ReadServerHello(bytes.first(size));
    Require(part.state == ServerHello::State::Incomplete ||
            (part.state == whole.state && part.version == whole.version && part.group == whole.group &&
             part.retry == whole.retry));
  }
  const ClientOffer offer = ReadClientHello(bytes);
  Require(offer.ok || !OffersOnlyTls13X25519(offer));
}

void CheckAgent(std::string_view message) {
  if (const auto request = ParseSignRequest(message)) {
    std::string again(1, static_cast<char>(kAgentSignRequest));
    again += SshString(request->blob);
    again += SshString(request->data);
    for (const int shift : {24, 16, 8, 0}) {
      again.push_back(static_cast<char>(request->flags >> shift & 0xFF));
    }
    Require(again == message);
  }
  if (const auto identities = ParseIdentitiesAnswer(message)) {
    Require(IdentitiesAnswer(*identities) == message);
  }
  // The line for authorized_keys is one the scripts take, and the only quotes there are the script's.
  if (const std::string line = AuthorizedKeyLine(message); !line.empty()) {
    Require(!AddKeyScript(line).empty() && !KeyThenLookScript(line).empty());
  }
  if (!AddKeyScript(message).empty()) {
    Require(message.find_first_of("'\n\r") == std::string_view::npos);
  }
}

// From the look to the install's end, all of it said by `text`.
void CheckOwnServer(std::string_view text) {
  const std::vector<std::string_view> lines = Split(text, '\n');
  OwnFlow flow;
  flow.look = ParseLook(text);
  flow.facts = LookFacts(flow.look, flow, flow.blocked);
  flow.choices = PlanChoices(flow.look);
  (void)PlanNote(flow.choices, flow.look);
  flow.steps = PlanSteps(flow.choices, flow.look);

  // The names are strangers' certificates'; the host is what the user typed.
  std::vector<std::string> names;
  for (const std::string_view line : lines) {
    names.emplace_back(line);
    (void)CertCovers(line, "www.example.com");
    (void)CertCovers("*.example.com", line);
    (void)LooksOdd(line);
  }
  OwnServer server = ParseOwnAddress(lines.front()).value_or(OwnServer{.host = "203.0.113.7"});
  Require(IsOwnHost(server.host) && IsOwnHost(server.sshUser) && server.sshPort >= 1 && server.sshPort <= 65535);
  const std::string line = WithSni(InstallLine(server, flow.choices), names, lines.back());
  Require(PlainForShell(line));
  Require(PlainForShell(RunLine(line, lines.back())) && PlainForShell(FollowLine(lines.back(), 7)));

  InstallFollow follow;
  follow.run = "k3x9";
  InstallReader reader;
  for (const std::string_view said : lines) {
    if (!ReadFollowLine(follow, said)) {
      continue;
    }
    const bool secret = reader.inConfig;
    const std::string logged = ReadInstallLine(reader, flow, said, kNow);
    Require(!secret || logged.empty() || logged == "@@sov end");
    Require(logged != "@@sov tg" && !logged.starts_with("@@sov tg "));  // its link holds the secret
    Require(flow.tail.size() <= 4);
  }
  (void)ScreenOf(flow, server, false, false, true, kNow);
  if (reader.done) {
    FinishInstall(flow, kNow);
  } else {
    FailInstall(flow, reader, text, kNow);
    Require(!flow.message.empty());
  }
  NoteCut(flow, 2, kNow);
  NoteBack(flow, kNow);
  (void)ScreenOf(flow, server, true, true, false, kNow);
}

void CheckSsh(std::string_view text) {
  (void)ParseAuthLog(text);
  (void)WithoutDebug(text);
  (void)FingerprintFrom(text);
  (void)KnownHostState(text, "203.0.113.7 ssh-ed25519 AAAA");
  (void)ServerNames(text);
  (void)CoreOlder(text, CoreVersion());
  // A key picked is one ssh can be asked for, and known once it's written down, whatever was there.
  // (ssh-keyscan says the one name it was asked about, never several by commas.)
  if (const std::string key = PickHostKey(text); !key.empty()) {
    Require(!HostKeyAlgorithms(key).empty());
    Require(key.substr(0, key.find(' ')).contains(',') || KnownHostState(WithHostKey(text, key), key) == 1);
  }
}

void CheckAddresses(std::string_view text) {
  if (const auto ip = ParseIpv4(text)) {
    Require(ParseIpv4(Ipv4Text(*ip)) == ip);
    for (const std::string& range : ScanRanges(*ip, false)) {
      const std::vector<std::uint32_t> addresses = RangeAddresses(range);
      Require(std::find(addresses.begin(), addresses.end(), *ip) != addresses.end());
    }
  }
  (void)RangeAddresses(text);
  if (UsableName(text)) {
    Require(PlainForShell(text));
  }
}

void CheckRelay(std::string_view text) {
  if (const auto relay = ParseRelayFile(text)) {
    Require(IsRelayUrl(relay->url) && IsRelayKey(relay->key) && RelayBase(relay->url) == relay->url);
  }
  const std::vector<std::string_view> headers = Split(text, '\n');
  if (headers.size() < 3) {
    return;
  }
  constexpr std::size_t kMost = std::size_t{32} * 1024 * 1024;
  if (const auto plan = ParseRelayPlan(headers[0], headers[1], headers[2], kMost)) {
    // Pieces enough for all of it and none to spare: each is asked for and put in its place.
    Require(plan->count >= 1 && plan->count <= kMaxRelayPieces && plan->size <= kMost && plan->chunk > 0);
    Require((plan->count - 1) * plan->chunk < plan->size && plan->size <= plan->count * plan->chunk);
    (void)RelayChunkPath(*plan, plan->count - 1);
  }
}

void CheckWarp(std::string_view text) {
  const std::string key(43, 'A');
  if (const auto account = ParseWarpRegistration(text, key + "=")) {
    // Kept in tray.json and read back it is the same device.
    const nlohmann::json kept = WarpToJson(*account);
    const auto back = WarpFromJson(kept);
    Require(back && WarpToJson(*back) == kept);
    Require(WarpEndpoint(*account, "warp", "").is_object());
  }
  (void)WarpDeviceIn(text);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  CheckHellos({data, size});
  CheckAgent(text);
  CheckSsh(text);
  CheckOwnServer(text);
  CheckAddresses(text);
  CheckRelay(text);
  CheckWarp(text);
  if (const auto title = ParseProfileTitle(text)) {
    Require(!title->empty() && CleanProfileName(*title) == *title);
  }
  return 0;
}
