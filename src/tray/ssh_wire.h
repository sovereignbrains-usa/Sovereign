#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The client's own ssh key as ssh sees it, apart from Win32 (ssh_agent.h holds the key and the
// pipe): RFC 4251's strings and mpints, RFC 5656's ecdsa-sha2-nistp256 key and signature, the
// agent's messages (draft-miller-ssh-agent) - unit-tested in tests/unit/ssh_probe_test.cpp.

namespace sovereign::tray {

inline constexpr std::string_view kOwnKeyType = "ecdsa-sha2-nistp256";
// The agent's comment for the client's key: the name ssh -v gives a key from an agent, so the one
// own_flow.h's ParseAuthLog reads.
inline constexpr std::string_view kOwnKeyComment = "Sovereign";

// The agent's messages the client's agent knows: the rest goes on to the user's own agent.
inline constexpr std::uint8_t kAgentFailure = 5;
inline constexpr std::uint8_t kAgentRequestIdentities = 11;
inline constexpr std::uint8_t kAgentIdentitiesAnswer = 12;
inline constexpr std::uint8_t kAgentSignRequest = 13;
inline constexpr std::uint8_t kAgentSignResponse = 14;

// A message's most: ssh's own agent takes 256 KB.
inline constexpr std::uint32_t kAgentMaxMessage = 256 * 1024;

// The length (4 bytes, big-endian), then the bytes.
std::string SshString(std::string_view bytes);

// A big-endian unsigned number as an mpint: leading zeros dropped, a zero put before a high bit.
std::string SshMpint(std::string_view number);

// The key's blob from its point (0x04, X, Y: 65 bytes); "" for anything else.
std::string EcdsaKeyBlob(std::string_view point);

// The signature's blob from r and s (32 bytes each, one after the other, as CNG signs); "" for anything else.
std::string EcdsaSignatureBlob(std::string_view rs);

// "ecdsa-sha2-nistp256 AAAA... sovereign": the line for authorized_keys; "" for a blob that isn't one.
std::string AuthorizedKeyLine(std::string_view blob);

struct AgentIdentity {
  std::string blob;
  std::string comment;
};

struct AgentSignRequest {
  std::string blob;  // the key to sign with
  std::string data;
  std::uint32_t flags = 0;
};

// A message is its type and its body, as it comes after the length; these read and make them.
std::optional<AgentSignRequest> ParseSignRequest(std::string_view message);
std::optional<std::vector<AgentIdentity>> ParseIdentitiesAnswer(std::string_view message);
std::string IdentitiesAnswer(const std::vector<AgentIdentity>& identities);
std::string SignResponse(std::string_view signature);
std::string AgentFailureMessage();

}  // namespace sovereign::tray
