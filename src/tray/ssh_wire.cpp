#include "ssh_wire.h"

#include <cstddef>

#include "base64.h"

namespace sovereign::tray {

namespace {

// Reads strings and numbers off a message, failing once and for good on the first that isn't there.
class Reader {
 public:
  explicit Reader(std::string_view data) : rest_(data) {}

  std::optional<std::uint32_t> Number() {
    if (rest_.size() < 4) {
      return std::nullopt;
    }
    std::uint32_t n = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      n = (n << 8) | static_cast<std::uint8_t>(rest_[i]);
    }
    rest_.remove_prefix(4);
    return n;
  }

  std::optional<std::string_view> String() {
    const auto size = Number();
    if (!size || *size > rest_.size()) {
      return std::nullopt;
    }
    const std::string_view out = rest_.substr(0, *size);
    rest_.remove_prefix(*size);
    return out;
  }

  std::optional<std::uint8_t> Byte() {
    if (rest_.empty()) {
      return std::nullopt;
    }
    const auto b = static_cast<std::uint8_t>(rest_.front());
    rest_.remove_prefix(1);
    return b;
  }

  [[nodiscard]] bool Done() const { return rest_.empty(); }

 private:
  std::string_view rest_;
};

void PutNumber(std::string& out, std::uint32_t n) {
  out.push_back(static_cast<char>((n >> 24) & 0xFF));
  out.push_back(static_cast<char>((n >> 16) & 0xFF));
  out.push_back(static_cast<char>((n >> 8) & 0xFF));
  out.push_back(static_cast<char>(n & 0xFF));
}

}  // namespace

std::string SshString(std::string_view bytes) {
  std::string out;
  out.reserve(4 + bytes.size());
  PutNumber(out, static_cast<std::uint32_t>(bytes.size()));
  out.append(bytes);
  return out;
}

std::string SshMpint(std::string_view number) {
  while (!number.empty() && number.front() == '\0') {
    number.remove_prefix(1);
  }
  std::string body;
  if (!number.empty() && (static_cast<std::uint8_t>(number.front()) & 0x80) != 0) {
    body.push_back('\0');
  }
  body.append(number);
  return SshString(body);
}

std::string EcdsaKeyBlob(std::string_view point) {
  if (point.size() != 65 || point.front() != '\x04') {
    return {};
  }
  return SshString(kOwnKeyType) + SshString("nistp256") + SshString(point);
}

std::string EcdsaSignatureBlob(std::string_view rs) {
  if (rs.size() != 64) {
    return {};
  }
  return SshString(kOwnKeyType) + SshString(SshMpint(rs.substr(0, 32)) + SshMpint(rs.substr(32)));
}

std::string AuthorizedKeyLine(std::string_view blob) {
  Reader reader(blob);
  const auto type = reader.String();
  const auto curve = reader.String();
  const auto point = reader.String();
  if (!type || *type != kOwnKeyType || !curve || *curve != "nistp256" || !point || point->size() != 65 ||
      !reader.Done()) {
    return {};
  }
  return std::string(kOwnKeyType) + " " + base64::Encode(blob) + " sovereign";
}

std::optional<AgentSignRequest> ParseSignRequest(std::string_view message) {
  Reader reader(message);
  const auto type = reader.Byte();
  if (!type || *type != kAgentSignRequest) {
    return std::nullopt;
  }
  const auto blob = reader.String();
  const auto data = reader.String();
  const auto flags = reader.Number();
  if (!blob || !data || !flags || !reader.Done()) {
    return std::nullopt;
  }
  return AgentSignRequest{std::string(*blob), std::string(*data), *flags};
}

std::optional<std::vector<AgentIdentity>> ParseIdentitiesAnswer(std::string_view message) {
  Reader reader(message);
  const auto type = reader.Byte();
  const auto count = reader.Number();
  if (!type || *type != kAgentIdentitiesAnswer || !count || *count > message.size() / 8) {
    return std::nullopt;
  }
  std::vector<AgentIdentity> identities;
  identities.reserve(*count);
  for (std::uint32_t i = 0; i < *count; ++i) {
    const auto blob = reader.String();
    const auto comment = reader.String();
    if (!blob || !comment) {
      return std::nullopt;
    }
    identities.push_back({std::string(*blob), std::string(*comment)});
  }
  if (!reader.Done()) {
    return std::nullopt;
  }
  return identities;
}

std::string IdentitiesAnswer(const std::vector<AgentIdentity>& identities) {
  std::string out(1, static_cast<char>(kAgentIdentitiesAnswer));
  PutNumber(out, static_cast<std::uint32_t>(identities.size()));
  for (const AgentIdentity& identity : identities) {
    out += SshString(identity.blob);
    out += SshString(identity.comment);
  }
  return out;
}

std::string SignResponse(std::string_view signature) {
  return std::string(1, static_cast<char>(kAgentSignResponse)) + SshString(signature);
}

std::string AgentFailureMessage() { return std::string(1, static_cast<char>(kAgentFailure)); }

}  // namespace sovereign::tray
