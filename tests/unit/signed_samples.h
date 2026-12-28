#pragma once

#include <string_view>

namespace sovereign::test {

// update.json for the 9-byte sample, as tools/release/sign-update.ps1 writes it, including the
// trailing newline. The primary and the spare are kUpdateKeys; the test key is not.
inline constexpr std::string_view kSignedByPrimary =
    R"upd({"signed":"{\"version\":\"0.2.0\",\"size\":9,\"sha256\":\"9c0d294c05fc1d88d698034609bb81c0c69196327594e4c69d2915c80fd9850c\",\"page\":\"https://github.com/sovereignbrains-usa/Sovereign/releases/tag/v0.2.0\",\"urls\":[\"https://github.com/sovereignbrains-usa/Sovereign/releases/download/v0.2.0/Sovereign-Setup-0.2.0.exe\",\"https://updates.packetlab.tech/v0.2.0/Sovereign-Setup-0.2.0.exe\"],\"sources\":[\"https://github.com/sovereignbrains-usa/Sovereign/releases/latest/download/update.json\",\"https://updates.packetlab.tech/update.json\"]}","signature":"0694e708cad2535d815f59951e53a86d280957b88c5fc4d41b7ad308508d5a61ab92039c9ac05e67e44152ae1f4a40c18f29ff16f3a5febb4e595014da01a042"})upd"
    "\n";
inline constexpr std::string_view kSignedBySpare =
    R"upd({"signed":"{\"version\":\"0.2.0\",\"size\":9,\"sha256\":\"9c0d294c05fc1d88d698034609bb81c0c69196327594e4c69d2915c80fd9850c\",\"page\":\"https://github.com/sovereignbrains-usa/Sovereign/releases/tag/v0.2.0\",\"urls\":[\"https://github.com/sovereignbrains-usa/Sovereign/releases/download/v0.2.0/Sovereign-Setup-0.2.0.exe\",\"https://updates.packetlab.tech/v0.2.0/Sovereign-Setup-0.2.0.exe\"],\"sources\":[\"https://github.com/sovereignbrains-usa/Sovereign/releases/latest/download/update.json\",\"https://updates.packetlab.tech/update.json\"]}","signature":"70e0cfca745c06925a58b234ef9d29603161a4d8c52222f8481c0e4cf3d5dbf1c27ebe918f426323eed85b7ace0eb58c5aa2af0ff2c5f725d11163822dae54c6"})upd"
    "\n";
inline constexpr std::string_view kSignedByTest =
    R"upd({"signed":"{\"version\":\"0.2.0\",\"size\":9,\"sha256\":\"9c0d294c05fc1d88d698034609bb81c0c69196327594e4c69d2915c80fd9850c\",\"page\":\"https://github.com/sovereignbrains-usa/Sovereign/releases/tag/v0.2.0\",\"urls\":[\"https://github.com/sovereignbrains-usa/Sovereign/releases/download/v0.2.0/Sovereign-Setup-0.2.0.exe\",\"https://updates.packetlab.tech/v0.2.0/Sovereign-Setup-0.2.0.exe\"],\"sources\":[\"https://github.com/sovereignbrains-usa/Sovereign/releases/latest/download/update.json\",\"https://updates.packetlab.tech/update.json\"]}","signature":"835e5eae1055cf11a31be044af229461cf366b4d50143a461f9293b45bd401bf4dfe82bbb691d7f7f1e1c775fb4a456941eb18cceac41844a2aaf649548fb588"})upd"
    "\n";
inline constexpr std::string_view kTestKey =
    "8b6adc5c59b9e753354ce8322d9dd570b6cad43d19d05ffd4de682a4836381bf"
    "03be33cbf2024da6f762b30c7f446f32d5c9f16b411728211837fc921edf3c22";

}  // namespace sovereign::test
