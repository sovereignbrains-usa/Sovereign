#pragma once

#include <memory>
#include <string>

// The client's own ssh key ("Свой сервер", own_flow.h) and the agent ssh gets it through.
//
// The key is never a file: an ECDSA P-256 key in Windows' key storage (CNG), not exportable - in
// the TPM (Microsoft Platform Crypto Provider) where there is one, else in the user's software
// storage (DPAPI under the user's logon, the private half handled by LSA's key isolation). Neither
// the client nor anything else running as the user can read it out: signing with it is all there is.
//
// ssh signs with it through an agent of the tray's own, one per ssh run: a named pipe with a random
// name, the user's alone (that ssh's SSH_AUTH_SOCK), answering only the process it was told of
// (Admit). The user's own agent (their SSH_AUTH_SOCK, else Windows' ssh-agent service) stays in the
// way: what isn't the client's key goes on to it, so its keys are offered as before.

namespace sovereign::tray {

// Where the key is kept: its name in the storage, the TPM tried first or not (tests: not).
struct KeyPlace {
  std::wstring name = L"Sovereign SSH";
  bool tpm = true;
};

// The key's public blob (ssh_wire.h EcdsaKeyBlob); `make`: made first when there's none.
// "": none, or it couldn't be made.
std::string OwnKeyBlob(const KeyPlace& place, bool make);

// The key taken out of the storage (tests; the uninstall). False: it wasn't there.
bool DeleteOwnKey(const KeyPlace& place);

// The tray started with this deletes the key and quits (installer/sovereign.iss: an uninstall that
// takes the settings too - the key isn't a file in them, the folder going doesn't take it).
inline constexpr wchar_t kForgetKeyArg[] = L"--forget-ssh-key";

class SshAgent {
 public:
  explicit SshAgent(KeyPlace place = {});
  ~SshAgent();
  SshAgent(const SshAgent&) = delete;
  SshAgent& operator=(const SshAgent&) = delete;
  SshAgent(SshAgent&&) = delete;
  SshAgent& operator=(SshAgent&&) = delete;

  // \\.\pipe\sovereign-agent-<random>: for SSH_AUTH_SOCK. "": the pipe couldn't be made.
  [[nodiscard]] const std::wstring& Pipe() const;

  // The one process answered (the ssh started, by its id). A process connecting before it's
  // known waits for it, 10 s at most; any other is cut off unanswered.
  void Admit(unsigned long processId);

 private:
  struct State;
  std::unique_ptr<State> state_;
};

}  // namespace sovereign::tray
