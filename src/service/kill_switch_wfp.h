#pragma once

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "kill_switch.h"

// The kill switch over the Windows Filtering Platform (kill_switch.h says
// what it lets through): persistent filters at ALE_AUTH_CONNECT and
// ALE_AUTH_RECV_ACCEPT (IPv4, IPv6) in a sublayer of Sovereign's own, under a
// provider of its own - so they outlive the service process and a reboot, and
// nothing else's permits outweigh them. The filters have fixed keys, so a
// replacement is a delete and an add in one transaction: never a moment with
// none, never a mix. The first filter's provider data keeps the settings they
// were made from (Kept).
// Needs admin rights: the service runs as SYSTEM.

namespace sovereign::service {

class WfpKillSwitch final : public IKillSwitch {
 public:
  // `corePath`: sovereign-core.exe's full path - its connections pass.
  explicit WfpKillSwitch(std::wstring corePath);

  [[nodiscard]] std::string Apply(const std::vector<KillSwitchRule>& rules, const std::string& kept) override;
  std::optional<bool> Active() override;
  std::optional<std::string> Kept() override;

 private:
  std::wstring corePath_;
};

// The local network's lock with the VPN off, and the internet's over a restart
// of the box (kill_switch.h, ILanGuard) - an instance each - in a
// dynamic session of the filtering engine: everything added in one goes when
// the session ends, and a session ends with the process that opened it - this
// service, however it goes. The client's end is watched for besides: the
// moment its process is over the session is closed. A new Hold is a new
// session put up beside the old one, which goes after - never a moment with
// none. A provider and a sublayer of its own for each: what's dynamic can't
// refer to another session's, and the kill switch's are persistent.
class WfpLanGuard final : public ILanGuard {
 public:
  // `corePath`: sovereign-core.exe's full path, for rules that let its
  // connections through - the restart's; the local network's lock has none.
  explicit WfpLanGuard(std::wstring corePath = {});
  ~WfpLanGuard() override;
  WfpLanGuard(const WfpLanGuard&) = delete;
  WfpLanGuard& operator=(const WfpLanGuard&) = delete;
  WfpLanGuard(WfpLanGuard&&) = delete;
  WfpLanGuard& operator=(WfpLanGuard&&) = delete;

  [[nodiscard]] std::string Hold(const std::vector<KillSwitchRule>& rules, ProcessRef holder,
                                 std::optional<std::chrono::milliseconds> limit) override;
  void Release() override;
  bool Holding() override;

 private:
  struct Session;
  std::wstring corePath_;
  std::unique_ptr<Session> session_;
};

// Lifts the kill switch, whatever state the service is in (--uninstall,
// --unblock). Empty on success, including when there was nothing to lift.
[[nodiscard]] std::string RemoveKillSwitch();

}  // namespace sovereign::service
