# Security

Sovereign runs a Windows service as SYSTEM, holds the keys to your servers and decides what leaves
the machine, so a security problem in it matters more than a bug. Please report one privately:
**[Report a vulnerability](https://github.com/sovereignbrains-usa/Sovereign/security/advisories/new)**
(GitHub's private reporting), not in a public issue.

What counts, for example:

- traffic leaving past the tunnel while the kill switch should hold it, or the closed local network
  letting something through;
- anything a local user without admin rights can make the service do through its pipe
  (`\\.\pipe\sovereign-control`) beyond what the tray asks of it;
- keys, passwords or subscription links where they shouldn't be: logs, reports, the ETW recording,
  files readable by other users;
- the updater taking an installer that isn't the release's (how it decides is below);
- a subscription, a config or a share link that crashes the tray or the service, or makes them run
  something.

Only the latest release is fixed; the tray updates itself to it. Please say which version you saw it
on (the bottom of the settings, «Sovereign 0.x.y») and how to reproduce it, and give a reasonable
time for a fix before publishing.

## How a release is trusted

The installers aren't Authenticode-signed, so Windows SmartScreen may warn about one downloaded by
hand. What the tray trusts when it updates is a signature of its own: a release is described in
`update.json` (its version, the installer's size and sha256, the places of the next release), signed
with ECDSA P-256. The tray fetches that file from GitHub or a mirror, but takes it only if one of the
two release keys built into it signed it (`kUpdateKeys` in `src/tray/update.h`): the first signs in
the release workflow, the second is kept offline for when the first is lost or leaked. The
installer is then checked against the signed size and sha256, whoever served it. A tray older than
0.6.3 checks only the release's `.sha256` on GitHub. To check an installer by hand, compare
`Get-FileHash Sovereign-Setup-<version>.exe` with the release's `.sha256`.
