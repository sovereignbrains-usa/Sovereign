// REALITY's site next to a server from a console, the tray's own scan (sni_scan.h) as an install
// runs it: by hand, not a ctest. Windows' own TLS (Schannel), nothing beside this exe.
//
//   sni-probe <server address or name> [how many good ones are enough, 1 by default]
//   sni-probe --one <address or name> [SNI and the name the certificate is for]
//
// The first prints the scan's progress now and then, its install.log lines, the sites and the line
// for the script; the second asks one site as the scan does and prints what it saw. Only TLS
// handshakes to the server's neighbours: nothing on the server itself.

#include <cstddef>
#include <exception>
#include <iostream>
#include <string>
#include <string_view>

#include "own_flow.h"
#include "sni_scan.h"

namespace {

std::string_view ReachedText(sovereign::tray::Reached reached) {
  switch (reached) {
    case sovereign::tray::Reached::Nothing:
      return "nothing";
    case sovereign::tray::Reached::Tcp:
      return "tcp";
    case sovereign::tray::Reached::Tls13:
      return "tls 1.3 x25519";
    case sovereign::tray::Reached::H2:
      return "h2";
    case sovereign::tray::Reached::Trusted:
      return "trusted";
  }
  return "?";
}

int One(const std::string& address, const std::string& name) {
  const sovereign::tray::Probe probe = sovereign::tray::ProbeSite(address, name);
  std::cout << "origin: " << probe.origin << "\n";
  std::cout << "ip: " << probe.ip << "\n";
  if (!probe.resolved.empty()) {
    std::cout << "resolved:";
    for (const std::string& ip : probe.resolved) {
      std::cout << " " << ip;
    }
    std::cout << "\n";
  }
  std::cout << "reached: " << ReachedText(probe.reached) << "\n";
  std::cout << "names:";
  for (const std::string& certName : probe.names) {
    std::cout << " " << certName;
  }
  std::cout << "\n";
  if (!probe.why.empty()) {
    std::cout << "why: " << probe.why << "\n";
  }
  return probe.reached == sovereign::tray::Reached::Trusted ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    if (argc < 2) {
      std::cerr << "usage: sni-probe <server> [want]\n       sni-probe --one <address|name> [name]\n";
      return 2;
    }
    if (std::string_view(argv[1]) == "--one") {
      if (argc < 3) {
        std::cerr << "usage: sni-probe --one <address|name> [name]\n";
        return 2;
      }
      return One(argv[2], argc > 3 ? argv[3] : "");
    }
    const std::string host = argv[1];
    const std::size_t want = argc > 2 ? static_cast<std::size_t>(std::stoul(argv[2])) : 1;
    int lastShown = -1;
    const sovereign::tray::SniScan scan =
        sovereign::tray::ScanNeighbours(host, want, [&lastShown](const sovereign::tray::SniProgress& progress) {
          const int step = progress.total > 0 ? progress.checked * 4 / progress.total : 0;
          if (step != lastShown || progress.checked == progress.total) {
            lastShown = step;
            std::cout << "  .. " << sovereign::tray::ProgressText(progress) << "\n";
          }
          return true;
        });
    for (const std::string& line : scan.log) {
      std::cout << line << "\n";
    }
    std::cout << "summary: " << sovereign::tray::ScanSummary(scan) << "\n";
    std::cout << "line: " << sovereign::tray::WithSni("ADDR=" + host + " sh -s", scan.domains, scan.net) << "\n";
    return scan.problem.empty() ? 0 : 1;
  } catch (const std::exception& e) {
    std::cerr << "unexpected exception: " << e.what() << "\n";
    return 1;
  }
}
