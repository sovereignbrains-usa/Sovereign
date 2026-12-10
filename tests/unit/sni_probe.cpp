// REALITY's site next to a server from a console, the tray's own scan (sni_scan.h) as an install
// runs it: by hand, not a ctest. realitlscanner.exe has to be beside this exe.
//
//   sni-probe <server address or name> [how many good ones are enough, 1 by default]
//
// Prints the scan's progress now and then, its install.log lines, the sites and the line for the
// script. Only TLS handshakes to the server's neighbours: nothing on the server itself.

#include <cstddef>
#include <exception>
#include <iostream>
#include <string>

#include "own_flow.h"
#include "sni_scan.h"

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape) - see the catch below
  try {
    if (argc < 2) {
      std::cerr << "usage: sni-probe <server> [want]\n";
      return 2;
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
