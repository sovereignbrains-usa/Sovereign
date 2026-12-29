#pragma once

// The other half of the canonical form: what it masks is masked because a
// client draws it anew for each connection, and a value that stays the same is
// a mark an observer knows the client by - one the comparison with the golden
// flight can't see, as it looks at everything but these bytes. So the harness
// also asks of its runs that they differ where they are said to.

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace sovereign::conformance {

// One value a client draws per connection.
struct DrawnField {
  std::string name;
  std::vector<std::uint8_t> value;
  // Drawn from so few values that two connections may agree by chance (GREASE,
  // an order, a one-byte id): only all of them agreeing says anything.
  // Otherwise no two may.
  bool mayRepeat = false;
};

// What repeats among the connections of one client, a line for each field;
// empty if every one was drawn anew. A field is looked up by its name, and one
// that only a single run has is passed over.
std::vector<std::string> Repeated(std::span<const std::vector<DrawnField>> runs);

}  // namespace sovereign::conformance
