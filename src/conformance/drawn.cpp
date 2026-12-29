#include "drawn.h"

#include <algorithm>
#include <cstddef>
#include <format>
#include <set>

namespace sovereign::conformance {

std::vector<std::string> Repeated(std::span<const std::vector<DrawnField>> runs) {
  std::vector<std::string> out;
  if (runs.empty()) {
    return out;
  }
  for (const DrawnField& field : runs.front()) {
    std::size_t seen = 0;
    std::set<std::vector<std::uint8_t>> values;
    for (const std::vector<DrawnField>& run : runs) {
      const auto it = std::ranges::find(run, field.name, &DrawnField::name);
      if (it != run.end()) {
        ++seen;
        values.insert(it->value);
      }
    }
    if (seen > 1 && (field.mayRepeat ? values.size() == 1 : values.size() < seen)) {
      out.push_back(std::format("{}: {} different in {} connections", field.name, values.size(), seen));
    }
  }
  return out;
}

}  // namespace sovereign::conformance
