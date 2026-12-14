#pragma once

#include <iosfwd>
#include <string>

namespace macho {

// Inspect a 32-bit Mach-O file without loading or executing it.
// Returns true when the file is a structurally valid 32-bit Mach-O image.
bool inspect_file(const std::string& path, std::ostream& out, std::ostream& err);

} // namespace macho
