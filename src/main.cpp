#include "macho/parser.hpp"

#include <iostream>

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: macho-inspect <Mach-O file>\n";
        return 2;
    }

    return macho::inspect_file(argv[1], std::cout, std::cerr) ? 0 : 1;
}
