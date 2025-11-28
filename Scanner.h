//
// Created by onebumbot on 30.10.2025.
//

#ifndef DUMPSTER_SCANNER_H
#define DUMPSTER_SCANNER_H

#include <vector>
#include <string>

#include "TargetParser.h"
#include "UserParser.h"

struct MemoryRegion {
    unsigned long start;
    unsigned long end;
    std::string permissions;
};


class Scanner {

private:
    bool check_user_hash;

    std::vector<MemoryRegion> parse_maps(pid_t pid);

    std::optional<std::vector<char>> dump_region(pid_t pid, const MemoryRegion &region);

    std::vector<std::string> extract_strings(const std::vector<char> &data, size_t min_length = 4);

    std::vector<User> users;


public:
    void process_targets(std::vector<Target> &targets);

    explicit Scanner(bool check_user_hash = false) {
        this->check_user_hash = check_user_hash;
    }
};


#endif //DUMPSTER_SCANNER_H
