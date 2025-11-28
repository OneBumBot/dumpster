//
// Created by onebumbot on 30.10.2025.
//

#include <spdlog/spdlog.h>
#include <fcntl.h>
#include <unistd.h>

#include "config.h"
#include "Scanner.h"

void Scanner::process_targets(std::vector<Target> &targets) {
    UserParser uParser{};

    if(this->check_user_hash) {
        auto users_opt = uParser.get_users_from_shadows();

        if (!users_opt.has_value()) {
            spdlog::error("Failed to parse /etc/shadow");
        }

        this->users = users_opt.value();
    }
    for (const auto &target: targets) {
        if (!target.pids.empty()) {
            spdlog::info("Searching: {} {}", target.source, target.proc_name);

            for (pid_t p: target.pids) {
                auto regions = parse_maps(p);
                if (regions.empty()) {
                    spdlog::error("Failed to process pid {}", p);
                    continue;
                }

                std::vector<std::string> strings;

                for (const MemoryRegion& region: regions){
                    auto chars = dump_region(p, region);
                    if(!chars.has_value()){
                        spdlog::error("Cannot process region 0x{:x} - 0x{:x} for target {}", region.start, region.end, target.proc_name);
                        continue;
                    }
                    auto reg_strings = extract_strings(chars.value(), 4);
                    if(this->check_user_hash) {
                        for (std::string str: reg_strings) {
                            uParser.check_for_user_hash(this->users, str);
                        }
                    }
                }
            }
        }
    }
}



std::vector<MemoryRegion> Scanner::parse_maps(pid_t pid) {
    std::vector<MemoryRegion> regions;
    std::string maps_path = "/proc/" + std::to_string(pid) + "/maps";
    std::ifstream maps_file(maps_path);
    std::string line;

    if(!maps_file.is_open()){
        spdlog::error("Can not open {}", maps_path);
        return regions;
    }

    while (std::getline(maps_file, line)) {
        std::istringstream iss(line);
        std::string addr_range, perms;
        iss >> addr_range >> perms;
#ifdef DEBUG
        spdlog::warn("Address length: {}", addr_range);
        spdlog::warn("Permissions: {}", perms);
#endif
        if (perms[0] == 'r' && perms[2] != 'x') {
            MemoryRegion region;
            size_t dash_pos = addr_range.find('-');
            region.start = std::stoul(addr_range.substr(0, dash_pos), nullptr, 16);
            region.end = std::stoul(addr_range.substr(dash_pos + 1), nullptr, 16);
            region.permissions = perms;
            regions.push_back(region);
        }
    }
    return regions;
}


std::vector<std::string> Scanner::extract_strings(const std::vector<char> &data, size_t min_length) {
    std::vector<std::string> strings;
    std::string current;

    for (char c : data) {
        if (std::isprint(static_cast<unsigned char>(c)) || c == '\t' || c == '\n') {
            current += c;
        } else {
            if (current.length() >= min_length) {
                strings.push_back(current);
            }
            current.clear();
        }
    }

    if (current.length() >= min_length) {
        strings.push_back(current);
    }

    return strings;
}

std::optional<std::vector<char>> Scanner::dump_region(pid_t pid, const MemoryRegion &region) {
    std::vector<char> buffer{};
    std::string mem_path = "/proc/" + std::to_string(pid) + "/mem";
    int mem_fd = open(mem_path.c_str(), O_RDONLY);

    if (mem_fd == -1) {
        spdlog::error("Cannot open {}", mem_path);
        return std::nullopt;
    }

    size_t size = region.end - region.start;
    buffer.resize(size);

    if (lseek(mem_fd, region.start, SEEK_SET) == -1) {
        close(mem_fd);
        return std::nullopt;
    }

    ssize_t bytes_read = read(mem_fd, buffer.data(), size);
    close(mem_fd);

    if (bytes_read <= 0) {
        return std::nullopt;
    }

    buffer.resize(bytes_read);
    return buffer;
}




