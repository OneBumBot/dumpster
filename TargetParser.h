//
// Created by onebumbot on 29.10.2025.
//

#ifndef DUMPSTER_TARGETPARSER_H
#define DUMPSTER_TARGETPARSER_H



#include <string>
#include <vector>

struct Target{
    std::string_view proc_name;
    std::string_view source;
    std::vector<pid_t> pids;
    std::vector<std::string> regexes;
};


class TargetParser {

public:
    std::vector<Target> init_default_targest();

    void get_targets_pids(std::vector<Target>& targets);

    void dump_targets(const std::vector<Target>& targets);

};
#endif //DUMPSTER_TARGETPARSER_H
