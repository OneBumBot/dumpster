#include <spdlog/spdlog.h>

#include "TargetParser.h"
#include "Scanner.h"

int main() {

    TargetParser tParser{};
    Scanner scanner{};

    std::vector<Target> targets {{".+", "[ALL PIDS]", {},
                                  {}}};
    tParser.get_targets_pids(targets);
    tParser.dump_targets(targets);
    scanner.process_targets(targets);

    return 0;

}