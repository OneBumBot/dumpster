//
// Created by onebumbot on 27.10.2025.
//

#ifndef DUMPSTER_USERPARSER_H
#define DUMPSTER_USERPARSER_H

#include <string>
#include <optional>
#include <vector>
#include <fstream>

enum AlgType {
    YESCRYPT,
    GOSTYESCRYPT,
    UNDEFINED
};

struct User {
    std::string name;
    AlgType algType;
    std::string id;
    std::string salt;
    std::string params;
    std::string hash;
};


class UserParser {

public:
    bool check_if_user_is_valid(std::string_view line);

    int32_t count_users_in_file(std::ifstream &file);

    std::optional<std::vector<User>> parse_users_from_file(std::ifstream &file, int32_t user_count);

    std::optional<std::vector<User>> get_users_from_shadows();

    void check_for_user_hash(std::vector<User> users, std::string &line);
};


#endif //DUMPSTER_USERPARSER_H
