//
// Created by onebumbot on 27.10.2025.
//

#include "UserParser.h"


#include <spdlog/spdlog.h>
#include <fstream>
#include <ranges>
#include <crypt.h>

bool UserParser::check_if_user_is_valid(std::string_view line) {

    size_t pos = line.find(':');
    if (pos == std::string_view::npos) {
        spdlog::error("Invalid User Line");
        return false;
    }
    if (line[pos + 1] == '$') {
        return true;
    }

    return false;
}

int32_t UserParser::count_users_in_file(std::ifstream &file) {
    int32_t n = 0;

    std::string line;
    while (std::getline(file, line)) {
        if (check_if_user_is_valid(line)) {
            n += 1;
        }
    }

    return n;
}

std::optional<std::vector<User>> UserParser::parse_users_from_file(std::ifstream &file, int32_t user_count) {
    std::vector<User> users;
    int32_t current_user = 0;

    std::string line;
    while (std::getline(file, line)) {
        if (current_user > user_count) {
            spdlog::error("Incorrect user amount. Expected: {}, actual: {} ", user_count, current_user);
            return std::nullopt;
        }

        size_t index = line.find(':');

        if (index == std::string::npos) {
            continue;
        }

        std::string name = line.substr(0, index);;
        line = line.substr(index + 1);

        if (line[0] != '$') {
            continue;
        }

        size_t id_salt_hash_index = line.find(':');

        if (id_salt_hash_index == std::string::npos) {
            spdlog::warn("User {} may be corrupted", name);
            continue;
        }
        line = line.substr(1, id_salt_hash_index - 1);

        auto id_salt_hash_tokens = line | std::views::split('$');

        std::vector<std::string> token_vector;

        for (auto const &token: id_salt_hash_tokens) {
            token_vector.emplace_back(token.begin(), token.end());
        }

        std::string alt_str = token_vector[0];
        AlgType alg;

        if (alt_str == "y") {
            alg = YESCRYPT;
        } else {
            alg = UNDEFINED;
        }

        User user;
        user.name = name;
        user.algType = alg;
        user.id = token_vector[0];
        switch (alg) {
            case YESCRYPT:
            case GOSTYESCRYPT:
                user.params = "$" + token_vector[1];
                user.salt = token_vector[2];
                user.hash = token_vector[3];
                break;
            default:
                user.params = "";
                user.salt = token_vector[1];
                user.hash = token_vector[2];
                break;
        }

        users.emplace_back(user);
        ++current_user;
    }


    if (current_user < user_count) {
        spdlog::error("Incorrect user amount. Expected: {}, actual: {} ", user_count, current_user);
        return std::nullopt;
    }
    return users;
}

std::optional<std::vector<User>> UserParser::get_users_from_shadows() {

    std::ifstream file("/etc/shadow");

    if (file.is_open()) {
        int32_t n = count_users_in_file(file);
        file.clear();
        file.seekg(0);
        if (n == 0) {
            spdlog::error("No valid users in system!");
            return std::nullopt;
        }

        spdlog::info("Found {} users", n);

        std::optional<std::vector<User>> users = parse_users_from_file(file, n);
        file.close();
        if (users.has_value()) {
            return users;
        } else {
            return std::nullopt;
        }


    } else {
        spdlog::error("Cannot open /etc/shadow");
        file.close();
        return std::nullopt;
    }

}

void UserParser::check_for_user_hash(std::vector<User> users, std::string &line) {

    char *str_hash = nullptr;
    for (const User &user: users) {
        std::string formatter = std::format("${}{}${}", user.id, user.params, user.salt);
        const char *id_param_salt = formatter.c_str();
        str_hash = crypt(line.c_str(), id_param_salt);
        if (str_hash == nullptr) {
            spdlog::error("crypt failed string: {}, salt: {}", line, user.salt);
            continue;
        }

        if (strstr(str_hash, user.hash.c_str()) != nullptr) {
            spdlog::info("Found. {}:{}", user.name, line);
        }


    }

}
