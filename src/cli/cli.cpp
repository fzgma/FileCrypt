#include "cli.hpp"
#include "commands/commands.hpp"
#include "help.hpp"
#include <filecrypt/crypto/crypto.hpp>
#include <print>
#include <stdexcept>
#include <string_view>

namespace filecrypt::cli {
/// 分派完整或简写命令并将失败转换为非零退出码。
int run(int argc, char** argv) {
    try {
        if (argc >= 2 && std::string_view(argv[1]) == "help") {
            if (argc > 3) throw std::invalid_argument("用法：filecrypt help [完整命令名|limits]");
            filecrypt::cli::print_help(argc == 3 ? std::string_view(argv[2]) : std::string_view{});
            return 0;
        }
        if (argc >= 2 && std::string_view(argv[1]) == "-h") {
            if (argc != 2) throw std::invalid_argument("-h 只用于总览；详细帮助请使用 help <完整命令名>");
            filecrypt::cli::print_help();
            return 0;
        }
        if (argc == 1) {
            filecrypt::cli::print_help();
            return 0;
        }
        if (argc >= 2 && (std::string_view(argv[1]) == "password" || std::string_view(argv[1]) == "-g")) {
            filecrypt::cli::generate_password_command(argc, argv);
            return 0;
        }
        if (argc < 3) {
            filecrypt::cli::print_help();
            return 1;
        }
        const std::string_view command = argv[1];
        if (command == "info" || command == "-i") {
            return info_file(argc, argv);
        } else if (command == "verify" || command == "-v") {
            verify_file(argc, argv);
        } else if (command == "rekey" || command == "-r") {
            rekey_file(argc, argv);
        } else if (command == "sample") {
            generate_sample(argc, argv);
        } else if (command == "encrypt" || command == "-e" || command == "decrypt" || command == "-d") {
            crypt_file(command == "encrypt" || command == "-e", argc, argv);
        } else {
            throw std::invalid_argument("未知命令或多余参数，请使用 help 或 -h 查看用法");
        }
        return 0;
    } catch (const filecrypt::crypto::AuthenticationError&) {
        std::println(stderr, "错误：密码错误或文件已被篡改，未提交解密输出。");
        return 1;
    } catch (const std::exception& error) {
        std::println(stderr, "错误：{}", error.what());
        return 1;
    }
}

} // namespace filecrypt::cli
