#include "cli.hpp"
#include "commands/commands.hpp"
#include "help.hpp"
#include <filecrypt/crypto/crypto.hpp>
#include <filecrypt/error.hpp>
#include <filecrypt/io/file.hpp>
#include <filecrypt/progress.hpp>
#include <system_error>
#include "../utils/console.hpp"
#ifdef _WIN32
#include "win32_access.hpp"
#endif
#include <stdexcept>
#include <string_view>

namespace filecrypt::cli {
namespace {
int failure(ErrorCode code, std::string_view detail) {
    const char* category = "操作失败";
    switch (code) {
    case ErrorCode::invalid_argument: category = "参数不合法"; break;
    case ErrorCode::invalid_format: category = "文件结构不合法"; break;
    case ErrorCode::unsupported_format: category = "不支持的格式"; break;
    case ErrorCode::authentication_failed:
        console::println(stderr, "错误：认证失败，密码错误或文件已被篡改。");
        return 1;
    case ErrorCode::output_conflict: category = "输出冲突"; break;
    case ErrorCode::io_error: category = "文件访问失败"; break;
    case ErrorCode::resource_limit: category = "资源超出上限"; break;
    case ErrorCode::internal_error: category = "内部错误"; break;
    default: break;
    }
    console::println(stderr, "错误：{}，{}", category, detail);
    return 1;
}
}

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
            return info_file(argc, argv, false);
        } else if (command == "list" || command == "-l") {
            return info_file(argc, argv, true);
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
#ifdef _WIN32
    } catch (const win32::AccessDenied&) {
        throw;
#endif
    } catch (const progress::Cancelled&) {
        console::println(stderr, "操作已取消。");
        return 130;
    } catch (const crypto::AuthenticationError&) {
        return failure(ErrorCode::authentication_failed, {});
    } catch (const FormatError& error) {
        return failure(error.code(), error.what());
    } catch (const OperationError& error) {
        return failure(error.code(), error.what());
    } catch (const io::UnexpectedEndOfInput& error) {
        return failure(ErrorCode::invalid_format, error.what());
    } catch (const std::bad_alloc&) {
        return failure(ErrorCode::resource_limit, "内存不足");
    } catch (const std::length_error& error) {
        return failure(ErrorCode::resource_limit, error.what());
    } catch (const std::invalid_argument& error) {
        return failure(ErrorCode::invalid_argument, error.what());
    } catch (const std::system_error& error) {
        return failure(ErrorCode::io_error, error.what());
    } catch (const std::logic_error& error) {
        return failure(ErrorCode::internal_error, error.what());
    } catch (const std::exception& error) {
        return failure(ErrorCode::runtime, error.what());
    }
}

} // namespace filecrypt::cli
