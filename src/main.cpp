#include "cli/cli.hpp"

#ifdef _WIN32
#include "utils/win32_arguments.hpp"
#include "utils/win32_console.hpp"
#include <exception>
#include <print>

/// 使用 Windows 原生宽字符入口，确保命令行和控制台输出使用 UTF-8。
int wmain(int argc, wchar_t** argv) {
    try {
        filecrypt::utils::ConsoleOutputGuard console;
        filecrypt::utils::Utf8Arguments arguments(argc, argv);
        return filecrypt::cli::run(argc, arguments.data());
    } catch (const std::exception& error) {
        std::println(stderr, "Error: {}", error.what());
        return 1;
    }
}
#else
int main(int argc, char** argv) {
    return filecrypt::cli::run(argc, argv);
}
#endif
