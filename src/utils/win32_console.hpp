#pragma once
#ifdef _WIN32
#include "win32_resource.hpp"
#include <cstdio>
#include <stdexcept>

namespace filecrypt::utils {
/// 仅在连接真实控制台时切换输出代码页，退出前刷新输出并恢复原设置。
class ConsoleOutputGuard {
    UINT original_{};
public:
    ConsoleOutputGuard() {
        DWORD mode{};
        if (GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode) ||
            GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode)) {
            original_ = GetConsoleOutputCP();
            if (original_ == 0 || !SetConsoleOutputCP(CP_UTF8)) {
                throw std::runtime_error("Cannot configure UTF-8 console output");
            }
        }
    }
    ConsoleOutputGuard(const ConsoleOutputGuard&) = delete;
    ConsoleOutputGuard& operator=(const ConsoleOutputGuard&) = delete;
    ~ConsoleOutputGuard() {
        std::fflush(stdout);
        std::fflush(stderr);
        if (original_ != 0) {
            SetConsoleOutputCP(original_);
        }
    }
};

} // namespace filecrypt::utils
#endif
