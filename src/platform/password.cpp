#include <filecrypt/progress.hpp>
#include <filecrypt/io/password.hpp>
#include <iostream>
#include <stdexcept>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
#else
    #include <termios.h>
    #include <unistd.h>
#endif

namespace filecrypt::io {
namespace {
constexpr std::size_t password_limit = 1024 * 1024;

struct EchoGuard {
#ifdef _WIN32
    HANDLE input{GetStdHandle(STD_INPUT_HANDLE)};
    DWORD original{};
#else
    termios original{};
#endif
    bool terminal{false};
    /// 检测真实终端并暂时关闭密码回显。
    EchoGuard() {
#ifdef _WIN32
        terminal = GetConsoleMode(input, &original) != 0;
        if (terminal && !SetConsoleMode(input, original & ~ENABLE_ECHO_INPUT)) {
            throw std::runtime_error("无法关闭密码回显");
        }
#else
        terminal = isatty(STDIN_FILENO) != 0;
        if (terminal) {
            if (tcgetattr(STDIN_FILENO, &original) != 0) {
                throw std::runtime_error("无法读取终端模式");
            }
            auto mode = original;
            mode.c_lflag &= static_cast<tcflag_t>(~ECHO);
            if (tcsetattr(STDIN_FILENO, TCSANOW, &mode) != 0) {
                throw std::runtime_error("无法关闭密码回显");
            }
        }
#endif
    }
    /// 在正常结束或异常时恢复原始终端模式。
    ~EchoGuard() {
        if (terminal) {
#ifdef _WIN32
            SetConsoleMode(input, original);
#else
            tcsetattr(STDIN_FILENO, TCSANOW, &original);
#endif
            std::cerr << '\n';
        }
    }
};
}

/// 读取终端或管道中的一行密码，终端隐藏输入且不修改密码内容。
Botan::secure_vector<std::uint8_t> read_password(std::string_view prompt) {
    progress::check();
    EchoGuard guard;
    std::cerr << prompt << std::flush;
#ifdef _WIN32
    if (guard.terminal) {
        Botan::secure_vector<wchar_t> wide;
        // Ctrl+C 不一定能唤醒 ReadConsoleW。等待控制台事件时定期检查取消请求。
        struct KeyInput {
            INPUT_RECORD record{};
            ~KeyInput() { SecureZeroMemory(&record, sizeof(record)); }
        } event;
        while (true) {
            progress::check();
            const auto ready = WaitForSingleObject(guard.input, 50);
            if (ready == WAIT_TIMEOUT) continue;
            DWORD count{};
            if (ready != WAIT_OBJECT_0 || !ReadConsoleInputW(guard.input, &event.record, 1, &count) || !count) {
                progress::check();
                throw std::runtime_error("密码输入提前结束");
            }
            if (event.record.EventType != KEY_EVENT) continue;
            const auto& key = event.record.Event.KeyEvent;
            if (!key.bKeyDown) continue;
            const auto c = key.uChar.UnicodeChar;
            if (!c) continue;
            if (c == L'\r' || c == L'\n') break;
            if (c == 3) throw progress::Cancelled();
            for (WORD i = 0; i < key.wRepeatCount; ++i) {
                if (c == L'\b') {
                    if (wide.empty()) continue;
                    const bool pair = wide.size() >= 2 && IS_LOW_SURROGATE(wide.back()) &&
                        IS_HIGH_SURROGATE(wide[wide.size() - 2]);
                    wide.pop_back();
                    if (pair) wide.pop_back();
                } else {
                    if (wide.size() == password_limit) throw std::length_error("密码长度超出上限");
                    wide.push_back(c);
                }
            }
        }
        progress::check();
        if (wide.empty()) {
            return {};
        }
        const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(),
            static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
        if (size == 0) {
            throw std::runtime_error("密码包含无效 Unicode 字符");
        }
        Botan::secure_vector<std::uint8_t> password(static_cast<std::size_t>(size));
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
                reinterpret_cast<char*>(password.data()), size, nullptr, nullptr) != size) {
            throw std::runtime_error("密码转换为 UTF-8 失败");
        }
        return password;
    }
#endif
    Botan::secure_vector<std::uint8_t> password;
    bool received = false;
    char value;
    while (std::cin.get(value)) {
        progress::check();
        received = true;
        if (value == '\n') {
            break;
        }
        if (password.size() == password_limit) {
            throw std::length_error("密码长度超出上限");
        }
        password.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(value)));
    }
    progress::check();
    if (!received || std::cin.bad()) {
        throw std::runtime_error("密码输入提前结束");
    }
    return password;
}
}
