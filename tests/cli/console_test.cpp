#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <windows.h>
#include "../../src/utils/win32_arguments.hpp"
#include <algorithm>
#include <iostream>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

namespace {
/// 启动并等待控制台测试子进程，可创建隐藏控制台，超时则终止。
// 测试路径由 CMake 提供，不包含引号；保留 Unicode 与空格。
DWORD run_process(std::wstring command, DWORD flags = 0, bool hidden = false) {
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    if (hidden) {
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = SW_HIDE;
    }
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, flags,
            nullptr, nullptr, &startup, &process)) {
        throw std::runtime_error("Cannot start console test process");
    }
    CloseHandle(process.hThread);
    const auto wait = WaitForSingleObject(process.hProcess, 30000);
    DWORD result{};
    if (wait != WAIT_OBJECT_0 || !GetExitCodeProcess(process.hProcess, &result)) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hProcess);
        throw std::runtime_error("Console test process failed or timed out");
    }
    CloseHandle(process.hProcess);
    return result;
}

// 仅在本测试独占的隐藏控制台中发送事件，测试进程自身继续收集退出码。
BOOL WINAPI ignore_interrupt(DWORD event) { return event == CTRL_C_EVENT; }

void verify_interrupt(const std::wstring& executable, bool during_password) {
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD original{}, count{}, pids[3]{};
    if (GetConsoleProcessList(pids, 3) != 1 || !GetConsoleMode(input, &original) ||
        !SetConsoleCtrlHandler(nullptr, FALSE) || !SetConsoleCtrlHandler(ignore_interrupt, TRUE))
        throw std::runtime_error("Expected isolated interrupt test console");
    const auto root = std::filesystem::current_path() / ("ctrl-c-" + std::to_string(GetCurrentProcessId()));
    if (!std::filesystem::create_directory(root)) throw std::runtime_error("Cannot create interrupt fixture");
    std::ofstream(root / "source.bin") << "test";
    std::wstring command = L"\"" + executable + L"\" encrypt source.bin target.fcry iterations 8";
    if (during_password) command += L" --no-progress";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    FillConsoleOutputCharacterW(output, L' ', 4096, {0, 0}, &count);
    SetConsoleCursorPosition(output, {0, 0});
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, 0,
            nullptr, root.c_str(), &startup, &process))
        throw std::runtime_error("Cannot start interrupt test");
    CloseHandle(process.hThread);
    const auto type = [&](const std::wstring& text) {
        for (auto c : text) {
            INPUT_RECORD key{};
            key.EventType = KEY_EVENT;
            key.Event.KeyEvent.bKeyDown = TRUE;
            key.Event.KeyEvent.wRepeatCount = 1;
            key.Event.KeyEvent.wVirtualKeyCode = c == L'\r' ? VK_RETURN : VkKeyScanW(c) & 255;
            key.Event.KeyEvent.uChar.UnicodeChar = c;
            if (!WriteConsoleInputW(input, &key, 1, &count) || count != 1) return false;
        }
        return true;
    };
    bool sent = false, typed = false, erased = false;
    for (int attempt = 0; attempt < 1000 && WaitForSingleObject(process.hProcess, 5) == WAIT_TIMEOUT; ++attempt) {
        DWORD mode{};
        if (!typed && GetConsoleMode(input, &mode) && !(mode & ENABLE_ECHO_INPUT)) {
            // 空行退格无效。中文、ASCII 和 UTF-16 代理对应各占一个星号。
            if (!type(during_password ? L"\b测Q🔑" : L"测Q🔑\b \r测Q \r")) break;
            typed = true;
        }
        if (!typed) continue;
        std::wstring capture(4096, L' ');
        if (!ReadConsoleOutputCharacterW(output, capture.data(), 4096, {0, 0}, &count)) break;
        if (capture.find_first_of(L"测Q🔑") != std::wstring::npos) break;
        if (during_password) {
            const auto stars = std::count(capture.begin(), capture.end(), L'*');
            if (capture.find(L"密码") == std::wstring::npos) continue;
            if (!erased) {
                if (stars != 3 || capture.find(L"***") == std::wstring::npos) continue;
                if (!type(L"\b")) break;
                erased = true;
                continue;
            }
            if (stars != 2 || capture.find(L"** ") == std::wstring::npos) continue;
        } else if (capture.find(L"派生密钥") == std::wstring::npos) continue;
        if (GetConsoleProcessList(pids, 3) == 2) sent = GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        break;
    }
    DWORD result{}, restored{};
    if (WaitForSingleObject(process.hProcess, 5000) != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 5000);
    }
    GetExitCodeProcess(process.hProcess, &result);
    CloseHandle(process.hProcess);
    SetConsoleCtrlHandler(ignore_interrupt, FALSE);
    if (!sent || result != 130 || !GetConsoleMode(input, &restored) || restored != original ||
        std::distance(std::filesystem::directory_iterator(root), std::filesystem::directory_iterator{}) != 1)
        throw std::runtime_error(std::string(during_password ? "Password" : "Progress") +
            " cancellation failure, sent=" + std::to_string(sent) + ", exit=" + std::to_string(result));
    std::filesystem::remove(root / "source.bin");
    std::filesystem::remove(root);
}

/// 在非 UTF-8 控制台验证中文输出、退出码及执行后的代码页恢复。
void verify_console(const std::wstring& executable, const wchar_t* arguments,
        DWORD expected_exit, const wchar_t* expected_text) {
    const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (!GetConsoleScreenBufferInfo(output, &info)) {
        throw std::runtime_error("Cannot inspect console buffer");
    }
    const auto cells = static_cast<DWORD>(info.dwSize.X) * info.dwSize.Y;
    DWORD count{};
    if (!FillConsoleOutputCharacterW(output, L' ', cells, {0, 0}, &count) ||
        !SetConsoleCursorPosition(output, {0, 0}) || !SetConsoleOutputCP(936)) {
        throw std::runtime_error("Cannot prepare non-UTF-8 console");
    }
    const auto result = run_process(L"\"" + executable + L"\" " + arguments);
    if (result != expected_exit || GetConsoleOutputCP() != 936) {
        throw std::runtime_error("CLI exit code or console code-page restoration failed");
    }
    const DWORD capture_size = cells < 4096 ? cells : 4096;
    std::wstring text(capture_size, L'\0');
    if (!ReadConsoleOutputCharacterW(output, text.data(), capture_size, {0, 0}, &count)) {
        throw std::runtime_error("Cannot read Unicode console output");
    }
    text.resize(count);
    if (text.find(expected_text) == std::wstring::npos || text.contains(L'\ufffd')) {
        const auto end = text.find_last_not_of(L' ');
        text.resize(end == std::wstring::npos ? 0 : end + 1);
        // 只记录测试命令的公开输出，方便在无交互的 Actions 中诊断。
        const auto size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
            nullptr, 0, nullptr, nullptr);
        std::string utf8(static_cast<std::size_t>(size), '\0');
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
            utf8.data(), size, nullptr, nullptr);
        throw std::runtime_error("Console output did not preserve Unicode text: " + utf8);
    }
}
}

/// 主进程创建隐藏控制台，worker 执行检查并将失败诊断写回日志。
int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 4 && std::wstring(argv[1]) == L"--worker") {
            // 独立隐藏控制台同时验证 stdout、stderr 及原代码页恢复。
            verify_interrupt(argv[2], true);
            verify_interrupt(argv[2], false);
            verify_console(argv[2], L"help encrypt", 0, L"迭代次数");
            std::wstring command = L"sample unused.fcry";
            filecrypt::utils::append_argument(command, std::wstring(1360, L'测') + L" 中文 \"路径\"\\");
            verify_console(argv[2], command.c_str(), 1, L"\"路径\"\\");
            return 0;
        }
        if (argc != 2) {
            throw std::runtime_error("Expected CLI executable path");
        }
        std::wstring self(32768, L'\0');
        const auto length = GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
        if (length == 0 || length >= self.size()) {
            throw std::runtime_error("Cannot locate console test executable");
        }
        self.resize(length);
        const auto log = self + L".log";
        std::filesystem::remove(std::filesystem::path(log));
        const auto result = run_process(L"\"" + self + L"\" --worker \"" + argv[1] + L"\" \"" + log + L"\"",
            CREATE_NEW_CONSOLE, true);
        if (result != 0) {
            std::ifstream diagnostics{std::filesystem::path(log)};
            std::cerr << diagnostics.rdbuf();
            throw std::runtime_error("Hidden console Unicode checks failed");
        }
        return 0;
    } catch (const std::exception& error) {
        if (argc == 4) {
            std::ofstream diagnostics{std::filesystem::path(argv[3])};
            diagnostics << error.what() << '\n';
        }
        std::cerr << error.what() << '\n';
        return 1;
    }
}
