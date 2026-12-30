#pragma once
#ifdef _WIN32
#include "win32_resource.hpp"
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace filecrypt::utils {
/// 无损转换 Windows 原生命令行；非法 UTF-16 明确失败。
inline std::string argument_utf8(const wchar_t* text) {
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
        nullptr, 0, nullptr, nullptr);
    if (size == 0) {
        throw std::invalid_argument("Invalid Unicode command-line argument");
    }
    std::string result;
    int written{};
    // 回调不抛异常；成功时直接排除终止符，失败在回调结束后报告。
    result.resize_and_overwrite(static_cast<std::size_t>(size),
        [&](char* buffer, std::size_t) noexcept -> std::size_t {
            written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
                buffer, size, nullptr, nullptr);
            return written == size ? static_cast<std::size_t>(size - 1) : 0;
        });
    if (written != size) {
        throw std::runtime_error("Command-line UTF-8 conversion failed");
    }
    return result;
}

// Windows 参数中的引号和结束引号之前的反斜杠须按 CRT 规则转义。
inline void append_argument(std::wstring& command, std::wstring_view value) {
    command += L" \"";
    std::size_t slashes{};
    for (const auto c : value) {
        if (c == L'\\') {
            ++slashes;
            continue;
        }
        command.append(c == L'"' ? 2 * slashes + 1 : slashes, L'\\');
        command += c;
        slashes = 0;
    }
    command.append(2 * slashes, L'\\');
    command += L'"';
}

/// 同时拥有参数文本和指针数组，确保传给 CLI 的 argv 在调用期间有效。
class Utf8Arguments {
    std::vector<std::string> arguments_;
    std::vector<char*> pointers_;
public:
    Utf8Arguments(int argc, wchar_t** argv) {
        arguments_.reserve(static_cast<std::size_t>(argc));
        for (int i = 0; i < argc; ++i) arguments_.push_back(argument_utf8(argv[i]));
        pointers_.reserve(arguments_.size() + 1);
        for (auto& argument : arguments_) pointers_.push_back(argument.data());
        pointers_.push_back(nullptr);
    }
    Utf8Arguments(const Utf8Arguments&) = delete;
    Utf8Arguments& operator=(const Utf8Arguments&) = delete;
    char** data() noexcept { return pointers_.data(); }
};
} // namespace filecrypt::utils
#endif
