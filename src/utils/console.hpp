#pragma once
#ifdef _WIN32
#include "win32_resource.hpp"
#include <algorithm>
#include <cstdio>
#include <format>
#include <iterator>
#include <stdexcept>
#include <string_view>
#else
#include <print>
#endif

namespace filecrypt::console {
#ifdef _WIN32
inline bool write(FILE* stream, std::string_view text) noexcept {
    const auto handle = GetStdHandle(stream == stdout ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
    DWORD mode{};
    if (!GetConsoleMode(handle, &mode))
        return std::fwrite(text.data(), 1, text.size(), stream) == text.size();

    wchar_t wide[4096];
    while (!text.empty()) {
        auto bytes = std::min(text.size(), std::size(wide));
        // 在 UTF-8 码点边界转换，避免分块截断多字节字符或拆开 UTF-16 代理对。
        while (bytes && bytes < text.size() && (text[bytes] & 0xc0) == 0x80) --bytes;
        const auto length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(bytes),
            wide, static_cast<int>(std::size(wide)));
        if (!length) return false;
        for (int offset = 0; offset < length;) {
            DWORD written{};
            if (!WriteConsoleW(handle, wide + offset, length - offset, &written, nullptr) || !written)
                return false;
            offset += static_cast<int>(written);
        }
        text.remove_prefix(bytes);
    }
    return true;
}

template<class... Args>
void print(FILE* stream, std::format_string<Args...> fmt, Args&&... args) {
    if (!write(stream, std::format(fmt, std::forward<Args>(args)...)))
        throw std::runtime_error("输出失败");
}

template<class... Args>
void print(std::format_string<Args...> fmt, Args&&... args) {
    console::print(stdout, fmt, std::forward<Args>(args)...);
}

template<class... Args>
void println(FILE* stream, std::format_string<Args...> fmt, Args&&... args) {
    auto line = std::format(fmt, std::forward<Args>(args)...);
    line += '\n';
    if (!write(stream, line)) throw std::runtime_error("输出失败");
}

template<class... Args>
void println(std::format_string<Args...> fmt, Args&&... args) {
    console::println(stdout, fmt, std::forward<Args>(args)...);
}
#else
using std::print;
using std::println;
#endif
}
