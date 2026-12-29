#pragma once
#include <filecrypt/error.hpp>
#include <cstdint>
#include <string_view>

namespace filecrypt::utils {
inline void validate_entry_name(std::string_view name) {
    const auto require = [](bool condition, const char* message) {
        if (!condition) throw FormatError(message);
    };
    require(!name.empty() && name != "." && name != ".." && name.find_first_of("/\\") == name.npos,
        "名称必须为非空的单个路径组件");
    for (std::size_t i = 0; i < name.size();) {
        const auto first = static_cast<unsigned char>(name[i++]);
        require(first != 0, "名称包含空字符");
        if (first < 128) continue;
        unsigned length{};
        std::uint32_t code{}, minimum{};
        if (first >= 0xC2 && first <= 0xDF) { length = 1; code = first & 31; minimum = 0x80; }
        else if (first >= 0xE0 && first <= 0xEF) { length = 2; code = first & 15; minimum = 0x800; }
        else if (first >= 0xF0 && first <= 0xF4) { length = 3; code = first & 7; minimum = 0x10000; }
        else throw FormatError("名称包含无效 UTF-8 字节");
        require(length <= name.size() - i, "名称包含不完整的 UTF-8 字符");
        while (length--) {
            const auto next = static_cast<unsigned char>(name[i++]);
            require((next & 0xC0) == 0x80, "UTF-8 后续字节无效");
            code = (code << 6) | (next & 63);
        }
        // 最小码点排除过长编码；代理码点与 Unicode 范围外的值均不合法。
        require(code >= minimum && code <= 0x10FFFF && !(code >= 0xD800 && code <= 0xDFFF),
            "无效的 UTF-8 码点");
    }
}
}
