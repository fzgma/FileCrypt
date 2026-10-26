#pragma once
#include <charconv>
#include <concepts>
#include <stdexcept>
#include <string>
#include <string_view>

namespace filecrypt::utils {
/// 严格解析正整数，拒绝溢出、零及尾随字符；诊断由调用方指定。
template<std::unsigned_integral Integer>
    requires (!std::same_as<Integer, bool>)
Integer parse_positive_integer(std::string_view text, std::string_view diagnostic) {
    Integer value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value == 0) {
        throw std::invalid_argument(std::string(diagnostic));
    }
    return value;
}
} // namespace filecrypt::utils
