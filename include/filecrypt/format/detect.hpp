#pragma once
#include <cstddef>
#include <cstdint>
#include <span>

namespace filecrypt::format {
inline constexpr std::size_t identification_size = 6;
/// 校验六字节识别前缀并返回小端版本值；支持判断由 Application 负责，不表示格式或认证通过。
[[nodiscard]] std::uint16_t detect_version(std::span<const std::byte> data);
}
