#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
#include <optional>
#include <filecrypt/format/v2/kdf.hpp>

namespace filecrypt::format::v2 {
/// 编码公共头和最小 Manifest 布局示例；载荷为明文示意，密码学字段为零占位。
/// 显式 KDF 参数生成末尾 Footer，默认参数模式不写 Footer；不执行 KDF、加密或认证。
[[nodiscard]] std::vector<std::byte> sample_bytes(std::uint8_t suite, bool directory, bool compressed,
    std::optional<KdfParameters> kdf = std::nullopt);
}
