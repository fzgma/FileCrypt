#pragma once
#include <filecrypt/crypto/crypto.hpp>
#include <filecrypt/format/v2/header.hpp>
#include <filecrypt/format/v2/kdf.hpp>
#include <optional>
#include <string>
#include <string_view>

namespace filecrypt::app::v2 {
/// 内部接口，只处理单条 Manifest、无 Data 的空文件。
[[nodiscard]] crypto::Bytes create_empty_file(std::string_view name, format::v2::Suite suite,
    std::span<const std::uint8_t> password, const crypto::KdfLimits& limits,
    std::optional<format::v2::KdfParameters> custom = std::nullopt);

/// 校验完整容器后返回原始名称，不将名称用作输出路径。
[[nodiscard]] std::string open_empty_file(std::span<const std::uint8_t> container,
    std::span<const std::uint8_t> password, const crypto::KdfLimits& limits);
}
