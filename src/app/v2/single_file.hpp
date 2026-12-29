#pragma once
#include <filecrypt/crypto/crypto.hpp>
#include <filecrypt/format/v2/header.hpp>
#include <filecrypt/format/v2/kdf.hpp>
#include <optional>
#include <string>
#include <string_view>

namespace filecrypt::app::v2 {
struct SingleFile {
    std::string name;
    crypto::SecureBytes content;
};

/// 未压缩的单文件内存接口。只有所有记录认证和结构检查通过后才返回明文。
[[nodiscard]] crypto::Bytes create_single_file(std::string_view name,
    std::span<const std::uint8_t> content, format::v2::Suite suite,
    std::span<const std::uint8_t> password, const crypto::KdfLimits& limits,
    std::optional<format::v2::KdfParameters> custom = std::nullopt);
[[nodiscard]] SingleFile open_single_file(std::span<const std::uint8_t> container,
    std::span<const std::uint8_t> password, const crypto::KdfLimits& limits);
}
