#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace filecrypt::format::v2 {
inline constexpr std::size_t header_prefix_size = 9;
inline constexpr std::size_t max_header_size = 144;

enum class Suite : std::uint8_t { aes256_gcm = 0x01, xchacha20_poly1305 = 0x02 };

struct HeaderLayout {
    std::size_t nonce_size;
    std::size_t wrapped_dek_offset;
    std::size_t hmac_offset;
    std::size_t padding_offset;
    std::size_t header_size;
};

struct Header {
    std::uint16_t flags{};
    Suite suite{Suite::aes256_gcm};
    std::uint64_t metadata_length{};
    std::array<std::byte, 16> salt{};
    std::vector<std::byte> wrap_nonce;
    std::array<std::byte, 48> wrapped_dek{};
    std::array<std::byte, 32> hmac{};

    bool operator==(const Header&) const = default;
};

/// 根据已定义套件确定固定布局；未知套件返回 unsupported_format。
[[nodiscard]] HeaderLayout header_layout(Suite suite);
/// 检查前 9 字节的 Magic、Version、Flags 与 Suite，不检查后续字段或认证。
[[nodiscard]] HeaderLayout header_layout(std::span<const std::byte> prefix);
/// 检查公共字段并编码完整公共头，Padding 自动全零；不计算包装或 HMAC。
[[nodiscard]] std::vector<std::byte> serialize_header(const Header& header);
/// 输入必须恰好是一个完整公共头；只验证结构，不验证 HMAC 或解包 DEK。
[[nodiscard]] Header deserialize_header(std::span<const std::byte> bytes);
}
