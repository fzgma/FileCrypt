#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace filecrypt::format::v2 {
inline constexpr std::uint16_t compression_flag = 0x0001;
inline constexpr std::uint16_t custom_kdf_flag = 0x0002;
inline constexpr std::size_t kdf_footer_size = 12;

struct KdfParameters {
    std::uint32_t memory_kib;
    std::uint32_t iterations;
    std::uint32_t parallelism;
    bool operator==(const KdfParameters&) const = default;
};

// FORMAT_ADDITION.md 规定的 v2 默认值，与 v1 运行配置相互独立。
inline constexpr KdfParameters default_kdf_parameters{65536, 3, 5};

/// 仅编码参数三元组，不执行 KDF 或资源策略检查；也可用于将来的认证输入。
[[nodiscard]] std::array<std::byte, kdf_footer_size> serialize_kdf_parameters(const KdfParameters& parameters);
/// 只检查精确长度并解码；参数在头认证前不可信，执行 KDF 前仍须检查合法性与资源策略。
[[nodiscard]] KdfParameters deserialize_kdf_parameters(std::span<const std::byte> bytes);
}
