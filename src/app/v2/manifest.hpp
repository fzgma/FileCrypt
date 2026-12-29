#pragma once
#include <filecrypt/app/operations.hpp>
#include <filecrypt/directory/limits.hpp>
#include <string>

namespace filecrypt::app::v2 {
inline constexpr std::size_t fragment_size = 64 * 1024;
inline constexpr std::uint64_t max_manifest = 64ULL << 20;
inline constexpr std::uint64_t chunk_size = 128ULL << 20;

using Entry = ManifestEntry;

struct Manifest {
    std::vector<Entry> entries;
    std::vector<std::uint32_t> lengths; // Data 记录顺序，压缩前的逻辑长度。
    std::uint64_t total{};
};

/// 校验根关系、前序及同级排序，生成唯一的记录映射与长度。
crypto::SecureBytes serialize_manifest(Manifest& tree, const directory::Limits& limits,
    std::uint32_t fragments = 0);
Manifest parse_manifest(std::span<const std::uint8_t> bytes, std::uint32_t fragments,
    const directory::Limits& limits);
}
