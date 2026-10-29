#include <filecrypt/format/v2/sample.hpp>
#include <filecrypt/format/v2/header.hpp>
#include "../../utils/little_endian.hpp"
#include <string_view>

namespace filecrypt::format::v2 {
/// 空对象没有映射或 Data；首片展示 25 字节描述与一个根条目的明文布局。
std::vector<std::byte> sample_bytes(std::uint8_t suite, bool directory, bool compressed,
    std::optional<KdfParameters> kdf) {
    constexpr std::string_view filename = "sample.txt";
    Header header;
    header.suite = static_cast<Suite>(suite);
    header.flags = (compressed ? compression_flag : 0) | (kdf ? custom_kdf_flag : 0);
    const auto layout = header_layout(header.suite);
    const auto header_size = layout.header_size;
    const std::size_t entry_size = directory ? 9 : 17 + filename.size();
    constexpr std::size_t descriptor_size = 25;
    const auto manifest_size = descriptor_size + entry_size;
    // 一条记录为 5 字节 Record Header + 载荷 + 16 字节 Tag。
    // Metadata Length 止于 Manifest 末尾；Footer 不属于记录或 Metadata。
    header.metadata_length = header_size + 5 + manifest_size + 16;
    header.wrap_nonce.resize(layout.nonce_size);
    auto bytes = serialize_header(header);
    bytes.resize(header.metadata_length);
    // Salt、Wrap Nonce、Wrapped DEK、Header HMAC 和 Padding 保持零占位。

    bytes[header_size] = std::byte{0x01}; // Manifest Record Type。
    utils::write_le<std::uint32_t>(bytes, header_size + 1, manifest_size);
    const auto descriptor = header_size + 5;
    // 此处故意展示明文编码，不冒充经过 AEAD 加密认证的载荷。
    bytes[descriptor] = directory ? std::byte{0x02} : std::byte{0x01};
    utils::write_le<std::uint64_t>(bytes, descriptor + 1, entry_size);
    utils::write_le<std::uint64_t>(bytes, descriptor + 9, entry_size);
    utils::write_le<std::uint32_t>(bytes, descriptor + 17, 1); // Entry Count。
    utils::write_le<std::uint32_t>(bytes, descriptor + 21, 1); // Manifest Record Count。

    const auto entry = descriptor + descriptor_size;
    bytes[entry] = directory ? std::byte{0x01} : std::byte{0x02};
    utils::write_le<std::uint32_t>(bytes, entry + 1, 0xFFFFFFFF);
    if (!directory) {
        utils::write_le<std::uint32_t>(bytes, entry + 5, filename.size());
        // File Length 为零；名称位于 17 字节 File 固定字段之后。
        for (std::size_t i = 0; i < filename.size(); ++i)
            bytes[entry + 17 + i] = static_cast<std::byte>(filename[i]);
    }
    // 空 Mapping Section，无 Data、无 END；Manifest 末尾 16 字节为占位 Tag。
    if (kdf) {
        const auto footer = serialize_kdf_parameters(*kdf);
        bytes.append_range(footer);
    }
    return bytes;
}
}
