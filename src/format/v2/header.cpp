#include <filecrypt/format/v2/header.hpp>
#include <filecrypt/format/v2/kdf.hpp>
#include <filecrypt/format/detect.hpp>
#include <filecrypt/error.hpp>
#include "../../utils/little_endian.hpp"
#include <algorithm>

namespace filecrypt::format::v2 {
namespace {
/// 压缩与自定义 KDF 参数相互独立，其余位必须为零。
void validate_flags(std::uint16_t flags) {
    if ((flags & ~(compression_flag | custom_kdf_flag)) != 0)
        throw FormatError("v2 Flags 含未定义的标志", ErrorCode::unsupported_format);
}

/// Metadata 必须包含公共头之后的 Manifest；不依此长度分配或解析记录。
void validate_metadata_length(std::uint64_t length, const HeaderLayout& layout) {
    if (length <= layout.header_size)
        throw FormatError("v2 Metadata Length 必须大于公共头长度");
}
}

HeaderLayout header_layout(Suite suite) {
    std::size_t nonce_size{};
    switch (suite) {
    case Suite::aes256_gcm: nonce_size = 12; break;
    case Suite::xchacha20_poly1305: nonce_size = 24; break;
    default: throw FormatError("不支持的 v2 AEAD 套件", ErrorCode::unsupported_format);
    }
    const auto wrapped_dek_offset = 33 + nonce_size;
    const auto hmac_offset = wrapped_dek_offset + 48;
    const auto padding_offset = hmac_offset + 32;
    return {nonce_size, wrapped_dek_offset, hmac_offset, padding_offset, (padding_offset + 15) / 16 * 16};
}

HeaderLayout header_layout(std::span<const std::byte> prefix) {
    if (prefix.size() < header_prefix_size) throw FormatError("v2 公共头前缀被截断");
    if (detect_version(prefix) != 2)
        throw FormatError("v2 公共头的版本必须为 2", ErrorCode::unsupported_format);
    validate_flags(utils::read_le<std::uint16_t>(prefix, 6));
    return header_layout(static_cast<Suite>(std::to_integer<std::uint8_t>(prefix[8])));
}

std::vector<std::byte> serialize_header(const Header& header) {
    const auto layout = header_layout(header.suite);
    validate_flags(header.flags);
    validate_metadata_length(header.metadata_length, layout);
    if (header.wrap_nonce.size() != layout.nonce_size)
        throw FormatError("v2 Wrap Nonce 长度与套件不符");
    std::vector<std::byte> bytes(layout.header_size);
    constexpr std::array magic{std::byte{0x46}, std::byte{0x43}, std::byte{0x52}, std::byte{0x59}};
    std::ranges::copy(magic, bytes.begin());
    utils::write_le<std::uint16_t>(bytes, 4, 2);
    utils::write_le(bytes, 6, header.flags);
    bytes[8] = static_cast<std::byte>(header.suite);
    utils::write_le(bytes, 9, header.metadata_length);
    std::ranges::copy(header.salt, bytes.begin() + 17);
    std::ranges::copy(header.wrap_nonce, bytes.begin() + 33);
    std::ranges::copy(header.wrapped_dek, bytes.begin() + layout.wrapped_dek_offset);
    std::ranges::copy(header.hmac, bytes.begin() + layout.hmac_offset);
    return bytes;
}

Header deserialize_header(std::span<const std::byte> bytes) {
    const auto layout = header_layout(bytes);
    if (bytes.size() != layout.header_size) throw FormatError("v2 公共头长度不符合套件布局");
    if (!std::ranges::all_of(bytes.subspan(layout.padding_offset),
            [](std::byte value) { return value == std::byte{}; }))
        throw FormatError("v2 公共头 Padding 必须全部为零");
    Header header;
    header.flags = utils::read_le<std::uint16_t>(bytes, 6);
    header.suite = static_cast<Suite>(std::to_integer<std::uint8_t>(bytes[8]));
    header.metadata_length = utils::read_le<std::uint64_t>(bytes, 9);
    validate_metadata_length(header.metadata_length, layout);
    std::copy_n(bytes.begin() + 17, header.salt.size(), header.salt.begin());
    header.wrap_nonce.assign(bytes.begin() + 33, bytes.begin() + layout.wrapped_dek_offset);
    std::copy_n(bytes.begin() + layout.wrapped_dek_offset, header.wrapped_dek.size(), header.wrapped_dek.begin());
    std::copy_n(bytes.begin() + layout.hmac_offset, header.hmac.size(), header.hmac.begin());
    return header;
}
}
