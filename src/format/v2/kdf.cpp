#include <filecrypt/format/v2/kdf.hpp>
#include <filecrypt/error.hpp>
#include "../../utils/little_endian.hpp"

namespace filecrypt::format::v2 {
std::array<std::byte, kdf_footer_size> serialize_kdf_parameters(const KdfParameters& parameters) {
    std::array<std::byte, kdf_footer_size> bytes{};
    utils::write_le(bytes, 0, parameters.memory_kib);
    utils::write_le(bytes, 4, parameters.iterations);
    utils::write_le(bytes, 8, parameters.parallelism);
    return bytes;
}

KdfParameters deserialize_kdf_parameters(std::span<const std::byte> bytes) {
    if (bytes.size() != kdf_footer_size) throw FormatError("v2 KDF 参数区必须恰好为 12 字节");
    return {utils::read_le<std::uint32_t>(bytes, 0), utils::read_le<std::uint32_t>(bytes, 4),
        utils::read_le<std::uint32_t>(bytes, 8)};
}
}
