#include "operations.hpp"
#include <filecrypt/format/v1/metadata.hpp>
#include <filecrypt/format/v1/registry.hpp>
#include <filecrypt/io/file.hpp>
#include <ranges>
#include <stdexcept>

namespace filecrypt::app::v1 {
using namespace filecrypt::format::v1;

/// 根据应用选项构造 v1 格式样本并排他创建输出文件。
void sample(const std::filesystem::path& path, const SampleOptions& options) {
    if (options.kdf) throw std::invalid_argument("v1 示例不支持自定义 KDF 参数");
    Header header;
    header.version = 1;
    if (options.algorithm == "aes-256-gcm") {
        header.algorithm = 1;
    } else if (options.algorithm == "xchacha20-poly1305") {
        header.algorithm = 2;
    } else {
        throw std::invalid_argument("Unsupported sample algorithm");
    }
    header.flags = static_cast<std::uint16_t>((options.directory ? 0x8000 : 0) |
        (options.compressed ? 0x4000 : 0));
    Metadata metadata;
    if ((header.flags & 0x8000) != 0) {
        metadata.index_length = 0;
        header.file_type = 0;
    } else {
        header.file_type = 0xFFFE;
    }
    if ((header.flags & 0x4000) != 0) {
        metadata.compression = CompressionMetadata{};
    }
    // 固定的非敏感格式样本，不是生产 KDF 默认值；Salt、Nonce、Tag 均为占位字节。
    metadata.kdf_parameters.memory_cost_kib = 8192;
    metadata.kdf_parameters.time_cost = 1;
    metadata.kdf_parameters.parallelism = 1;
    metadata.nonce.resize(algorithm_definition(header.algorithm).nonce_size);
    header.metadata_length = metadata_layout(header).metadata_size;
    const auto header_bytes = serialize(header);
    const auto metadata_bytes = serialize_metadata(header, metadata);
    std::vector<std::byte> file_bytes(std::from_range, header_bytes);
    file_bytes.append_range(metadata_bytes);
    filecrypt::io::write_new_file(path, file_bytes);
}
}
