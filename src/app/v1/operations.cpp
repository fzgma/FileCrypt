#include "operations.hpp"
#include <filecrypt/format/v1/metadata.hpp>
#include <filecrypt/format/v1/registry.hpp>
#include <filecrypt/io/file.hpp>

namespace filecrypt::app::v1 {
using namespace filecrypt::format::v1;

namespace {
/// 在信息读取边界将协议字段的意外 EOF 解释为容器截断，保留运行时异常基类。
void read_info_field(std::istream& input, std::span<std::byte> bytes) {
    try { io::read_exact(input, bytes); }
    catch (const io::UnexpectedEndOfInput& error) {
        throw OperationError(ErrorCode::invalid_format, error.what());
    }
}
}

/// 解析并校验 v1 前缀，将版本内部数据转换为公开展示结果。
FileInfo inspect(std::istream& input) {
    std::array<std::byte, header_size> header_bytes{};
    read_info_field(input, header_bytes);
    const auto header = deserialize(header_bytes);
    // 当前 Registry 仅支持 Argon2id 和零参数 Zstandard，长度由这组定义确定。
    // 在分配缓冲区前核对布局，避免信任磁盘中的任意 64 位长度。
    const auto layout = metadata_layout(header);
    if (header.metadata_length != layout.metadata_size) {
        throw FormatError("Metadata 长度不符合当前 v1 布局");
    }
    std::vector<std::byte> bytes(layout.metadata_size);
    read_info_field(input, bytes);
    const auto metadata = deserialize_metadata(header, bytes);
    const bool has_payload = io::has_data(input);
    FileInfo info{};
    info.version = header.version;
    info.algorithm = algorithm_definition(header.algorithm).name;
    info.compressed = metadata.compression.has_value();
    if (metadata.compression) {
        info.compression = compression_definition(metadata.compression->id).name;
    }
    info.directory = metadata.index_length.has_value();
    const auto extension = file_type_definition(header.file_type).extension;
    info.file_type = metadata.index_length ? "N/A" : extension.empty() ? "Unknown" : std::string(extension);
    info.kdf = kdf_definition(metadata.kdf_id).name;
    info.has_payload = has_payload;
    info.details = {
        {"内存成本", std::to_string(metadata.kdf_parameters.memory_cost_kib) + " KiB"},
        {"迭代次数", std::to_string(metadata.kdf_parameters.time_cost)},
        {"并行度", std::to_string(metadata.kdf_parameters.parallelism)},
        {"Metadata 长度", std::to_string(header.metadata_length) + " 字节"},
        {"Nonce 长度", std::to_string(metadata.nonce.size()) + " 字节"},
        {"Tag 长度", std::to_string(metadata.tag.size()) + " 字节"}};
    if (metadata.index_length) {
        info.details.emplace_back("目录索引长度", std::to_string(*metadata.index_length) + " 字节");
    }
    return info;
}

}
