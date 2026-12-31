#include "operations.hpp"
#include "container.hpp"
#include "directory.hpp"
#include "../../utils/path.hpp"
#include "../../utils/reader_stream.hpp"
#include <filecrypt/format/v2/header.hpp>
#include <filecrypt/format/v2/kdf.hpp>
#include <filecrypt/io/file.hpp>

namespace filecrypt::app::v2 {
FileInfo inspect(std::istream& input) {
    namespace format = filecrypt::format::v2;
    std::array<std::byte, format::max_header_size> bytes{};
    const auto prefix = std::span(bytes).first(format::header_prefix_size);
    format::HeaderLayout layout{};
    try {
        io::read_exact(input, prefix);
        layout = format::header_layout(prefix);
        io::read_exact(input, std::span(bytes).subspan(prefix.size(), layout.header_size - prefix.size()));
    } catch (const io::UnexpectedEndOfInput& error) {
        throw OperationError(ErrorCode::invalid_format, error.what());
    }
    const auto header = format::deserialize_header(std::span(bytes).first(layout.header_size));
    // 使用同一输入流查询文件长度，不按未认证 Metadata Length 分配或扫描 Manifest。
    std::streampos end;
    try {
        input.seekg(0, std::ios::end);
        end = input.tellg();
        if (!input || end < std::streampos{0})
            throw OperationError(ErrorCode::io_error, "无法查询 v2 输入文件长度");
        input.seekg(static_cast<std::streamoff>(layout.header_size), std::ios::beg);
        if (!input) throw OperationError(ErrorCode::io_error, "无法定位 v2 输入文件");
    } catch (const std::ios_base::failure&) {
        throw OperationError(ErrorCode::io_error, "无法查询或定位 v2 输入文件");
    }
    const auto file_size = static_cast<std::uint64_t>(static_cast<std::streamoff>(end));
    const bool custom_kdf = (header.flags & format::custom_kdf_flag) != 0;
    const auto footer_size = custom_kdf ? format::kdf_footer_size : 0;
    if (file_size < footer_size || header.metadata_length > file_size - footer_size)
        throw FormatError("v2 Metadata Length 超过记录区域，或 KDF Footer 被截断");
    auto kdf = format::default_kdf_parameters;
    if (custom_kdf) {
        // 只有 Flags 指示时才读取 EOF 的 12 字节；不扫描或猜测 Manifest/Data。
        std::array<std::byte, format::kdf_footer_size> footer{};
        try {
            input.seekg(-static_cast<std::streamoff>(footer.size()), std::ios::end);
            if (!input) throw OperationError(ErrorCode::io_error, "无法定位 v2 KDF Footer");
            io::read_exact(input, footer);
            input.seekg(static_cast<std::streamoff>(layout.header_size), std::ios::beg);
            if (!input) throw OperationError(ErrorCode::io_error, "无法恢复 v2 输入位置");
        } catch (const io::UnexpectedEndOfInput& error) {
            throw OperationError(ErrorCode::invalid_format, error.what());
        } catch (const std::ios_base::failure&) {
            throw OperationError(ErrorCode::io_error, "无法读取或定位 v2 KDF Footer");
        }
        kdf = format::deserialize_kdf_parameters(footer);
    }

    FileInfo info{};
    info.version = 2;
    info.algorithm = header.suite == format::Suite::aes256_gcm ? "AES-256-GCM" : "XChaCha20-Poly1305";
    info.compressed = (header.flags & format::compression_flag) != 0;
    if (info.compressed) info.compression = "Zstandard";
    info.kdf = "Argon2id";
    // 只表示声明的 Metadata 边界后有字节，不代表存在合法或已认证的 Data。
    info.has_payload = file_size - footer_size > header.metadata_length;
    info.details = {
        {"公共头长度", std::to_string(layout.header_size) + " 字节"},
        {"Metadata 长度", std::to_string(header.metadata_length) + " 字节"},
        {"Salt 长度", std::to_string(header.salt.size()) + " 字节"},
        {"Wrap Nonce 长度", std::to_string(header.wrap_nonce.size()) + " 字节"},
        {"Wrapped DEK 长度", std::to_string(header.wrapped_dek.size()) + " 字节"},
        {"Header HMAC 长度", std::to_string(header.hmac.size()) + " 字节"},
        {"KDF 参数来源", custom_kdf ? "文件末尾 Footer（未经认证）" : "v2 规范默认值（未写入文件）"},
        {"内存成本", std::to_string(kdf.memory_kib) + " KiB"},
        {"迭代次数", std::to_string(kdf.iterations)},
        {"并行度", std::to_string(kdf.parallelism)},
        {"KDF Footer 长度", std::to_string(footer_size) + " 字节"},
        {"检查范围", "仅公共头结构、KDF 参数读取与公开长度边界；公开字段未经认证，Manifest 与 Data 未验证"}};
    return info;
}

using container::View;

ManifestInfo inspect_manifest(std::istream& input, View password, const crypto::KdfLimits& limits,
    const directory::Limits& directory_limits) {
    auto [suite, compressed, tree] = container::read_contents(input, password, limits, directory_limits);
    return {suite == format::v2::Suite::aes256_gcm ? "AES-256-GCM" : "XChaCha20-Poly1305",
        compressed, tree.total, tree.lengths.size(), std::move(tree.entries)};
}

void rekey(std::istream& input, io::OutputTransaction& output, View old_password, View new_password,
    const RekeyOptions& options) {
    const auto expected = container::rewrite(input, [&](auto bytes) { output.write(bytes, io::TransferSize::bulk); },
        old_password, new_password, options);
    if (output.size() != expected.size()) throw OperationError(ErrorCode::io_error, "换密输出长度不符");
    // 这里读取的是本次生成的新密文。回读失败不能归因于用户的旧密码。
    progress::report(progress::Stage::readback);
    try {
        output.seek(0);
        utils::ReaderStreamBuffer buffer([&](auto bytes) { return output.read(bytes, io::TransferSize::bulk); },
            [&](auto offset) { output.seek(offset); }, output.size());
        std::istream check(&buffer);
        check.exceptions(std::ios::badbit);
        expected.verify(check, new_password, options);
    } catch (const crypto::AuthenticationError&) {
        throw OperationError(ErrorCode::io_error, "新密文回读认证失败，未提交输出");
    } catch (const io::UnexpectedEndOfInput&) {
        throw OperationError(ErrorCode::io_error, "新密文回读不完整，未提交输出");
    } catch (const FormatError&) {
        throw OperationError(ErrorCode::io_error, "新密文回读结构异常，未提交输出");
    }
}

void encrypt(const std::filesystem::path& path, const std::filesystem::path& destination,
    View password, const EncryptOptions& options) {
    const auto snapshot = io::inspect_source(path);
    using format::v2::Suite;
    using format::v2::KdfParameters;
    Suite suite;
    switch (options.algorithm) {
    case crypto::Algorithm::aes256_gcm: suite = Suite::aes256_gcm; break;
    case crypto::Algorithm::xchacha20_poly1305: suite = Suite::xchacha20_poly1305; break;
    default: throw std::invalid_argument("不支持的 v2 算法");
    }
    std::optional<KdfParameters> custom;
    if (options.v2_kdf) {
        const auto& p = *options.v2_kdf;
        custom = KdfParameters{p.memory_kib, p.iterations, p.parallelism};
    }
    const auto encrypt_source = [&](Manifest& tree, const compression::Reader& read, auto verify_source) {
        io::OutputTransaction output(destination);
        container::encode(tree, options.directory_limits, read, [&](auto bytes) { output.write(bytes, io::TransferSize::bulk); },
            suite, password, options.limits, custom, options.compressed);
        verify_source();
        progress::report(progress::Stage::commit);
        output.commit();
    };
    if (snapshot.directory) {
        DirectorySource source(path, destination, options.directory_limits);
        encrypt_source(source.tree, [&](auto bytes) { return source.read(bytes); }, [&] { source.verify(); });
    } else {
        io::SourceFile source(path, snapshot);
        Manifest tree;
        tree.entries.push_back({UINT32_MAX, false, utils::display_filename(path), snapshot.size});
        encrypt_source(tree, [&](auto bytes) { return source.read(bytes, io::TransferSize::bulk); },
            [&] { source.verify_unchanged(); });
    }
}

std::filesystem::path decrypt(std::istream& input, const std::filesystem::path& destination,
    View password, const crypto::KdfLimits& limits, const compression::DecompressionLimits& policy,
    bool, const directory::Limits& directory_limits) {
    std::unique_ptr<DirectoryOutput> tree;
    std::unique_ptr<io::OutputTransaction> output;
    const auto ensure_output = [&]() -> io::OutputTransaction& {
        if (!output) output = std::make_unique<io::OutputTransaction>(destination);
        return *output;
    };
    container::decode(input, password, limits, policy, [&](auto bytes) {
        if (tree) tree->write(bytes);
        else ensure_output().write(bytes, io::TransferSize::bulk);
    }, &directory_limits, [&](std::vector<Entry> entries) {
        tree = std::make_unique<DirectoryOutput>(destination, std::move(entries));
    });
    progress::report(progress::Stage::commit);
    if (tree) tree->commit();
    else ensure_output().commit();
    return destination;
}

void verify(std::istream& input, View password, const crypto::KdfLimits& limits,
    const compression::DecompressionLimits& policy, const directory::Limits& directory_limits) {
    container::decode(input, password, limits, policy, [](auto) {}, &directory_limits, {}, progress::Stage::verify);
}
}
