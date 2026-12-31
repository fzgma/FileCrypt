#include "container.hpp"
#include "pipeline.hpp"
#include "single_file.hpp"
#include "../../utils/little_endian.hpp"
#include <filecrypt/io/file.hpp>
#include <algorithm>
#include <spanstream>

namespace filecrypt::app::v2 {
namespace container {
namespace {
using namespace format::v2;
using crypto::Bytes;
using crypto::SecureBytes;
constexpr std::size_t record_header = 5, tag_size = 16;

View octets(std::span<const std::byte> bytes) {
    return {reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()};
}

crypto::Algorithm algorithm(Suite suite) {
    switch (suite) {
    case Suite::aes256_gcm: return crypto::Algorithm::aes256_gcm;
    case Suite::xchacha20_poly1305: return crypto::Algorithm::xchacha20_poly1305;
    default: throw FormatError("不支持的 v2 套件");
    }
}

SecureBytes subkey(View secret, Suite suite, std::string_view label) {
    Bytes info(label.begin(), label.end());
    info.push_back(static_cast<std::uint8_t>(suite));
    return crypto::hkdf_sha256(secret, info);
}

struct PasswordKeys {
    SecureBytes header;
    SecureBytes wrap;
};

PasswordKeys derive(View password, const Header& h, KdfParameters p, const crypto::KdfLimits& limits) {
    if (password.empty()) throw std::invalid_argument("密码不能为空");
    const auto root = crypto::derive_key(password, octets(h.salt),
        {p.memory_kib, p.iterations, p.parallelism}, limits, 32);
    return {subkey(root, h.suite, "FileCrypt v2 Header HMAC Key"),
            subkey(root, h.suite, "FileCrypt v2 DEK Wrap Key")};
}

// 两种模式都绑定实际参数。包装只包含到 Salt 为止的字段，HMAC 覆盖到 Wrapped DEK。
Bytes wrap_aad(View header, View params) {
    constexpr std::string_view domain = "FileCrypt v2 DEK wrap";
    Bytes aad(domain.begin(), domain.end());
    aad.append_range(header.first(33));
    aad.append_range(params);
    return aad;
}

SecureBytes header_mac(View key, View prefix, View params) {
    Bytes input(prefix.begin(), prefix.end());
    input.append_range(params);
    return crypto::hmac_sha256(key, input);
}

// 创建和完整换密传入新 DEK，快速换密保留原 DEK。每次均刷新 Salt 和 Wrap Nonce。
void seal_header(Bytes& out, Header& h, View password, const crypto::KdfLimits& limits,
    View params, View dek) {
    const auto layout = header_layout(h.suite);
    const auto p = deserialize_kdf_parameters(std::as_bytes(params));
    const auto salt = crypto::random_bytes(h.salt.size());
    const auto nonce = crypto::random_bytes(layout.nonce_size);
    std::ranges::copy(std::as_bytes(std::span(salt)), h.salt.begin());
    h.wrap_nonce.assign_range(std::as_bytes(std::span(nonce)));
    const auto keys = derive(password, h, p, limits);
    out.assign_range(octets(serialize_header(h)));
    const auto wrapped = crypto::encrypt(algorithm(h.suite), keys.wrap, nonce,
        wrap_aad(out, params), dek);
    auto pos = std::ranges::copy(wrapped.ciphertext, out.begin() + layout.wrapped_dek_offset).out;
    std::ranges::copy(wrapped.tag, pos);
    const auto mac = header_mac(keys.header, View(out).first(layout.hmac_offset), params);
    std::ranges::copy(mac, out.begin() + layout.hmac_offset);
}

SecureBytes unlock_header(View input, const Header& h, View password, const crypto::KdfLimits& limits,
    View params) {
    const auto layout = header_layout(h.suite);
    if (password.empty()) throw std::invalid_argument("密码不能为空");
    const auto keys = [&] {
        try {
            return derive(password, h, deserialize_kdf_parameters(std::as_bytes(params)), limits);
        } catch (const std::invalid_argument&) {
            throw FormatError("v2 密钥派生参数不合法");
        }
    }();
    const auto mac = header_mac(keys.header, input.first(layout.hmac_offset), params);
    if (!crypto::constant_time_equal(mac, octets(h.hmac))) throw crypto::AuthenticationError();
    const auto wrapped = octets(h.wrapped_dek);
    return crypto::decrypt(algorithm(h.suite), keys.wrap, octets(h.wrap_nonce),
        wrap_aad(input, params), wrapped.first(32), wrapped.last(tag_size));
}

constexpr std::uint64_t max_frame = 2 * chunk_size;
constexpr std::size_t overhead = record_header + tag_size;

Bytes record_nonce(Suite suite, std::uint64_t sequence) {
    Bytes nonce(header_layout(suite).nonce_size);
    utils::write_le(std::as_writable_bytes(std::span(nonce)), 0, sequence);
    return nonce;
}

using compression::Reader;
using compression::Writer;

void transfer_parts(auto bytes, auto&& transfer) {
    while (!bytes.empty()) {
        progress::check();
        const auto n = std::min(bytes.size(), io_size);
        transfer(bytes.first(n));
        bytes = bytes.subspan(n);
    }
}

void write_record(DataWriter& output, Suite suite, View key, std::uint8_t type,
    std::uint64_t sequence, std::uint32_t length, auto next) {
    std::array<std::uint8_t, record_header> aad{type};
    utils::write_le(std::as_writable_bytes(std::span(aad)), 1, length);
    crypto::CipherContext cipher(algorithm(suite), crypto::Direction::encrypt, key,
        record_nonce(suite, sequence), aad);
    output.write(std::as_bytes(std::span(aad)));
    SecureBytes part;
    while (length) {
        progress::check();
        const auto bytes = next(std::min<std::size_t>(length, io_size));
        cipher.append_batch(bytes, part);
        output.send(part);
        length -= static_cast<std::uint32_t>(bytes.size());
    }
    auto final = cipher.finish();
    output.send(final.output);
    output.write(std::as_bytes(View(final.tag)));
}

void write_record(DataWriter& output, Suite suite, View key, std::uint8_t type,
    std::uint64_t sequence, View payload) {
    write_record(output, suite, key, type, sequence, static_cast<std::uint32_t>(payload.size()),
        [&](std::size_t n) {
            const auto part = payload.first(n);
            payload = payload.subspan(n);
            return part;
        });
}

std::size_t read_view(View& input, std::span<std::byte> dest) {
    const auto n = std::min(input.size(), dest.size());
    std::ranges::copy(std::as_bytes(input.first(n)), dest.begin());
    input = input.subspan(n);
    return n;
}

}

void encode(Manifest& tree, const directory::Limits& directory_limits, const Reader& read, const Writer& write,
    Suite suite, View password, const crypto::KdfLimits& limits, std::optional<KdfParameters> custom,
    bool compressed, bool file_io) {
    progress::report(progress::Stage::manifest);
    const auto plain = serialize_manifest(tree, directory_limits);
    const auto params = serialize_kdf_parameters(custom.value_or(default_kdf_parameters));
    Header h;
    h.suite = suite;
    h.flags = (custom ? custom_kdf_flag : 0) | (compressed ? compression_flag : 0);
    const auto count = 1 + (plain.size() - 1) / fragment_size;
    h.metadata_length = header_layout(suite).header_size + plain.size() + overhead * count;
    Bytes header;
    const auto dek = crypto::random_key();
    seal_header(header, h, password, limits, octets(params), dek);
    DataWriter output(write, file_io ? tree.total : 0);
    output.write(std::as_bytes(View(header)));
    const auto key = subkey(dek, suite, "FileCrypt v2 Manifest Key");
    std::uint64_t sequence = 0;
    for (auto rest = View(plain); !rest.empty();) {
        const auto part = rest.first(std::min(fragment_size, rest.size()));
        write_record(output, suite, key, 1, sequence++, part);
        rest = rest.subspan(part.size());
    }
    const auto data_key = subkey(dek, suite, "FileCrypt v2 Data Key");
    std::uint64_t processed = 0;
    progress::report(progress::Stage::encrypt, 0, tree.total);
    DataReader input(read, tree.total, file_io);
    const auto read_block = [&](std::size_t length) {
        const auto block = input.next(length);
        processed += block.size();
        progress::report(progress::Stage::encrypt, processed, tree.total);
        return block;
    };
    for (const auto length : tree.lengths) {
        if (!compressed) {
            write_record(output, suite, data_key, 2, sequence++, length, read_block);
            continue;
        }
        SecureBytes frame;
        View available;
        std::size_t left = length;
        compression::compress_frame([&](std::span<std::byte> dest) {
            if (available.empty() && left) {
                available = read_block(std::min(io_size, left));
                left -= available.size();
            }
            return read_view(available, dest);
        }, [&](std::span<const std::byte> bytes) {
            if (bytes.size() > max_frame - frame.size()) throw std::length_error("压缩帧超过内存上限");
            frame.append_range(octets(bytes));
        });
        write_record(output, suite, data_key, 2, sequence++, frame);
    }
    input.finish();
    if (custom) output.write(params);
    output.finish();
}

namespace {
// 密文按固定缓冲区读取；在当前记录通过 AEAD 认证之前不向外释放明文。
SecureBytes read_record(DataReader& input, std::uint64_t& remaining, Suite suite, View key,
    std::uint8_t type, std::uint64_t sequence, std::uint64_t expected, std::uint64_t limit) {
    if (remaining < overhead) throw FormatError("缺少 v2 记录");
    std::array<std::byte, record_header> aad{};
    input.read_exact(aad);
    const auto length = utils::read_le<std::uint32_t>(aad, 1);
    if (aad[0] != static_cast<std::byte>(type) || length > remaining - overhead ||
        (expected && length != expected) || (!sequence && length < 25))
        throw FormatError("v2 记录头或长度不合法");
    remaining -= overhead + length;
    if (remaining && remaining < overhead) throw FormatError("末尾记录不完整");
    if (length > limit) throw std::length_error("记录超过内存上限");
    crypto::CipherContext cipher(algorithm(suite), crypto::Direction::decrypt, key,
        record_nonce(suite, sequence), octets(aad));
    SecureBytes plain;
    plain.reserve(length);
    for (auto left = length; left;) {
        const auto part = input.next(left);
        cipher.append_batch(part, plain);
        left -= static_cast<std::uint32_t>(part.size());
    }
    crypto::Tag tag{};
    input.read_exact(std::as_writable_bytes(std::span(tag)));
    plain.append_range(cipher.finish(tag).output);
    return plain;
}

struct Unlocked {
    Header header;
    SecureBytes dek;
    std::array<std::byte, kdf_footer_size> params;
    std::uint64_t total;
};

Unlocked unlock(std::istream& input, View password, const crypto::KdfLimits& limits) {
    std::array<std::byte, max_header_size> buffer{};
    io::read_exact(input, std::span(buffer).first(header_prefix_size));
    const auto layout = header_layout(std::span(buffer).first(header_prefix_size));
    auto raw = std::span(buffer).first(layout.header_size);
    io::read_exact(input, raw.subspan(header_prefix_size));
    const auto h = deserialize_header(raw);
    const bool custom = (h.flags & custom_kdf_flag) != 0;
    input.seekg(0, std::ios::end);
    const auto total = static_cast<std::streamoff>(input.tellg());
    if (total < 0) throw OperationError(ErrorCode::io_error, "无法获取 v2 文件大小");
    const auto footer = custom ? kdf_footer_size : 0;
    if (static_cast<std::uint64_t>(total) < footer ||
        h.metadata_length > static_cast<std::uint64_t>(total) - footer ||
        h.metadata_length < layout.header_size + overhead + 25)
        throw FormatError("元数据范围不合法");
    auto params = serialize_kdf_parameters(default_kdf_parameters);
    if (custom) {
        input.seekg(total - static_cast<std::streamoff>(footer));
        io::read_exact(input, params);
    }
    input.seekg(static_cast<std::streamoff>(layout.header_size));
    if (!input) throw OperationError(ErrorCode::io_error, "无法定位 v2 输入文件");
    auto dek = unlock_header(octets(raw), h, password, limits, octets(params));
    return {h, std::move(dek), params, static_cast<std::uint64_t>(total)};
}

using RecordSink = std::function<void(std::uint8_t, std::uint64_t, View)>;

Manifest read_manifest(std::istream& input, const Unlocked& opened, const directory::Limits* directory_limits,
    std::uint64_t& sequence, const RecordSink& copy) {
    const auto& h = opened.header;
    const auto& dek = opened.dek;
    const auto layout = header_layout(h.suite);
    const auto suite = h.suite;
    const auto key = subkey(dek, suite, "FileCrypt v2 Manifest Key");
    auto metadata = h.metadata_length - layout.header_size;
    SecureBytes plain;
    auto manifest_limit = max_manifest;
    const auto manifest_bytes = metadata;
    progress::report(progress::Stage::manifest, 0, manifest_bytes);
    DataReader fragments(input, metadata, false);
    while (metadata) {
        if (sequence == UINT32_MAX) throw FormatError("清单记录数超过格式上限");
        auto fragment = read_record(fragments, metadata, suite, key, 1, sequence++, 0, manifest_limit - plain.size());
        // 首片认证后才知道容器类型。先检查声明长度，再继续收集目录索引。
        if (sequence == 1 && fragment.front() == 2 && directory_limits) {
            manifest_limit = std::min({manifest_limit, directory_limits->max_index_bytes,
                directory_limits->max_output_bytes});
            const auto body = utils::read_le<std::uint64_t>(std::as_bytes(View(fragment)), 1);
            if (fragment.size() > manifest_limit || body > manifest_limit - 25)
                throw std::length_error("目录清单超过当前资源上限");
        }
        if (copy) copy(1, sequence - 1, fragment);
        plain.append_range(fragment);
        progress::report(progress::Stage::manifest, manifest_bytes - metadata, manifest_bytes);
    }
    if (!directory_limits && !plain.empty() && plain.front() == 2)
        throw FormatError("需要单文件容器");
    return parse_manifest(plain, static_cast<std::uint32_t>(sequence),
        directory_limits ? *directory_limits : directory::Limits{});
}

std::string consume(std::istream& input, const Unlocked& opened,
    const compression::DecompressionLimits& policy, const Writer& write,
    const directory::Limits* directory_limits,
    const StartDirectory& start_directory, progress::Stage stage,
    const RecordSink& copy = {}) {
    const auto& h = opened.header;
    const auto& params = opened.params;
    const auto suite = h.suite;
    const bool compressed = (h.flags & compression_flag) != 0;
    const bool custom = (h.flags & custom_kdf_flag) != 0;
    std::uint64_t sequence = 0;
    auto tree = read_manifest(input, opened, directory_limits, sequence, copy);
    const auto size = tree.total;
    auto data = opened.total - (custom ? kdf_footer_size : 0) - h.metadata_length;
    if (tree.lengths.size() > data / overhead ||
        (!compressed && (size > data || data - size != overhead * tree.lengths.size())))
        throw FormatError("数据长度与清单不符");
    if (compressed && size > policy.max_output_bytes) throw std::length_error("解压数据超过输出上限");
    auto name = tree.entries.front().name;
    if (tree.entries.front().folder && start_directory) start_directory(std::move(tree.entries));
    std::uint64_t processed = 0;
    progress::report(stage, 0, size);
    const bool restore = directory_limits && stage == progress::Stage::decrypt;
    DataReader records(input, data, directory_limits != nullptr);
    DataWriter output(write, restore ? size : 0);
    const Writer deliver = [&](auto bytes) {
        progress::check();
        output.write(bytes);
        processed += bytes.size();
        progress::report(stage, processed, size);
    };
    const auto data_key = subkey(opened.dek, suite, "FileCrypt v2 Data Key");
    SecureBytes pending;
    const auto flush = [&] {
        processed += pending.size();
        output.send(pending);
        progress::report(stage, processed, size);
    };
    for (const auto length : tree.lengths) {
        const auto payload = read_record(records, data, suite, data_key, 2, sequence++,
            compressed ? 0 : length, max_frame);
        if (!compressed) {
            transfer_parts(std::as_bytes(View(payload)), deliver);
        } else if (stage != progress::Stage::decrypt || length <= io_size) {
            compression::decompress_frame(std::as_bytes(View(payload)), length, deliver, policy);
        } else {
            // 只在实际恢复文件时合并解压器的小块输出，验证和换密无需额外复制。
            pending.reserve(io_size);
            compression::decompress_frame(std::as_bytes(View(payload)), length, [&](auto bytes) {
                while (!bytes.empty()) {
                    const auto n = std::min(bytes.size(), io_size - pending.size());
                    pending.append_range(octets(bytes.first(n)));
                    bytes = bytes.subspan(n);
                    if (pending.size() == io_size) flush();
                }
            }, policy);
            if (!pending.empty()) flush();
        }
        if (copy) copy(2, sequence - 1, payload);
    }
    if (data) throw FormatError("存在未声明的数据记录");
    records.finish();
    if (custom) {
        std::array<std::byte, kdf_footer_size> actual{};
        io::read_exact(input, actual);
        if (actual != params) throw FormatError("读取过程中密钥派生参数发生变化");
    }
    if (io::has_data(input)) throw FormatError("容器存在多余尾部数据");
    output.finish();
    return name;
}

}

std::string decode(std::istream& input, View password, const crypto::KdfLimits& limits,
    const compression::DecompressionLimits& policy, const Writer& write,
    const directory::Limits* directory_limits, const StartDirectory& start_directory,
    progress::Stage stage) try {
    return consume(input, unlock(input, password, limits), policy, write, directory_limits, start_directory, stage);
} catch (const io::UnexpectedEndOfInput&) {
    throw FormatError("v2 文件被截断");
}

Contents read_contents(std::istream& input, View password, const crypto::KdfLimits& limits,
    const directory::Limits& directory_limits) {
    const auto opened = unlock(input, password, limits);
    std::uint64_t sequence = 0;
    auto tree = read_manifest(input, opened, &directory_limits, sequence, {});
    return {opened.header.suite, (opened.header.flags & compression_flag) != 0, std::move(tree)};
}

RekeyResult rewrite(std::istream& input, const Writer& write, View old_password, View new_password,
    const RekeyOptions& options) {
    auto source = unlock(input, old_password, options.limits);
    auto header = source.header;
    const auto suite = header.suite;
    auto dek = options.full ? crypto::random_key() : std::move(source.dek);
    Bytes encoded;
    seal_header(encoded, header, new_password, options.limits, octets(source.params), dek);
    write(std::as_bytes(View(encoded)));
    if (options.full) {
        const auto manifest_key = subkey(dek, suite, "FileCrypt v2 Manifest Key");
        const auto data_key = subkey(dek, suite, "FileCrypt v2 Data Key");
        // 原始分片和压缩帧逐条重加密；全部源记录通过验证后才能提交。
        DataWriter output(write, source.total);
        consume(input, source, options.decompression_limits, [](auto) {}, &options.directory_limits, {}, progress::Stage::rekey,
            [&](std::uint8_t type, std::uint64_t sequence, View payload) {
                write_record(output, suite, type == 1 ? manifest_key : data_key, type, sequence, payload);
            });
        output.finish();
    } else {
        // 快速模式不解释记录。排他临时输出仍需要复制全部密文。
        auto left = source.total - encoded.size() - ((header.flags & custom_kdf_flag) ? kdf_footer_size : 0);
        const auto total = left;
        progress::report(progress::Stage::copy, 0, total);
        DataReader records(input, total, true);
        while (left) {
            const auto part = records.next(static_cast<std::size_t>(std::min<std::uint64_t>(left, io_size)));
            write(std::as_bytes(part));
            left -= part.size();
            progress::report(progress::Stage::copy, total - left, total);
        }
        records.finish();
        if (header.flags & custom_kdf_flag) {
            std::array<std::byte, kdf_footer_size> actual{};
            io::read_exact(input, actual);
            if (actual != source.params) throw FormatError("读取过程中密钥派生参数发生变化");
        }
        if (io::has_data(input)) throw FormatError("容器存在多余尾部数据");
    }
    if (header.flags & custom_kdf_flag) write(source.params);
    return {std::move(encoded), std::move(dek), source.params, source.total};
}

void RekeyResult::verify(std::istream& input, View new_password, const RekeyOptions& options) const {
    const auto result = unlock(input, new_password, options.limits);
    if (!crypto::constant_time_equal(result.dek, dek_) || result.params != params_ ||
        result.header != deserialize_header(std::as_bytes(View(header_))))
        throw OperationError(ErrorCode::io_error, "换密回读校验失败");
    if (options.full)
        consume(input, result, options.decompression_limits, [](auto) {}, &options.directory_limits, {},
            progress::Stage::readback);
}
} // namespace container

crypto::Bytes create_single_file(std::string_view name, container::View content, format::v2::Suite suite,
    container::View password, const crypto::KdfLimits& limits, std::optional<format::v2::KdfParameters> custom) {
    crypto::Bytes out;
    Manifest tree;
    tree.entries.push_back({UINT32_MAX, false, std::string(name), content.size()});
    container::encode(tree, {}, [&](auto bytes) { return container::read_view(content, bytes); },
        [&](auto bytes) { out.append_range(container::octets(bytes)); }, suite, password, limits, custom, false, false);
    return out;
}

SingleFile open_single_file(container::View input, container::View password, const crypto::KdfLimits& limits) {
    std::ispanstream stream(std::span<const char>(reinterpret_cast<const char*>(input.data()), input.size()));
    SingleFile result;
    result.name = container::decode(stream, password, limits, {},
        [&](auto bytes) { result.content.append_range(container::octets(bytes)); });
    return result;
}

} // namespace filecrypt::app::v2
