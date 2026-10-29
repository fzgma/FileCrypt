#include "v2_inspect_test.hpp"
#include "../../src/app/v2/operations.hpp"
#include <filecrypt/app/operations.hpp>
#include <filecrypt/format/v2/sample.hpp>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace test_v2_inspect {
namespace {
using namespace filecrypt;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

void write(const std::filesystem::path& path, std::span<const std::byte> bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    check(static_cast<bool>(output), "Cannot write v2 info fixture");
}

void rejects(const std::filesystem::path& path, std::span<const std::byte> bytes, ErrorCode code) {
    write(path, bytes);
    const auto result = app::try_inspect_file(path);
    check(!result && result.error().code == code && !result.error().message.empty(), "Wrong v2 info error");
}

void set_length(std::vector<std::byte>& bytes, std::uint64_t length) {
    for (unsigned i = 0; i < 8; ++i) bytes[9 + i] = static_cast<std::byte>((length >> (8 * i)) & 255);
}

/// 只允许读取公共头与可选 Footer，防止 info 偷读示例的明文 Manifest。
class HeaderOnlyBuffer : public std::stringbuf {
public:
    HeaderOnlyBuffer(std::span<const std::byte> bytes, std::size_t header_size, bool seekable = true,
        std::size_t footer_size = 0)
        : std::stringbuf(std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()), std::ios::in),
          header_size_(header_size), footer_start_(bytes.size() - footer_size), file_size_(bytes.size()), seekable_(seekable) {}
protected:
    std::streamsize xsgetn(char* output, std::streamsize size) override {
        const auto offset = static_cast<std::size_t>(gptr() - eback());
        const auto count = static_cast<std::size_t>(size);
        const bool in_header = offset <= header_size_ && count <= header_size_ - offset;
        const bool in_footer = offset >= footer_start_ && offset <= file_size_ && count <= file_size_ - offset;
        if (size < 0 || (!in_header && !in_footer))
            throw std::runtime_error("v2 info read Manifest bytes");
        return std::stringbuf::xsgetn(output, size);
    }
    pos_type seekoff(off_type offset, std::ios_base::seekdir direction, std::ios_base::openmode mode) override {
        return seekable_ ? std::stringbuf::seekoff(offset, direction, mode) : pos_type(off_type(-1));
    }
private:
    std::size_t header_size_;
    std::size_t footer_start_;
    std::size_t file_size_;
    bool seekable_;
};

void suite_tests(const std::filesystem::path& path, std::uint8_t suite) {
    const std::size_t header_size = suite == 1 ? 128 : 144;
    for (const bool custom_kdf : {false, true}) {
        const std::optional<format::v2::KdfParameters> parameters = custom_kdf
            ? std::optional{format::v2::KdfParameters{8192, 1, 1}} : std::nullopt;
        const auto footer_size = custom_kdf ? 12u : 0u;
        for (const bool directory : {false, true}) {
            for (const bool compressed : {false, true}) {
                const auto bytes = format::v2::sample_bytes(suite, directory, compressed, parameters);
                write(path, bytes);
                const auto info = app::inspect_file(path);
                check(info.version == 2 && info.algorithm == (suite == 1 ? "AES-256-GCM" : "XChaCha20-Poly1305") &&
                    info.compressed == compressed && !info.directory.has_value() && !info.file_type.has_value() &&
                    info.kdf == "Argon2id" && !info.has_payload && !info.authenticated, "Wrong v2 public info");
                check(std::ranges::find(info.details, std::pair<std::string, std::string>{"KDF 参数来源",
                    custom_kdf ? "文件末尾 Footer（未经认证）" : "v2 规范默认值（未写入文件）"}) != info.details.end(),
                    "v2 info lost KDF parameter source");
                check(std::ranges::find(info.details, std::pair<std::string, std::string>{"并行度", custom_kdf ? "1" : "5"}) !=
                    info.details.end(), "v2 info used v1 defaults or ignored Footer");
                HeaderOnlyBuffer buffer(bytes, header_size, true, footer_size);
                std::istream input(&buffer);
                const auto bounded = app::v2::inspect(input);
                check(bounded.details == info.details && input.tellg() == std::streampos(header_size),
                    "v2 info consumed Manifest or failed to restore header boundary");
                auto changed = bytes;
                std::fill(changed.begin() + header_size, changed.end() - footer_size, std::byte{0xFF});
                write(path, changed);
                const auto opaque = app::inspect_file(path);
                check(opaque.details == info.details && !opaque.directory && !opaque.file_type && !opaque.authenticated,
                    "v2 info interpreted unauthenticated Manifest");
                // 声明边界后的字节存在不等于合法 Data，更不代表通过认证。
                changed.insert(changed.end() - footer_size, std::byte{0x42});
                write(path, changed);
                const auto appended = app::inspect_file(path);
                check(appended.has_payload && !appended.authenticated, "v2 payload presence became authentication");
            }
        }
    }
    // 自定义模式必须为 Footer 留出完整 12 字节，Metadata 不得越入 Footer。
    const auto custom = format::v2::sample_bytes(suite, false, false, format::v2::KdfParameters{8192, 1, 1});
    for (std::size_t removed = 1; removed <= 12; ++removed)
        rejects(path, std::span(custom).first(custom.size() - removed), ErrorCode::invalid_format);
    auto overlap = custom;
    set_length(overlap, custom.size() - 11);
    rejects(path, overlap, ErrorCode::invalid_format);
    // 不设置 Bit 1 时，末尾恰好 12 字节也不能被猜成 Footer。
    auto no_flag = custom;
    no_flag[6] = std::byte{};
    write(path, no_flag);
    const auto unclaimed = app::inspect_file(path);
    check(unclaimed.has_payload && !unclaimed.authenticated &&
        std::ranges::find(unclaimed.details, std::pair<std::string, std::string>{"并行度", "5"}) != unclaimed.details.end(),
        "v2 info inferred Footer from length without Flags");
    const auto bytes = format::v2::sample_bytes(suite, false, false);
    for (const auto length : {std::size_t{6}, std::size_t{8}, header_size - 1, bytes.size() - 1})
        rejects(path, std::span(bytes).first(length), ErrorCode::invalid_format);
    auto changed = bytes;
    changed[8] = std::byte{0xFF};
    rejects(path, changed, ErrorCode::unsupported_format);
    changed = bytes;
    changed[7] = std::byte{0x80};
    rejects(path, changed, ErrorCode::unsupported_format);
    changed = bytes;
    changed[header_size - 1] = std::byte{1};
    rejects(path, changed, ErrorCode::invalid_format);
    for (const auto length : {std::uint64_t{0}, static_cast<std::uint64_t>(header_size),
            static_cast<std::uint64_t>(bytes.size() + 1), UINT64_MAX}) {
        changed = bytes;
        set_length(changed, length);
        rejects(path, changed, ErrorCode::invalid_format);
    }
    HeaderOnlyBuffer unseekable(bytes, header_size, false);
    std::istream input(&unseekable);
    bool io_failure = false;
    try { (void)app::v2::inspect(input); }
    catch (const OperationError& error) { io_failure = error.code() == ErrorCode::io_error; }
    check(io_failure, "v2 file length query failure was not an IO error");
}
}

void run(const std::filesystem::path& directory) {
    const auto path = directory / std::filesystem::path(u8"v2 信息 🔐.fcry");
    suite_tests(path, 1);
    suite_tests(path, 2);
    std::filesystem::remove(path);
}
}
