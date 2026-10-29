#include "sample_test.hpp"
#include <filecrypt/app/operations.hpp>
#include <filecrypt/format/detect.hpp>
#include <algorithm>
#include <fstream>
#include <iterator>
#include <stdexcept>

namespace test_sample {
namespace {
/// 失败信息定位到示例格式契约，不依赖生产序列化函数生成预期值。
void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

/// 读取生成的示例，便于独立检查偏移与 EOF。
std::vector<std::byte> read(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    check(static_cast<bool>(input), "Cannot read sample");
    const std::string bytes{std::istreambuf_iterator<char>(input), {}};
    const auto view = std::as_bytes(std::span(bytes));
    return {view.begin(), view.end()};
}

/// 独立解释指定宽度的小端字段，同时检查样本边界。
std::uint64_t field(std::span<const std::byte> bytes, std::size_t offset, std::size_t width) {
    check(width <= 8 && offset <= bytes.size() && width <= bytes.size() - offset, "Truncated sample field");
    std::uint64_t result{};
    for (std::size_t i = 0; i < width; ++i)
        result |= std::to_integer<std::uint64_t>(bytes[offset + i]) << (8 * i);
    return result;
}

/// 从公共头定位记录，检查最小 Manifest 的描述、根条目、空映射和精确 EOF。
void check_v2(std::span<const std::byte> bytes, const filecrypt::app::SampleOptions& options) {
    const bool aes = options.algorithm == "aes-256-gcm";
    const std::size_t header_size = aes ? 128 : 144;
    const auto footer_size = options.kdf ? 12u : 0u;
    const auto metadata_end = bytes.size() - footer_size;
    check(filecrypt::format::detect_version(bytes) == 2, "Default sample is not v2");
    check(field(bytes, 6, 2) == ((options.compressed ? 1u : 0u) | (options.kdf ? 2u : 0u)), "Wrong v2 Flags");
    check(field(bytes, 8, 1) == (aes ? 1u : 2u), "Wrong v2 Suite ID");
    check(field(bytes, 9, 8) == metadata_end, "Sample Metadata Length included Footer or missed Manifest");
    check(std::ranges::all_of(bytes.subspan(17, header_size - 17),
        [](std::byte value) { return value == std::byte{}; }), "Nonzero header placeholder or Padding");
    check(field(bytes, header_size, 1) == 1, "Missing Manifest record");
    const auto record_length = field(bytes, header_size + 1, 4);
    check(header_size + 5 + record_length + 16 == metadata_end, "Tag/Footer included in Length or extra records");
    const auto descriptor = header_size + 5;
    check(field(bytes, descriptor, 1) == (options.directory ? 2u : 1u), "Wrong Container Kind");
    const auto body_length = field(bytes, descriptor + 1, 8);
    const auto entry_length = field(bytes, descriptor + 9, 8);
    check(body_length == entry_length && record_length == 25 + body_length, "Nonempty mapping or bad descriptor length");
    check(field(bytes, descriptor + 17, 4) == 1 && field(bytes, descriptor + 21, 4) == 1,
        "Wrong Entry or Manifest Record Count");
    const auto entry = descriptor + 25;
    check(field(bytes, entry, 1) == (options.directory ? 1u : 2u), "Wrong root Entry Type");
    check(field(bytes, entry + 1, 4) == 0xFFFFFFFF, "Wrong root Parent ID");
    const auto name_length = field(bytes, entry + 5, 4);
    if (options.directory) {
        check(name_length == 0 && entry_length == 9, "Directory root must have an empty name");
    } else {
        check(name_length > 0 && entry_length == 17 + name_length && field(bytes, entry + 9, 8) == 0,
            "Invalid empty single-file Entry");
        const auto name = bytes.subspan(entry + 17, name_length);
        check(std::ranges::all_of(name, [](std::byte value) {
            const auto ch = std::to_integer<unsigned char>(value);
            return ch >= 0x20 && ch < 0x7F && ch != '/' && ch != '\\';
        }), "Invalid sample file name");
    }
    check(std::ranges::all_of(bytes.subspan(metadata_end - 16, 16), [](std::byte value) { return value == std::byte{}; }),
        "Manifest Tag must remain a placeholder");
    if (options.kdf) {
        check(field(bytes, metadata_end, 4) == options.kdf->memory_kib.value_or(65536) &&
            field(bytes, metadata_end + 4, 4) == options.kdf->iterations.value_or(3) &&
            field(bytes, metadata_end + 8, 4) == options.kdf->parallelism.value_or(5),
            "Incorrect KDF Footer values or byte order");
    }
}
}

/// 覆盖两套算法及文件／目录、压缩标志组合，不把占位示例当作可认证容器。
void run(const std::filesystem::path& directory) {
    using namespace filecrypt;
    const auto path = directory / "v2-sample.fcry";
    app::SampleOptions options;
    check(options.version == 2 && app::EncryptOptions{}.version == 1, "Creation defaults changed outside sample");
    for (const auto algorithm : {"aes-256-gcm", "xchacha20-poly1305"}) {
        options.algorithm = algorithm;
        for (const bool is_directory : {false, true}) {
            options.directory = is_directory;
            for (const bool compressed : {false, true}) {
                options.compressed = compressed;
                for (const bool custom_kdf : {false, true}) {
                    options.kdf.reset();
                    if (custom_kdf) options.kdf = app::SampleKdfParameters{8192, 1, 1};
                    std::filesystem::remove(path);
                    app::generate_sample(path, options);
                    const auto bytes = read(path);
                    check_v2(bytes, options);
                    bool rejected = false;
                    try { app::generate_sample(path, options); }
                    catch (const std::exception&) { rejected = true; }
                    check(rejected && read(path) == bytes, "Sample overwrote an existing output");
                    const auto info = app::try_inspect_file(path);
                    check(info && info->version == 2 && !info->authenticated && !info->directory.has_value() &&
                        !info->file_type.has_value() && !info->has_payload && info->compressed == compressed,
                        "v2 sample info guessed protected fields or authenticated a placeholder");
                }
            }
        }
    }
    std::filesystem::remove(path);
    // 显式选择与规范相同的参数仍须写 Footer；部分参数沿用 v2 默认值。
    options.algorithm = "aes-256-gcm";
    options.kdf = app::SampleKdfParameters{65536, 3, 5};
    app::generate_sample(path, options);
    check_v2(read(path), options);
    std::filesystem::remove(path);
    options.kdf = app::SampleKdfParameters{std::nullopt, 4, std::nullopt};
    app::generate_sample(path, options);
    check_v2(read(path), options);
    std::filesystem::remove(path);
    for (const auto parameters : {app::SampleKdfParameters{0, 1, 1}, app::SampleKdfParameters{32, 1, 5},
            app::SampleKdfParameters{8192, 0, 1}, app::SampleKdfParameters{8192, 1, 0},
            app::SampleKdfParameters{UINT32_MAX, 1, 0x1000000}}) {
        options.kdf = parameters;
        bool rejected = false;
        try { app::generate_sample(path, options); }
        catch (const std::invalid_argument&) { rejected = true; }
        check(rejected && !std::filesystem::exists(path), "Invalid KDF parameters created sample output");
    }
    options.version = 1;
    options.kdf = app::SampleKdfParameters{8192, 1, 1};
    bool legacy_rejected = false;
    try { app::generate_sample(path, options); }
    catch (const std::invalid_argument&) { legacy_rejected = true; }
    check(legacy_rejected && !std::filesystem::exists(path), "v1 sample silently ignored v2 KDF options");
    options.version = 2;
    options.kdf.reset();
    options.algorithm = "unsupported";
    bool rejected = false;
    try { app::generate_sample(path, options); }
    catch (const std::invalid_argument&) { rejected = true; }
    check(rejected && !std::filesystem::exists(path), "Invalid sample algorithm created output");
}
}
