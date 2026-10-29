#include "operations.hpp"
#include <filecrypt/format/v2/sample.hpp>
#include <filecrypt/io/file.hpp>
#include <stdexcept>

namespace filecrypt::app::v2 {
/// 选项转换与排他输出属于 Application；v2 字节编码不借用 v1 格式实现。
void sample(const std::filesystem::path& path, const SampleOptions& options) {
    std::uint8_t suite{};
    if (options.algorithm == "aes-256-gcm") suite = 0x01;
    else if (options.algorithm == "xchacha20-poly1305") suite = 0x02;
    else throw std::invalid_argument("Unsupported sample algorithm");
    std::optional<format::v2::KdfParameters> kdf;
    if (options.kdf) {
        constexpr auto defaults = format::v2::default_kdf_parameters;
        const format::v2::KdfParameters parameters{
            options.kdf->memory_kib.value_or(defaults.memory_kib),
            options.kdf->iterations.value_or(defaults.iterations),
            options.kdf->parallelism.value_or(defaults.parallelism)};
        // Argon2 的固有限制；此处只生成示例，不执行 KDF，也不固定解锁资源策略。
        if (parameters.iterations == 0 || parameters.parallelism == 0 || parameters.parallelism > 0xFFFFFF ||
            parameters.memory_kib < 8ULL * parameters.parallelism)
            throw std::invalid_argument("无效的示例 Argon2id 参数");
        kdf = parameters;
    }
    const auto bytes = format::v2::sample_bytes(suite, options.directory, options.compressed, kdf);
    io::write_new_file(path, bytes);
}
}
