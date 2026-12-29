#pragma once
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>
#include <utility>
#include <expected>
#include <optional>
#include <filecrypt/error.hpp>
#include <filecrypt/crypto/crypto.hpp>
#include <filecrypt/compression/compression.hpp>
#include <filecrypt/directory/limits.hpp>

namespace filecrypt::app {
struct FileInfo {
    std::uint16_t version;
    std::string algorithm;
    bool compressed;
    std::string compression;
    // 未解锁的 v2 无法获知这些字段；空值与明确的“否”或 Unknown 不同。
    std::optional<bool> directory;
    std::optional<std::string> file_type;
    std::string kdf;
    std::vector<std::pair<std::string, std::string>> details;
    bool has_payload;
    bool authenticated{false};
};

struct SampleKdfParameters {
    std::optional<std::uint32_t> memory_kib;
    std::optional<std::uint32_t> iterations;
    std::optional<std::uint32_t> parallelism;
};

struct SampleOptions {
    std::uint16_t version{2};
    std::string algorithm{"aes-256-gcm"};
    bool directory{false};
    bool compressed{false};
    // 仅 v2 示例使用；显式指定（即使等于默认值）也写入 Footer，不执行 KDF。
    std::optional<SampleKdfParameters> kdf;
};

struct EncryptOptions {
    std::uint16_t version{1};
    crypto::Algorithm algorithm{crypto::Algorithm::aes256_gcm};
    bool compressed{false};
    // 可调整的运行参数，不是协议常数；正式默认值仍待跨平台测量。
    crypto::Argon2idParameters kdf{65536, 3, 1};
    crypto::KdfLimits limits{262144, 10, 16};
    directory::Limits directory_limits{};
    // v2 默认参数由协议确定。显式设置时写入 Footer，kdf 字段仅供 v1。
    std::optional<crypto::Argon2idParameters> v2_kdf;
};

struct ManifestEntry {
    std::uint32_t parent;
    bool folder;
    std::string name;
    std::uint64_t size;
    bool operator==(const ManifestEntry&) const = default;
};

struct ManifestInfo {
    std::string algorithm;
    bool compressed;
    std::uint64_t total;
    std::uint64_t data_records;
    std::vector<ManifestEntry> entries;
};

/// 只认证 v2 公共头和完整清单，不读取或验证 Data。
[[nodiscard]] ManifestInfo inspect_manifest(const std::filesystem::path& path,
    std::span<const std::uint8_t> password, const crypto::KdfLimits& limits = {262144, 10, 16},
    const directory::Limits& directory_limits = {});

struct RekeyOptions {
    bool replace{false};
    crypto::KdfLimits limits{262144, 10, 16};
    compression::DecompressionLimits decompression_limits{};
    directory::Limits directory_limits{};
    bool full{false}; // v1 始终完整换密；v2 默认只重包 DEK。
};

/// 识别文件版本并调用相应流程读取公开信息。
[[nodiscard]] FileInfo inspect_file(const std::filesystem::path& path);
/// 复用公开信息读取，以 expected 返回已分类失败；分配或未知异常继续传播。
[[nodiscard]] std::expected<FileInfo, Error> try_inspect_file(const std::filesystem::path& path);
/// 完整认证并检查压缩载荷或目录结构，不生成最终解密文件。
void verify_file(const std::filesystem::path& path, std::span<const std::uint8_t> password,
    const crypto::KdfLimits& limits = {262144, 10, 16},
    const compression::DecompressionLimits& decompression_limits = {},
    const directory::Limits& directory_limits = {});
/// 返回实际换密范围。仅完整换密验证所有记录。
enum class RekeyScope { header, complete };
RekeyScope rekey_file(const std::filesystem::path& input, const std::filesystem::path& output,
    std::span<const std::uint8_t> old_password, std::span<const std::uint8_t> new_password,
    const RekeyOptions& options = {});
/// 根据明确版本和选项生成格式样本，不执行真实加密。
void generate_sample(const std::filesystem::path& path, const SampleOptions& options);
/// 将普通文件或目录加密到新路径，成功后提交最终输出。
void encrypt_file(const std::filesystem::path& input, const std::filesystem::path& output,
    std::span<const std::uint8_t> password, const EncryptOptions& options = {});
/// 按文件版本认证并解密，返回实际输出路径；可选恢复无后缀路径的登记扩展名。
std::filesystem::path decrypt_file(const std::filesystem::path& input, const std::filesystem::path& output,
    std::span<const std::uint8_t> password,
    const crypto::KdfLimits& limits = {262144, 10, 16},
    const compression::DecompressionLimits& decompression_limits = {},
    bool restore_extension = false,
    const directory::Limits& directory_limits = {});
}
