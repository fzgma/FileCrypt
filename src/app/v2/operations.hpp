#pragma once
#include <filecrypt/app/operations.hpp>
#include <istream>
#include <filecrypt/io/output.hpp>

namespace filecrypt::app::v2 {
ManifestInfo inspect_manifest(std::istream&, std::span<const std::uint8_t>,
    const crypto::KdfLimits&, const directory::Limits&);
void rekey(std::istream&, io::OutputTransaction&, std::span<const std::uint8_t>,
    std::span<const std::uint8_t>, const RekeyOptions&);
void encrypt(const std::filesystem::path&, const std::filesystem::path&,
    std::span<const std::uint8_t>, const EncryptOptions&);
std::filesystem::path decrypt(std::istream&, const std::filesystem::path&,
    std::span<const std::uint8_t>, const crypto::KdfLimits&,
    const compression::DecompressionLimits&, bool, const directory::Limits&);
void verify(std::istream&, std::span<const std::uint8_t>, const crypto::KdfLimits&,
    const compression::DecompressionLimits&, const directory::Limits&);
/// 从起点读取可定位输入的公共头并核对文件长度；不读取 Manifest 或执行认证。
[[nodiscard]] FileInfo inspect(std::istream& input);
/// 生成不执行密码学运算的 v2 公共头与最小 Manifest 布局示例。
void sample(const std::filesystem::path& path, const SampleOptions& options);
}
