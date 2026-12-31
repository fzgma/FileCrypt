#pragma once
#include "manifest.hpp"
#include <filecrypt/format/v2/header.hpp>
#include <filecrypt/format/v2/kdf.hpp>
#include <filecrypt/progress.hpp>
#include <array>
#include <functional>
#include <istream>
#include <optional>
#include <span>
#include <utility>

namespace filecrypt::app::v2::container {
using View = std::span<const std::uint8_t>;
using StartDirectory = std::function<void(std::vector<Entry>)>;

void encode(Manifest& tree, const directory::Limits& directory_limits,
    const compression::Reader& read, const compression::Writer& write, format::v2::Suite suite,
    View password, const crypto::KdfLimits& limits, std::optional<format::v2::KdfParameters> custom,
    bool compressed, bool file_io = true);

// 解密和验证共用完整读取流程。内存单文件接口不传目录策略。
std::string decode(std::istream& input, View password, const crypto::KdfLimits& limits,
    const compression::DecompressionLimits& policy, const compression::Writer& write,
    const directory::Limits* directory_limits = nullptr, const StartDirectory& start_directory = {},
    progress::Stage stage = progress::Stage::decrypt);

// 清单查询只返回已经认证的条目和容器属性，不读取 Data。
struct Contents {
    format::v2::Suite suite;
    bool compressed;
    Manifest tree;
};
[[nodiscard]] Contents read_contents(std::istream& input, View password,
    const crypto::KdfLimits& limits, const directory::Limits& directory_limits);

// 仅用于同一次换密的回读比对。外围流程无需接触密钥。
class RekeyResult {
public:
    RekeyResult(const RekeyResult&) = delete;
    RekeyResult& operator=(const RekeyResult&) = delete;
    [[nodiscard]] std::uint64_t size() const noexcept { return total_; }
    void verify(std::istream& input, View new_password, const RekeyOptions& options) const;
private:
    friend RekeyResult rewrite(std::istream&, const compression::Writer&, View, View, const RekeyOptions&);
    RekeyResult(crypto::Bytes header, crypto::SecureBytes dek,
        std::array<std::byte, format::v2::kdf_footer_size> params, std::uint64_t total)
        : header_(std::move(header)), dek_(std::move(dek)), params_(params), total_(total) {}
    crypto::Bytes header_;
    crypto::SecureBytes dek_;
    std::array<std::byte, format::v2::kdf_footer_size> params_;
    std::uint64_t total_;
};
[[nodiscard]] RekeyResult rewrite(std::istream& input, const compression::Writer& write,
    View old_password, View new_password, const RekeyOptions& options);
}
