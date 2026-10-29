#pragma once
#include <filecrypt/app/operations.hpp>
#include <istream>

namespace filecrypt::app::v2 {
/// 从起点读取可定位输入的公共头并核对文件长度；不读取 Manifest 或执行认证。
[[nodiscard]] FileInfo inspect(std::istream& input);
/// 生成不执行密码学运算的 v2 公共头与最小 Manifest 布局示例。
void sample(const std::filesystem::path& path, const SampleOptions& options);
}
