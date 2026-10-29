#pragma once
#include <filesystem>

namespace test_sample {
/// 独立核对 v2 示例布局、默认版本及输出保护；v1 兼容由信息读取用例覆盖。
void run(const std::filesystem::path& directory);
}
