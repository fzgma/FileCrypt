#pragma once
#include <filesystem>

namespace test_v2_inspect {
/// 检查无密码 v2 信息读取的范围、长度边界和失败分类。
void run(const std::filesystem::path& directory);
}
