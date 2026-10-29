#include "commands.hpp"
#include "../../utils/path.hpp"
#include <filecrypt/app/operations.hpp>
#include <print>
#include <stdexcept>

namespace filecrypt::cli {
namespace {
/// 将不依赖协议内部类型的公开信息显示给用户。
void print_info(const std::filesystem::path& path, const filecrypt::app::FileInfo& info) {
    std::println("加密文件名：{}", utils::display_filename(path));
    std::println("格式版本：{}", info.version);
    std::println("加密算法：{}", info.algorithm);
    std::println("压缩：{}", info.compressed ? "是" : "否");
    if (info.compressed) {
        std::println("压缩算法：{}", info.compression);
    }
    std::println("目录：{}", info.directory.has_value() ? (*info.directory ? "是" : "否") : "未知（需解锁）");
    std::println("文件类型：{}", info.file_type.value_or("未知（需解锁）"));
    std::println("密钥派生：{}", info.kdf);
    for (const auto& [name, value] : info.details) {
        std::println("{}：{}", name, value);
    }
    std::println("载荷：{}", info.has_payload ? "存在" : "空");
    std::println("认证状态：{}", info.authenticated ? "已验证" : "未验证");
}

/// 显示信息读取的语义类别并保留具体诊断，不改变其他命令的错误输出。
void print_info_error(const filecrypt::Error& error) {
    const char* category = "信息读取失败";
    switch (error.code) {
    case filecrypt::ErrorCode::invalid_argument: category = "参数不合法"; break;
    case filecrypt::ErrorCode::unsupported_format: category = "不支持的格式"; break;
    case filecrypt::ErrorCode::invalid_format: category = "文件结构不合法"; break;
    case filecrypt::ErrorCode::io_error: category = "读取操作失败"; break;
    default: break;
    }
    std::println(stderr, "错误：{}：{}", category, error.message);
}

} // namespace

int info_file(int argc, char** argv) {
    if (argc != 3) throw std::invalid_argument("未知命令或多余参数，请使用 help 或 -h 查看用法");
    const auto path = utils::argument_path(argv[2]);
    const auto info = app::try_inspect_file(path);
    if (!info) {
        print_info_error(info.error());
        return 1;
    }
    print_info(path, *info);
    return 0;
}

} // namespace filecrypt::cli
