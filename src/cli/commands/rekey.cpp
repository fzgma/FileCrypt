#include "commands.hpp"
#include "../progress.hpp"
#include "../options.hpp"
#include "../../utils/path.hpp"
#include <filecrypt/io/password.hpp>
#include <filecrypt/error.hpp>
#include "../../utils/console.hpp"
#ifdef _WIN32
#include "../win32_access.hpp"
#endif
#include <stdexcept>

namespace filecrypt::cli {
namespace {
/// 在读取密码前检查可确定的路径错误；正式创建与提交仍由应用和平台层检查。
void check_rekey_paths(const std::filesystem::path& input,
    const std::filesystem::path& output, bool replace) {
    if (input.empty() || output.empty()) {
        throw std::invalid_argument("换密输入和输出路径不能为空");
    }
    auto status = [](const std::filesystem::path& path, const char* message) {
        std::error_code error;
        const auto result = std::filesystem::symlink_status(path, error);
#ifdef _WIN32
        if (error == std::error_code(ERROR_ACCESS_DENIED, std::system_category()))
            throw win32::AccessDenied(message);
#endif
        if (error && error != std::errc::no_such_file_or_directory)
            throw OperationError(ErrorCode::io_error, message);
        return result;
    };
    const auto source = status(input, "无法检查换密输入路径");
    if (!std::filesystem::is_regular_file(source)) {
        throw std::invalid_argument("换密输入必须是存在的普通文件，不能是符号链接");
    }
    if (replace) return;
    if (std::filesystem::absolute(input).lexically_normal() ==
        std::filesystem::absolute(output).lexically_normal()) {
        throw OperationError(ErrorCode::output_conflict, "换密另存的输入与输出不能相同，替换原文件请使用 --replace");
    }
    if (std::filesystem::exists(status(output, "无法检查换密输出路径"))) {
        throw OperationError(ErrorCode::output_conflict, "换密输出已存在，拒绝覆盖");
    }
    const auto parent = output.has_parent_path() ? output.parent_path() : std::filesystem::current_path();
    std::error_code error;
    const auto directory = std::filesystem::is_directory(parent, error);
#ifdef _WIN32
    if (error == std::error_code(ERROR_ACCESS_DENIED, std::system_category()))
        throw win32::AccessDenied("无法检查换密输出目录");
#endif
    if (!directory || error) {
        throw OperationError(ErrorCode::io_error, "换密输出的父目录不存在或不可访问");
    }
}

} // namespace

/// 换密命令统一解析两种名称，读取三次密码后交给应用层流式换密。
void rekey_file(int argc, char** argv) {
    if (argc < 4) {
        throw std::invalid_argument("换密需要指定输出文件，或使用 --replace 替换原文件");
    }
    bool replacing = false;
    for (int i = 3; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--replace") replacing = true;
    }
    if (!replacing && std::string_view(argv[3]).starts_with("--"))
        throw std::invalid_argument("请先指定输出文件，或使用 --replace 替换原文件");
    const auto parsed = parse_file_options(CommandKind::rekey, argc, argv, replacing ? 3 : 4);
    filecrypt::app::RekeyOptions options;
    options.replace = parsed.replace;
    options.full = parsed.full;
    options.limits = parsed.limits;
    options.decompression_limits = parsed.decompression_limits;
    options.directory_limits = parsed.directory_limits;
    const auto raw_input = utils::argument_path(argv[2]);
    const auto raw_output = replacing ? raw_input : utils::argument_path(argv[3]);
    if (raw_input.empty() || raw_output.empty()) throw std::invalid_argument("换密输入和输出路径不能为空");
    const auto input = ciphertext_path(raw_input);
    const auto output = replacing ? input : ciphertext_path(raw_output);
    check_rekey_paths(input, output, replacing);
#ifdef _WIN32
    win32::check_input(input, replacing);
    win32::check_output(output, false);
#endif
    CommandProgress status(parsed.no_progress);
    auto old_password = filecrypt::io::read_password("旧密码：");
    if (old_password.empty()) throw std::invalid_argument("旧密码不能为空");
    auto new_password = filecrypt::io::read_password("新密码：");
    if (new_password.empty()) throw std::invalid_argument("新密码不能为空");
    {
        const auto confirmation = filecrypt::io::read_password("确认新密码：");
        if (confirmation != new_password) {
            throw std::invalid_argument("两次新密码不一致，未开始换密");
        }
    }
    const auto scope = filecrypt::app::rekey_file(input, output, old_password, new_password, options);
    status.finish();
    old_password.clear();
    new_password.clear();
    if (scope == app::RekeyScope::header)
        console::println("快速换密仅验证密钥包装，未验证清单和数据。请用 verify 完整验证。旧头和旧密码仍可解锁当前数据。");
    console::println("换密完成：{}", utils::display_path(output));
}

} // namespace filecrypt::cli
