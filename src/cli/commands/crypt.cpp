#include "commands.hpp"
#include "../progress.hpp"
#include "../options.hpp"
#include "../../utils/path.hpp"
#include <filecrypt/io/password.hpp>
#include "../../utils/console.hpp"
#ifdef _WIN32
#include "../win32_access.hpp"
#endif
#include <stdexcept>

namespace filecrypt::cli {
/// 解析真实文件操作选项，读取安全密码并调用应用流程。
void crypt_file(bool encrypting, int argc, char** argv) {
    if (argc < 4) {
        throw std::invalid_argument("需要指定输入和输出文件");
    }
    const auto parsed = parse_file_options(
        encrypting ? CommandKind::encrypt : CommandKind::decrypt, argc, argv, 4);
    const auto input = encrypting ? utils::argument_path(argv[2]) : ciphertext_path(utils::argument_path(argv[2]));
    const auto output = encrypting ? ciphertext_path(utils::argument_path(argv[3])) : utils::argument_path(argv[3]);
#ifdef _WIN32
    win32::check_input(input);
    // v1 无后缀解密路径可能补上原扩展名，最终冲突由输出事务判断。
    win32::check_output(output, encrypting || output.has_extension());
#endif
    CommandProgress status(parsed.no_progress);
    auto password = filecrypt::io::read_password("密码：");
    if (password.empty()) {
        throw std::invalid_argument("密码不能为空");
    }
    if (encrypting) {
        {
            const auto confirmation = filecrypt::io::read_password("确认密码：");
            if (confirmation != password) {
                throw std::invalid_argument("两次密码不一致，未开始加密");
            }
        }
        filecrypt::app::EncryptOptions options;
        options.algorithm = parsed.algorithm;
        options.compressed = parsed.compressed;
        if (parsed.v2) {
            options.version = 2;
            if (parsed.custom_kdf) options.v2_kdf = parsed.kdf;
        } else {
            options.version = 1;
            options.kdf = parsed.kdf;
        }
        options.limits = parsed.limits;
        options.directory_limits = parsed.directory_limits;
        filecrypt::app::encrypt_file(input, output, password, options);
        status.finish();
        password.clear();
        console::println("加密完成：{}", utils::display_filename(output));
        console::println("警告：忘记密码将无法恢复文件，FileCrypt 无法重置或绕过密码。");
    } else {
        const auto restored = filecrypt::app::decrypt_file(input, output, password,
            parsed.limits, parsed.decompression_limits, true, parsed.directory_limits);
        status.finish();
        password.clear();
        console::println("解密完成（认证通过）：{}", utils::display_filename(restored));
    }
}

} // namespace filecrypt::cli
