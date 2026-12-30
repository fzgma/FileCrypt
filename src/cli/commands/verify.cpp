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
/// 验证复用解密资源选项，只接受一个输入路径，成功后才报告通过。
void verify_file(int argc, char** argv) {
    const auto options = parse_file_options(CommandKind::verify, argc, argv, 3);
    const auto input = ciphertext_path(utils::argument_path(argv[2]));
#ifdef _WIN32
    win32::check_input(input);
#endif
    CommandProgress status(options.no_progress);
    auto password = filecrypt::io::read_password("密码：");
    if (password.empty()) throw std::invalid_argument("密码不能为空");
    filecrypt::app::verify_file(input, password,
        options.limits, options.decompression_limits, options.directory_limits);
    progress::check();
    status.finish();
    password.clear();
    console::println("验证通过。");
}


} // namespace filecrypt::cli
