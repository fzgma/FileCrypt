#include "commands.hpp"
#include "../progress.hpp"
#include "../options.hpp"
#include "../../utils/path.hpp"
#include <filecrypt/io/password.hpp>
#include <print>
#include <stdexcept>

namespace filecrypt::cli {
/// 验证复用解密资源选项，只接受一个输入路径，成功后才报告通过。
void verify_file(int argc, char** argv) {
    const auto options = parse_file_options(CommandKind::verify, argc, argv, 3);
    CommandProgress status(options.no_progress);
    auto password = filecrypt::io::read_password("密码：");
    if (password.empty()) throw std::invalid_argument("密码不能为空");
    filecrypt::app::verify_file(ciphertext_path(utils::argument_path(argv[2])), password,
        options.limits, options.decompression_limits, options.directory_limits);
    progress::check();
    status.finish();
    password.clear();
    std::println("验证通过。");
}


} // namespace filecrypt::cli
