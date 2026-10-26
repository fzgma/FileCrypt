#include "commands.hpp"
#include "../options.hpp"
#include "../../utils/path.hpp"
#include <print>
#include <stdexcept>

namespace filecrypt::cli {
/// 按固定输出路径及后续选项解析格式样本命令。
void generate_sample(int argc, char** argv) {
    const auto path = utils::argument_path(argv[2]);
    filecrypt::app::SampleOptions options;
    std::set<std::string_view> seen;
    for (int i = 3; i < argc; ++i) {
        const std::string_view option = argv[i];
        if (option == "directory") {
            claim_option(seen, "directory");
            options.directory = true;
        } else if (option == "compress" || option == "-z" || option == "no-compress") {
            claim_option(seen, "compress/no-compress");
            options.compressed = option != "no-compress";
        } else if (option == "algorithm" || option == "-a") {
            claim_option(seen, "algorithm");
            const auto algorithm = parse_algorithm(next_value(i, argc, argv));
            options.algorithm = algorithm == filecrypt::crypto::Algorithm::aes256_gcm
                ? "aes-256-gcm" : "xchacha20-poly1305";
        } else {
            throw std::invalid_argument("未知选项：" + std::string(option));
        }
    }
    filecrypt::app::generate_sample(path, options);
    std::println("已生成格式示例：{}（仅 Header 与 Metadata，未执行加密）", utils::display_filename(path));
}


} // namespace filecrypt::cli
