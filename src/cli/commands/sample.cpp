#include "commands.hpp"
#include "../options.hpp"
#include "../../utils/path.hpp"
#include "../../utils/console.hpp"
#ifdef _WIN32
#include "../win32_access.hpp"
#endif
#include <charconv>
#include <stdexcept>

namespace filecrypt::cli {
/// 按固定输出路径及后续选项解析格式样本命令。
void generate_sample(int argc, char** argv) {
    const auto path = utils::argument_path(argv[2]);
    filecrypt::app::SampleOptions options;
    std::set<std::string_view> seen;
    for (int i = 3; i < argc; ++i) {
        const std::string_view option = argv[i];
        if (option == "--legacy") {
            claim_option(seen, "legacy");
            options.version = 1;
        } else if (option == "directory") {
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
        } else if (option == "memory-kib" || option == "iterations" || option == "parallelism") {
            claim_option(seen, option);
            const auto value = next_value(i, argc, argv);
            std::uint32_t number{};
            const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), number);
            if (error != std::errc{} || end != value.data() + value.size() || number == 0)
                throw std::invalid_argument("示例 KDF 参数必须为 uint32 正整数");
            if (!options.kdf) options.kdf.emplace();
            if (option == "memory-kib") options.kdf->memory_kib = number;
            else if (option == "iterations") options.kdf->iterations = number;
            else options.kdf->parallelism = number;
        } else {
            throw std::invalid_argument("未知选项：" + std::string(option));
        }
    }
#ifdef _WIN32
    win32::check_output(path);
#endif
    filecrypt::app::generate_sample(path, options);
    console::println("已生成 v{} 格式示例：{}（未执行加密，不可解密）", options.version, utils::display_filename(path));
    if (options.version == 2) {
        console::println("包含公共头与最小 Manifest；Manifest 载荷为明文布局示意，密钥与认证字段为占位字节。");
        console::println("{}；未执行 KDF、HMAC 或 AEAD 认证计算。",
            options.kdf ? "自定义 KDF 参数写入末尾 12 字节 Footer（不计入 Metadata Length）"
                        : "使用 v2 默认 KDF 参数（65536 KiB / 3 次 / 5 lanes），不写 Footer");
    }
}


} // namespace filecrypt::cli
