#include "options.hpp"
#include "../utils/path.hpp"
#include "../utils/parse_integer.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <ranges>
#include <stdexcept>
#include <string>
#include <utility>

namespace filecrypt::cli {
std::filesystem::path ciphertext_path(std::filesystem::path path) {
    return utils::append_extension(std::move(path), ".fcry");
}

/// 拒绝同一选项的重复或冲突写法。
void claim_option(std::set<std::string_view>& seen, std::string_view name) {
    if (!seen.insert(name).second) {
        throw std::invalid_argument("选项重复或冲突：" + std::string(name));
    }
}

/// 读取当前选项的必需值，缺失时报告选项名称。
std::string_view next_value(int& index, int argc, char** argv) {
    if (index + 1 >= argc) {
        throw std::invalid_argument("选项缺少值：" + std::string(argv[index]));
    }
    return argv[++index];
}

/// 将简短或完整算法名称转换为密码层算法枚举。
filecrypt::crypto::Algorithm parse_algorithm(std::string_view value) {
    if (value == "aes" || value == "aes-256-gcm") {
        return filecrypt::crypto::Algorithm::aes256_gcm;
    }
    if (value == "xchacha" || value == "xchacha20-poly1305") {
        return filecrypt::crypto::Algorithm::xchacha20_poly1305;
    }
    throw std::invalid_argument("不支持的算法名称：" + std::string(value));
}

namespace {
std::uint32_t parse_positive(std::string_view text) {
    return utils::parse_positive_integer<std::uint32_t>(text, "参数必须是正的 32 位整数");
}
std::uint64_t parse_output_limit(std::string_view text) {
    return utils::parse_positive_integer<std::uint64_t>(text, "解压输出上限必须是正的 64 位整数");
}
/// 将以 KiB 表示的二次幂窗口上限转换为 Zstandard 运行策略。
std::uint32_t parse_window_log(std::string_view text) {
    const auto kib = parse_positive(text);
    if (!std::has_single_bit(kib) || kib > 1048576) {
        throw std::invalid_argument("解压窗口 KiB 必须是 1 到 1048576 之间的二次幂");
    }
    return static_cast<std::uint32_t>(std::countr_zero(kib)) + 10;
}

enum class OptionId {
    algorithm,
    compression,
    memory,
    iterations,
    parallelism,
    max_memory,
    max_iterations,
    max_parallelism,
    max_output,
    max_window,
    max_index,
    max_entries,
    max_name,
    max_depth,
    max_archive
};

struct OptionSpec {
    std::string_view name;
    // 别名和互斥写法共用 claim，使重复检测不依赖用户采用哪种拼写。
    std::string_view claim;
    OptionId id;
    bool encrypt_only;
    bool decrypt_only;
};

constexpr std::array option_specs{
    OptionSpec{"algorithm", "algorithm", OptionId::algorithm, true, false},
    OptionSpec{"-a", "algorithm", OptionId::algorithm, true, false},
    OptionSpec{"compress", "compress/no-compress", OptionId::compression, true, false},
    OptionSpec{"-z", "compress/no-compress", OptionId::compression, true, false},
    OptionSpec{"no-compress", "compress/no-compress", OptionId::compression, true, false},
    OptionSpec{"memory-kib", "memory-kib", OptionId::memory, true, false},
    OptionSpec{"iterations", "iterations", OptionId::iterations, true, false},
    OptionSpec{"parallelism", "parallelism", OptionId::parallelism, true, false},
    OptionSpec{"max-memory-kib", "max-memory-kib", OptionId::max_memory, false, false},
    OptionSpec{"max-iterations", "max-iterations", OptionId::max_iterations, false, false},
    OptionSpec{"max-parallelism", "max-parallelism", OptionId::max_parallelism, false, false},
    OptionSpec{"max-output-bytes", "max-output-bytes", OptionId::max_output, false, true},
    OptionSpec{"max-window-kib", "max-window-kib", OptionId::max_window, false, true},
    OptionSpec{"max-index-bytes", "max-index-bytes", OptionId::max_index, false, false},
    OptionSpec{"max-entries", "max-entries", OptionId::max_entries, false, false},
    OptionSpec{"max-name-bytes", "max-name-bytes", OptionId::max_name, false, false},
    OptionSpec{"max-depth", "max-depth", OptionId::max_depth, false, false},
    OptionSpec{"max-archive-bytes", "max-archive-bytes", OptionId::max_archive, false, false}};

/// 按完整名称或别名查询静态选项表，未找到时返回空指针。
const OptionSpec* find_option(std::string_view name) {
    const auto found = std::ranges::find_if(option_specs,
        [name](const auto& spec) { return spec.name == name; });
    return found == option_specs.end() ? nullptr : &*found;
}

} // namespace

/// 在读取密码前解析并验证选项，统一收紧目录归档上限。
FileOptions parse_file_options(CommandKind command, int argc, char** argv, int first_option) {
    FileOptions options;
    std::set<std::string_view> seen;
    const bool encrypting = command == CommandKind::encrypt;
    for (int i = first_option; i < argc; ++i) {
        const auto name = std::string_view(argv[i]);
        if (name == "--no-progress") {
            claim_option(seen, name);
            options.no_progress = true;
            continue;
        }
        if ((name == "--v1" || name == "--v2") && encrypting) {
            claim_option(seen, "version");
            options.v2 = name == "--v2";
            continue;
        }
        if (name == "--full" && command == CommandKind::rekey) {
            claim_option(seen, name);
            options.full = true;
            continue;
        }
        if (name == "--replace" && command == CommandKind::rekey) {
            claim_option(seen, "--replace");
            options.replace = true;
            continue;
        }
        const auto* spec = find_option(name);
        if (!spec || (spec->encrypt_only && !encrypting) ||
            (spec->decrypt_only && encrypting)) {
            throw std::invalid_argument("未知或不适用于当前命令的选项：" + std::string(name));
        }
        claim_option(seen, spec->claim);
        switch (spec->id) {
        case OptionId::algorithm:
            options.algorithm = parse_algorithm(next_value(i, argc, argv));
            break;
        case OptionId::compression:
            options.compressed = name != "no-compress";
            break;
        case OptionId::memory:
            options.kdf.memory_kib = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::iterations:
            options.kdf.iterations = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::parallelism:
            options.kdf.parallelism = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::max_memory:
            options.limits.max_memory_kib = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::max_iterations:
            options.limits.max_iterations = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::max_parallelism:
            options.limits.max_parallelism = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::max_output:
            options.decompression_limits.max_output_bytes = parse_output_limit(next_value(i, argc, argv));
            break;
        case OptionId::max_window:
            options.decompression_limits.max_window_log = parse_window_log(next_value(i, argc, argv));
            break;
        case OptionId::max_index:
            options.directory_limits.max_index_bytes = parse_output_limit(next_value(i, argc, argv));
            break;
        case OptionId::max_entries:
            options.directory_limits.max_entries = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::max_name:
            options.directory_limits.max_name_bytes = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::max_depth:
            options.directory_limits.max_depth = parse_positive(next_value(i, argc, argv));
            break;
        case OptionId::max_archive:
            options.directory_limits.max_output_bytes = parse_output_limit(next_value(i, argc, argv));
            break;
        }
    }
    options.custom_kdf = seen.contains("memory-kib") || seen.contains("iterations") || seen.contains("parallelism");
    if (encrypting && options.v2 && !seen.contains("parallelism")) options.kdf.parallelism = 5;
    if (!encrypting && seen.contains("max-output-bytes")) {
        options.directory_limits.max_output_bytes = std::min(
            options.directory_limits.max_output_bytes, options.decompression_limits.max_output_bytes);
    }
    return options;
}

} // namespace filecrypt::cli
