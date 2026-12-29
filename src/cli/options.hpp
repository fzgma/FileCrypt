#pragma once
#include <filecrypt/app/operations.hpp>
#include <set>
#include <string_view>

namespace filecrypt::cli {
enum class CommandKind { encrypt, decrypt, verify, rekey };

/// CLI 解析结果独立保存资源策略，不借用应用层加密选项承载其他命令。
struct FileOptions {
    crypto::Algorithm algorithm{crypto::Algorithm::aes256_gcm};
    bool compressed{false};
    crypto::Argon2idParameters kdf{65536, 3, 1};
    crypto::KdfLimits limits{262144, 10, 16};
    compression::DecompressionLimits decompression_limits{};
    directory::Limits directory_limits{};
    bool replace{false};
    bool full{false};
    bool v2{true};
    bool no_progress{false};
    bool custom_kdf{false};
};

FileOptions parse_file_options(CommandKind command, int argc, char** argv, int first_option);
crypto::Algorithm parse_algorithm(std::string_view value);
void claim_option(std::set<std::string_view>& seen, std::string_view name);
std::string_view next_value(int& index, int argc, char** argv);
std::filesystem::path ciphertext_path(std::filesystem::path path);
} // namespace filecrypt::cli
