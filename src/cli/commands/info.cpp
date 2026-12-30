#include "commands.hpp"
#include "../progress.hpp"
#include "../options.hpp"
#include <filecrypt/io/password.hpp>
#include <format>
#include <utility>
#include "../../utils/path.hpp"
#include <filecrypt/app/operations.hpp>
#include <filecrypt/error.hpp>
#include "../../utils/console.hpp"
#ifdef _WIN32
#include "../win32_access.hpp"
#endif
#include <stdexcept>

namespace filecrypt::cli {
namespace {
/// 将不依赖协议内部类型的公开信息显示给用户。
void print_info(const std::filesystem::path& path, const filecrypt::app::FileInfo& info) {
    console::println("加密文件名：{}", utils::display_filename(path));
    console::println("格式版本：{}", info.version);
    console::println("加密算法：{}", info.algorithm);
    console::println("压缩：{}", info.compressed ? "是" : "否");
    if (info.compressed) {
        console::println("压缩算法：{}", info.compression);
    }
    console::println("目录：{}", info.directory.has_value() ? (*info.directory ? "是" : "否") : "未知（需解锁）");
    console::println("文件类型：{}", info.file_type.value_or("未知（需解锁）"));
    console::println("密钥派生：{}", info.kdf);
    for (const auto& [name, value] : info.details) {
        console::println("{}：{}", name, value);
    }
    console::println("载荷：{}", info.has_payload ? "存在" : "空");
    console::println("认证状态：{}", info.authenticated ? "已验证" : "未验证");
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
    console::println(stderr, "错误：{}：{}", category, error.message);
}

std::string quoted_json(std::string_view text) {
    std::string result{"\""};
    for (const unsigned char c : text) {
        if (c == '"' || c == '\\') result += '\\';
        if (c < 32) result += std::format("\\u{:04x}", c);
        else result += static_cast<char>(c);
    }
    result += '"';
    return result;
}

void public_json(const app::FileInfo& info) {
    console::println(R"({{"schema_version":1,"version":{},"authentication":"none","algorithm":{},"compressed":{},"directory":{},"kdf":{},"has_payload":{}}})",
        info.version, quoted_json(info.algorithm), info.compressed,
        info.directory ? (*info.directory ? "true" : "false") : "null",
        quoted_json(info.kdf), info.has_payload);
}

void manifest_json(const app::ManifestInfo& info) {
    console::print(R"({{"schema_version":1,"version":2,"authentication":"manifest","algorithm":{},"compressed":{},"directory":{},"logical_bytes":{},"data_records":{},"entries":[)",
        quoted_json(info.algorithm), info.compressed, info.entries.front().folder, info.total, info.data_records);
    for (std::size_t i = 0; i < info.entries.size(); ++i) {
        progress::check();
        const auto& entry = info.entries[i];
        console::print(R"({}{{"id":{},"parent":{},"directory":{},"name":{},"size":{}}})",
            i ? "," : "", i, i ? std::to_string(entry.parent) : "null",
            entry.folder, quoted_json(entry.name), entry.size);
    }
    console::println("]}}");
}

void print_manifest(const app::ManifestInfo& info, bool listing) {
    const bool folder = info.entries.front().folder;
    console::println("格式版本：2\n算法：{}\n压缩：{}\n类型：{}\n逻辑字节：{}\n条目数：{}\nData 记录数：{}",
        info.algorithm, info.compressed ? "是" : "否", folder ? "目录" : "文件",
        info.total, info.entries.size(), info.data_records);
    console::println("公共头与清单已认证，未验证 Data 内容。完整验证请使用 verify。");
    if (!folder) console::println("原始文件名：{:?}", info.entries.front().name);
    if (!listing) return;
    std::vector<std::size_t> depths(info.entries.size());
    console::println("./");
    for (std::size_t i = 1; i < info.entries.size(); ++i) {
        progress::check();
        const auto& entry = info.entries[i];
        const auto indent = depths[entry.parent];
        depths[i] = indent + 1;
        // 调试格式对名称中的换行和控制字符进行转义。
        console::println("{}{:?}{}", std::string(indent * 2, ' '), entry.name,
            entry.folder ? "/" : std::format("  {} B", entry.size));
    }
}

} // namespace

int info_file(int argc, char** argv, bool listing) {
    bool json = false, unlock = listing;
    std::vector<char*> resources;
    for (int i = 3; i < argc; ++i) {
        const auto option = std::string_view(argv[i]);
        if (option == "--json" && !json) json = true;
        else if (option == "--unlock" && !unlock) unlock = true;
        else if (option == "--no-progress") resources.push_back(argv[i]);
        else if (option.starts_with("max-") && i + 1 < argc) {
            resources.push_back(argv[i]);
            resources.push_back(argv[++i]);
        } else throw std::invalid_argument("未知命令或多余参数，请使用 help 或 -h 查看用法");
    }
    auto path = utils::argument_path(argv[2]);
    if (listing) path = ciphertext_path(std::move(path));
    if (unlock) {
        const auto parsed = parse_file_options(CommandKind::verify,
            static_cast<int>(resources.size()), resources.data(), 0);
#ifdef _WIN32
        win32::check_input(path);
#endif
        CommandProgress status(parsed.no_progress);
        auto password = io::read_password("密码：");
        if (password.empty()) throw std::invalid_argument("密码不能为空");
        const auto info = app::inspect_manifest(path,
            password, parsed.limits, parsed.directory_limits);
        progress::check();
        status.finish();
        password.clear();
        if (listing && !info.entries.front().folder)
            throw std::invalid_argument("list 仅适用于 v2 目录容器");
        if (json) manifest_json(info);
        else print_manifest(info, listing);
        return 0;
    }
    if (!resources.empty()) throw std::invalid_argument("资源上限需要 --unlock");
#ifdef _WIN32
    try {
        win32::check_input(path);
    } catch (const OperationError& error) {
        print_info_error({error.code(), error.what()});
        return 1;
    }
#endif
    const auto info = app::try_inspect_file(path);
    if (!info) {
        print_info_error(info.error());
        return 1;
    }
    if (json) public_json(*info);
    else print_info(path, *info);
    return 0;
}

} // namespace filecrypt::cli
