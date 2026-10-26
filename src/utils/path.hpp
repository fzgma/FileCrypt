#pragma once
#include <filesystem>
#include <string>
#include <string_view>

namespace filecrypt::utils {
/// 将 UTF-8 命令行文本无损转换为平台原生路径。
inline std::filesystem::path argument_path(std::string_view text) {
    return std::filesystem::path(std::u8string(text.begin(), text.end()));
}
/// 将平台原生路径转换为 UTF-8 显示文本。
inline std::string display_path(const std::filesystem::path& path) {
    const auto text = path.u8string();
    return std::string(text.begin(), text.end());
}
/// 显示路径末级文件名。
inline std::string display_filename(const std::filesystem::path& path) {
    return display_path(path.filename());
}
/// 仅为没有扩展名的有效文件名补充指定后缀。
inline std::filesystem::path append_extension(std::filesystem::path path, std::string_view suffix) {
    if (path.has_filename() && path.filename() != "." && path.filename() != ".." && !path.has_extension()) {
        path += suffix;
    }
    return path;
}
} // namespace filecrypt::utils
