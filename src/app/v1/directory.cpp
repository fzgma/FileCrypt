#include <filecrypt/progress.hpp>
#include "directory.hpp"
#include <filecrypt/error.hpp>
#include <filecrypt/io/directory.hpp>
#include <algorithm>
#include <limits>
#include <ranges>
#include <stdexcept>
#include <set>

namespace filecrypt::app::v1 {
namespace {
namespace format = filecrypt::format::v1;
/// 取末级名称的 UTF-8 字节，供排序与 Index 编码使用。
std::string utf8_name(const std::filesystem::path& path) {
    const auto value = path.filename().u8string();
    return {value.begin(), value.end()};
}
/// 计算固定字段、LEB128 名称长度和名称字节的完整编码大小。
std::uint64_t encoded_entry_size(std::string_view name) {
    std::uint64_t size = 27 + name.size();
    for (auto length = name.size(); length >= 128; length >>= 7) ++size;
    return size;
}
/// 从已认证的临时载荷完整读取指定字节，拒绝提前结束。
void read_exact(io::OutputTransaction& input, std::span<std::byte> bytes) {
    while (!bytes.empty()) {
        const auto size = input.read(bytes);
        if (!size) throw std::invalid_argument("目录归档被截断");
        bytes = bytes.subspan(size);
    }
}
}

/// 按名称排序扫描源树，记录对象快照并在运行上限内构造 Index。
DirectoryScan scan_directory(const std::filesystem::path& input, const std::filesystem::path& output,
    const directory::Limits& limits) {
    io::validate_source_path(input);
    auto root = std::filesystem::absolute(input).lexically_normal();
    if (root.filename().empty()) root = root.parent_path();
    // 按实际父目录身份检查输出位置，避免路径别名把输出引回源树。
    auto parent = std::filesystem::weakly_canonical(std::filesystem::absolute(output).parent_path());
    while (!parent.empty()) {
        if (std::filesystem::exists(parent) && std::filesystem::equivalent(parent, root))
            throw std::invalid_argument("加密输出必须位于源目录之外");
        const auto next = parent.parent_path();
        if (next == parent) break;
        parent = next;
    }
    progress::report(progress::Stage::scan);
    DirectoryScan scan;
    const auto snapshot = io::inspect_source(root);
    if (!snapshot.directory) throw std::invalid_argument("输入必须为目录");
    auto root_name = utf8_name(root);
    if (root_name.empty()) root_name = "root";
    format::validate_entry_name(root_name);
    auto index_size = encoded_entry_size(root_name);
    if (!limits.max_entries || root_name.size() > limits.max_name_bytes ||
        index_size > limits.max_index_bytes || index_size > limits.max_output_bytes)
        throw std::length_error("根目录超出资源上限");
    scan.entries.push_back({0, 0xFFFFFFFF, format::EntryType::directory, 0, 0, root_name});
    scan.paths.push_back(root);
    scan.snapshots.push_back(snapshot);
    std::vector<std::uint32_t> depths{0};
    std::uint64_t offset{};
    // 编码器会精确核对 LEB128 大小；扫描过程中也限制增长，避免先无界收集。
    // 遍历期间向末尾追加子节点；扫描生成的连续 ID 与三个并行数组下标一致。
    for (std::size_t i = 0; i < scan.entries.size(); ++i) {
        progress::check();
        if (scan.entries[i].type != format::EntryType::directory) continue;
        const auto path = scan.paths[i];
        if (io::inspect_source(path) != scan.snapshots[i]) throw OperationError(ErrorCode::io_error, "扫描期间源目录发生变化");
        std::vector<std::filesystem::path> children;
        for (const auto& child : std::filesystem::directory_iterator(path)) {
            progress::check();
            if (children.size() >= limits.max_entries - std::min<std::size_t>(scan.entries.size(), limits.max_entries))
                throw std::length_error("目录条目数量超过上限");
            children.push_back(child.path());
        }
        std::ranges::sort(children, {}, [](const auto& path) { return utf8_name(path); });
        for (const auto& child : children) {
            if (depths[i] >= limits.max_depth || scan.entries.size() >= limits.max_entries || scan.entries.size() >= 0xFFFFFFFF)
                throw std::length_error("目录条目数或深度超过上限");
            auto name = utf8_name(child);
            format::validate_entry_name(name);
            const auto entry_size = encoded_entry_size(name);
            if (name.size() > limits.max_name_bytes || index_size > limits.max_index_bytes ||
                entry_size > limits.max_index_bytes - index_size) throw std::length_error("目录索引或名称长度超过上限");
            index_size += entry_size;
            const auto info = io::inspect_source(child);
            if (index_size > limits.max_output_bytes || offset > limits.max_output_bytes - index_size ||
                (!info.directory && info.size > limits.max_output_bytes - index_size - offset))
                throw std::length_error("目录数据超过归档上限");
            scan.entries.push_back({static_cast<std::uint32_t>(scan.entries.size()), scan.entries[i].id,
                info.directory ? format::EntryType::directory : format::EntryType::file, info.directory ? 0 : offset,
                info.directory ? 0 : info.size, std::move(name)});
            scan.paths.push_back(child);
            scan.snapshots.push_back(info);
            depths.push_back(depths[i] + 1);
            if (!info.directory) offset += info.size;
        }
    }
    auto index = format::serialize_index(scan.entries, limits);
    scan.index.assign(reinterpret_cast<const std::uint8_t*>(index.data()),
        reinterpret_cast<const std::uint8_t*>(index.data()) + index.size());
    std::fill(index.begin(), index.end(), std::byte{0});
    if (scan.index.size() > limits.max_output_bytes || offset > limits.max_output_bytes - scan.index.size())
        throw std::length_error("目录归档超过输出上限");
    scan.payload_size = scan.index.size() + offset;
    verify_scan(scan);
    return scan;
}

/// 复核源对象快照和目录成员集合，拒绝扫描后可观察到的变化。
void verify_scan(const DirectoryScan& scan) {
    std::set<std::pair<std::uint32_t, std::string_view>> children;
    std::vector<std::size_t> counts(scan.entries.size());
    for (std::size_t i = 1; i < scan.entries.size(); ++i) {
        const auto& entry = scan.entries[i];
        children.emplace(entry.parent_id, entry.name);
        ++counts[entry.parent_id];
    }
    for (std::size_t i = 0; i < scan.paths.size(); ++i) {
        progress::check();
        if (io::inspect_source(scan.paths[i]) != scan.snapshots[i]) throw OperationError(ErrorCode::io_error, "加密期间源目录发生变化");
        if (scan.entries[i].type == format::EntryType::directory) {
            std::size_t count{};
            for (const auto& child : std::filesystem::directory_iterator(scan.paths[i])) {
                const auto name = utf8_name(child.path());
                if (!children.contains({scan.entries[i].id, name}) || ++count > counts[i])
                    throw OperationError(ErrorCode::io_error, "加密期间源目录内容发生变化");
            }
            if (count != counts[i]) throw OperationError(ErrorCode::io_error, "加密期间源目录内容发生变化");
        }
    }
}

/// 先输出 Index，再逐文件读取连续数据；文件结束时复核长度与身份。
std::size_t DirectoryReader::read(std::span<std::byte> bytes) {
    if (bytes.empty()) return 0;
    if (index_position_ < scan_.index.size()) {
        const auto count = std::min(bytes.size(), scan_.index.size() - index_position_);
        std::copy_n(reinterpret_cast<const std::byte*>(scan_.index.data()) + index_position_, count, bytes.data());
        index_position_ += count;
        return count;
    }
    while (entry_ < scan_.entries.size()) {
        progress::check();
        const auto& entry = scan_.entries[entry_];
        if (entry.type != format::EntryType::file) { ++entry_; continue; }
        if (!file_) {
            // 重新核对祖先目录，避免可观察的链接替换。
            auto parent = entry.parent_id;
            while (parent != 0xFFFFFFFF) {
                if (io::inspect_source(scan_.paths[parent]) != scan_.snapshots[parent]) throw OperationError(ErrorCode::io_error, "源文件上级目录发生变化");
                parent = scan_.entries[parent].parent_id;
            }
            file_ = std::make_unique<io::SourceFile>(scan_.paths[entry_], scan_.snapshots[entry_]);
            remaining_ = entry.data_length;
        }
        if (remaining_) {
            const auto count = file_->read(bytes.first(static_cast<std::size_t>(std::min<std::uint64_t>(remaining_, bytes.size()))));
            if (!count) throw OperationError(ErrorCode::io_error, "加密期间源文件缩短");
            remaining_ -= count;
            return count;
        }
        // 读够扫描长度后再探测一个字节，防止文件增长被静默忽略。
        std::byte extra{};
        if (file_->read({&extra, 1}) != 0) throw OperationError(ErrorCode::io_error, "加密期间源文件增长");
        file_->verify_unchanged();
        file_.reset(); ++entry_;
    }
    return 0;
}

/// 校验已认证并按需解压的归档索引和数据范围，供验证与恢复共用。
std::vector<format::DirectoryEntry> validate_directory_payload(io::OutputTransaction& payload,
    std::uint64_t index_length, const directory::Limits& limits) {
    const auto length = payload.size();
    if (length > limits.max_output_bytes || index_length > limits.max_index_bytes ||
        index_length > std::numeric_limits<std::size_t>::max()) throw std::length_error("目录载荷或索引超过上限");
    if (index_length == 0 || index_length > length) throw FormatError("目录索引为空或超出载荷范围");
    crypto::SecureBytes index(static_cast<std::size_t>(index_length));
    payload.seek(0);
    read_exact(payload, std::as_writable_bytes(std::span(index)));
    return format::deserialize_index(std::as_bytes(std::span(index)), length - index_length, limits);
}

/// 复用协议校验后应用目标名称规则，将恢复内容提交到私有目录树。
void restore_directory(io::OutputTransaction& payload, std::uint64_t index_length,
    const std::filesystem::path& output, const directory::Limits& limits) {
    const auto entries = validate_directory_payload(payload, index_length, limits);
    for (std::size_t i = 1; i < entries.size(); ++i) io::validate_target_name(entries[i].name);
    // 解码器已验证 ID 有序、父节点存在；归档 ID 不一定连续，不能直接用作下标。
    auto parent_index = [&](std::uint32_t id) {
        return static_cast<std::size_t>(std::lower_bound(entries.begin(), entries.end(), id,
            [](const auto& entry, auto key) { return entry.id < key; }) - entries.begin());
    };
    io::DirectoryTransaction tree(output);
    std::vector<bool> created(entries.size());
    created[0] = true;
    // 不缓存所有展开路径，避免共享深祖先使内存按条目数乘深度增长。
    auto target_path = [&](std::size_t node) {
        std::vector<std::size_t> chain;
        while (node) { chain.push_back(node); node = parent_index(entries[node].parent_id); }
        auto path = tree.root();
        while (!chain.empty()) {
            const auto current = chain.back(); chain.pop_back();
            const auto& entry = entries[current];
            path /= std::filesystem::path(std::u8string(entry.name.begin(), entry.name.end()));
            if (entry.type == format::EntryType::directory && !created[current]) {
                io::create_restricted_directory(path);
                created[current] = true;
            }
        }
        return path;
    };
    for (std::size_t i = 1; i < entries.size(); ++i) {
        if (entries[i].type == format::EntryType::directory) (void)target_path(i);
    }
    crypto::SecureBytes buffer(65536);
    for (std::size_t i = 1; i < entries.size(); ++i) {
        const auto& entry = entries[i];
        if (entry.type != format::EntryType::file) continue;
        io::OutputTransaction file(target_path(i));
        payload.seek(index_length + entry.data_offset);
        auto remaining = entry.data_length;
        while (remaining) {
            progress::check();
            const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buffer.size()));
            auto part = std::as_writable_bytes(std::span(buffer)).first(count);
            read_exact(payload, part); file.write(part); remaining -= count;
        }
        file.commit();
    }
    // 单文件提交只发生在私有暂存树中，最终目录仍由此处一次性发布。
    progress::report(progress::Stage::commit);
    tree.commit();
}
}
