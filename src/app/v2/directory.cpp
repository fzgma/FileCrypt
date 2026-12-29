#include <filecrypt/progress.hpp>
#include "directory.hpp"
#include "../../utils/path.hpp"
#include "../../utils/entry_name.hpp"
#include <algorithm>

namespace filecrypt::app::v2 {
namespace {
namespace fs = std::filesystem;

// 只根据已校验的父链重建当前路径，不为每个文件保留全路径副本。
fs::path path_for(const fs::path& root, const std::vector<Entry>& entries, std::size_t id) {
    std::vector<std::size_t> path;
    while (id) {
        path.push_back(id);
        id = entries[id].parent;
    }
    auto result = root;
    for (auto it = path.rbegin(); it != path.rend(); ++it)
        result /= utils::argument_path(entries[*it].name);
    return result;
}

void scan(const fs::path& root, const directory::Limits& limits, std::vector<Entry>& entries,
    std::vector<io::SourceSnapshot>& snapshots) {
    struct Pending {
        std::uint32_t parent, depth;
        std::string name;
    };
    progress::report(progress::Stage::scan);
    std::vector<Pending> pending{{UINT32_MAX, 0, {}}};
    const auto cap = std::min(max_manifest, limits.max_index_bytes);
    std::uint64_t index_bytes = 25 + 9, total = 0;
    if (!limits.max_entries || index_bytes > cap) throw std::length_error("目录根条目超过资源上限");
    while (!pending.empty()) {
        progress::check();
        auto item = std::move(pending.back());
        pending.pop_back();
        const auto id = static_cast<std::uint32_t>(entries.size());
        auto path = root;
        if (id) path = path_for(root, entries, item.parent) / utils::argument_path(item.name);
        const auto info = io::inspect_source(path);
        if (!id && !info.directory) throw std::invalid_argument("输入必须为目录");
        snapshots.push_back(info);
        entries.push_back({item.parent, info.directory, std::move(item.name), info.directory ? 0 : info.size});
        if (!info.directory) {
            if (8 > cap - index_bytes || info.size > limits.max_output_bytes - total)
                throw std::length_error("目录数据超过归档上限");
            index_bytes += 8;
            total += info.size;
            continue;
        }
        const auto start = pending.size();
        for (const auto& child : fs::directory_iterator(path)) {
            progress::check();
            if (item.depth >= limits.max_depth || pending.size() >= limits.max_entries - entries.size())
                throw std::length_error("目录条目数或深度超过上限");
            auto name = utils::display_filename(child.path());
            utils::validate_entry_name(name);
            if (name.size() > limits.max_name_bytes || 9ULL + name.size() > cap - index_bytes)
                throw std::length_error("目录清单或名称长度超过上限");
            index_bytes += 9 + name.size();
            pending.push_back({id, item.depth + 1, std::move(name)});
        }
        // 栈按逆序压入，弹出时即为 UTF-8 字节升序的深度优先前序。
        std::ranges::sort(std::span(pending).subspan(start), std::greater{}, &Pending::name);
        if (io::inspect_source(path) != info) throw OperationError(ErrorCode::io_error, "扫描期间目录发生变化");
    }
}
}

DirectorySource::DirectorySource(const fs::path& root, const fs::path& destination,
    const directory::Limits& limits) : root_(root), limits_(limits) {
    auto parent = fs::weakly_canonical(fs::absolute(destination).parent_path());
    while (!parent.empty()) {
        if (fs::exists(parent) && fs::equivalent(parent, root))
            throw std::invalid_argument("加密输出必须位于源目录之外");
        if (parent.parent_path() == parent) break;
        parent = parent.parent_path();
    }
    scan(root_, limits_, tree.entries, snapshots_);
}

std::size_t DirectorySource::read(std::span<std::byte> bytes) {
    if (bytes.empty()) return 0;
    if (!file_) {
        while (next_ < tree.entries.size() && !tree.entries[next_].size) ++next_;
        if (next_ == tree.entries.size()) return 0;
        const auto path = path_for(root_, tree.entries, next_);
        file_ = std::make_unique<io::SourceFile>(path, snapshots_[next_]);
        remaining_ = tree.entries[next_++].size;
    }
    const auto n = file_->read(bytes.first(std::min<std::uint64_t>(remaining_, bytes.size())));
    if (!n) throw OperationError(ErrorCode::io_error, "读取期间源文件缩短");
    remaining_ -= n;
    if (!remaining_) {
        std::byte extra{};
        if (file_->read({&extra, 1})) throw OperationError(ErrorCode::io_error, "读取期间源文件增长");
        file_->verify_unchanged();
        file_.reset();
    }
    return n;
}

void DirectorySource::verify() {
    std::vector<Entry> entries;
    std::vector<io::SourceSnapshot> snapshots;
    scan(root_, limits_, entries, snapshots);
    while (next_ < tree.entries.size() && !tree.entries[next_].size) ++next_;
    if (remaining_ || next_ != tree.entries.size() || entries != tree.entries || snapshots != snapshots_)
        throw OperationError(ErrorCode::io_error, "加密期间源目录发生变化");
}

DirectoryOutput::DirectoryOutput(const fs::path& destination, std::vector<Entry> entries)
    : tree_(destination), entries_(std::move(entries)) {
    for (std::size_t i = 1; i < entries_.size(); ++i) {
        progress::check();
        io::validate_target_name(entries_[i].name);
    }
    advance();
}

// 文件长度决定包内分界。空目录和空文件不消耗 Data，也要在暂存树中创建。
void DirectoryOutput::advance() {
    while (next_ < entries_.size()) {
        progress::check();
        const auto path = path_for(tree_.root(), entries_, next_);
        const auto& entry = entries_[next_++];
        if (entry.folder) {
            io::create_restricted_directory(path);
        } else {
            file_ = std::make_unique<io::OutputTransaction>(path);
            remaining_ = entry.size;
            if (remaining_) return;
            file_->commit();
            file_.reset();
        }
    }
}

void DirectoryOutput::write(std::span<const std::byte> bytes) {
    while (!bytes.empty()) {
        progress::check();
        if (!file_) throw FormatError("目录数据超过清单声明的长度");
        const auto n = std::min<std::uint64_t>(remaining_, bytes.size());
        file_->write(bytes.first(n));
        bytes = bytes.subspan(n);
        remaining_ -= n;
        if (!remaining_) {
            file_->commit();
            file_.reset();
            advance();
        }
    }
}

void DirectoryOutput::commit() {
    if (file_ || next_ != entries_.size()) throw FormatError("目录数据不完整");
    tree_.commit();
}
}
