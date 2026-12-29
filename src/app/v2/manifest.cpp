#include <filecrypt/progress.hpp>
#include "manifest.hpp"
#include "../../utils/entry_name.hpp"
#include "../../utils/little_endian.hpp"
#include <algorithm>

namespace filecrypt::app::v2 {
namespace {
constexpr std::uint64_t package_limit = 4ULL << 20;
constexpr std::size_t descriptor = 25;

void require(bool valid) {
    if (!valid) throw FormatError("v2 清单条目、顺序或存储映射不合法");
}

void policy(bool valid) {
    if (!valid) throw std::length_error("目录超出清单、条目、名称、深度或归档上限");
}

// 活跃祖先栈中的目录才能继续追加子项。离开某一子树后不能再引用它。
void validate(const std::vector<Entry>& entries, const directory::Limits& limits) {
    require(!entries.empty() && entries.front().parent == UINT32_MAX);
    const bool folder = entries.front().folder;
    require(folder || entries.size() == 1);
    require(entries.front().name.empty() == folder);
    if (folder) policy(entries.size() <= limits.max_entries);
    struct Level { std::size_t id; std::string_view last; };
    std::vector<Level> stack;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        progress::check();
        const auto& e = entries[i];
        require(!e.folder || !e.size);
        if (i || !folder) utils::validate_entry_name(e.name);
        if (i) {
            while (!stack.empty() && stack.back().id != e.parent) stack.pop_back();
            require(!stack.empty() && stack.back().last < e.name);
            stack.back().last = e.name;
            policy(stack.size() <= limits.max_depth && e.name.size() <= limits.max_name_bytes);
        }
        if (e.folder) stack.push_back({i, {}});
    }
}
}

crypto::SecureBytes serialize_manifest(Manifest& tree, const directory::Limits& limits,
    std::uint32_t fragments) {
    const auto& entries = tree.entries;
    validate(entries, limits);
    const bool folder = entries.front().folder;
    const auto cap = folder ? std::min(limits.max_index_bytes, max_manifest) : max_manifest;
    policy(cap >= descriptor && entries.size() <= UINT32_MAX);
    crypto::SecureBytes out(descriptor);
    const auto put = [&]<utils::LittleEndianInteger T>(T value) {
        policy(sizeof(T) <= cap - out.size());
        const auto pos = out.size();
        out.resize(pos + sizeof(T));
        utils::write_le(std::as_writable_bytes(std::span(out)), pos, value);
    };
    tree.total = 0;
    tree.lengths.clear();
    for (const auto& e : entries) {
        progress::check();
        put(static_cast<std::uint8_t>(e.folder ? 1 : 2));
        put(e.parent);
        policy(e.name.size() <= UINT32_MAX);
        put(static_cast<std::uint32_t>(e.name.size()));
        if (!e.folder) put(e.size);
        policy(e.name.size() <= cap - out.size());
        out.append_range(e.name);
        require(e.size <= UINT64_MAX - tree.total);
        tree.total += e.size;
        if (folder) policy(tree.total <= limits.max_output_bytes);
    }
    const auto entry_bytes = out.size() - descriptor;
    // 小文件整份加入；先写成员数量占位，在包封闭时回填。
    std::uint32_t members = 0, packed = 0;
    std::size_t count_pos = 0;
    const auto flush = [&] {
        if (!members) return;
        utils::write_le(std::as_writable_bytes(std::span(out)), count_pos, members);
        tree.lengths.push_back(packed);
        members = packed = 0;
    };
    for (std::size_t i = 0; i < entries.size(); ++i) {
        progress::check();
        auto left = entries[i].size;
        if (!left) continue;
        const auto id = static_cast<std::uint32_t>(i);
        if (left <= package_limit) {
            if (!members) {
                put(std::uint8_t{1});
                count_pos = out.size();
                put(std::uint32_t{0});
            }
            put(id);
            ++members;
            packed += static_cast<std::uint32_t>(left);
            if (packed >= package_limit) flush();
        } else {
            flush();
            policy(1 + (left - 1) / chunk_size <= (cap - out.size()) / 5);
            while (left) {
                progress::check();
                put(std::uint8_t{2});
                put(id);
                const auto length = std::min(chunk_size, left);
                tree.lengths.push_back(static_cast<std::uint32_t>(length));
                left -= length;
            }
        }
    }
    flush();
    if (folder) policy(out.size() <= limits.max_output_bytes - tree.total);
    auto b = std::as_writable_bytes(std::span(out));
    out[0] = folder ? 2 : 1;
    utils::write_le<std::uint64_t>(b, 1, out.size() - descriptor);
    utils::write_le<std::uint64_t>(b, 9, entry_bytes);
    utils::write_le<std::uint32_t>(b, 17, static_cast<std::uint32_t>(entries.size()));
    if (!fragments) fragments = static_cast<std::uint32_t>(1 + (out.size() - 1) / fragment_size);
    utils::write_le(b, 21, fragments);
    return out;
}

Manifest parse_manifest(std::span<const std::uint8_t> plain, std::uint32_t fragments,
    const directory::Limits& limits) {
    require(plain.size() >= descriptor && fragments && (plain[0] == 1 || plain[0] == 2));
    const auto b = std::as_bytes(plain);
    const auto length = utils::read_le<std::uint64_t>(b, 9);
    const auto count = utils::read_le<std::uint32_t>(b, 17);
    require(utils::read_le<std::uint64_t>(b, 1) == plain.size() - descriptor &&
        utils::read_le<std::uint32_t>(b, 21) == fragments && length <= plain.size() - descriptor &&
        count && count <= length / 9);
    const bool folder = plain[0] == 2;
    if (folder) policy(count <= limits.max_entries && plain.size() <= limits.max_index_bytes);
    else require(count == 1);
    auto section = b.subspan(descriptor, length);
    Manifest tree;
    for (std::uint32_t i = 0; i < count; ++i) {
        progress::check();
        require(section.size() >= 9);
        const bool dir = section.front() == std::byte{1};
        require(dir || section.front() == std::byte{2});
        require(i || dir == folder);
        const auto parent = utils::read_le<std::uint32_t>(section, 1);
        const auto n = utils::read_le<std::uint32_t>(section, 5);
        const auto fixed = dir ? 9u : 17u;
        require(section.size() >= fixed && n <= section.size() - fixed);
        if (folder) policy(n <= limits.max_name_bytes);
        const auto size = dir ? 0 : utils::read_le<std::uint64_t>(section, 9);
        std::string name(reinterpret_cast<const char*>(section.data() + fixed), n);
        tree.entries.push_back({parent, dir, std::move(name), size});
        section = section.subspan(fixed + static_cast<std::size_t>(n));
    }
    require(section.empty());
    // 映射由文件顺序和长度唯一确定。重建并比较，拒绝重复、遗漏和非规范合包。
    const auto canonical = serialize_manifest(tree, limits, fragments);
    require(std::ranges::equal(canonical, plain));
    return tree;
}
}
