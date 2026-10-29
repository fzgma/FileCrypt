#include <filecrypt/format/v1/directory.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <new>
#include <stdexcept>

namespace {
bool limit_allocations = false;
}

/// 在资源回归中拒绝大额分配，避免旧实现实际申请文件数据大小的内存。
void* operator new(std::size_t size) {
    if (limit_allocations && size > 65536) throw std::bad_alloc();
    if (void* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

using namespace filecrypt::format::v1;
namespace {
/// 检查目录格式测试条件，失败时报告原因。
void check(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
/// 验证非法 Index 或名称不能通过格式校验。
template<class F> void rejects(F action) {
    try { action(); } catch (const std::exception&) { return; }
    throw std::runtime_error("Invalid Index was accepted");
}
/// 构造含空目录、空文件及 Unicode 名称的固定树样本。
std::vector<DirectoryEntry> tree() {
    return {{0, 0xFFFFFFFF, EntryType::directory, 0, 0, "root"},
        {1, 0, EntryType::file, 0, 3, "a.txt"}, {2, 0, EntryType::directory, 0, 0, "empty"},
        {3, 0, EntryType::directory, 0, 0, "sub"}, {4, 3, EntryType::file, 3, 0, "空 🔑"},
        {5, 3, EntryType::file, 3, 2, "b.bin"}};
}
/// 少量条目描述大文件时，Index 编码只分配索引所需内存，不分配 File Data。
void index_allocation_tests() {
    constexpr std::uint64_t data_size = std::uint64_t{8} * 1024 * 1024 * 1024;
    const std::vector<DirectoryEntry> entries{{0, 0xFFFFFFFF, EntryType::directory, 0, 0, "r"},
        {1, 0, EntryType::file, 0, data_size, "f"}};
    struct AllocationLimit {
        AllocationLimit() { limit_allocations = true; }
        ~AllocationLimit() { limit_allocations = false; }
    };
    std::vector<std::byte> bytes;
    {
        AllocationLimit limit;
        bytes = serialize_index(entries);
    }
    check(bytes.size() == 56, "Index size depended on File Data length");
    check(validate_index(entries) == data_size, "Validator lost File Data size");
    check(deserialize_index(bytes, data_size) == entries, "Large File Data length changed");
}
/// 验证独立编码向量、UTF-8、父链、连续数据和运行上限。
void tests() {
    auto entries = tree();
    const auto bytes = serialize_index(entries);
    check(deserialize_index(bytes, 5) == entries, "Index roundtrip mismatch");
    const std::vector<DirectoryEntry> root{{0, 0xFFFFFFFF, EntryType::directory, 0, 0, "r"}};
    // 固定预期字节独立列出，避免编解码的同类错误被往返测试掩盖。
    const auto root_bytes = serialize_index(root);
    std::vector<std::byte> expected(28);
    std::fill(expected.begin() + 4, expected.begin() + 8, std::byte{255});
    expected[8] = std::byte{2}; expected[26] = std::byte{1}; expected[27] = std::byte{'r'};
    check(root_bytes == expected, "Independent Entry encoding vector mismatch");
    for (std::size_t size = 0; size < root_bytes.size(); ++size)
        rejects([&] { (void)deserialize_index(std::span(root_bytes).first(size), 0); });
    rejects([&] { (void)deserialize_index(bytes, 4); });
    rejects([&] { (void)deserialize_index(bytes, 6); });
    // 大名称跨越 LEB128 边界。
    entries[4].name = std::string(128, 'n');
    check(deserialize_index(serialize_index(entries), 5) == entries, "LEB128 name boundary failed");
    for (const auto name : {"", ".", "..", "a/b", "a\\b"}) rejects([&] { validate_entry_name(name); });
    rejects([] { validate_entry_name(std::string("a\0b", 3)); });
    for (const auto name : {std::string("\xC0\xAF"), std::string("\xED\xA0\x80"),
            std::string("\xF4\x90\x80\x80"), std::string("\xE4\xB8"), std::string("\x80")})
        rejects([&] { validate_entry_name(name); });
    validate_entry_name("中文 🔑");
    validate_entry_name("CON"); // 格式层不施加 Windows 名称规则。
    for (int mutation = 0; mutation < 13; ++mutation) {
        auto bad = tree();
        switch (mutation) {
        case 0: bad[0].id = 1; break;
        case 1: bad[0].parent_id = 0; break;
        case 2: bad[0].type = EntryType::file; break;
        case 3: bad[1].id = 0; break;
        case 4: bad[4].parent_id = 99; break;
        case 5: bad[4].parent_id = 1; break;
        case 6: bad[2].name = bad[3].name; break;
        case 7: bad[2].parent_id = 3; bad[3].parent_id = 2; break;
        case 8: bad[1].data_offset = 1; break;
        case 9: bad[5].data_offset = 2; break;
        case 10: bad[3].data_length = 1; break;
        case 11: bad[1].type = static_cast<EntryType>(3); break;
        case 12: bad[5].data_length = std::numeric_limits<std::uint64_t>::max(); break;
        }
        rejects([&] { (void)serialize_index(bad); });
    }
    // 父节点可以晚于子节点，ID 不要求无间隙。
    auto forward = tree(); forward[1].parent_id = 3; forward[5].id = 10;
    check(deserialize_index(serialize_index(forward), 5) == forward, "Valid forward parent was rejected");
    auto unordered = tree();
    unordered[1].parent_id = 3;
    std::swap(unordered[2], unordered[3]);
    rejects([&] { (void)validate_index(unordered); });
    const std::vector<DirectoryEntry> maximum_id{{0, 0xFFFFFFFF, EntryType::directory, 0, 0, "file"},
        {1, 0xFFFFFFFF, EntryType::file, 0, 1, "file"},
        {0xFFFFFFFF, 0, EntryType::directory, 0, 0, "parent"}};
    check(deserialize_index(serialize_index(maximum_id), 1) == maximum_id, "uint32 ID range was restricted");
    for (int policy = 0; policy < 5; ++policy) {
        filecrypt::directory::Limits limits;
        switch (policy) {
        case 0: limits.max_index_bytes = 27; break;
        case 1: limits.max_entries = 2; break;
        case 2: limits.max_name_bytes = 2; break;
        case 3: limits.max_depth = 1; break;
        case 4: limits.max_output_bytes = bytes.size() + 4; break;
        }
        rejects([&] { (void)deserialize_index(bytes, 5, limits); });
    }
    auto overlong = root_bytes;
    overlong.resize(26);
    overlong.insert(overlong.end(), 10, std::byte{128});
    rejects([&] { (void)deserialize_index(overlong, 0); });
    overlong.back() = std::byte{2};
    rejects([&] { (void)deserialize_index(overlong, 0); });
}
}
/// 运行目录格式测试并通过退出码报告结果。
int main() {
    try { index_allocation_tests(); tests(); std::cout << "Directory format tests passed\n"; return 0; }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
