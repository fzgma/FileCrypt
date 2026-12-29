#include "v2_empty_test.hpp"
#include "../../src/app/v2/manifest.hpp"
#include "../../src/app/v2/single_file.hpp"
#include "../../src/utils/little_endian.hpp"
#include <filecrypt/error.hpp>
#include <algorithm>
#include <iostream>
#include <filecrypt/app/operations.hpp>
#include <fstream>
#include <random>
#include <source_location>
#include <filecrypt/progress.hpp>

namespace {
using namespace filecrypt;
using namespace filecrypt::app::v2;
using namespace filecrypt::format::v2;
constexpr crypto::KdfLimits limits{1024, 3, 5};
constexpr KdfParameters params{64, 2, 1};
constexpr std::array<std::uint8_t, 4> password{32, 0, 1, 32};

void check(bool value, std::source_location loc = std::source_location::current()) {
    if (!value) throw std::runtime_error("v2 check failed at line " + std::to_string(loc.line()));
}

template<class Exception>
void rejects(const crypto::Bytes& input, std::source_location loc = std::source_location::current()) {
    try { (void)open_single_file(input, password, limits); }
    catch (const Exception&) { return; }
    check(false, loc);
}

void roundtrip(Suite suite, std::size_t size, std::string_view name = "file.bin") {
    crypto::Bytes content(size);
    for (std::size_t i = 0; i < size; ++i) content[i] = static_cast<std::uint8_t>(i % 251);
    const auto input = create_single_file(name, content, suite, password, limits, params);
    const auto b = std::as_bytes(std::span(input));
    const auto start = header_layout(suite).header_size;
    const auto end = utils::read_le<std::uint64_t>(b, 9);
    const auto count = (size + 134217727) / 134217728;
    const auto mappings = size <= 4194304 ? 9 : 5 * count;
    const auto manifest = 42 + name.size() + mappings;
    check(end == start + manifest + 21 * ((manifest + 65535) / 65536));
    check(input.size() == end + size + 21 * count + 12);
    auto pos = end;
    for (std::size_t offset = 0; offset < size; offset += 134217728) {
        const auto length = std::min<std::size_t>(134217728, size - offset);
        check(input[pos] == 2 && utils::read_le<std::uint32_t>(b, pos + 1) == length);
        pos += 21 + length;
    }
    const auto file = open_single_file(input, password, limits);
    check(file.name == name && std::ranges::equal(content, file.content));
}

void malformed(Suite suite) {
    const crypto::Bytes content{0, 5, 255, 0};
    const auto data = create_single_file("x", content, suite, password, limits, params);
    const auto start = header_layout(suite).header_size;
    const auto end = utils::read_le<std::uint64_t>(std::as_bytes(std::span(data)), 9);
    for (auto pos : {start + 5, end - 1, end + 5, data.size() - 13}) {
        auto bad = data;
        bad.at(pos) ^= 1;
        rejects<crypto::AuthenticationError>(bad);
    }
    for (auto pos : {start, start + 1, end, end + 1}) {
        auto bad = data;
        bad.at(pos) ^= 1;
        rejects<FormatError>(bad);
    }
    auto bad = data;
    bad.erase(bad.begin() + end, bad.end() - 12);
    rejects<FormatError>(bad);
    auto extra = data;
    extra.insert(extra.end() - 12, data.begin() + end, data.end() - 12);
    rejects<FormatError>(extra);
    const auto other = create_single_file("x", content, suite, password, limits, params);
    auto mixed = data;
    std::copy(other.begin() + end, other.end() - 12, mixed.begin() + end);
    rejects<crypto::AuthenticationError>(mixed);
}
void directory_manifest() {
    constexpr std::uint32_t mib = 1U << 20;
    Manifest tree;
    tree.entries = {{UINT32_MAX, true, "", 0}, {0, false, "a", 2 * mib},
        {0, true, "b", 0}, {2, false, "c", 3 * mib}, {2, false, "d", 0},
        {0, false, "e", 1}, {0, false, "f", chunk_size + 1}, {0, false, "g", 4 * mib}};
    const auto bytes = serialize_manifest(tree, {});
    const std::vector<std::uint32_t> expected{5 * mib, 1, 128 * mib, 1, 4 * mib};
    check(tree.lengths == expected);
    const auto parsed = parse_manifest(bytes, 1, {});
    check(parsed.entries == tree.entries && parsed.lengths == expected);
    directory::Limits exact;
    exact.max_output_bytes = tree.total + bytes.size();
    check(parse_manifest(bytes, 1, exact).total == tree.total);
    --exact.max_output_bytes;
    try { (void)parse_manifest(bytes, 1, exact); check(false); }
    catch (const std::length_error&) {}
    const auto maps = 25 + utils::read_le<std::uint64_t>(std::as_bytes(std::span(bytes)), 9);
    // 两个成员的首包必须恰好引用 a 和 b/c，ID 为 1、3。
    check(bytes[maps] == 1 && bytes[maps + 1] == 2 && bytes[maps + 5] == 1 && bytes[maps + 9] == 3);
    const auto bad = [](auto data) {
        try { (void)parse_manifest(data, 1, {}); }
        catch (const FormatError&) { return; }
        throw std::runtime_error("Invalid v2 directory accepted");
    };
    for (const auto offset : std::array<std::size_t, 10>{0, 17, 25, 26, 30, 35, maps, maps + 1, maps + 5, maps + 9}) {
        auto damaged = bytes;
        damaged.at(offset) ^= 1;
        bad(damaged);
    }
    auto malformed = [&](std::size_t id, Entry replacement) {
        auto copy = tree;
        copy.entries[id] = std::move(replacement);
        try { (void)serialize_manifest(copy, {}); }
        catch (const FormatError&) { return; }
        throw std::runtime_error("Invalid directory entry accepted");
    };
    malformed(1, {0, false, "..", 0});
    malformed(2, {0, true, "a", 0});
    malformed(3, {1, false, "c", 0});
    malformed(6, {2, false, "z", 0});
    malformed(6, {0, false, "a", 0});
}

void frames() {
    std::array<std::byte, 1024> plain{};
    bool done = false;
    std::vector<std::byte> frame;
    compression::compress_frame([&](std::span<std::byte> buffer) {
        if (done) return std::size_t{0};
        done = true;
        std::ranges::copy(plain, buffer.begin());
        return plain.size();
    }, [&](auto bytes) { frame.append_range(bytes); });
    check((frame.at(4) & std::byte{4}) == std::byte{});
    std::vector<std::byte> decoded;
    compression::decompress_frame(frame, plain.size(), [&](auto b) { decoded.append_range(b); }, {});
    check(std::ranges::equal(plain, decoded));
    auto invalid = [](const auto& bytes, std::uint64_t length) {
        try { compression::decompress_frame(bytes, length, [](auto) {}, {}); }
        catch (const FormatError&) { return; }
        throw std::runtime_error("Invalid frame accepted");
    };
    invalid(frame, plain.size() - 1);
    invalid(frame, plain.size() + 1);
    auto two = frame;
    two.append_range(frame);
    invalid(two, plain.size());
    frame.push_back(std::byte{});
    invalid(frame, plain.size());
    frame.resize(frame.size() - 2);
    invalid(frame, plain.size());
    invalid(std::array<std::byte, 8>{std::byte{0x50}, std::byte{0x2a}, std::byte{0x4d}, std::byte{0x18}}, 0);
}


}

int main(int argc, char** argv) try {
    if (argc != 2) return 2;
    const std::string_view group = argv[1];
    if (group == "empty") test_v2_empty::run();
    else if (group == "directory") {
        directory_manifest();
    }
    else if (group == "frames") frames();
    else if (group == "chunks") roundtrip(Suite::aes256_gcm, 134217729);
    else for (const auto suite : {Suite::aes256_gcm, Suite::xchacha20_poly1305}) {
        if (group == "boundary") {
            for (auto size : {1, 4194304, 4194305}) roundtrip(suite, size);
        } else if (group == "fragments") roundtrip(suite, 3, std::string(140000, 'a'));
        else if (group == "malformed") malformed(suite);
        else return 2;
    }
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
