#include "v2_empty_test.hpp"
#include "../../src/app/v2/container.hpp"
#include "../../src/app/v2/manifest.hpp"
#include <spanstream>
#include <thread>
#include "../../src/app/v2/operations.hpp"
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
namespace fs = std::filesystem;

struct Scratch {
    fs::path root = fs::current_path() / ("filecrypt-stream-" + std::to_string(std::random_device{}()));
    Scratch() { check(fs::create_directory(root)); }
    ~Scratch() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }
};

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

void directory_rollback() {
    Scratch temp;
    const auto source = temp.root / "tree";
    const auto encrypted = temp.root / "data.fcry";
    const auto restored = temp.root / "restored";
    fs::create_directories(source / "b");
    for (int i = 0; i < 32; ++i) {
        std::ofstream empty(source / ("0-" + std::to_string(i)), std::ios::binary);
        check(empty.good());
    }
    const std::string block(1024 * 1024, 'x');
    std::ofstream(source / "a", std::ios::binary) << block << block;
    std::ofstream(source / "b" / "file", std::ios::binary) << block << block << block;
    std::ofstream(source / "c", std::ios::binary) << block << block << block << block << block;
    std::ofstream(source / "d", std::ios::binary) << "tail";
    app::EncryptOptions options;
    options.version = 2;
    options.compressed = true;
    options.v2_kdf = crypto::Argon2idParameters{64, 2, 1};
    app::encrypt_file(source, encrypted, password, options);
    app::verify_file(encrypted, password, limits);
    check(app::decrypt_file(encrypted, restored, password, limits) == restored);
    for (int i = 0; i < 32; ++i) check(fs::file_size(restored / ("0-" + std::to_string(i))) == 0);
    for (auto name : {"a", "b/file", "c", "d"}) {
        std::ifstream original(source / name, std::ios::binary), copy(restored / name, std::ios::binary);
        check(original && copy && fs::file_size(source / name) == fs::file_size(restored / name));
        check(std::equal(std::istreambuf_iterator<char>(original), std::istreambuf_iterator<char>(),
            std::istreambuf_iterator<char>(copy)));
    }
    {
        std::fstream file(encrypted, std::ios::binary | std::ios::in | std::ios::out);
        file.seekg(-13, std::ios::end);
        const auto byte = file.get();
        file.seekp(-13, std::ios::end);
        file.put(static_cast<char>(byte ^ 1));
        check(file.good());
    }
    try {
        (void)app::decrypt_file(encrypted, temp.root / "broken", password, limits);
        check(false);
    } catch (const crypto::AuthenticationError&) {}
    check(std::distance(fs::directory_iterator(temp.root), fs::directory_iterator{}) == 3);
}

void rekey_scope() {
    Scratch temp;
    const auto path = temp.root / "input.fcry";
    const auto quick = temp.root / "quick.fcry";
    const auto full = temp.root / "full.fcry";
    const crypto::Bytes next{4, 3, 2, 1};
    const crypto::Bytes content((2U << 20) + 17, 42);
    auto bytes = create_single_file("file", content, Suite::aes256_gcm, password, limits, params);
    const auto save = [&] {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        check(out.good());
    };
    save();
    app::RekeyOptions options;
    options.limits = limits;
    options.full = true;
    check(app::rekey_file(path, full, password, next, options) == app::RekeyScope::complete);
    app::verify_file(full, next, limits);
    fs::remove(full);
    // 在开始回读时模拟临时文件写入损坏。快速模式检查头，完整模式还检查 Data。
    for (bool rotate : {false, true}) {
        options.full = rotate;
        std::ifstream input(path, std::ios::binary);
        bool injected = false;
        {
            io::OutputTransaction output(full);
            progress::Scope inject([&](progress::Stage stage, auto, auto) {
                if (stage != progress::Stage::readback || injected) return;
                const auto offset = rotate ? output.size() - kdf_footer_size - 1
                                           : header_layout(Suite::aes256_gcm).hmac_offset;
                std::byte byte{};
                output.seek(offset);
                check(output.read({&byte, 1}) == 1);
                byte ^= std::byte{1};
                output.seek(offset);
                output.write({&byte, 1});
                injected = true;
            }, {});
            try {
                app::v2::rekey(input, output, password, next, options);
                check(false);
            } catch (const OperationError& error) {
                check(injected && error.code() == ErrorCode::io_error);
            }
        }
        check(std::distance(fs::directory_iterator(temp.root), fs::directory_iterator{}) == 1);
    }
    bytes[bytes.size() - 13] ^= 1;
    save();
    check(app::inspect_manifest(path, password, limits).total == content.size());
    try {
        app::rekey_file(path, full, password, next, options);
        check(false);
    } catch (const OperationError& error) { check(error.code() == ErrorCode::authentication_failed); }
    check(!fs::exists(full));
    options.full = false;
    check(app::rekey_file(path, quick, password, next, options) == app::RekeyScope::header);
    try {
        app::verify_file(quick, next, limits);
        check(false);
    } catch (const OperationError& error) { check(error.code() == ErrorCode::authentication_failed); }
    bytes[133] ^= 1;
    save();
    try {
        (void)app::inspect_manifest(path, password, limits);
        check(false);
    } catch (const crypto::AuthenticationError&) {}
}

void cancellation() {
    using progress::Stage;
    Scratch temp;
    const auto source = temp.root / "input";
    const auto encrypted = temp.root / "output.fcry";
    const auto dest = temp.root / "decoded";
    fs::create_directory(source);
    std::ofstream(source / "a", std::ios::binary) << std::string(150000, 'a');
    std::ofstream(source / "b", std::ios::binary) << "tail";
    app::EncryptOptions options;
    options.compressed = true;
    options.v2_kdf = crypto::Argon2idParameters{64, 2, 1};
    const auto create = [&] { app::encrypt_file(source, encrypted, password, options); };
    const auto restore = [&] { (void)app::decrypt_file(encrypted, dest, password, limits); };
    const auto cancel = [&](Stage target, auto operation) {
        bool stop = false;
        const auto before = std::distance(fs::directory_iterator(temp.root), fs::directory_iterator{});
        progress::Scope scope([&](Stage stage, std::uint64_t done, std::uint64_t total) {
            check(done <= total);
            if (stage == target && (!total || done)) stop = true;
        }, [&] { return stop; });
        try { operation(); check(false); }
        catch (const progress::Cancelled&) { check(stop); }
        check(std::distance(fs::directory_iterator(temp.root), fs::directory_iterator{}) == before);
    };
    for (auto stage : {Stage::scan, Stage::manifest, Stage::derive, Stage::encrypt, Stage::commit}) {
        cancel(stage, create);
        check(!fs::exists(encrypted));
    }
    create();
    for (auto stage : {Stage::derive, Stage::manifest, Stage::decrypt, Stage::commit}) {
        cancel(stage, restore);
        check(!fs::exists(dest));
    }
    cancel(Stage::verify, [&] { app::verify_file(encrypted, password, limits); });
    cancel(Stage::manifest, [&] { (void)app::inspect_manifest(encrypted, password, limits); });
    const crypto::Bytes next{4, 3, 2, 1};
    app::RekeyOptions change;
    change.replace = true;
    change.limits = limits;
    cancel(Stage::readback, [&] { app::rekey_file(encrypted, encrypted, password, next, change); });
    app::verify_file(encrypted, password, limits);
    for (auto stage : {Stage::copy, Stage::rekey, Stage::readback, Stage::commit}) {
        change.full = stage != Stage::copy;
        cancel(stage, [&] { app::rekey_file(encrypted, encrypted, password, next, change); });
        app::verify_file(encrypted, password, limits);
    }
    std::uint64_t previous = 0;
    {
        progress::Scope observe([&](Stage stage, std::uint64_t done, std::uint64_t total) {
            if (stage == Stage::decrypt) {
                check(done >= previous && total == 150004);
                previous = done;
            }
        }, {});
        restore();
    }
    check(previous == 150004 && fs::file_size(dest / "a") == 150000);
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

void pipeline() {
    constexpr std::size_t mib = 1U << 20;
    const auto caller = std::this_thread::get_id();
    std::vector<std::byte> source(9 * mib + 17), encoded;
    for (std::size_t i = 0; i < source.size(); ++i) source[i] = static_cast<std::byte>(i % 251);
    progress::Scope observe([&](progress::Stage, auto, auto) {
        check(std::this_thread::get_id() == caller);
    }, {});
    struct ReadFailure {};
    struct WriteFailure {};
    const auto encode = [&](bool fail_read, bool fail_write) {
        Manifest tree;
        tree.entries.push_back({UINT32_MAX, false, "data", source.size()});
        std::size_t offset = 0;
        encoded.clear();
        container::encode(tree, {}, [&](auto bytes) {
            check(std::this_thread::get_id() != caller && bytes.size() <= mib);
            if (fail_read && offset >= mib) throw ReadFailure{};
            const auto n = std::min<std::size_t>(bytes.size(), 65533);
            check(n <= source.size() - offset);
            std::copy_n(source.data() + offset, n, bytes.data());
            offset += n;
            return n;
        }, [&](auto bytes) {
            check(std::this_thread::get_id() != caller && bytes.size() <= mib);
            if (fail_write && bytes.size() == kdf_footer_size) throw WriteFailure{};
            encoded.append_range(bytes);
        }, Suite::aes256_gcm, password, limits, params, false);
        check(offset == source.size());
    };
    try { encode(true, false); check(false); } catch (const ReadFailure&) {}
    try { encode(false, true); check(false); } catch (const WriteFailure&) {}
    encode(false, false);

    directory::Limits directories;
    std::size_t delivered = 0;
    const auto decode = [&] {
        std::ispanstream input(std::span<const char>(reinterpret_cast<const char*>(encoded.data()), encoded.size()));
        container::decode(input, password, limits, {}, [&](auto bytes) {
            check(std::this_thread::get_id() != caller && bytes.size() <= mib);
            check(bytes.size() <= source.size() - delivered);
            check(std::ranges::equal(bytes, std::span(source).subspan(delivered, bytes.size())));
            delivered += bytes.size();
        }, &directories);
    };
    decode();
    check(delivered == source.size());
    delivered = 0;
    encoded[encoded.size() - kdf_footer_size - 1] ^= std::byte{1};
    try { decode(); check(false); } catch (const crypto::AuthenticationError&) {}
    check(!delivered);
    bool cancel = false;
    progress::Scope stop([&](progress::Stage stage, auto done, auto) {
        if (stage == progress::Stage::encrypt && done >= mib) cancel = true;
    }, [&] { return cancel; });
    try { encode(false, false); check(false); } catch (const progress::Cancelled&) { check(cancel); }
}

void stream(crypto::Algorithm algorithm, bool compressed, bool large) {
    Scratch temp;
    const auto source = temp.root / "source.bin";
    const auto encrypted = temp.root / "data.fcry";
    const auto restored = temp.root / "output";
    std::array<char, 65536> block{};
    std::mt19937 rng(7);
    if (!large) for (auto& c : block) c = static_cast<char>(rng());
    const auto blocks = large ? 2048 : 16;
    {
        std::ofstream out(source, std::ios::binary);
        for (int i = 0; i < blocks; ++i) out.write(block.data(), block.size());
        out.put('x');
        check(out.good());
    }
    app::EncryptOptions options;
    options.version = 2;
    options.compressed = compressed;
    options.algorithm = algorithm;
    options.v2_kdf = crypto::Argon2idParameters{64, 2, 1};
    std::uint64_t read = 0, written = 0;
    const auto size = fs::file_size(source);
    progress::Scope observe([&](progress::Stage stage, std::uint64_t done, std::uint64_t total) {
        if (stage != progress::Stage::encrypt && stage != progress::Stage::decrypt) return;
        auto& previous = stage == progress::Stage::encrypt ? read : written;
        check(total == size);
        if (done) check(done == std::min<std::uint64_t>(previous + (1U << 20), size));
        previous = done;
    }, {});
    app::encrypt_file(source, encrypted, password, options);
    check(read == size);
    const auto info = app::inspect_file(encrypted);
    check(info.version == 2 && info.compressed == compressed && info.has_payload);
    app::verify_file(encrypted, password, limits);
    if (compressed) {
        try {
            app::verify_file(encrypted, password, limits, {fs::file_size(source) - 1, 26});
            check(false);
        } catch (const OperationError& e) { check(e.code() == ErrorCode::resource_limit); }
    }
    check(app::decrypt_file(encrypted, restored, password, limits, {}, true) == restored);
    check(written == size);
    {
        std::ifstream input(restored, std::ios::binary);
        std::array<char, 65536> actual{};
        for (int i = 0; i < blocks; ++i) {
            input.read(actual.data(), actual.size());
            check(input.good() && actual == block);
        }
        check(input.get() == 'x' && input.peek() == EOF);
    }
    const auto failed = temp.root / "failed";
    {
        std::fstream file(encrypted, std::ios::binary | std::ios::in | std::ios::out);
        file.seekg(-13, std::ios::end);
        const auto byte = file.get();
        file.seekp(-13, std::ios::end);
        file.put(static_cast<char>(byte ^ 1));
        check(file.good());
    }
    try {
        (void)app::decrypt_file(encrypted, failed, password, limits);
        check(false);
    } catch (const crypto::AuthenticationError&) {}
    check(!fs::exists(failed));
    check(std::distance(fs::directory_iterator(temp.root), fs::directory_iterator{}) == 3);
}
}

int main(int argc, char** argv) try {
    if (argc != 2) return 2;
    const std::string_view group = argv[1];
    if (group == "empty") test_v2_empty::run();
    else if (group == "directory") {
        directory_manifest();
        directory_rollback();
    }
    else if (group == "cancel") cancellation();
    else if (group == "rekey") rekey_scope();
    else if (group == "frames") frames();
    else if (group == "rollback") stream(crypto::Algorithm::xchacha20_poly1305, true, true);
    else if (group == "stream") {
        pipeline();
        for (auto algorithm : {crypto::Algorithm::aes256_gcm, crypto::Algorithm::xchacha20_poly1305})
            for (bool compressed : {true, false}) stream(algorithm, compressed, false);
    }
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
