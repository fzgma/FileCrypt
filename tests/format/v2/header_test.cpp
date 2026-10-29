#include <filecrypt/format/v2/header.hpp>
#include <filecrypt/format/v2/kdf.hpp>
#include <filecrypt/error.hpp>
#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace {
using namespace filecrypt;
namespace v2 = format::v2;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template<class Function> void rejects(Function action, ErrorCode code = ErrorCode::invalid_format) {
    try { action(); }
    catch (const FormatError& error) {
        check(error.code() == code, "Wrong v2 header error category");
        return;
    }
    throw std::runtime_error("Invalid v2 header was accepted");
}

/// 用独立字节布局作为预期，避免仅用生产编码器生成自己的解析测试输入。
std::vector<std::byte> fixture(bool xchacha) {
    std::vector<std::byte> bytes(xchacha ? 144 : 128);
    const std::array prefix{std::byte{'F'}, std::byte{'C'}, std::byte{'R'}, std::byte{'Y'},
        std::byte{2}, std::byte{0}, std::byte{1}, std::byte{0}, xchacha ? std::byte{2} : std::byte{1}};
    std::ranges::copy(prefix, bytes.begin());
    // Metadata Length = 0x0102030405060708；格式层不按此值申请内存。
    for (unsigned i = 0; i < 8; ++i) bytes[9 + i] = static_cast<std::byte>(8 - i);
    for (std::size_t i = 17; i < (xchacha ? 137u : 125u); ++i) bytes[i] = static_cast<std::byte>(i);
    return bytes;
}

void suite_tests(bool xchacha) {
    const auto bytes = fixture(xchacha);
    const auto layout = v2::header_layout(std::span(bytes).first(9));
    check(layout.header_size == bytes.size() && layout.nonce_size == (xchacha ? 24u : 12u) &&
        layout.wrapped_dek_offset == (xchacha ? 57u : 45u) && layout.hmac_offset == (xchacha ? 105u : 93u) &&
        layout.padding_offset == (xchacha ? 137u : 125u), "Wrong v2 suite layout");
    const auto header = v2::deserialize_header(bytes);
    check(header.flags == 1 && header.suite == (xchacha ? v2::Suite::xchacha20_poly1305 : v2::Suite::aes256_gcm) &&
        header.metadata_length == 0x0102030405060708, "Wrong v2 public fields");
    check(header.salt.front() == std::byte{17} && header.salt.back() == std::byte{32} &&
        header.wrap_nonce.front() == std::byte{33} &&
        header.wrap_nonce.back() == static_cast<std::byte>(layout.wrapped_dek_offset - 1) &&
        header.wrapped_dek.front() == static_cast<std::byte>(layout.wrapped_dek_offset) &&
        header.hmac.back() == static_cast<std::byte>(layout.padding_offset - 1), "Wrong v2 cryptographic field offsets");
    check(v2::serialize_header(header) == bytes && v2::deserialize_header(v2::serialize_header(header)) == header,
        "v2 header encoding differs from independent bytes");
    for (std::size_t length = 0; length < bytes.size(); ++length)
        rejects([&] { (void)v2::deserialize_header(std::span(bytes).first(length)); });
    auto changed = bytes;
    changed.push_back(std::byte{});
    rejects([&] { (void)v2::deserialize_header(changed); });
    changed = bytes;
    changed[0] = std::byte{'X'};
    rejects([&] { (void)v2::deserialize_header(changed); });
    changed = bytes;
    changed[4] = std::byte{1};
    rejects([&] { (void)v2::deserialize_header(changed); }, ErrorCode::unsupported_format);
    for (const unsigned suite : {0u, 3u, 255u}) {
        changed = bytes;
        changed[8] = static_cast<std::byte>(suite);
        rejects([&] { (void)v2::deserialize_header(changed); }, ErrorCode::unsupported_format);
    }
    for (const std::size_t offset : {6u, 7u}) {
        changed = bytes;
        changed[offset] |= std::byte{4};
        rejects([&] { (void)v2::deserialize_header(changed); }, ErrorCode::unsupported_format);
    }
    for (unsigned flags = 0; flags <= 3; ++flags) {
        changed = bytes;
        changed[6] = static_cast<std::byte>(flags);
        check(v2::serialize_header(v2::deserialize_header(changed)) == changed, "Valid v2 Flags rejected");
    }
    for (std::size_t offset = layout.padding_offset; offset < bytes.size(); ++offset) {
        changed = bytes;
        changed[offset] = std::byte{1};
        rejects([&] { (void)v2::deserialize_header(changed); });
    }
    for (const auto length : {0u, static_cast<unsigned>(bytes.size())}) {
        changed = bytes;
        std::fill_n(changed.begin() + 9, 8, std::byte{});
        changed[9] = static_cast<std::byte>(length);
        rejects([&] { (void)v2::deserialize_header(changed); });
    }
    changed = bytes;
    std::fill_n(changed.begin() + 9, 8, std::byte{0xFF});
    check(v2::serialize_header(v2::deserialize_header(changed)) == changed, "Header parser allocated by Metadata Length");
    auto invalid = header;
    invalid.wrap_nonce.pop_back();
    rejects([&] { (void)v2::serialize_header(invalid); });
    invalid = header;
    invalid.flags = 0x8000;
    rejects([&] { (void)v2::serialize_header(invalid); }, ErrorCode::unsupported_format);
    invalid = header;
    invalid.metadata_length = 0;
    rejects([&] { (void)v2::serialize_header(invalid); });
    // 结构解析允许任意密码学字段，包括占位字节，不冒充 HMAC 或包装认证。
    changed = bytes;
    std::fill(changed.begin() + 17, changed.end(), std::byte{});
    (void)v2::deserialize_header(changed);
}

void kdf_tests() {
    // 独立给出默认参数的小端编码；这 12 字节在默认模式中不写入文件。
    constexpr std::array expected{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0},
        std::byte{3}, std::byte{0}, std::byte{0}, std::byte{0},
        std::byte{5}, std::byte{0}, std::byte{0}, std::byte{0}};
    check(v2::serialize_kdf_parameters(v2::default_kdf_parameters) == expected, "Wrong v2 default KDF encoding");
    check(v2::deserialize_kdf_parameters(expected) == v2::KdfParameters{65536, 3, 5}, "Wrong v2 default KDF values");
    const std::array custom{std::byte{0x78}, std::byte{0x56}, std::byte{0x34}, std::byte{0x12},
        std::byte{0x04}, std::byte{0x03}, std::byte{0x02}, std::byte{0x01},
        std::byte{0x08}, std::byte{0x07}, std::byte{0x06}, std::byte{0x05}};
    check(v2::deserialize_kdf_parameters(custom) == v2::KdfParameters{0x12345678, 0x01020304, 0x05060708},
        "KDF Footer byte order changed");
    for (std::size_t length = 0; length < 12; ++length)
        rejects([&] { (void)v2::deserialize_kdf_parameters(std::span(custom).first(length)); });
    std::array<std::byte, 13> oversized{};
    rejects([&] { (void)v2::deserialize_kdf_parameters(oversized); });
}
}

int main() {
    try {
        suite_tests(false);
        suite_tests(true);
        kdf_tests();
        std::cout << "v2 header tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
