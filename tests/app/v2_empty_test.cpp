#include "v2_empty_test.hpp"
#include "../../src/app/v2/empty_file.hpp"
#include <filecrypt/error.hpp>
#include <botan/hex.h>

namespace test_v2_empty {
namespace {
using namespace filecrypt;
using namespace format::v2;
using app::v2::create_empty_file;
using app::v2::open_empty_file;
constexpr std::array<std::uint8_t, 4> password{'p', 'a', 's', 's'};
constexpr crypto::KdfLimits limits{65536, 3, 5};
constexpr KdfParameters custom{64, 2, 1};

void check(bool ok) {
    if (!ok) throw std::runtime_error("Unexpected v2 empty file result");
}

template<class Error, class Action>
void rejects(Action action) {
    try { action(); }
    catch (const Error&) { return; }
    throw std::runtime_error("Expected v2 empty file rejection");
}

void vectors() {
    // Python cryptography Argon2id, hmac SHA-256 and PyCryptodome AEAD.
    // Salt 00..0f, nonce from 10, DEK 40..5f. AES uses custom, XChaCha defaults.
    const auto aes = Botan::hex_decode(
        "464352590200020001c000000000000000000102030405060708090a0b0c0d0e0f10111213141516"
        "1718191a1b8a493e14a1d8aab914fcf1d7746ce910ead07f32f16601bee1e6d0f6d1e71a006a26a8"
        "266e232c354e518619a2349ca6fadb6414d82d6f5e3a8a8b6cb016b2402746b8621eec67cc475e86"
        "a438716cf8000000012b0000004bb93c27c28b20261459f54af8e7aac1e706acebf6de98e3f9c65e"
        "3c9c16324803941bb16b58bc8fc9c45399215d7afa373f5aa5efdd96f4328e8b4000000002000000"
        "01000000");
    const auto xchacha = Botan::hex_decode(
        "464352590200000002d000000000000000000102030405060708090a0b0c0d0e0f10111213141516"
        "1718191a1b1c1d1e1f20212223242526279702cef04c4af7ce7c6c252b7e82ee82f48e4b63e18ab2"
        "49efd538b6efaa1fd4d8efb3dbaf2c307953756d4b138fb6c36c89812c79bce48d22a13b34ff030e"
        "47f1a421ec060283dc39093d4ad6de735100000000000000012b0000002c41c779da5af10c212ad4"
        "cc6a999e5d8c50df010617dbfc7c5b06de875994141e4a975324bc29d8e74582cc7cdc1d432f565f"
        "dad989d866446421");
    check(open_empty_file(aes, password, limits) == "x");
    check(open_empty_file(xchacha, password, limits) == "x");
}

void roundtrip(Suite suite) {
    const auto layout = header_layout(suite);
    const auto data = create_empty_file("empty.txt", suite, password, limits, custom);
    check(open_empty_file(data, password, limits) == "empty.txt");
    check(data != create_empty_file("empty.txt", suite, password, limits, custom));
    rejects<crypto::AuthenticationError>([&] {
        (void)open_empty_file(data, std::span(password).first(3), limits);
    });
    const auto end = data.size() - kdf_footer_size;
    for (auto i : std::array<std::size_t, 9>{6, 17, 33, layout.wrapped_dek_offset,
            layout.hmac_offset, layout.header_size + 5, end - 1, end, end + 4}) {
        auto damaged = data;
        damaged[i] ^= 1;
        rejects<crypto::AuthenticationError>([&] { (void)open_empty_file(damaged, password, limits); });
    }
    for (auto i : std::array<std::size_t, 5>{8, 9, layout.padding_offset, layout.header_size,
            layout.header_size + 1}) {
        auto damaged = data;
        damaged[i] ^= 1;
        rejects<FormatError>([&] { (void)open_empty_file(damaged, password, limits); });
    }
    for (const auto policy : {crypto::KdfLimits{63, 3, 5}, crypto::KdfLimits{64, 1, 5},
            crypto::KdfLimits{64, 2, 0}}) {
        rejects<std::length_error>([&] { (void)open_empty_file(data, password, policy); });
    }
    for (auto i : {end, end + 4, end + 8}) {
        auto invalid = data;
        invalid[i] = 0;
        rejects<FormatError>([&] { (void)open_empty_file(invalid, password, limits); });
    }
    for (std::size_t size = 0; size < data.size(); ++size)
        rejects<FormatError>([&] { (void)open_empty_file(std::span(data).first(size), password, limits); });
    auto extra = data;
    extra.push_back(0);
    rejects<FormatError>([&] { (void)open_empty_file(extra, password, limits); });
}
}

void run() {
    vectors();
    roundtrip(Suite::aes256_gcm);
    roundtrip(Suite::xchacha20_poly1305);
    const auto data = create_empty_file("x", Suite::aes256_gcm, password, limits);
    check(data.size() == 128 + 5 + 43 + 16);
    check(open_empty_file(data, password, limits) == "x");
    rejects<FormatError>([] { (void)create_empty_file("../x", Suite::aes256_gcm, password, limits); });
}
}
