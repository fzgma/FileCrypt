#include "empty_file.hpp"
#include "single_file.hpp"
#include <filecrypt/error.hpp>

namespace filecrypt::app::v2 {
crypto::Bytes create_empty_file(std::string_view name, format::v2::Suite suite,
    std::span<const std::uint8_t> password, const crypto::KdfLimits& limits,
    std::optional<format::v2::KdfParameters> custom) {
    return create_single_file(name, {}, suite, password, limits, custom);
}

std::string open_empty_file(std::span<const std::uint8_t> input,
    std::span<const std::uint8_t> password, const crypto::KdfLimits& limits) {
    auto file = open_single_file(input, password, limits);
    if (!file.content.empty()) throw FormatError("Expected an empty file");
    return std::move(file.name);
}
}
