#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <stdexcept>
#include <streambuf>
#include <utility>

namespace filecrypt::utils {
/// 将密文读取回调适配为有界流缓冲区；可重放版本分发已经消费的前缀。
class ReaderStreamBuffer final : public std::streambuf {
public:
    using Reader = std::function<std::size_t(std::span<std::byte>)>;

    /// 保存读取回调并复制短前缀；本适配器不用于缓存解密载荷。
    explicit ReaderStreamBuffer(Reader read, std::span<const std::byte> prefix = {})
        : read_(std::move(read)) {
        if (prefix.size() > buffer_.size()) throw std::logic_error("Reader prefix exceeds buffer");
        std::transform(prefix.begin(), prefix.end(), buffer_.begin(),
            [](std::byte value) { return static_cast<char>(value); });
        setg(buffer_.data(), buffer_.data(), buffer_.data() + prefix.size());
    }
    using Seek = std::function<void(std::uint64_t)>;
    ReaderStreamBuffer(Reader read, Seek seek, std::uint64_t size)
        : read_(std::move(read)), seek_(std::move(seek)), size_(size) {
        if (size > INT64_MAX) throw std::length_error("Input exceeds stream range");
        setg(buffer_.data(), buffer_.data(), buffer_.data());
    }
private:
    pos_type seekpos(pos_type pos, std::ios_base::openmode mode) override {
        return seekoff(static_cast<off_type>(pos), std::ios_base::beg, mode);
    }
    pos_type seekoff(off_type delta, std::ios_base::seekdir dir, std::ios_base::openmode mode) override {
        if (!seek_ || !(mode & std::ios_base::in)) return pos_type(-1);
        const auto current = static_cast<off_type>(end_) - (egptr() - gptr());
        if (dir == std::ios_base::cur && !delta) return pos_type(current);
        const off_type base = dir == std::ios_base::end ? static_cast<off_type>(size_) :
            dir == std::ios_base::cur ? current : 0;
        if (delta < -base || delta > static_cast<off_type>(size_) - base) return pos_type(-1);
        seek_(base + delta);
        end_ = base + delta;
        setg(buffer_.data(), buffer_.data(), buffer_.data());
        return pos_type(base + delta);
    }
    Reader read_;
    Seek seek_;
    std::uint64_t size_{}, end_{};
    /// 仅在已有字节耗尽后读取下一块，读取异常由启用 badbit 异常的流传播。
    int_type underflow() override {
        if (gptr() != egptr()) return traits_type::to_int_type(*gptr());
        const auto count = read_(std::as_writable_bytes(std::span(buffer_)));
        if (count > buffer_.size()) throw std::logic_error("Reader returned an invalid length");
        setg(buffer_.data(), buffer_.data(), buffer_.data() + count);
        end_ += count;
        return count ? traits_type::to_int_type(*gptr()) : traits_type::eof();
    }
    std::array<char, 65536> buffer_{};
};
}
