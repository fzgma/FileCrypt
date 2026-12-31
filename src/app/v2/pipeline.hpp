#pragma once
#include <filecrypt/compression/compression.hpp>
#include <filecrypt/crypto/crypto.hpp>
#include <filecrypt/error.hpp>
#include <filecrypt/io/file.hpp>
#include <filecrypt/progress.hpp>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <istream>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace filecrypt::app::v2::container {
inline constexpr auto io_size = static_cast<std::size_t>(io::TransferSize::bulk);
inline constexpr std::size_t queue_depth = 8;
inline constexpr auto pipeline_threshold = 8 * io_size;

// 单生产者、单消费者交换缓冲区所有权，不在锁内执行文件操作。
class BlockQueue {
public:
    template<class Work>
    explicit BlockQueue(Work work) : worker_([this, work = std::move(work)](std::stop_token stop) {
        try {
            progress::Scope scope({}, [&] { return stop.stop_requested(); });
            work(*this);
        } catch (...) {
            std::lock_guard lock(mutex_);
            error_ = std::current_exception();
        }
        close();
    }) {}

    ~BlockQueue() {
        worker_.request_stop();
        close();
    }

    bool push(crypto::SecureBytes& block) {
        std::unique_lock lock(mutex_);
        wait(lock, [&] { return blocks_.size() < queue_depth; });
        if (closed_) return false;
        blocks_.emplace_back().swap(block);
        if (!free_.empty()) {
            block.swap(free_.back());
            free_.pop_back();
        }
        lock.unlock();
        changed_.notify_one();
        return true;
    }

    bool pop(crypto::SecureBytes& block) {
        std::unique_lock lock(mutex_);
        wait(lock, [&] { return !blocks_.empty(); });
        if (blocks_.empty()) return false;
        if (block.capacity()) free_.emplace_back().swap(block);
        block.swap(blocks_.front());
        blocks_.pop_front();
        lock.unlock();
        changed_.notify_one();
        return true;
    }

    void finish() {
        std::unique_lock lock(mutex_);
        wait(lock, [&] { return blocks_.empty(); });
        lock.unlock();
        close();
        worker_.join();
        if (error_) std::rethrow_exception(error_);
        progress::check();
    }

private:
    void wait(std::unique_lock<std::mutex>& lock, auto ready) {
        while (!closed_ && !ready()) {
            if (changed_.wait_for(lock, std::chrono::milliseconds(50)) == std::cv_status::timeout) {
                lock.unlock();
                progress::check();
                lock.lock();
            }
        }
        if (error_) std::rethrow_exception(error_);
    }

    void close() {
        std::lock_guard lock(mutex_);
        closed_ = true;
        changed_.notify_all();
    }

    std::deque<crypto::SecureBytes> blocks_;
    std::vector<crypto::SecureBytes> free_;
    std::mutex mutex_;
    std::condition_variable changed_;
    std::exception_ptr error_;
    bool closed_{};
    std::jthread worker_;
};

class DataReader {
public:
    using View = std::span<const std::uint8_t>;

    DataReader(compression::Reader read, std::uint64_t size, bool prefetch) : read_(std::move(read)) {
        if (prefetch && size >= pipeline_threshold) {
            queue_.emplace([this, size](BlockQueue& queue) {
                crypto::SecureBytes block;
                auto remaining = size;
                while (remaining) {
                    fill(block, static_cast<std::size_t>(std::min<std::uint64_t>(remaining, io_size)));
                    remaining -= block.size();
                    if (!queue.push(block)) return;
                }
            });
        }
    }

    DataReader(std::istream& input, std::uint64_t size, bool prefetch) : DataReader(
        [&](std::span<std::byte> bytes) { io::read_exact(input, bytes); return bytes.size(); }, size, prefetch) {}

    View next(std::size_t limit) {
        progress::check();
        if (available_.empty()) {
            if (queue_) {
                if (!queue_->pop(block_)) throw io::UnexpectedEndOfInput();
            } else {
                fill(block_, std::min(limit, io_size));
            }
            available_ = block_;
        }
        const auto part = available_.first(std::min(limit, available_.size()));
        available_ = available_.subspan(part.size());
        return part;
    }

    void finish() {
        if (queue_) queue_->finish();
    }

    void read_exact(std::span<std::byte> dest) {
        while (!dest.empty()) {
            const auto bytes = std::as_bytes(next(dest.size()));
            std::ranges::copy(bytes, dest.begin());
            dest = dest.subspan(bytes.size());
        }
    }

private:
    void fill(crypto::SecureBytes& block, std::size_t size) {
        block.resize(size);
        auto rest = std::as_writable_bytes(std::span(block));
        while (!rest.empty()) {
            progress::check();
            const auto n = read_(rest);
            if (!n || n > rest.size()) throw OperationError(ErrorCode::io_error, "源文件读取长度不符");
            rest = rest.subspan(n);
        }
    }

    compression::Reader read_;
    crypto::SecureBytes block_;
    View available_;
    std::optional<BlockQueue> queue_;
};

class DataWriter {
public:
    DataWriter(compression::Writer write, std::uint64_t size) : write_(std::move(write)) {
        if (size >= pipeline_threshold) {
            queue_.emplace([this](BlockQueue& queue) {
                crypto::SecureBytes block;
                while (queue.pop(block)) {
                    progress::check();
                    write_(std::as_bytes(std::span(block)));
                }
            });
        }
    }

    void send(crypto::SecureBytes& block) {
        if (block.empty()) return;
        progress::check();
        if (queue_) queue_->push(block);
        else write_(std::as_bytes(std::span(block)));
        block.clear();
    }

    void write(std::span<const std::byte> bytes) {
        if (bytes.empty()) return;
        if (!queue_) return write_(bytes);
        const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
        scratch_.assign(data, data + bytes.size());
        send(scratch_);
    }

    void finish() {
        if (queue_) queue_->finish();
    }

private:
    compression::Writer write_;
    crypto::SecureBytes scratch_;
    std::optional<BlockQueue> queue_;
};
}
