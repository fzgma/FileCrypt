#pragma once
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <utility>

namespace filecrypt::progress {
enum class Stage { scan, derive, manifest, encrypt, decrypt, verify, copy, rekey, readback, commit };
struct Cancelled : std::runtime_error {
    Cancelled() : std::runtime_error("操作已取消") {}
};

// 每个调用线程独立注册。库默认静默，终端和信号处理仅由 CLI 提供。
class Scope {
public:
    using Observer = std::function<void(Stage, std::uint64_t, std::uint64_t)>;
    using Cancel = std::function<bool()>;
    Scope(Observer observe, Cancel cancel)
        : observe_(std::move(observe)), cancel_(std::move(cancel)), previous_(current_) {
        current_ = this;
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
    ~Scope() { current_ = previous_; }

    static void check() {
        if (current_ && current_->cancel_ && current_->cancel_()) throw Cancelled();
    }
    static void report(Stage stage, std::uint64_t done, std::uint64_t total) {
        check();
        if (current_ && current_->observe_) current_->observe_(stage, done, total);
        check();
    }
private:
    Observer observe_;
    Cancel cancel_;
    Scope* previous_;
    inline static thread_local Scope* current_{};
};

inline void check() { Scope::check(); }
inline void report(Stage stage, std::uint64_t done = 0, std::uint64_t total = 0) {
    Scope::report(stage, done, total);
}
}
