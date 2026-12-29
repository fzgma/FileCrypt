#pragma once
#include <filecrypt/progress.hpp>
#include <chrono>
#include <optional>
#ifndef _WIN32
#include <signal.h>
#endif

namespace filecrypt::cli {
class CommandProgress {
public:
    explicit CommandProgress(bool quiet);
    ~CommandProgress();
    void finish() noexcept;
private:
    void display(progress::Stage stage, std::uint64_t done, std::uint64_t total);
    bool visible_{};
    std::optional<progress::Stage> last_;
    std::chrono::steady_clock::time_point refresh_{};
    progress::Scope scope_;
#ifdef _WIN32
    bool registered_{};
#else
    struct sigaction previous_{};
#endif
};
}
