#include "progress.hpp"
#include <atomic>
#include <cstdio>
#include <format>
#ifdef _WIN32
#include "../utils/console.hpp"
#else
#include <unistd.h>
#endif

namespace filecrypt::cli {
namespace {
using progress::Stage;
std::atomic_bool interrupted{false};
static_assert(std::atomic_bool::is_always_lock_free);

#ifdef _WIN32
BOOL WINAPI on_interrupt(DWORD event) {
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) return FALSE;
    interrupted.store(true, std::memory_order_relaxed);
    return TRUE;
}
#else
void on_interrupt(int) { interrupted.store(true, std::memory_order_relaxed); }
#endif

const char* label(Stage stage) {
    switch (stage) {
    case Stage::scan: return "扫描目录";
    case Stage::derive: return "派生密钥";
    case Stage::manifest: return "校验清单";
    case Stage::encrypt: return "加密";
    case Stage::decrypt: return "解密";
    case Stage::verify: return "验证";
    case Stage::copy: return "复制密文";
    case Stage::rekey: return "重新加密";
    case Stage::readback: return "回读验证";
    case Stage::commit: return "提交输出";
    }
    return "";
}
}

CommandProgress::CommandProgress(bool quiet)
    : scope_([this](auto stage, auto done, auto total) { display(stage, done, total); },
             [] { return interrupted.load(std::memory_order_relaxed); }) {
    interrupted.store(false, std::memory_order_relaxed);
#ifdef _WIN32
    DWORD mode{};
    visible_ = !quiet && GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode);
    registered_ = SetConsoleCtrlHandler(on_interrupt, TRUE) != 0;
    if (!registered_ && GetConsoleWindow()) throw std::runtime_error("无法注册取消处理程序");
#else
    visible_ = !quiet && isatty(STDERR_FILENO);
    struct sigaction action{};
    action.sa_handler = on_interrupt;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, &previous_) != 0)
        throw std::runtime_error("无法注册取消处理程序");
#endif
}

void CommandProgress::display(Stage stage, std::uint64_t done, std::uint64_t total) {
    if (!visible_) return;
    const auto now = std::chrono::steady_clock::now();
    if (last_ == stage && now < refresh_ && (!total || done != total)) return;
    refresh_ = now + std::chrono::milliseconds(120);
    last_ = stage;
    auto line = total ? std::format("{}  {:.1f}%  {} / {} B", label(stage),
        100.0 * static_cast<double>(done) / total, done, total) : std::string(label(stage));
#ifdef _WIN32
    console::print(stderr, "\r{:<67}", line);
#else
    std::fprintf(stderr, "\r%-67s", line.c_str());
#endif
    std::fflush(stderr);
}

void CommandProgress::finish() noexcept {
    if (last_) {
        std::fputc('\n', stderr);
        std::fflush(stderr);
        last_.reset();
    }
}

CommandProgress::~CommandProgress() {
    finish();
#ifdef _WIN32
    if (registered_) SetConsoleCtrlHandler(on_interrupt, FALSE);
#else
    sigaction(SIGINT, &previous_, nullptr);
#endif
}
}
