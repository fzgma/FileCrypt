#pragma once
#ifdef _WIN32
#include <filesystem>
#include <stdexcept>
#include <string_view>

namespace filecrypt::cli::win32 {
struct AccessDenied : std::runtime_error {
    using std::runtime_error::runtime_error;
};

void check_input(const std::filesystem::path& input, bool replacing = false);
void check_output(const std::filesystem::path& output, bool check_conflict = true);
inline constexpr std::wstring_view retry_marker = L"--filecrypt-uac-retry";
bool elevated();
int retry_elevated(int argc, wchar_t** argv, const AccessDenied& error);
}
#endif
