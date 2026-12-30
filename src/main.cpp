#include "cli/cli.hpp"

#ifdef _WIN32
#include "utils/win32_arguments.hpp"
#include "utils/console.hpp"
#include "cli/win32_access.hpp"
#include <exception>

int wmain(int argc, wchar_t** argv) {
    using namespace filecrypt;
    try {
        const bool retry = argc >= 4 && argv[1] == cli::win32::retry_marker;
        if (retry) {
            if (!cli::win32::elevated()) throw std::runtime_error("重试未获得管理员权限");
            std::filesystem::current_path(argv[2]);
            argv[2] = argv[0];
            argv += 2;
            argc -= 2;
        }
        utils::Utf8Arguments arguments(argc, argv);
        try {
            return cli::run(argc, arguments.data());
        } catch (const cli::win32::AccessDenied& error) {
            if (retry) throw;
            return cli::win32::retry_elevated(argc, argv, error);
        }
    } catch (const std::exception& error) {
        console::write(stderr, "错误：");
        console::write(stderr, error.what());
        console::write(stderr, "\n");
        return 1;
    }
}
#else
int main(int argc, char** argv) {
    return filecrypt::cli::run(argc, argv);
}
#endif
