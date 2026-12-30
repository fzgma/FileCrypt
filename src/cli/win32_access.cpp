#include "win32_access.hpp"
#include "../utils/console.hpp"
#include "../utils/win32_arguments.hpp"
#include <filecrypt/error.hpp>
#include <shellapi.h>
#include <sddl.h>
#include <random>

namespace filecrypt::cli::win32 {
namespace {
[[noreturn]] void fail(const char* message, DWORD error = GetLastError()) {
    if (error == ERROR_ACCESS_DENIED) throw AccessDenied(message);
    throw OperationError(ErrorCode::io_error, std::format("{}（Windows 错误 {}）", message, error).c_str());
}

void probe(const std::filesystem::path& directory) {
    utils::UniqueSecurityDescriptor descriptor;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FA;;;SY)",
            SDDL_REVISION_1, std::out_ptr(descriptor), nullptr))
        throw OperationError(ErrorCode::io_error, "无法设置预检文件权限");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor.get(), FALSE};
    std::random_device random;
    const auto path = directory / std::format(L".filecrypt-{:08x}{:08x}.tmp", random(), random());
    utils::UniqueFileHandle file(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
        0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr));
    if (!file) fail("无法在目标目录创建预检文件");

    const char byte = 'F';
    char result{};
    DWORD count{};
    if (!WriteFile(file.get(), &byte, 1, &count, nullptr)) fail("预检文件写入失败");
    if (count != 1) throw OperationError(ErrorCode::io_error, "预检文件写入不完整");
    if (!SetFilePointerEx(file.get(), {}, nullptr, FILE_BEGIN) ||
        !ReadFile(file.get(), &result, 1, &count, nullptr)) fail("预检文件回读失败");
    if (count != 1 || byte != result) throw OperationError(ErrorCode::io_error, "预检文件回读不一致");

    // 用原句柄标记删除；异常退出时由 DELETE_ON_CLOSE 兜底，不按名称二次删除。
    FILE_DISPOSITION_INFO disposition{TRUE};
    if (!SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition)))
        fail("预检文件删除失败");
    if (!CloseHandle(file.release())) throw OperationError(ErrorCode::io_error, "预检文件关闭失败");
}
}

void check_input(const std::filesystem::path& input, bool replacing) {
    utils::UniqueFileHandle source(CreateFileW(input.c_str(), GENERIC_READ | (replacing ? DELETE : 0),
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!source) fail(replacing ? "无法读取或替换原文件" : "无法打开输入文件");
}

void check_output(const std::filesystem::path& output, bool check_conflict) {
    if (output.empty()) throw std::invalid_argument("输出路径不能为空");
    auto destination = std::filesystem::absolute(output);
    if (!destination.has_filename()) destination = destination.parent_path();
    if (check_conflict) {
        if (GetFileAttributesW(destination.c_str()) != INVALID_FILE_ATTRIBUTES)
            throw OperationError(ErrorCode::output_conflict, "输出路径已存在，拒绝覆盖");
        const auto error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) fail("无法检查输出路径", error);
    }
    probe(destination.parent_path());
}

bool elevated() {
    HANDLE raw{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        throw std::runtime_error("无法检查进程权限");
    utils::UniqueFileHandle token(raw);
    TOKEN_ELEVATION elevation{};
    DWORD size{};
    if (!GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &size))
        throw std::runtime_error("无法检查进程权限");
    return elevation.TokenIsElevated != 0;
}

int retry_elevated(int argc, wchar_t** argv, const AccessDenied& error) {
    DWORD mode{};
    if (!GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) ||
        !GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode) ||
        !GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode) || elevated()) {
        console::println(stderr, "错误：权限被拒，{}。", error.what());
        return 1;
    }
    std::wstring executable(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (!length || length >= executable.size()) throw std::runtime_error("无法定位当前程序");
    executable.resize(length);
    const auto cwd = std::filesystem::current_path();
    std::wstring parameters(retry_marker);
    utils::append_argument(parameters, cwd.native());
    for (int i = 1; i < argc; ++i) utils::append_argument(parameters, argv[i]);

    console::println(stderr, "权限被拒，{}。正在请求 UAC 授权，请在新窗口继续。", error.what());
    SHELLEXECUTEINFOW request{sizeof(request)};
    request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    request.lpVerb = L"runas";
    request.lpFile = executable.c_str();
    request.lpParameters = parameters.c_str();
    const auto program_directory = std::filesystem::path(executable).parent_path();
    request.lpDirectory = program_directory.c_str();
    request.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&request)) {
        const auto code = GetLastError();
        if (code == ERROR_CANCELLED) console::println(stderr, "错误：UAC 授权被拒绝或取消。");
        else console::println(stderr, "错误：无法请求管理员权限（Windows 错误 {}）。", code);
        return 1;
    }
    utils::UniqueFileHandle process(request.hProcess);
    DWORD status{};
    if (!process || WaitForSingleObject(process.get(), INFINITE) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(process.get(), &status)) throw std::runtime_error("无法获取管理员重试结果");
    if (status == 0) console::println("管理员重试成功。");
    else if (status == 130) console::println(stderr, "操作已取消。");
    else console::println(stderr, "错误：管理员重试失败（退出码 {}）。", status);
    return static_cast<int>(status);
}
}
