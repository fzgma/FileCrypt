# Windows MSVC x64 发布

Windows 正式程序由 MSVC x64 构建，以单个可执行文件分发。当前 CI 使用 `windows-latest` runner（Windows Server 2025）、Visual Studio 2026 和 PowerShell；该构建环境不代表已经验证所有 Windows 版本。

## 构建与链接

[构建测试工作流](../.github/workflows/build-test.yml)的 `msvc` 任务使用 runner 提供的 vcpkg 安装 Botan 和 Zstandard，依赖版本随该 vcpkg checkout 的 ports 确定。

自定义 [x64-windows-release triplet](../cmake/triplets/x64-windows-release.cmake)要求 x64、静态依赖库、静态 MSVC 运行库，并且仅构建 Release。项目使用 Visual Studio 18 2026 多配置生成器，设置 `CMAKE_CONFIGURATION_TYPES=Release` 和 `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`，通过 `Botan_USE_STATIC_LIBS=ON`、`Zstd_USE_STATIC_LIBS=ON` 链接静态依赖。

MSVC 编译启用 `/EHsc` 和 `/utf-8`，将缺少异常展开语义的警告视为错误，确保输出事务清理与 Unicode 源码处理符合预期。正式程序及全部测试通过 `build_all` 目标构建。

## vcpkg 二进制缓存

MSVC 使用 GitHub Actions Cache 保存独立目录中的 vcpkg 二进制包，通过 `VCPKG_BINARY_SOURCES` 配置文件缓存的读写。恢复前缀包含 Windows 构建环境、vcpkg checkout 版本和 Release triplet 内容哈希；vcpkg 根据包 ABI 检查决定能否复用，工具链或依赖变化时重编译受影响的包。

[Windows 依赖预热](../.github/workflows/windows-environment.yml)与正式构建复用[同一安装步骤](../.github/actions/windows-environment/action.yml)。预热只在默认分支执行：`main` 上相关配置变更时触发，每周一、四 UTC 03:37 定时运行，也可手动触发。预热只安装依赖，不编译或测试 FileCrypt。

分支运行在安装成功且新增二进制包后立即保存缓存。保存键包含运行编号和重跑次数，允许补充新的 ABI 包；全部复用时不重复保存。标签只读缓存，未命中时仍可从源码构建，但不保存其他标签无法复用的副本。

首次启用或更新依赖后，应先让默认分支预热完成，再推送发布标签。标签不能复用开发分支的缓存，同时推送分支与标签也不保证预热先完成。核对日志中的 `Cache restored from key` 和 vcpkg 的 `Restored N package(s)`，不能仅凭恢复步骤成功判断依赖已复用。

## 验证与分发

当前 Windows 构建[注册 30 项测试](../tests/register_tests.cmake)，包括 20 项单元测试、4 项正式程序冒烟测试和 6 项非冒烟集成测试。

- 单元测试覆盖格式、版本分派、密码学、压缩、v2 流式读写、目录清单、换密和取消。
- 冒烟测试覆盖信息读取、文件及目录 CLI 加解密，以及隐藏控制台测试。控制台测试验证非 UTF-8 代码页下的长中文帮助和错误输出、带引号及尾部反斜杠的参数传递，并确认代码页不变。另在密码输入和密钥派生时发送 Ctrl+C，核对退出码 130 和回显恢复。
- 非冒烟集成测试覆盖文件与目录 API、v2 命令、v2 目录、v1.1.2 固定密文兼容性（`cli_v1_compat`）及 `cli_directory_corpus`。ZIP 素材执行两个版本、两种算法与压缩开关共八组往返，校验 93 个文件、23 个子目录的完整树、大小与 SHA-256，并拒绝错误密码。

CLI 与目录流程同时覆盖中文、空格、emoji 路径、Windows 名称限制、junction 拒绝和已有输出保护。CTest 使用 `unit`、`integration`、`smoke`、`corpus`、`v1`、`v2` 标签；非冒烟集成测试通过 `-L integration -LE smoke` 选择。

全部测试通过后，将正式程序复制到独立目录，把 `PATH` 缩减为 Windows 系统目录，并执行帮助命令，验证程序无需随附第三方 DLL 或 MSVC 运行库。

验证成功后上传 `filecrypt-windows-x86_64` Artifact，保留 14 天，内容只有正式程序 `filecrypt.exe`；测试程序、依赖源码和构建信息均不上传。上传显式设置 `archive: true` 保留命名 ZIP Artifact。

推送 `v*` 标签触发[发布工作流](../.github/workflows/release.yml)。发布阶段从同次运行下载 Windows Artifact，将正式程序命名为 `filecrypt-windows-x86_64.exe`，纳入 `SHA256SUMS` 并上传 GitHub Release。发布工作流要求全部构建验证任务成功，任一失败均不发布。

[v2.0.0 标签运行](https://github.com/fzgma/FileCrypt/actions/runs/52717533708)（`479a00e`）已通过 MSVC x64 Release 构建、30/30 项测试和单文件分发检查。该次 vcpkg 未恢复任何包，安装耗时 18 分 39 秒；默认分支预热是 v2.0.1 新增的改动，实际跨标签复用待验证。v2.0.1 的 MSVC 输出对照测试和 UCRT64 完整回归见[测试记录](v2/SINGLE_FILE_TESTS.md)。
