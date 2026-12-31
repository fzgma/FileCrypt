# v2 文件与目录测试记录

## 第十四轮 · v2.0.1 标签发布与手动验收

2026-12-31（UTC+8），`v2.0.1` 标签指向 `651e0c636beb3b6392f178502be62dcb1f93a518`。[发布工作流 #52807489265](https://github.com/fzgma/FileCrypt/actions/runs/52807489265) 通过。Windows MSVC 通过 30/30 项测试及单文件分发检查；Linux 构建环境、六个发行版和 QEMU 基线各通过 29/29 项测试。两平台共执行 262 项次。[正式发布页](https://github.com/fzgma/FileCrypt/releases/tag/v2.0.1) 的 `SHA256SUMS` 与 GitHub 记录的两个程序摘要一致。

Windows UAC 交互已由用户手动验收通过。该结果来自实际操作，与第十三轮的模拟授权测试分开记录。

## 第十三轮 · v2.0.1 本地回归

2026-12-31，`dev-v2` 在 `479a00e` 基础上验证 Windows 控制台输出和权限预检。以下是本地工作区结果，不是 v2.0.1 标签 CI。

- **Windows x64**：MSYS2 UCRT64、GCC 16.2.0、Botan 3.14.1、Zstandard 1.6.0，Release `build_all` 后运行 CTest，30/30 通过。合并帮助、示例、默认参数往返、验证命令别名和目录限额的重复检查；`cli_directory_corpus` 仍保留两个版本、两种算法和压缩开关共八组往返。另用仅含 Windows 系统目录的 PATH 验证静态验收版帮助、加密、验证和解密。
- **中文输出**：MSVC 14.52 独立对照程序在代码页 936 和 65001 上使用原 `std::print` 输出 `help encrypt`，均复现“迭”和“上”变成共 5 个替换字符。改用 `WriteConsoleW` 后两处均正确，代码页不变。该对照不是完整 MSVC 发布构建。
- **权限与清理**：使用限制读取的测试文件，重定向运行 `encrypt`、`decrypt`、`verify`、`info`、`list` 和 `rekey --replace`，均在密码前返回 `1`，无 UAC 提示或新增文件。模拟授权拒绝及子进程返回 `0`、`1`、`130`，核对重试参数转义与退出码。未触发真实 UAC 弹窗。
- **WSL2**：Ubuntu 26.04、GCC 15，使用临时解包的 Ubuntu 依赖构建 CLI。中文帮助和 v1/v2 单文件加密、验证、解密及内容比对通过，未运行完整发行版矩阵。

## 第十二轮 · v2.0.0 标签发布

2026-12-30，标签 `v2.0.0` 指向 `479a00ed996395c96b87a28a8856367521315187`。[发布工作流 #52717533708](https://github.com/fzgma/FileCrypt/actions/runs/52717533708)通过，包含目录批量同步。Windows MSVC 30/30 及单文件分发检查通过；Linux 构建环境、六个发行版、QEMU 基线各 29/29，ELF 审计通过。[GitHub Release](https://github.com/fzgma/FileCrypt/releases/tag/v2.0.0) 已发布 Windows 和 Linux 程序，`SHA256SUMS` 与 GitHub 记录的两个产物摘要一致。

## 第十一轮 · v2.0.0 本地发布预检

2026-12-30，`dev-v2` 分支在 `c32e32b` 基础上加入批量同步和版本更新后，执行 v2.0.0 标签前的本地预检。Windows x64、MSYS2 UCRT64、GCC 16.2.0，按 `2.0.0` 重新配置 Release 并构建 `build_all`。常规 CTest 29/29 通过（22.46 秒），`cli_directory_corpus` 1/1 通过（21.52 秒）。另对照清单复核 10 份 v1.1.2 固定密文和目录素材 ZIP 的 SHA-256，全部匹配。

此次是本地预检，不是 MSVC 发布构建，也未运行远端 Linux 发行版或 QEMU 矩阵。正式发布前仍须完成[剩余验收](../TODO.md)。

## 第十轮 · 目录恢复批量同步

2026-12-30，`c32e32b` 与该提交加批量同步改动的工作区对比。沿用第九轮 WSL2 ext4、`small` 输入和测量方法。两版均在 WSL 本地用 GCC 15.2.0、`-O2 -DNDEBUG -std=c++23 -pthread`、Botan 3.10.0 和 Zstandard 1.5.7 构建，不直接拿第九轮 CI 产物的耗时计算加速比。

分别用 `filecrypt encrypt small out.fcry --v2 -a aes` 创建容器，`verify` 通过后执行 `filecrypt decrypt out.fcry restored.bin`。两次均逐项核对 4097 个文件的 SHA-256 和 64 个子目录，实际分配均为 17,047,552 B，无暂存残留。

| 恢复模式 | 墙钟时间（ms） | 进程 CPU（ms） | 峰值 RSS（KiB） |
| --- | ---: | ---: | ---: |
| 逐个同步 | 246865.20 | 1429.75 | 76400 |
| 每批最多 16 个文件并发同步 | 44581.62 | 1665.02 | 76468 |

本机单次对比约加速 5.54 倍；每个文件仍单独同步，没有跳过落盘检查。WSL 的 v1 目录集成测试、v2 目录与取消测试及 14 项终端检查通过。另在 v1、v2 各恢复 256 个小文件时，观察到暂存树内首批 16 个文件后发送 SIGINT，均退出 130、密文摘要未变、无最终目录和临时残留。

Windows UCRT64 Release 常规 29/29、ZIP 素材 1/1 通过。新增测试覆盖多个批次的空文件、尾批、批内目标冲突、取消清理和后续记录损坏时的回滚。第八轮 MSVC、Linux 发布矩阵及 QEMU 结果仅适用于改动前的提交，发布前须重跑。

## 第九轮 · WSL2 终端与资源实测

2026-12-30，`dev-v2` 提交 `c32e32b`。使用第八轮 [CI #52559950717](https://github.com/fzgma/FileCrypt/actions/runs/52559950717) 的 `filecrypt-linux-x86_64` 构建产物（ID `18162621592`，GCC 15.2.1、Botan 3.13.0、Zstandard 1.5.7），归档 SHA-256 与 GitHub 一致，解压后程序 SHA-256 为 `b3e9750c745c9f80cc63dc15200d980be8076ba8190c7b3569bfae9495ff7ee6`。

环境：Ubuntu 26.04，内核 `6.18.33.2-microsoft-standard-WSL2`，Intel Core i5-8500，6 个逻辑 CPU，WSL 可见内存 15,916 MiB，交换空间 4 GiB，`C.UTF-8`。程序、输入、输出和 `TMPDIR` 均放在 WSL 的 ext4 文件系统（4 KiB 块），未使用 Windows 挂载盘或 `/tmp` 内存盘。

### Linux 交互终端：14/14 通过

用 Python 3.14.4 的 `pty.openpty()` 创建伪终端，子进程建立新会话并通过 `TIOCSCTTY` 取得控制终端。确认前台进程组及 `ISIG` 后，从主端写入 Ctrl+C（`0x03`）触发 SIGINT。每例比较退出前后的完整 `termios` 配置；错误和取消路径另比对工作目录文件名及 SHA-256。

| 场景 | 数量 | 实测结果 |
| --- | ---: | --- |
| Unicode 编辑、Ctrl+U 清行、重定向 stderr、`--no-progress` | 4 | 中文和四字节字符各显示一个星号，退格删除完整字符，保留首尾空格；重定向不显示星号和动态进度，关闭进度不关闭遮挡 |
| 空输入 Ctrl+D、两次密码不一致 | 2 | 均退出 1，终端恢复，无输出文件 |
| 首次输入、确认密码、派生密钥、加密、解密、`rekey --replace --full` 期间按 Ctrl+C | 6 | 均退出 130 并报告取消。派生、加密和原位换密中断前已观察到暂存文件，退出后均无残留，输入摘要不变 |
| 正常进度、取消换密后验证原件 | 2 | 加密 `256 MiB + 1 B` 文件时进度从 0 单调到 268435457 字节；原密文仍可用旧密码通过 `verify` |

本轮是对发布二进制的单机实测，未加入 CTest。取消发生在提交前，不代表提交后持久化故障或强制终止行为已经验证。

### 资源测量方法

- 每次启动独立 CLI 进程，以 `perf_counter` 计墙钟时间，以 `wait4` 记录用户态加内核态 CPU 时间和进程峰值 RSS（KiB）。未清空系统缓存，RSS 不代表整个 WSL 虚拟机的内存占用。校准时同一 Python 启动器运行 `true` 和 `filecrypt -h` 均报 14,272 KiB，说明短命令的峰值会受启动器继承内存影响，不用它推算早期拒绝路径的实际内存需求。
- 对空容器连续执行五次 `verify`，以 stderr 伪终端收到“派生密钥”到下一阶段的时间差近似 KDF 阶段耗时。该值包括阶段切换开销，不是对 Argon2id 内部函数的独立计时。
- 约每 2 ms 经 `/proc/<pid>/fd` 采样打开的 `.filecrypt-*.tmp` 文件（包含已取消链接的临时文件），按 inode 去重，合计 `st_blocks × 512`。此峰值是采样下界，可能漏掉短时写入；暂存目录树另以恢复完成后的实际分配量估算。暂存文件重命名后成为最终输出，不能与输出大小重复相加。
- 输入包含空文件、1 KiB 的 `A`、仓库中的[目录素材 ZIP](../../tests/fixtures/directory-corpus.zip)（直接作为已压缩文件），以及两个 256 MiB 文件。`random.bin` 由 Python `random.Random(20261230)` 连续生成 256 次 `randbytes(1048576)`；`repeat.bin` 将 `b'FileCrypt-v2-test-data!!' * 43690 + b'X' * 16` 重复 256 次。
- `small` 延续 `random.bin` 的随机序列生成 4096 个 1 KiB 文件，每 128 个放入一个中文子目录，另在 32 层中文目录末尾写入一个 1 字节文件，共 4097 个文件、4 MiB + 1 B。分别比较恢复后的相对路径、目录结构及文件 SHA-256。

### 资源实测结果

[原始 CSV](WSL_RESOURCES.csv) 保存 63 次 CLI 调用的参数、退出码、墙钟和 CPU 时间、峰值 RSS、暂存文件采样峰值、最终输出逻辑字节和实际分配字节。每行在 `filecrypt` 后追加 `filecrypt_args`，使用管道输入专用测试密码；同组先生成密文，再验证、解密或另存换密。除空文件验证外，每种组合取一次，不作为跨设备性能承诺。12 组成功恢复均通过内容比对，5 份换密输出均用新密码另行验证通过；压缩小文件目录仅测加密和验证。

| 空容器 `verify`，Argon2id 参数（内存 / 迭代 / 并行度） | 派生阶段中位数 | 5 次范围 | 最大 RSS |
| --- | ---: | ---: | ---: |
| v2 默认 64 MiB / 3 / 5 | 202.46 ms | 196.84–307.36 ms | 69.5 MiB |
| v2 自定义 128 MiB / 3 / 5 | 437.24 ms | 408.61–512.60 ms | 133.5 MiB |
| v1 默认 64 MiB / 3 / 1 | 193.20 ms | 180.82–231.65 ms | 69.5 MiB |

下表均使用 `random.bin`（256 MiB）、各版本默认 KDF。耗时包括 KDF 与文件 IO，暂存不含输入文件。`verify` 的 0 表示未观测到暂存文件。

| 版本 / 算法 | 操作 | 耗时（秒） | 峰值 RSS（MiB） | 暂存（MiB，约） |
| --- | --- | ---: | ---: | ---: |
| v2 AES | 加密 | 15.39 | 69.4 | 256 |
| v2 AES | 验证 | 11.60 | 133.3 | 0 |
| v2 AES | 解密 | 13.97 | 133.3 | 256 |
| v2 AES | 快速换密 | 4.39 | 69.5 | 256 |
| v2 AES | 完整换密 | 34.74 | 133.6 | 256 |
| v2 AES 压缩 | 加密 | 16.43 | 201.0 | 256 |
| v2 AES 压缩 | 验证 | 13.34 | 135.7 | 0 |
| v2 AES 压缩 | 解密 | 15.84 | 135.8 | 256 |
| v2 XChaCha | 加密 | 12.58 | 69.3 | 256 |
| v2 XChaCha | 解密 | 11.35 | 133.4 | 256 |
| v1 AES 压缩 | 验证 | 11.53 | 69.2 | 256 |
| v1 AES 压缩 | 解密 | 18.30 | 69.2 | 512 |

- v2 默认加密随机文件的容器比原文多 253 B，开启压缩后多 6,415 B；相同大小的重复内容压缩后容器仅 24,959 B。恢复后者仍需约 256 MiB 磁盘。快速换密虽不逐条验证数据，仍须为新密文预留完整空间。
- `max-memory-kib 65535` 拒绝默认 v2 空容器，`max-output-bytes 268435455` 拒绝恢复 256 MiB 的压缩随机文件。两者均退出 1，无输出或暂存残留。这是运行上限检查，不是磁盘耗尽试验。
- 小文件目录首次恢复超过测试脚本的 100 秒上限，CSV 使用放宽至 550 秒后重新测量的整组数据。未压缩加密 1.09 秒、验证 0.34 秒、恢复 238.76 秒（CPU 1.35 秒，RSS 69.3 MiB），恢复目录实际分配 16.26 MiB。目录树不计入临时文件描述符采样，故该行暂存值 0 不表示无磁盘占用。
- 同一 ext4 上另用 Python 逐个创建、写入 1 KiB、关闭并重命名 64 个文件，两轮不调用 `fsync` 的单文件中位耗时为 0.058 / 0.042 ms，关闭前调用一次 `fsync` 为 70.110 / 50.029 ms。[目录恢复逐文件提交](../../src/app/v2/directory.cpp)会[同步文件](../../src/platform/output.cpp)，与本次等待时间相符；该对照不能证明所有平台均有相同瓶颈。

本轮不改变默认参数。仍需在目标设备复核资源预算和默认值依据，补测更大清单及限额附近行为，详见 [TODO](../TODO.md)。

## 第八轮 · 跨平台 CI 回归

2026-12-30 00:07–00:19（UTC+8），`dev-v2` 提交 `c32e32b8278861946922d3e4513555413294fe87` 的[手动构建与测试 #52559950717](https://github.com/fzgma/FileCrypt/actions/runs/52559950717)通过，包含第七轮之后的终端密码星号改动。本次运行的是[构建测试工作流](../../.github/workflows/build-test.yml)，未创建 GitHub Release。

| 环境 | CTest 通过数 | 其中 `cli_v1_compat` | 其中 `cli_directory_corpus` |
| --- | ---: | ---: | ---: |
| Windows MSVC x64 Release | 30/30 | 2.51 秒 | 28.05 秒 |
| Linux GCC 15 x86-64 Release 构建环境 | 29/29 | 1.83 秒 | 16.54 秒 |
| Ubuntu 22.04 | 29/29 | 1.87 秒 | 15.97 秒 |
| Ubuntu 24.04 | 29/29 | 1.83 秒 | 16.13 秒 |
| Debian 12 | 29/29 | 1.83 秒 | 15.97 秒 |
| Debian 13 | 29/29 | 1.80 秒 | 15.97 秒 |
| AlmaLinux 9 | 29/29 | 1.79 秒 | 16.40 秒 |
| Arch Linux | 29/29 | 1.76 秒 | 15.92 秒 |
| Ubuntu 22.04，QEMU `qemu64` | 29/29 | 10.58 秒 | 136.63 秒 |

按[统一测试清单](../../tests/register_tests.cmake)统计，两个平台均有 20 项单元测试和 6 项非冒烟集成测试；Linux 有 3 项冒烟测试，Windows 另有 `cli_console_unicode`。表中两项集成测试已计入总数，分别覆盖 [v1.1.2 的 10 份固定密文](../../tests/fixtures/v1/manifest.json)和[目录素材的八组往返](../../tests/cli/corpus_test.cmake)（v1 / v2 × 两种算法 × 压缩开关）。

[Windows 单文件分发检查](../MSVC_RELEASE.md)和 [Linux ELF 依赖审计](../LINUX_RELEASE.md)均通过。六个发行版和 QEMU 复验使用同一批 Linux 二进制文件。两平台均成功上传正式程序构建产物。

本轮 CI 未覆盖 Linux 交互终端的 SIGINT 与回显恢复，已在第九轮单独验证。跨平台往返不能替代独立互操作向量、资源测量或独立审查；剩余工作见 [TODO](../TODO.md)。

## 第七轮 · v1.1.2 固定样本兼容性

2026-12-29，Windows x64、MSYS2 UCRT64 Release。用本地标签 `v1.1.2`（`2af63b4`）构建旧版并运行 CTest，常规 14/14 通过，最后的 ZIP 1/1 通过。旧版对 v2 密文执行 `info`、`verify` 和 `decrypt` 均返回 1 并报告版本不支持，未产生恢复文件或临时输出。

`dev-v2`（`92417b0` 加本次兼容性测试）常规 29/29 通过（30.13 秒），最后的 ZIP 1/1 通过（26.43 秒）。新增的 `cli_v1_compat` 使用 [10 份固定样本](../../tests/fixtures/v1/manifest.json)，未指定版本即可验证和恢复。文件另存换密、目录副本原位换密后仍为 v1，算法、压缩标记、文件摘要和目录结构均符合预期，旧密码无法验证新密文。此轮未包含暂存的终端密码显示改动，也未复测 MSVC 或 Linux。

## 第六轮 · 拆分加密核心与外围操作

2026-12-29，Windows x64、MSYS2 UCRT64，Release 构建。按第五轮的命令重新构建并回归。常规测试 28/28 通过（24.91 秒），最后单独执行的 ZIP 素材测试 1/1 通过（23.57 秒），覆盖全部 8 组往返。换密回读故障注入和取消清理测试均通过。本轮未在 Linux 或 MSVC 上运行。

## 第五轮 · 默认版本、错误处理、进度与取消

2026-12-29，Windows x64、MSYS2 UCRT64，Release 构建。先执行常规回归，最后单独执行 ZIP 素材测试。共 29 组 CTest 全部通过，含 20 组单元测试、9 组集成测试。

| 顺序 | 测试 | 通过 | 耗时 |
| --- | --- | --- | --- |
| 1 | 除 ZIP 素材外的全部测试 | 28/28 | 27.99 秒 |
| 2 | `cli_directory_corpus` | 1/1，含 8 组往返 | 28.33 秒 |

```powershell
cmake --build build/v2-stage --target build_all -j 6
ctest --test-dir build/v2-stage -E '^cli_directory_corpus$' -j 3 --output-on-failure
ctest --test-dir build/v2-stage -R '^cli_directory_corpus$' --output-on-failure
```

- 检查默认 v2、显式版本选择与选项冲突，以及解密和验证的自动识别。覆盖错误密码、资源超限、已有输出和重定向关闭进度。
- `v2_single_rekey` 在回读前分别修改快速换密的新头认证码和完整换密的新数据标签，均返回 IO 错误并清理临时文件。源数据认证失败仍按认证错误处理。
- `v2_single_cancel` 在扫描、清单、密钥派生、加解密、验证、快速复制、完整换密、回读及提交前注入取消，检查临时输出清理、原密文仍能验证及恢复进度单调递增。Windows 独立控制台测试在密码输入和密钥派生期间发送 Ctrl+C，检查退出码 130、终端模式恢复与目录残留。
- 最终素材为 [directory-corpus.zip](../../tests/fixtures/directory-corpus.zip)。核对 ZIP 哈希后解包，按默认 v2 和显式 v1、AES-256-GCM 和 XChaCha20-Poly1305、压缩开关组合执行 8 组加密、验证、错误密码拒绝和解密。每组恢复树的 93 个文件（23,621,278 字节）大小及 SHA-256、23 个子目录及全部路径均与外部清单一致，最后复核源树未变化。

本轮未发现新的失败用例。未运行 Linux、MSVC 或强制终止与断电测试。

## 第四轮 · 换密和清单查询

2026-12-29，Windows x64、MSYS2 UCRT64、GCC 16.2、Botan 3.14.1、Zstd 1.6.0。Release 构建成功，全部 28 组 CTest 通过，用时 26.05 秒。其中 19 组单元测试、9 组集成测试，12 组带 v2 标签。

```powershell
cmake --build build/v2-stage --target build_all -j 6
ctest --test-dir build/v2-stage -j 3 --output-on-failure
```

- `v2_single_rekey` 在 AES 单文件上检查完整换密，另用损坏的 Data 标签核对清单查询、快速换密、完整换密与验证各自的认证范围。清单损坏时查询拒绝返回条目。
- `cli_v2_commands` 覆盖 XChaCha 压缩目录的另存、替换、密码切换、完整恢复，以及默认 KDF 空文件的快速换密。对比快速换密前后的原始记录及 Footer，检查完整换密后清单密文变化。验证了公开和解锁 JSON 输出、目录别名、Unicode、错误密码和资源上限。
- 首次 CLI 测试的固定长度断言未考虑 Windows 文本换行。已改为按源文件实际字节数校验。
- 本轮没有执行 Linux、MSVC 或第三方互操作测试。

## 第三轮 · 目录加解密与验证

2026-12-29，Windows x64、MSYS2 UCRT64、GCC 16.2、Botan 3.14.1、Zstd 1.6.0，Release 构建。使用默认沙箱环境，无需修改 TEMP 或 TMP。全量 CTest 26/26 通过，用时 25.64 秒。18 组单元测试、8 组集成测试中共 10 组标记 v2。

```powershell
cmake --build build/v2-stage --target build_all -j 6
ctest --test-dir build/v2-stage -j 3 --output-on-failure
```

- 上轮版本分派测试已区分 v2 和未知版本。流式测试在 CTest 工作目录创建独立夹具。`format_detect`、`v2_single_stream` 和 `v2_single_rollback` 均通过。
- `cli_v2_directory` 覆盖两个 Suite 和压缩开关、中文与 emoji 路径、空文件和空目录、公开信息隐藏、验证、错误密码、资源上限、已有目标、源内输出、Windows junction 拒绝。
- `v2_directory_manifest` 检查跨目录合包、128 MiB 分块映射、目录归档字节上限、非法名称、错序、无效父节点与映射。使用实际压缩目录验证多记录往返，损坏末条记录后未发布目标或遗留暂存树。
- 仅在本机 Windows 环境执行。尚未在 Linux 或 MSVC 上验证本阶段实现，也未进行独立目录容器互操作测试。

## 第二轮 · 流式文件与压缩

2026-12-29，Windows x64、MSYS2 UCRT64、GCC 16.2、Botan 3.14.1、Zstd 1.6.0，Release 构建。下列复跑只改变测试进程环境，使用同一组二进制文件，未修复本轮新问题。

| 环境 | 结果 | 耗时 |
|---|---|---|
| 沙箱，系统临时目录，全部 CTest | 21/24 通过，stream、rollback、format_detect 失败 | 30.02 秒 |
| 沙箱外，系统临时目录，仅复跑 stream、rollback | 2/2 通过 | 0.71 秒 |
| 沙箱，构建目录作为临时目录，全部 CTest | 23/24 通过，仅 format_detect 失败 | 22.92 秒 |

最后一次复跑的 8 组 v2 专项和 7 组集成测试全部通过。覆盖两套算法的压缩及未压缩文件读写、独立帧约束、输出上限、CLI 默认与自定义 KDF、错误密码、原始路径恢复策略，以及 XChaCha 压缩 128 MiB + 1 字节并损坏末块后不发布输出、不遗留暂存文件。未测 Linux、MSVC、峰值内存或第三方非空容器互操作。

### 上轮问题复验

- 在进入 AEAD 前拒绝不足以容纳下一条记录的剩余字节。非法 Footer 参数在解锁边界归为格式错误，执行策略超限仍单独分类。`v2_single_empty` 通过，包括两套独立固定向量及上轮两个失败用例。
- HKDF 切换至 Botan 的四参数 span 重载。本轮编译日志未出现原弃用警告。

### 本轮问题，仅记录

1. **版本分派测试预期过时。** `tests/format/detect_test.cpp:50,64` 将 2 和未知版本放在一起，对空路径调用 `encrypt_file` 并预期 `unsupported_format`。现在 v2 已注册加密，分派后进入源路径检查，实际报“无法检查源文件”。两次全量运行均复现。可使用 `ctest --test-dir build/v2-stage -R '^format_detect$' --output-on-failure` 单独复现。
2. **两组文件测试依赖临时目录访问权限。** `tests/app/v2_single_test.cpp:82` 使用系统临时目录。在当前沙箱默认环境中，`v2_single_stream` 和 `v2_single_rollback` 都报“无法检查源文件”。沙箱外或沙箱内改用工作区临时目录后均通过。未定位到具体受限路径组件。

### 复现第二轮

沿用下方第一轮的 CMake 配置。前两条命令运行默认环境全量测试，最后三条只改变当前 PowerShell 进程的临时目录并复跑。

```powershell
cmake --build build/v2-stage --target build_all -j 6
ctest --test-dir build/v2-stage -j 3 --output-on-failure
$workTemp = New-Item -ItemType Directory -Force -Path build/v2-stage/test-temp
$env:TEMP = $env:TMP = $workTemp.FullName
ctest --test-dir build/v2-stage -j 3 --output-on-failure
```

## 第一轮 · 内存单文件

2026-12-29，在 Windows x64 上使用 MSYS2 UCRT64、GCC 16.2、Botan 3.14.1、Zstd 1.6.0 和 Ninja，以 Release 构建。仅运行 v2 单文件组，未运行全量回归。以下为当时的结果，修复与复验情况见第二轮。

### 复现

在项目根目录执行，依赖前缀按本机安装位置调整。

```powershell
cmake -S . -B build/v2-stage -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=H:/msys64/ucrt64 -DCMAKE_CXX_COMPILER=H:/msys64/ucrt64/bin/g++.exe
cmake --build build/v2-stage --target v2_single_test -j 6
ctest --test-dir build/v2-stage -R '^v2_single_' --output-on-failure
```

构建成功。CTest 总耗时 8.04 秒，5 组中 4 组通过。

| 测试 | 结果 | 覆盖 |
|---|---|---|
| v2_single_empty | 失败 | 空文件向量及异常分类，首个未捕获异常为 Authentication failed |
| v2_single_boundary | 通过 | 两套算法，1 字节、4 MiB、4 MiB + 1 字节 |
| v2_single_fragments | 通过 | 两套算法，140000 字节名称，跨三个 Manifest 记录 |
| v2_single_malformed | 通过 | 两套算法，记录篡改、缺失、重复、跨容器替换 |
| v2_single_chunks | 通过 | AES-256-GCM，128 MiB + 1 字节，两个 Data 记录 |

### 第一轮发现的问题

使用构建目录中的临时诊断程序分开捕获空文件用例的异常。AES 自定义参数向量和 XChaCha 默认参数向量均通过。以下两种损坏输入均被拒绝，两套算法均出现相同的异常分类差异。正式测试在第一处停止，第二处由单独诊断确认。尚未决定应调整测试预期还是实现。

1. **Manifest 长度字段变短时抛出认证异常。** 在 `tests/app/v2_empty_test.cpp` 的 `roundtrip` 中，用 `empty.txt` 和自定义参数 (64, 2, 1) 创建空文件，将 `header_size + 1` 处字节异或 1。AES 偏移 129，XChaCha 偏移 145。载荷长度由 51 变为 50，仍在剩余区域内。`read_record` 进入 AEAD 验证，抛出 `crypto::AuthenticationError`。用例预期 `FormatError`。
2. **自定义 Footer 后追加零字节时抛出参数异常。** 对同一原始容器执行 `extra.push_back(0)`。读取器从新 EOF 取最后 12 字节，参数变成 (33554432, 16777216, 0)，在派生前抛出 `std::invalid_argument`。用例预期 `FormatError`。
3. **Botan 弃用警告。** `src/crypto/botan/crypto.cpp:90` 的 HKDF 使用指针和长度形式的 `Botan::KDF::derive_key`。Botan 3.14.1 标记该重载已弃用，本次仍可编译链接。

本次未验证 XChaCha 跨 128 MiB 分块、外部非空文件互操作向量、其他平台或 v1 回归。
