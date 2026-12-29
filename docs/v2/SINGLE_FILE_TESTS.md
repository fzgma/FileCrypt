# v2 文件与目录测试记录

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
