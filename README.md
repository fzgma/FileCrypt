# FileCrypt

> 使用密码加密和恢复本地文件的跨平台 C++23 命令行工具。

FileCrypt 支持**文件与目录加解密、可选 Zstandard 压缩、完整性验证、密码修改和随机密码生成**。使用 Argon2id 派生密钥，并通过 AEAD 验证文件完整性。

本文适用于 Windows 和 Linux 上的 **FileCrypt v2.0.1**。查看[版本说明](docs/v2/README.md#v201-发布说明)、[测试记录](docs/v2/SINGLE_FILE_TESTS.md)和[待完成的验收](docs/TODO.md)。下载请以 [GitHub Releases](https://github.com/fzgma/FileCrypt/releases) 列出的版本为准，也可[从源码构建](#4-从源码构建)。

**与旧版共享文件时请在加密时指定 `--v1`。** 自 v2.0.0 起默认创建 v2 容器，v1.1.2 等旧版程序无法读取。新版可直接解密、验证和更换 v1 文件的密码，无需转换。

## 1. 功能

- **文件与目录加解密**：保存文件内容；目录模式还保存目录树与空目录。
- **认证加密**：支持 AES-256-GCM 和 XChaCha20-Poly1305，使用 Argon2id 派生密钥。
- **可选压缩**：使用 Zstandard 压缩，解密时自动识别。
- **文件验证与密码修改**：`verify` 验证整个容器。v2 默认快速换密，仅验证密钥包装；需要完整验证和轮换数据密钥时使用 `rekey --full`。
- **随机密码生成**：使用系统安全随机源生成密码。
- **信息查看与目录清单**：无密码可读取未经认证的公开信息。解锁后可查看 v2 的文件名和目录树。
- **输出保护与 Unicode 路径**：默认拒绝覆盖已有目标，支持中文、空格和 emoji 文件名。

## 2. 快速开始

### Windows

下载 Windows 程序。可将 `filecrypt-windows-x86_64.exe` 重命名为 `filecrypt.exe`。

```powershell
# 加密 photo.png，生成 backup.fcry
.\filecrypt -e photo.png backup

# 解密 backup.fcry，恢复为 restored.png
.\filecrypt -d backup restored.png

# 查看公开信息与帮助
.\filecrypt -i backup.fcry
.\filecrypt -h
```

### Linux

下载 Linux 程序后：

```bash
mv filecrypt-linux-x86_64 filecrypt
chmod +x filecrypt

./filecrypt -e photo.png backup
./filecrypt -d backup restored.png
./filecrypt -h
```

Linux 发布目标为 x86-64、glibc 2.34+，暂不支持 Alpine/musl。

加密时需要输入并确认密码，解密时输入一次。交互终端每输入一个 Unicode 码点显示一个 `*`，按退格键删除一个码点。星号数量会透露密码长度。管道输入或重定向标准错误时不显示星号。**忘记密码将无法恢复文件，FileCrypt 无法重置或绕过密码。**

**Windows 自 v2.0.1 起**在输入密码前检查文件访问权限。写入命令在目标父目录创建临时文件，写入并回读一个测试字节后删除。若预检被拒绝访问，交互终端会请求一次 UAC 授权；同意后请在新窗口继续。已提权、使用管道或重定向时不弹窗，实际操作期间遇到权限错误也不会再次提权。

## 3. 常用命令

| 命令 | 简写 | 用途 |
| --- | --- | --- |
| `encrypt` | `-e` | 加密文件或目录 |
| `decrypt` | `-d` | 解密文件或恢复目录 |
| `info` | `-i` | 查看公开信息，加 `--unlock` 认证并查看 v2 清单信息 |
| `list` | `-l` | 解锁并列出 v2 目录树 |
| `verify` | `-v` | 完整验证加密内容，不发布恢复文件 |
| `rekey` | `-r` | 修改密码，另存或显式替换原文件 |
| `password` | `-g` | 生成随机密码 |
| `help` | — | 查看总览或指定命令帮助 |
| `-h` | — | 查看总览 |
| `sample` | — | 生成 v2 格式示例，`--legacy` 生成 v1；不执行真实加密 |

详细用法使用 `filecrypt help <完整命令名>`，资源上限使用 `filecrypt help limits`；帮助目标不接受命令简写，`-h` 不接受参数。

`filecrypt sample example.fcry` 默认写入 v2 公共头和最小 Manifest，表示空文件；加 `directory` 表示空目录。Manifest 载荷为明文布局示意，密码学字段为占位字节，不能验证或解密。使用 `filecrypt sample example-v1.fcry --legacy` 生成原有 v1 Header 与 Metadata 示例。

v2 示例遵循[格式补充规范](docs/v2/FORMAT_ADDITION.md)：未指定 KDF 参数时使用规范默认值（65536 KiB、3 次、5 lanes），文件不写 Footer。显式指定 `memory-kib`、`iterations` 或 `parallelism` 任一项时，未指定项沿用 v2 默认值，设置 Flags Bit 1，并在 EOF 写入 12 字节小端参数 Footer；即使显式参数等于默认值也写入 Footer。无 Data 的示例中，`Metadata Length` 指向 Manifest 末尾，不包含 Footer。

```text
filecrypt sample custom.fcry memory-kib 8192 iterations 1 parallelism 1
filecrypt sample directory.fcry directory -a xchacha -z iterations 4
```

在 `sample` 中这些参数仅用于字节布局展示，不运行 KDF。`--legacy` 拒绝自定义 KDF 参数，保留原 v1 示例布局。

`filecrypt info example.fcry` 可查看 v2 公共头信息、KDF 参数及来源，并核对扣除 Footer 后的公开长度边界；目录与文件类型显示为“未知（需解锁）”。Footer 不计为 Data 载荷。公开字段未经认证，成功不表示 Manifest、Data 或整份容器有效，也不会把示例中的明文布局当作已解锁信息。

### 算法与压缩

默认创建 v2，使用 AES-256-GCM，不压缩。需要兼容仅能读取 v1 的程序时，使用 `--v1`。解密、验证和换密自动识别文件版本，无需再指定。

```powershell
# 兼容旧版读取器
.\filecrypt encrypt input.txt legacy.fcry --v1

# 使用 XChaCha20-Poly1305
.\filecrypt -e input.txt backup -a xchacha

# 启用 Zstandard 压缩
.\filecrypt -e input.txt backup -z
```

解密时会自动读取算法和压缩状态。终端进度写入 stderr，重定向后自动关闭。添加 `--no-progress` 可关闭进度。按 Ctrl+C 请求取消，密钥派生期间会等当前派生结束再响应。取消返回 130，已提交的结果保留。

### 目录加解密

输入为目录时自动使用目录布局：

```powershell
.\filecrypt -e .\documents backup -z
.\filecrypt -d backup .\restored
```

`restored` 就是恢复后的根目录，不会额外套一层 `documents`。加密输出必须放在源目录之外。

### 查看目录与验证

```powershell
.\filecrypt info backup.fcry --unlock
.\filecrypt list backup.fcry --json
.\filecrypt verify backup.fcry
```

`info --unlock` 和 `list` 认证 v2 公共头和清单。`list` 仅用于目录。两者均支持 `--json`，脚本应先确认退出码为 0 再读取结果。要检查所有数据记录，请执行 `verify`。

### 修改密码

```powershell
# 另存为新文件，保留原文件
.\filecrypt rekey backup.fcry backup-new.fcry

# 轮换 v2 数据密钥，完整验证源文件与新文件
.\filecrypt rekey backup.fcry rotated.fcry --full

# 显式替换原文件
.\filecrypt rekey backup.fcry --replace
```

`rekey` 依次读取旧密码、新密码和确认密码。v2 默认快速换密，重新包装同一把数据密钥并复制原始记录，损坏的记录也可能原样保留。**持有旧头和旧密码的人仍可解锁当前数据。** 需要轮换数据密钥时使用 `--full`。v1 始终完整换密。两种版本都保留源文件格式，`--replace` 不保证安全擦除旧数据。

### 生成随机密码

```powershell
.\filecrypt password
.\filecrypt -g length 24 charset readable
```

`length` 默认为 `12`，可设为 `8–64`；`charset` 可选 `alnum`、`readable` 或 `symbols`。密码只显示一次，请自行安全保存。

加解密命令的前两个参数固定为输入、输出路径，其后才解析选项。没有后缀的加密输出会自动补 `.fcry`；v2 解密使用指定的输出路径，v1 在未指定后缀时恢复已登记的扩展名。

## 4. 从源码构建

要求 **CMake 3.24+、C++23 编译器、Botan 3 和 Zstandard 1.5.2+**。Botan 必须与所用编译器工具链兼容；依赖安装在非默认位置时，可设置 `CMAKE_PREFIX_PATH`。

```powershell
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Visual Studio 等多配置生成器构建时增加 `--config Release`，测试时增加 `-C Release`。开发构建默认使用共享依赖库，运行时需确保相关库可被加载。

发布构建与平台验证流程见 [Linux 发布政策](docs/LINUX_RELEASE.md) 和 [Windows MSVC 发布](docs/MSVC_RELEASE.md)。

## 5. 限制与安全说明

- **密码无法重置或绕过。** 请安全保存密码。
- v2 在加密清单中保存原始文件名与目录树。v1 单文件仅记录已登记的扩展名，未登记类型记为 `Unknown`。
- v1 的 File Type 位于公开 Header。v2 的文件类型需解锁后才能获知。公开 `info` 不验证文件真实性。
- v1 使用单条 AEAD 消息，载荷受所选算法的消息长度上限约束；超出限制时拒绝处理。
- 目录仅支持普通文件和目录；不保存链接关系、时间戳或原始权限，也不支持恢复到已有目录并合并。
- 首版拒绝符号链接、Windows junction/reparse point 和其他特殊对象。源目录在加密期间应保持不变。
- 压缩解密和目录恢复可能需要额外临时磁盘空间，并受资源上限约束。
- Windows 名称限制、文件系统大小写规则和路径长度限制可能导致跨平台恢复失败；不会自动改名。
- v1 的 magic 检测只提供文件类型提示，不校验完整内容。未识别的无后缀文件记为 `Unknown`。
- 不接受命令行明文密码；管道密码输入需使用 UTF-8。

运行 `filecrypt help limits` 查看资源限制及默认值。v2 清单和目录限制见 [v2 实现说明](docs/v2/README.md)。

## 6. 文档

- [文档导航](docs/README.md)
- [v1 文档目录](docs/v1/README.md)
- [v2 实现与验收](docs/v2/README.md)
- [文件与目录测试记录](docs/v2/SINGLE_FILE_TESTS.md)

**v2 格式与安全**
- [容器格式](docs/v2/FILE_FORMAT.md)
- [KDF 参数与 Footer](docs/v2/FORMAT_ADDITION.md)
- [密码学设计](docs/v2/CRYPTOGRAPHY.md)

**v1 格式与安全**
- [文件格式](docs/v1/FILE_FORMAT.md)
- [扩展名及算法编号](docs/v1/REGISTRY_V1.md)
- [协议边界](docs/v1/PROTOCOL_BOUNDARIES_V1.md)
- [密码学设计](docs/v1/CRYPTOGRAPHY.md)

**v1 压缩与目录**
- [压缩实现](docs/v1/COMPRESSION.md)
- [目录格式](docs/v1/DIRECTORY_FORMAT.md)
- [目录实现与运行策略](docs/v1/DIRECTORY_IMPLEMENTATION.md)

**开发与发布**
- [项目架构](docs/ARCHITECTURE.md)
- [错误语义与 expected 试点评估](docs/ERROR_HANDLING.md)
- [Linux 发布政策](docs/LINUX_RELEASE.md)
- [Windows MSVC 发布](docs/MSVC_RELEASE.md)
- [开发进度与待办](docs/TODO.md)

## 7. 开源协议

[GNU General Public License v3.0](LICENSE)
