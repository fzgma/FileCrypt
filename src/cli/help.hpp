#pragma once

#include "../utils/console.hpp"
#include <stdexcept>
#include <string>
#include <string_view>

namespace filecrypt::cli {
/// 帮助目标只接受完整名称；命令简写仅用于执行。
inline void print_help(std::string_view topic = {}) {
    using namespace std::literals;
    struct Page { std::string_view name; std::string_view text; };
    static constexpr Page pages[]{
        {"", R"(用法：filecrypt <命令> [参数]

  encrypt   -e  <输入> <输出> [选项]       加密文件或目录
  decrypt   -d  <输入> <输出> [资源上限]   解密
  info      -i  <文件> [--unlock] [--json] 查看文件信息
  list      -l  <文件> [--json]           显示 v2 目录清单
  verify    -v  <文件> [资源上限]          验证完整性
  rekey     -r  <输入> <输出> [--full]     更换密码并另存
  rekey     -r  <输入> --replace [--full]  更换密码并替换原文件
  password  -g  [选项]                    生成密码
  sample        <输出> [选项]             生成格式示例
  help          [命令|limits]             查看详细帮助
  -h                                     查看总览

详细帮助：filecrypt help <完整命令名>
加密默认使用 v2，指定 --v1 时创建 v1。解密自动识别格式。
处理时按 Ctrl+C 请求取消，--no-progress 可关闭终端进度。
资源上限：filecrypt help limits
)"sv},
        {"encrypt", R"(用法：filecrypt encrypt|-e <输入> <输出> [选项]

  algorithm, -a aes|xchacha   加密算法，默认 aes
  --v1                       显式创建旧版 v1 容器
  --v2                       创建 v2 容器（默认）
  --no-progress              关闭终端进度，仍可按 Ctrl+C 取消
  compress, -z               启用 Zstandard 压缩
  no-compress                不压缩（默认）
  memory-kib N               Argon2id 内存，默认 65536 KiB
  iterations N               Argon2id 迭代次数，默认 3
  parallelism N              Argon2id 并行度，v1 默认 1，v2 默认 5

支持普通文件和目录；输入、输出路径必须位于选项之前。
输出无后缀时补 .fcry，已有后缀原样保留；拒绝覆盖已有输出。
算法也接受 aes-256-gcm 和 xchacha20-poly1305。
密码需输入两次。交互终端用 * 遮挡密码，也支持管道输入。
忘记密码将无法恢复文件，FileCrypt 无法重置或绕过密码。
资源上限：支持 KDF 和目录上限，详见 filecrypt help limits。
)"sv},
        {"decrypt", R"(用法：filecrypt decrypt|-d <输入> <输出> [资源上限]

支持普通文件和目录；输入、输出路径必须位于选项之前。
输入无后缀时补 .fcry；v2 使用指定输出路径。v1 输出无后缀时恢复记录的扩展名（含 tar.gz），Unknown 不补。
目录恢复目标就是根目录；拒绝覆盖已有输出。
自动识别版本、算法和压缩布局，不需要指定 --v1 或 --v2。
密码只需输入一次。交互终端用 * 遮挡密码，也支持管道输入。
资源上限：支持 KDF、解压和目录上限，详见 filecrypt help limits。
)"sv},
        {"info", R"(用法：filecrypt info|-i <文件> [--unlock] [--json]

查看格式、算法、压缩、文件类型及 KDF 等公开信息。
默认不读取密码，文件路径按原样使用。
v2 默认仅检查公共头、读取 KDF 参数及核对公开长度边界，不读取 Manifest 或验证 Data；类型需解锁后才能获知。
--unlock 读取密码并认证 v2 公共头与清单。--json 只输出一份 JSON。
)"sv},
        {"list", R"(用法：filecrypt list|-l <文件> [--json] [资源上限]

读取密码并显示 v2 目录树。输入无后缀时补 .fcry。
仅认证公共头和清单，不验证 Data。完整验证请使用 verify。
)"sv},
        {"verify", R"(用法：filecrypt verify|-v <文件> [资源上限]

完整验证认证、压缩数据和目录结构，不生成恢复文件。
输入无后缀时补 .fcry。密码只需输入一次，交互终端用 * 遮挡密码，也支持管道输入。
压缩或目录验证需要临时空间。
资源上限：支持 KDF、解压和目录上限，详见 filecrypt help limits。
)"sv},
        {"rekey", R"(用法：filecrypt rekey|-r <输入> <输出> [--full] [资源上限]
      filecrypt rekey|-r <输入> --replace [--full] [资源上限]

默认另存，拒绝覆盖已有输出；--replace 替换原文件，不接受输出路径。
输入和输出无后缀时补 .fcry，已有后缀原样保留。
依次输入旧密码、新密码并确认新密码。交互终端用 * 遮挡密码，也支持管道输入。
保留算法、压缩和 KDF 参数，验证成功后才发布结果。
v2 默认快速换密，仅验证并更新密钥包装，旧头和旧密码仍能解锁当前数据。
--full 轮换 v2 数据密钥并完整验证源和输出。v1 始终完整换密。
历史副本仍可使用旧密码打开。
资源上限：支持 KDF、解压和目录上限，详见 filecrypt help limits。
)"sv},
        {"password", R"(用法：filecrypt password|-g [length N] [charset alnum|readable|symbols]

  length N        密码长度，8 到 64，默认 12
  charset alnum   字母数字（默认）
          readable 排除易混淆字符
          symbols  允许符号

密码只显示一次，不自动保存；可选择更长密码。
)"sv},
        {"sample", R"(用法：filecrypt sample <输出> [选项]

  --legacy                   生成 v1 示例（默认 v2）
  algorithm, -a aes|xchacha   算法，默认 aes
  directory                  生成目录格式示例
  compress, -z               标记 Zstandard 压缩
  no-compress                不压缩（默认）

算法也接受 aes-256-gcm 和 xchacha20-poly1305。
默认生成 v2 公共头与最小 Manifest；--legacy 生成 v1 Header 与 Metadata。
v2 示例可指定 memory-kib N、iterations N、parallelism N，显式指定任一项即写入末尾 12 字节 KDF Footer。
未指定项采用 v2 默认值 65536 KiB、3 次、5 lanes；无自定义参数时不写 Footer。
这些参数仅用于展示，不执行 KDF；--legacy 不接受自定义参数。
密码学字段为占位字节，v2 Manifest 载荷为明文布局示意；未执行加密，不可解密。
输出路径按原样使用，拒绝覆盖已有文件。
)"sv},
        {"help", R"(用法：filecrypt help [完整命令名|limits]
      filecrypt -h

不带目标时显示总览；-h 只用于总览。
帮助目标不接受 -e、-v 等命令简写。
)"sv},
        {"limits", R"(资源上限：在命令路径之后使用 <参数名> <正整数>。

终端进度仅写入 stderr，重定向后自动关闭。使用 --no-progress 可手动关闭。
Ctrl+C 请求取消，密钥派生完成后再响应。提交完成后保留已发布的输出。

KDF 上限（encrypt、decrypt、verify、rekey）：
  参数                    单位      默认值
  max-memory-kib          KiB       262144
  max-iterations          次        10
  max-parallelism         并行度    16

解压上限（decrypt、verify、rekey）：
  参数                    单位      默认值
  max-output-bytes        字节      17179869184（16 GiB）
  max-window-kib          KiB       65536（64 MiB）
  窗口值须为 1 到 1048576 之间的二次幂。

目录上限（encrypt、decrypt、verify、rekey）：
  参数                    单位      默认值
  max-index-bytes         字节      67108864（64 MiB）
  max-entries             条目      100000
  max-name-bytes          字节      4096
  max-depth               层        256
  max-archive-bytes       字节      17179869184（16 GiB）

显式设置 max-output-bytes 时，也会收紧目录归档上限，取两者较小值。
加密的 KDF 强度参数见 filecrypt help encrypt。
)"sv},
    };
    for (const auto& page : pages) {
        if (page.name == topic) {
            console::print("{}", page.text);
            return;
        }
    }
    throw std::invalid_argument("未知帮助主题：" + std::string(topic));
}
} // namespace filecrypt::cli
