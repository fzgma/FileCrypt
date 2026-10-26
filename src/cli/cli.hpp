#pragma once
namespace filecrypt::cli {
/// 分发 UTF-8 命令行，将命令失败转换为非零退出码。
int run(int argc, char** argv);
}
