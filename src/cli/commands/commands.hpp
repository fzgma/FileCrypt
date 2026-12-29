#pragma once
namespace filecrypt::cli {
void crypt_file(bool encrypting, int argc, char** argv);
void verify_file(int argc, char** argv);
void rekey_file(int argc, char** argv);
int info_file(int argc, char** argv, bool listing);
void generate_sample(int argc, char** argv);
/// 解析密码生成选项，只向标准输出写入一行密码。
void generate_password_command(int argc, char** argv);
} // namespace filecrypt::cli
