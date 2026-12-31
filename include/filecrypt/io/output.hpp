#pragma once
#include <filecrypt/io/file.hpp>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>

namespace filecrypt::io {
struct SourceSnapshot;
class OutputTransaction {
public:
    /// 在目标同目录排他创建受控临时文件，拒绝已有目标。
    explicit OutputTransaction(const std::filesystem::path& destination);
    /// 为显式替换原文件创建同目录输出，提交前复核预期对象；不提供并发比较交换。
    OutputTransaction(const std::filesystem::path& destination, const SourceSnapshot& expected);
    /// 在系统临时目录创建不可提交的受限暂存文件，关闭时自动删除。
    [[nodiscard]] static std::unique_ptr<OutputTransaction> create_temporary();
    /// 关闭文件并清理尚未提交的临时输出。
    ~OutputTransaction();
    /// 禁止复制输出事务的所有权。
    OutputTransaction(const OutputTransaction&) = delete;
    /// 禁止复制赋值输出事务。
    OutputTransaction& operator=(const OutputTransaction&) = delete;
    /// 完整写入字节，写入失败时抛出异常。
    void write(std::span<const std::byte> bytes, TransferSize transfer = TransferSize::standard);
    /// 从当前指针读取受控临时内容，文件末尾返回零。
    [[nodiscard]] std::size_t read(std::span<std::byte> bytes, TransferSize transfer = TransferSize::standard);
    /// 将临时文件读写指针移动到指定绝对偏移。
    void seek(std::uint64_t offset);
    /// 查询临时载荷的实际长度，不改变当前读写位置。
    [[nodiscard]] std::uint64_t size() const;
    /// 刷新并提交输出；仅带快照构造的事务允许替换通过复核的原文件。
    void commit();
private:
    /// 共用权限与排他创建逻辑；临时模式的路径表示暂存目录。
    OutputTransaction(const std::filesystem::path& path, bool temporary_only, const SourceSnapshot* expected = nullptr);
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
