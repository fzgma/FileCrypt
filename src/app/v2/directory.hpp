#pragma once
#include "manifest.hpp"
#include <filecrypt/io/source.hpp>
#include <filecrypt/io/output.hpp>
#include <filecrypt/io/directory.hpp>

namespace filecrypt::app::v2 {
class DirectorySource {
public:
    DirectorySource(const std::filesystem::path& root, const std::filesystem::path& destination,
        const directory::Limits& limits);
    Manifest tree;
    std::size_t read(std::span<std::byte> bytes);
    void verify();
private:
    std::filesystem::path root_;
    directory::Limits limits_;
    std::vector<io::SourceSnapshot> snapshots_;
    std::size_t next_{1};
    std::uint64_t remaining_{};
    std::unique_ptr<io::SourceFile> file_;
};

class DirectoryOutput {
public:
    DirectoryOutput(const std::filesystem::path& destination, std::vector<Entry> entries);
    void write(std::span<const std::byte> bytes);
    void commit();
private:
    void advance();
    io::DirectoryTransaction tree_;
    std::vector<Entry> entries_;
    std::size_t next_{1};
    std::uint64_t remaining_{};
    std::unique_ptr<io::OutputTransaction> file_;
};
}
