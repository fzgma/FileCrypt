# FileCrypt 文档

程序发布版本与容器格式版本分别管理。已发布的 `v1.1.1` 使用 v1 格式。当前开发分支默认创建 v2，`encrypt --v1` 可为旧版程序创建 v1 文件。解密、验证和换密按输入版本自动分派，换密保留源版本。

| 范围 | 入口 |
| --- | --- |
| v1 兼容与历史规范 | [v1 文档](v1/README.md) |
| v2 读写、命令与验收 | [v2 文档](v2/README.md) |
| 本地回归与验证范围 | [文件与目录测试记录](v2/SINGLE_FILE_TESTS.md) |
| 版本分发与共享模块 | [项目架构](ARCHITECTURE.md) |
| 错误分类与接口约定 | [错误语义](ERROR_HANDLING.md) |
| 跨平台构建与分发 | [Linux](LINUX_RELEASE.md)、[Windows MSVC](MSVC_RELEASE.md) |
| 尚未完成的工作 | [TODO](TODO.md) |

v2 的[文件格式](v2/FILE_FORMAT.md)和[补充规范](v2/FORMAT_ADDITION.md)共同定义容器布局、KDF 参数与认证输入。公开 `info` 只读取未经认证的公开信息。`info --unlock` 和 `list` 验证 v2 清单，完整验证使用 `verify`。`sample` 生成布局示例，不能用于解密。
