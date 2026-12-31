# FileCrypt 文档

本文档对应 FileCrypt `v2.0.2`。程序版本与容器格式版本分别管理：默认创建 v2 容器，使用 `encrypt <输入> <输出> --v1` 可为旧版程序创建 v1 文件。解密、验证和换密自动识别输入版本，换密保留源版本。

| 范围 | 入口 |
| --- | --- |
| v1 兼容与历史规范 | [v1 文档](v1/README.md) |
| v2 读写、命令与验收 | [v2 文档](v2/README.md) · [v2.0.2 发布说明](v2/README.md#v202-发布说明) · [v2.0.1 发布说明](v2/README.md#v201-发布说明) · [v2.0.0 发布说明](v2/README.md#v200-发布说明) |
| 跨平台 CI、本地回归与验证范围 | [文件与目录测试记录](v2/SINGLE_FILE_TESTS.md) |
| 版本分发与共享模块 | [项目架构](ARCHITECTURE.md) |
| 错误分类与接口约定 | [错误语义](ERROR_HANDLING.md) |
| 跨平台构建与分发 | [Linux](LINUX_RELEASE.md)、[Windows MSVC](MSVC_RELEASE.md) |
| 尚未完成的工作 | [TODO](TODO.md) |

v2 的[文件格式](v2/FILE_FORMAT.md)和[补充规范](v2/FORMAT_ADDITION.md)共同定义容器布局、KDF 参数与认证输入。公开 `info` 只读取未经认证的公开信息。`info --unlock` 和 `list` 验证 v2 清单，完整验证使用 `verify`。`sample` 生成布局示例，不能用于解密。
