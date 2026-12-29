# FileCrypt v2 容器格式补充规范：KDF 参数与 Footer

**文档状态：设计决议补充**

本文补充[FileCrypt v2 容器格式](FILE_FORMAT.md)，记录 KDF 参数可配置化、Flags 扩展、文件末尾参数区以及相关认证规则。本文件与主规范共同构成当前设计基线。
下列规则已同步到主规范，本文保留补充决议的完整说明。

## 1. Flags

Flags 为 2 字节小端无符号整数 `uint16`。

| 位 | 掩码 | 含义 |
|---|---:|---|
| Bit 0 | `0x0001` | 启用 Zstandard 压缩 |
| Bit 1 | `0x0002` | 使用自定义 KDF 参数 |
| Bit 2–15 | — | 保留，必须为零 |

Flags 组合：

| Flags | 压缩 | KDF 参数 |
|---|---|---|
| `0x0000` | 禁用 | 默认参数 |
| `0x0001` | 启用 | 默认参数 |
| `0x0002` | 禁用 | 自定义参数 |
| `0x0003` | 启用 | 自定义参数 |
| 其他值 | — | 拒绝 |

两个功能位相互独立。

## 2. KDF 默认参数

当 Flags 的 Bit 1 为 `0` 时，使用以下固定默认参数：

| 参数 | 值 | 单位 |
|---|---:|---|
| Algorithm | Argon2id | — |
| Version | 1.3 | — |
| Memory Cost | `65536` | KiB |
| Iterations | `3` | 次 |
| Parallelism | `5` | lanes |
| Salt 长度 | `16` | 字节 |
| 输出长度 | `32` | 字节 |

默认参数不写入文件，由 FileCrypt v2 规范统一规定。

程序不得直接依赖密码库可能随版本变化的默认值；必须显式使用上述参数。

## 3. 自定义 KDF 参数 Footer

当 Flags 的 Bit 1 为 `1` 时，文件末尾必须保存一个固定长度的 KDF 参数 Footer。

Footer 长度为 12 字节，字段依次排列如下：

| 相对偏移 | 字段 | 长度 | 编码 |
|---:|---|---:|---|
| `0x00` | Memory Cost | 4 字节 | 小端 `uint32`，单位 KiB |
| `0x04` | Iterations | 4 字节 | 小端 `uint32` |
| `0x08` | Parallelism | 4 字节 | 小端 `uint32` |
| | **合计** | **12 字节** | |

Footer 不添加 Magic、版本号、长度字段或填充字节。

Footer 必须恰好占据文件最后 12 字节。Footer 后立即到达 EOF。

如果 Bit 1 为 `0`，文件末尾不得存在该 Footer。

## 4. 容器布局

### 4.1 默认 KDF 参数

```text
Public Header
  → Manifest Records
  → Data Records
  → EOF
```

### 4.2 自定义 KDF 参数

```text
Public Header
  → Manifest Records
  → Data Records
  → KDF Parameter Footer (12 bytes)
  → EOF
```

Footer 不属于 Manifest 或 Data 记录，不拥有 Record Type、Record Length 或 AEAD Tag。

因此：

- Footer 不计入记录数量。
- Footer 不计入 `Manifest Body Length`。
- Footer 不计入 `Metadata Length`。
- Footer 不改变公共头的长度与 16 字节对齐规则。
- Footer 不使用记录序号，也不参与记录 Nonce 构造。

## 5. Metadata Length

`Metadata Length` 仍表示从文件偏移 `0x00` 开始，到第一条 Data 记录起始位置之间的总字节数。

在没有 Data 记录的容器中，Metadata Length 指向最后一条 Manifest 记录之后的位置：

- 默认参数模式下，该位置就是 EOF。
- 自定义参数模式下，该位置就是 KDF Parameter Footer 的起始位置。

因此，在自定义参数模式下，即使没有任何 Data 记录，文件总长度仍为：

`File Length = Metadata Length + 12`

对于包含 Data 记录的容器，Metadata Length 不因文件末尾增加 Footer 而改变。

## 6. 认证规则

### 6.1 Header HMAC 输入

Header HMAC 仍使用 HMAC-SHA256，标签长度为 32 字节。

HMAC 输入由以下两个部分按顺序拼接：

1. 从 Magic 开始，到 Wrapped DEK 最后一个字节结束的公共头原始字节。
2. 实际生效的 KDF 参数三元组，按照 `Memory Cost || Iterations || Parallelism` 顺序编码为 12 字节小端整数。

HMAC 输入不包含：

- Header HMAC 自身；
- 公共头 Padding；
- KDF Footer 中重复出现的其他数据。

第二部分根据 Flags 确定：

- Bit 1 为 `0`：使用规范规定的默认参数编码。
- Bit 1 为 `1`：使用 EOF Footer 中的原始 12 字节参数编码。

这样，无论参数来自规范默认值还是文件 Footer，Header HMAC 都绑定实际用于密钥派生的参数。

公共头 Padding 继续单独检查，所有填充字节必须为 `0x00`。

### 6.2 DEK 包装 AEAD 的 AAD

在原有包装 AAD 的基础上，加入实际生效的 KDF 参数三元组。

AAD 的固定拼接顺序为：

1. ASCII `FileCrypt v2 DEK wrap`，不包含 NUL 终止符；
2. Magic；
3. Version；
4. Flags；
5. Data AEAD Suite；
6. Metadata Length；
7. Argon2id Salt；
8. 实际生效的 KDF 参数三元组：Memory Cost、Iterations、Parallelism。

除固定 ASCII 字节串外，所有字段均采用文件中的规范字节编码。AAD 不插入分隔符。

Wrap Nonce 仍作为 AEAD 的独立 Nonce 输入，不拼接到 AAD；Wrapped DEK、Header HMAC 与 Padding 也不拼接到包装 AAD。

## 7. 读取与解锁流程

读取器必须根据 Flags 决定 KDF 参数来源。

### 默认参数模式

1. 解析公共头并检查 Flags。
2. 根据规范取得默认 KDF 参数。
3. 使用用户密码的 UTF-8 字节、公共头 Salt 和默认参数派生密码相关密钥材料。
4. 派生 Header HMAC Key 与 Wrap Key。
5. 验证 Header HMAC。
6. 验证成功后，使用包装 AEAD 解开 DEK。

### 自定义参数模式

1. 解析公共头并检查 Flags。
2. 从文件末尾读取最后 12 字节，解析 KDF Footer。
3. 在执行 Argon2id 之前检查参数的合法性和本地资源安全策略。
4. 使用用户密码的 UTF-8 字节、公共头 Salt 和 Footer 参数派生密码相关密钥材料。
5. 派生 Header HMAC Key 与 Wrap Key。
6. 按本规范的 HMAC 输入规则验证 Header HMAC。
7. 验证成功后，使用包装 AEAD 解开 DEK。
8. 按 `Metadata Length` 和 Manifest 声明继续解析容器。

KDF 参数在 Header HMAC 验证之前仍属于未经认证的输入，因此不能直接按文件给出的任意大值执行无约束的内存分配或计算。实现必须在运行 KDF 前执行安全检查；具体资源策略值仍需单独确定。

## 8. 创建容器

创建容器时：

- 未选择自定义 KDF 参数：Bit 1 置零，不写 Footer，使用规范默认值。
- 显式选择自定义 KDF 参数：Bit 1 置一，在 Footer 中写入三个参数。
- 密码使用 UTF-8 编码，不执行 Trim、大小写转换、Unicode 规范化或其他字符串修改。
- 每个新容器使用独立的新随机 DEK。
- 使用对应的 KDF 参数和 Salt 派生包装及头认证密钥。
- 根据实际容器布局计算 Metadata Length。
- 完成公共头及 Manifest、Data 记录的编码后，按模式追加 Footer 或直接结束文件。

自定义参数的 CLI 语法与用户可选范围不在本文中确定。

## 9. `rekey` 行为

v2 默认快速换密与 `--full` 完整换密都保留源容器的 KDF 参数配置、算法与压缩模式。

### 源容器使用默认参数

- Flags 的 Bit 1 保持为 `0`。
- 不添加 Footer。
- 使用规范默认 KDF 参数。
- 使用新密码生成新的 Salt、Wrap Nonce、Wrapped DEK 和 Header HMAC。

### 源容器使用自定义参数

- Flags 的 Bit 1 保持为 `1`。
- 保留原有 KDF 参数 Footer。
- Memory Cost、Iterations 和 Parallelism 不变。
- 使用新密码及原参数生成新密码相关密钥材料。
- 重新生成 Salt、Wrap Nonce、Wrapped DEK 和 Header HMAC。

默认快速换密在两种参数模式下均只重新包装原 DEK，逐字节复制 Manifest 与 Data。记录序号、Nonce 和 AEAD Tag 保持不变。

快速换密回读并验证新头和密钥包装，源记录中的损坏可能原样保留。完整性检查使用 `verify`。保存的旧头与旧密码仍可解锁使用同一 DEK 的数据。

`--full` 生成新 DEK，按原分片和记录边界重新加密 Manifest 和 Data，完整检查源及新输出后才提交。

## 10. 兼容性与变更规则

- Flags 的 Bit 1 决定是否存在 Footer，不允许根据文件长度猜测。
- Bit 1 为 `0` 但文件末尾包含多余 12 字节时，不得将其静默解释为 Footer。
- Bit 1 为 `1` 但缺少完整 Footer 时，文件必须拒绝。
- Footer 必须恰好位于最后 12 字节，文件结束后不允许尾随数据。
- Footer 不改变 Manifest 与 Data 的记录格式。
- Footer 不改变记录的 Nonce 或 AEAD 规则。
- 默认参数属于 v2 格式语义，兼容实现必须显式采用规范规定的默认值，不能随密码库默认值静默变化。

