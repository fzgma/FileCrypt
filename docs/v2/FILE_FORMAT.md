# FileCrypt v2 容器格式规范

**状态：设计冻结基线（明确暂缓事项除外）**  
**版本：FileCrypt Format v2**  
**适用范围：单文件与目录加密容器**

本文与[格式补充规范](FORMAT_ADDITION.md)共同定义 v2。本文已合入补充规范中的 Flags、KDF 参数、Footer 和认证输入规则。KDF 性能与本机资源预算的[发布前测量](VALIDATION.md#6-资源与性能测量)不改变格式定义。当前实现与验证范围见[开发说明](README.md)。

---

## 1. 设计目标与基本原则

FileCrypt v2 采用固定布局的加密容器，支持单文件和目录归档。

核心目标是：

1. 使用分块 AEAD，避免将超大文件作为一条 AEAD 消息处理。
2. 将多个小文件合并为一个数据包，减少大量小文件产生的独立 AEAD 记录数量。
3. 大文件独立存储，使用固定大小的逻辑数据块。
4. 使用完整、加密且经过认证的 Manifest，描述文件树、文件大小及所有数据记录的对应关系。
5. 通过独立的记录认证、严格的记录顺序、完整映射和精确 EOF 检查验证容器完整性。
6. 支持每个数据包或大文件块独立进行 Zstandard 压缩。
7. 不设置通用 TLV 或可跳过的扩展区；不认识的记录类型、标志或不合法编码必须拒绝。
8. 不把文件名和目录结构直接暴露在公共头中。

v2 与 v1 的内部容器格式独立。v2 程序仍须保留对现有 v1 文件的处理能力，但 v2 不需要兼容 v1 的内部格式定义。

所有多字节整数均使用小端编码。不得直接序列化本机 C++ 结构体。

## 2. 文件识别前缀

所有 FileCrypt 容器共用前六个字节：

| 字段 | 偏移 | 长度 | 编码 |
|---|---:|---:|---|
| Magic | `0x00` | 4 字节 | ASCII `FCRY` |
| Version | `0x04` | 2 字节 | 小端 `uint16`，v2 值为 `2` |

Application 读取前六字节，交由 Format 识别层检查 Magic 和解析 Version。识别层返回版本值，不维护程序支持的版本列表。

Application 集中判断版本是否受支持并分派到对应实现；不支持的版本直接拒绝，不尝试使用其他版本的解析器。

识别成功不代表文件已经通过头部认证、Manifest 认证或数据认证。后续处理必须执行对应版本的完整验证。

## 3. 公共头

### 3.1 字段布局

公共头采用固定字段顺序。唯一随所选数据套件变化的字段长度是 Wrap Nonce。

| 顺序 | 字段 | 长度 | 编码及含义 |
|---:|---|---:|---|
| 1 | Magic | 4 字节 | ASCII `FCRY` |
| 2 | Version | 2 字节 | 小端 `uint16`，值为 `2` |
| 3 | Flags | 2 字节 | 小端 `uint16` |
| 4 | Data AEAD Suite | 1 字节 | 数据 AEAD 套件编号 |
| 5 | Metadata Length | 8 字节 | 小端 `uint64` |
| 6 | Argon2id Salt | 16 字节 | 密钥派生使用的 Salt |
| 7 | Wrap Nonce | 依套件决定 | 包装 DEK 的 AEAD Nonce |
| 8 | Wrapped DEK | 48 字节 | 32 字节 DEK 密文及 16 字节 AEAD Tag |
| 9 | Header HMAC | 32 字节 | HMAC-SHA256 |
| 10 | Padding | 0–15 字节 | 全部为 `0x00` |

公共头中不包含以下字段：

- Manifest Offset。
- Container ID。
- Argon2id Memory Cost。
- Argon2id Iterations。
- Argon2id Parallelism。
- 单文件或目录类型。

Manifest 紧接公共头，单文件或目录类型由加密 Manifest 描述。

### 3.2 数据 AEAD 套件

套件编号确定如下：

| 编号 | 算法 | Nonce 长度 | AEAD Tag 长度 |
|---|---|---:|---:|
| `0x01` | AES-256-GCM | 12 字节 | 16 字节 |
| `0x02` | XChaCha20-Poly1305 | 24 字节 | 16 字节 |

包装 AEAD 跟随 Data AEAD Suite，不另行保存包装算法编号。

未知或不支持的套件编号必须拒绝，不尝试其他算法解析同一容器。

### 3.3 Flags 与压缩控制

Flags 为 16 位小端整数。Bit 0 控制压缩，Bit 1 表示文件末尾存在 12 字节 KDF Footer。Bit 2–15 必须为零。

| Flags | Data 编码 | KDF 参数 |
|---|---|---|
| `0x0000` | 原始数据 | 规范默认值 |
| `0x0001` | 独立 Zstandard 帧 | 规范默认值 |
| `0x0002` | 原始数据 | 自定义 Footer |
| `0x0003` | 独立 Zstandard 帧 | 自定义 Footer |

其他 Flags 值必须拒绝。

- 同一容器内严禁混用压缩和未压缩的 Data 记录。
- 即使压缩后数据变大，启用压缩时仍保存 Zstandard 帧，不回退为原始数据。
- Manifest 不压缩。

### 3.4 Metadata Length

Metadata Length 为 8 字节小端 `uint64`。

它表示从文件偏移 `0x00` 开始，到第一条 Data 记录起始位置之间的总字节数，即第一条 Data 记录的绝对起始偏移。该值采用半开边界：包含偏移 `0x00` 至该起始偏移之前的所有字节，不包含第一条 Data 记录。

Metadata Length 包含：

1. 六字节文件识别前缀。
2. 公共头的所有字段。
3. 公共头 Padding。
4. 所有 Manifest 记录的 Record Header、密文载荷和 AEAD Tag。

Metadata Length 不包含 Data 记录或 KDF Footer。

读取器完成全部 Manifest 记录后，实际文件偏移必须等于 Metadata Length。

没有 Data 时，Metadata Length 指向最后一条 Manifest 的结束位置。默认参数模式下该位置为 EOF，自定义参数模式下为 Footer 起点。

### 3.5 公共头的 16 字节对齐

公共头总长度必须是 16 的整数倍。Padding 放在 Header HMAC 之后，填充字节全部为 `0x00`。

填充长度为：

`Padding Length = (16 - (Unpadded Header Length mod 16)) mod 16`

根据当前字段布局：

| 套件 | 填充前长度 | Padding | 最终公共头长度 |
|---|---:|---:|---:|
| AES-256-GCM | 125 字节 | 3 字节 | 128 字节 |
| XChaCha20-Poly1305 | 137 字节 | 7 字节 | 144 字节 |

读取器必须检查 Padding 的所有字节均为零。任何非零填充字节都应拒绝。

Manifest 紧接最终对齐后的公共头开始。

### 3.6 公共头字段偏移

AES-256-GCM 的字段偏移为：

| 字段 | 起始偏移 | 长度 |
|---|---:|---:|
| Magic | `0x00` | 4 |
| Version | `0x04` | 2 |
| Flags | `0x06` | 2 |
| Data AEAD Suite | `0x08` | 1 |
| Metadata Length | `0x09` | 8 |
| Argon2id Salt | `0x11` | 16 |
| Wrap Nonce | `0x21` | 12 |
| Wrapped DEK | `0x2D` | 48 |
| Header HMAC | `0x5D` | 32 |
| Padding | `0x7D` | 3 |
| Manifest 起始位置 | `0x80` | — |

XChaCha20-Poly1305 的对应偏移为：

| 字段 | 起始偏移 | 长度 |
|---|---:|---:|
| Magic | `0x00` | 4 |
| Version | `0x04` | 2 |
| Flags | `0x06` | 2 |
| Data AEAD Suite | `0x08` | 1 |
| Metadata Length | `0x09` | 8 |
| Argon2id Salt | `0x11` | 16 |
| Wrap Nonce | `0x21` | 24 |
| Wrapped DEK | `0x39` | 48 |
| Header HMAC | `0x69` | 32 |
| Padding | `0x89` | 7 |
| Manifest 起始位置 | `0x90` | — |

这些偏移由上述字段顺序和宽度确定。后续若修改字段布局，必须作为设计变更重新核算并更新规范。

## 4. 密码输入、KDF 与密钥派生

### 4.1 密码输入的字节规则

用户输入的密码字符串必须转换为 UTF-8 字节，作为 Argon2id 的密码输入。

```text
Password Bytes = UTF-8 encoding of user password
```

不得自动执行：

- 大小写转换。
- Trim 或去除前后空白。
- Unicode 规范化。
- 其他字符串修改。
- 在密码字节末尾添加 NUL 终止符。

不同 Unicode 编码序列即使显示效果相似，也可能产生不同的密码字节。

### 4.2 Argon2id

- Argon2id 用于从密码和公共头 Salt 派生密码相关密钥材料。
- Salt 为公共头中的 16 字节值。
- Argon2id 输出长度当前采用 32 字节。
- Argon2id 版本为 1.3。Flags Bit 1 为 0 时固定使用 65536 KiB 内存、3 次迭代和 5 lanes，不写 Footer。
- Bit 1 为 1 时，读取文件最后 12 字节。依次为 Memory Cost（KiB）、Iterations、Parallelism，均为小端 `uint32`。显式指定与默认值相同的参数也写入 Footer。

两种模式都将实际生效的三项参数按上述顺序编码成 12 字节，参与包装 AAD 和 Header HMAC。读取器在执行 Argon2id 前检查参数合法性与本机资源限制。

### 4.3 从密码相关材料派生 Header HMAC Key 与 Wrap Key

使用 HKDF-SHA256，分别派生两把 32 字节密钥。

共同规则：

- IKM：32 字节 Argon2id 输出。
- HKDF-Extract Salt：32 字节全零。
- HKDF 哈希：SHA-256。
- HKDF 输出长度：每把密钥 32 字节。

用途标识采用固定 ASCII 字节串，末尾追加一个字节的 Data AEAD Suite 编号；不附加 NUL 终止符。

| 密钥 | HKDF Info |
|---|---|
| Header HMAC Key | ASCII `FileCrypt v2 Header HMAC Key` + Suite ID |
| Wrap Key | ASCII `FileCrypt v2 DEK Wrap Key` + Suite ID |

### 4.4 DEK

每个新容器必须使用独立的新随机 DEK：

- DEK 长度为 32 字节。
- DEK 由密码学安全随机数生成器生成。
- 不允许在相同 DEK 下重新加密不同内容并从序号零开始使用相同的记录 Nonce。
- 重新创建容器或重新加密不同内容时，必须生成新的 DEK。

### 4.5 从 DEK 派生 Manifest Key 与 Data Key

使用 HKDF-SHA256 将 DEK 派生为两把不同的 32 字节密钥。

共同规则：

- IKM：32 字节 DEK。
- HKDF-Extract Salt：32 字节全零。
- HKDF 哈希：SHA-256。
- HKDF 输出长度：每把密钥 32 字节。

| 密钥 | HKDF Info |
|---|---|
| Manifest Key | ASCII `FileCrypt v2 Manifest Key` + Suite ID |
| Data Key | ASCII `FileCrypt v2 Data Key` + Suite ID |

用途标识均为固定 ASCII 字节串，不附加 NUL 终止符。

Manifest 记录只使用 Manifest Key；Data 记录只使用 Data Key。两种用途不能直接共用同一把派生密钥。

## 5. DEK 包装与公共头认证

### 5.1 Wrapped DEK

使用 Wrap Key 和公共头中的 Wrap Nonce，通过与 Data AEAD Suite 对应的包装 AEAD 保护 32 字节 DEK。

两种算法均使用 16 字节 AEAD Tag，因此：

`Wrapped DEK Length = 32 + 16 = 48 bytes`

Wrap Nonce 使用密码学安全随机数生成器独立生成，长度由套件决定。

### 5.2 DEK 包装 AEAD 的 AAD

包装 AAD 采用固定域分隔标识及公共头中的指定字段。

AAD 的精确拼接顺序为：

1. ASCII `FileCrypt v2 DEK wrap`。
2. Magic 原始字节。
3. Version 原始字节。
4. Flags 原始字节。
5. Data AEAD Suite 原始字节。
6. Metadata Length 原始字节。
7. Argon2id Salt 原始字节。
8. 第 4.2 节定义的 12 字节实际 KDF 参数。

按上述顺序直接拼接，不加入分隔符或 NUL 终止符。默认参数模式同样追加参数字节。

Wrap Nonce 作为 AEAD 的独立 Nonce 输入，不重复拼接到 AAD。Wrapped DEK 和 Header HMAC 也不包含在包装 AAD 中。

### 5.3 Header HMAC

Header HMAC 使用 Header HMAC Key，算法为 HMAC-SHA256，输出标签长度为 32 字节。

HMAC 输入由两段依次拼接。第一段为文件偏移 `0x00` 至 Wrapped DEK 末尾的原始字节，第二段为第 4.2 节定义的 12 字节实际 KDF 参数。

包含：

- Magic。
- Version。
- Flags。
- Data AEAD Suite。
- Metadata Length。
- Argon2id Salt。
- Wrap Nonce。
- Wrapped DEK。
- 实际生效的 KDF 参数三元组。

不包含：

- Header HMAC 自身。
- Padding。

Header HMAC 必须在 DEK 解包之前验证。读取器应首先检查固定字段、未知标志、格式边界和可用的 KDF 参数约束，再进行密钥派生与头认证。未经认证的公共字段不得直接用于无约束资源分配。

## 6. 通用记录结构

Manifest 和 Data 共用相同的外层记录编码。

| 字段 | 长度 | 编码 |
|---|---:|---|
| Record Type | 1 字节 | `uint8` |
| Record Length | 4 字节 | 小端 `uint32` |
| Ciphertext | `L` 字节 | AEAD 密文载荷 |
| Authentication Tag | 16 字节 | AEAD 标签 |

Record Length 只表示密文载荷长度，不包含 16 字节 Tag。

因此：

`Record Size = 1 + 4 + L + 16 = L + 21 bytes`

记录类型：

| 编号 | 类型 |
|---|---|
| `0x01` | Manifest |
| `0x02` | Data |
| 其他 | 拒绝 |

首版不定义 END 记录。`0x03` 不作为有效记录类型。

Record Length 的 32 位字段可表示的范围不是程序必须接受的实际长度。格式不另行设定更低的任意固定硬上限，但实现仍须正确检查字段表示范围、整数溢出及当前系统可用资源；不得直接相信未经认证的长度并据此进行无约束分配。

### 6.1 记录 AAD

每条记录的 AEAD AAD 仅包含实际的 5 字节 Record Header：

`Record Header = Record Type || Record Length`

记录序号不写入文件，也不拼接进 AAD。记录序号通过 Nonce 构造绑定到实际的记录位置。

## 7. 记录序号与 Nonce

### 7.1 全局记录序号

记录序号由读取器根据整个容器的实际记录顺序推导，不在文件中单独保存。

- 第一条 Manifest 记录的序号为 `0`。
- 后续 Manifest 记录按顺序递增。
- 全部 Manifest 记录结束后，Data 记录继续使用同一个全局递增序号。
- 每读取或写入一条记录，序号递增一次。
- 序号不得回绕。

记录类型和 Record Length 纳入 AAD；记录序号不进入 AAD。

### 7.2 AES-256-GCM Nonce

12 字节 Nonce 由以下部分组成：

- 8 字节全局记录序号，小端 `uint64`。
- 4 字节全零后缀。

即：

`Nonce = LE64(Record Sequence) || 00 00 00 00`

### 7.3 XChaCha20-Poly1305 Nonce

24 字节 Nonce 由以下部分组成：

- 8 字节全局记录序号，小端 `uint64`。
- 16 字节全零后缀。

即：

`Nonce = LE64(Record Sequence) || 00 ... 00`

后缀为 16 个零字节。

每个容器使用独立的新 DEK，记录序号在同一个容器中严格递增。以上规则用于保证每把记录密钥下的 Nonce 不重复。实现仍须遵守所选 AEAD 算法的安全使用量要求，不得仅以序号字段的可表示范围替代密码学安全限制。

## 8. Manifest 总体结构

Manifest 位于全部 Data 记录之前，并由一条或多条连续的 Manifest 记录承载。

Manifest 完整解密后的正文由两个连续区域组成：

`Manifest Body = Entry Section || Mapping Section`

- Entry Section：文件和目录条目。
- Mapping Section：各 Data 记录的存储映射。

Manifest 自身不压缩。所有 Manifest 记录分别使用 Manifest Key 进行 AEAD 认证。

### 8.1 首片描述字段

第一条 Manifest 记录解密后的明文载荷，以固定 25 字节的描述字段开头，后接 Manifest Body 的第一片。

后续 Manifest 记录只包含 Manifest Body 的连续后续片段，不重复描述字段。

首片描述字段：

| 顺序 | 字段 | 长度 | 编码 |
|---:|---|---:|---|
| 1 | Container Kind | 1 字节 | `uint8` |
| 2 | Manifest Body Length | 8 字节 | 小端 `uint64` |
| 3 | Entry Section Length | 8 字节 | 小端 `uint64` |
| 4 | Entry Count | 4 字节 | 小端 `uint32` |
| 5 | Manifest Record Count | 4 字节 | 小端 `uint32` |
| | **合计** | **25 字节** | |

Container Kind：

| 值 | 含义 |
|---|---|
| `0x01` | 单文件容器 |
| `0x02` | 目录容器 |
| 其他 | 拒绝 |

`Manifest Body Length` 只统计 Entry Section 与 Mapping Section，不包含首片描述字段。

`Entry Section Length` 是 Entry Section 的完整字节数。

Entry Count 是整个 Entry Section 中的条目数，包含根条目。

Manifest Record Count 包含第一条 Manifest 记录在内的所有 Manifest 记录数。

Mapping Section Length 由下式推导：

`Mapping Section Length = Manifest Body Length - Entry Section Length`

Manifest 中不保存单独的 Mapping Count。读取器通过解析整个 Mapping Section，累计实际映射条目数量。由于每条映射对应一条 Data 记录，映射条目总数就是预期 Data 记录数。

### 8.2 Manifest 分片规则

第一条 Manifest 记录的密文载荷对应：

`Manifest Descriptor (25 bytes) || First Body Fragment`

后续 Manifest 记录的密文载荷对应：

`Next Body Fragment`

分片顺序与记录在容器中的实际顺序一致。不得在 Manifest 分片之间插入 Data 记录。

读取器必须验证：

1. 第一条 Manifest 记录存在，且载荷长度足以包含完整描述字段。
2. Manifest Record Count 与实际读取的 Manifest 记录数一致。
3. 完整 Manifest Body 的实际长度等于 Manifest Body Length。
4. Entry Section 实际消费的字节数等于 Entry Section Length。
5. Entry Count 个条目恰好消费完整 Entry Section。
6. Mapping Section 被完整解析，没有遗留未消费字节。
7. 完成 Manifest 后的实际文件偏移等于 Metadata Length。

如果在所需 Manifest 记录读取完成之前遇到 EOF、Data 或其他记录类型，必须拒绝。

所有 Manifest 记录认证成功且全部结构检查完成后，才能将 Manifest 视为完整有效。

## 9. 文件条目区

### 9.1 条目 ID

Entry ID 不单独保存，而是等于 Entry Section 中条目的零起始序号。

例如：

- 第一个条目的 ID 为 `0`。
- 第二个条目的 ID 为 `1`。
- 第三个条目的 ID 为 `2`。

Entry Count 包含根条目。条目顺序采用本规范规定的确定性遍历顺序。

`0xFFFFFFFF` 保留为无父节点的特殊 Parent ID，不可用作有效的 Entry ID。

### 9.2 Entry Type

| 值 | 类型 |
|---|---|
| `0x01` | Directory |
| `0x02` | File |
| 其他 | 拒绝 |

### 9.3 Directory 条目编码

| 字段 | 长度 | 编码 |
|---|---:|---|
| Entry Type | 1 字节 | `uint8`，值 `0x01` |
| Parent ID | 4 字节 | 小端 `uint32` |
| Name Length | 4 字节 | 小端 `uint32` |
| Name | `N` 字节 | UTF-8 原始字节 |

固定字段共 9 字节，后接 Name Length 指定的名称字节。

### 9.4 File 条目编码

| 字段 | 长度 | 编码 |
|---|---:|---|
| Entry Type | 1 字节 | `uint8`，值 `0x02` |
| Parent ID | 4 字节 | 小端 `uint32` |
| Name Length | 4 字节 | 小端 `uint32` |
| File Length | 8 字节 | 小端 `uint64` |
| Name | `N` 字节 | UTF-8 原始字节 |

固定字段共 17 字节，后接 Name Length 指定的名称字节。

File Length 是原始文件内容的逻辑字节数，不是压缩后的长度，也不是文件系统实际分配空间。

### 9.5 根条目

单文件容器：

- Entry ID `0` 必须是 File。
- Parent ID 为 `0xFFFFFFFF`。
- Name 必须非空。
- 容器只包含这一个 File 条目。

目录容器：

- Entry ID `0` 必须是 Directory。
- Parent ID 为 `0xFFFFFFFF`。
- 根目录 Name Length 为 `0`。
- 后续条目均为根目录的直接或间接后代。

其他条目必须满足：

- Parent ID 小于当前 Entry ID。
- Parent ID 必须引用一个 Directory。
- 普通文件及非根目录的名称非空。
- Parent ID 不得引用不存在的条目。

### 9.6 名称规则

名称使用 UTF-8 字节编码，不添加 NUL 终止符。

名称必须表示单个路径组件；拒绝路径分隔符、路径穿越形式、非法根关系和重复兄弟名称。

本规范不对名称执行大小写转换或 Unicode 规范化。名称的编码与比较依据原始 UTF-8 字节。

格式名称合法性与目标文件系统的可恢复性是两个不同问题。恢复前还必须检查目标平台的文件名规则、名称冲突和路径安全条件，不能自动改名来掩盖冲突。

### 9.7 不保存的文件系统元数据

首版不保存或恢复：

- 符号链接。
- Windows 重解析点。
- 其他特殊文件系统对象。
- 原始所有者和 ACL。
- 原始权限继承关系。
- 时间戳等额外元数据。

源端的符号链接、重解析点及其他特殊对象必须拒绝。空目录仍须作为 Directory 条目保存。

## 10. 确定性遍历与数据顺序

### 10.1 目录遍历

使用深度优先前序遍历（Depth-First Preorder）。

对于每个目录：

1. 获取所有直接子项。
2. 将每个子项名称转换为 UTF-8 字节。
3. 按 UTF-8 字节的无符号字典序升序排序。
4. 按排序后的顺序逐项处理。
5. 遇到文件时记录文件条目。
6. 遇到目录时先记录该目录条目，再立即递归处理该目录的子项，处理完毕后才继续下一个兄弟子项。

目录条目本身必须先于其所有子条目。

文件的数据处理顺序沿用该遍历产生的文件顺序，不按大小、压缩率或文件类型再次排序。

同一输入目录结构及文件内容应产生确定一致的 Entry 顺序、映射顺序和包组成。密码学字段仍随机生成，因此重复加密的完整容器字节不保证相同。

## 11. 小文件合包与大文件分块

### 11.1 分类规则

以原始文件逻辑长度 `L` 为准。

| 文件大小 | 分类 | 数据组织 |
|---|---|---|
| `L = 0` | 空文件 | 只保存文件条目，不产生 Data 记录 |
| `0 < L <= 4 MiB` | 小文件 | 参与 PACKAGE 合包 |
| `L > 4 MiB` | 大文件 | 使用 FILE_CHUNK 映射，独立分块 |

其中：

`4 MiB = 4,194,304 bytes`

4 MiB 既是小文件分类边界，也是合包软目标。长度恰好为 4 MiB 的文件属于小文件，允许参加合包。

### 11.2 小文件合包规则

合包目标 `B` 为 4 MiB。合包依据压缩前的原始文件内容字节数，不包含映射、记录头、认证标签、压缩帧开销或其他格式开销。

处理顺序沿用确定性遍历产生的文件顺序。

规则：

1. 小文件必须整份加入当前包，不拆开文件以凑齐目标。
2. 加入前，当前包内容量严格小于 `B`。
3. 每次加入一个完整小文件后检查累计内容量；若达到或超过 `B`，立即结束当前包。
4. 因为加入前小于 `B`，且单个小文件大小不超过 `B`，正常包内容严格小于 `2B`，即小于 8 MiB。
5. 目录边界不触发封包，允许不同目录中的小文件进入同一个包。
6. 空文件不加入包，不改变当前包的内容量，也不单独生成空包。
7. 遇到大文件前，必须先结束当前非空小文件包。
8. 大文件全部分块处理完毕后，继续按文件顺序处理后续小文件。
9. 遍历结束后，剩余的非空包正常输出，即使不足 4 MiB。

映射开销不计入 4 MiB 合包目标，但它仍然是 Manifest 中实际编码内容的一部分。

### 11.3 大文件分块

大文件独立存储，不和小文件合包，也不与其他大文件合并。

固定逻辑块大小：

`C = 128 MiB = 134,217,728 bytes`

块大小是 v2 的固定规则，不由容器自行指定，也不保存于公共头。

对于大文件长度 `L > 4 MiB`，块数量为：

`N = ceil(L / C)`

第 `k` 块的文件内偏移为：

`Offset(k) = k * C`

第 `k` 块的原始逻辑长度为：

`Length(k) = min(C, L - k * C)`

因此：

- `4 MiB < L <= 128 MiB`：一个数据块。
- `L = 128 MiB`：一个 128 MiB 块。
- `128 MiB < L <= 256 MiB`：两个数据块。
- 最后一块可以不足 128 MiB。
- 文件长度恰好是 128 MiB 的整数倍时，不生成额外空块。

大文件的每个块独立进行 AEAD 认证。启用压缩时，每个块单独压缩为一个 Zstandard 帧。

### 11.4 确定性合包示例

假设目录文件的数据处理顺序为：

- `a.txt`：2 MiB。
- `assets/b.bin`：3 MiB。
- `assets/c.bin`：1 MiB。
- `d.dat`：200 MiB。
- `e.txt`：1 MiB。

处理结果为：

| Data 顺序 | 数据内容 | 原始逻辑长度 |
|---:|---|---:|
| 0 | `a.txt` + `assets/b.bin` | 5 MiB |
| 1 | `assets/c.bin` | 1 MiB |
| 2 | `d.dat` 第 0 块 | 128 MiB |
| 3 | `d.dat` 第 1 块 | 72 MiB |
| 4 | `e.txt` | 1 MiB |

跨目录合包允许。目录边界不会自动刷新当前包。所有包成员顺序和 Data 记录顺序均遵循上述文件处理顺序。

## 12. 存储映射区

存储映射区紧接 Entry Section，终止于 Manifest Body 的结束位置。

映射顺序与 Data 记录顺序完全相同。

每条映射对应且只对应一条 Data 记录。Manifest 不单独保存 Mapping Count；映射条目数量通过解析整个 Mapping Section 得出。

### 12.1 Mapping Type

| 值 | 类型 |
|---|---|
| `0x01` | PACKAGE |
| `0x02` | FILE_CHUNK |
| 其他 | 拒绝 |

### 12.2 PACKAGE 映射

编码：

| 字段 | 长度 | 编码 |
|---|---:|---|
| Mapping Type | 1 字节 | `uint8`，值 `0x01` |
| Member Count | 4 字节 | 小端 `uint32` |
| Member File IDs | 每个 ID 4 字节 | 小端 `uint32` 数组 |

Member Count 必须大于零。

PACKAGE 描述一条 Data 记录，其中包含一个或多个完整小文件的原始内容，按 Member File IDs 给出的顺序直接拼接。

成员文件大小从对应 File 条目读取。包内偏移由前面成员的逻辑长度累加推导，不在映射中重复存储。

每个成员必须：

- 引用合法的 File 条目。
- 是非空小文件，大小不超过 4 MiB。
- 在完整映射中恰好出现一次。
- 按确定性文件处理顺序加入包。
- 不与其他包重复引用。

单文件容器中的非空小文件同样采用只有一个成员的 PACKAGE 映射。

### 12.3 FILE_CHUNK 映射

编码：

| 字段 | 长度 | 编码 |
|---|---:|---|
| Mapping Type | 1 字节 | `uint8`，值 `0x02` |
| File ID | 4 字节 | 小端 `uint32` |

FILE_CHUNK 描述一条大文件数据块记录，只保存文件 ID。

块序号由同一个 File ID 连续出现的顺序推导；文件内偏移和逻辑长度由固定 128 MiB 块大小及 File Length 推导。不得重复保存能够唯一推导的偏移、块序号和逻辑长度。

同一大文件的所有 FILE_CHUNK 映射必须连续出现，顺序正确，不得缺块、重复、越界或遗漏。其数量必须等于 `ceil(File Length / 128 MiB)`。

### 12.4 映射完整性

解析整个 Mapping Section 后，必须验证：

- 所有 File ID 均指向有效条目。
- Directory 条目不拥有 Data 映射。
- 空文件没有 Data 映射。
- 每个非空小文件恰好出现在一个 PACKAGE 中。
- 每个大文件具有正确数量、顺序连续的 FILE_CHUNK。
- 所有文件的映射完整覆盖其声明的逻辑长度。
- 不存在重复、遗漏、重叠、越界或未声明数据。
- 映射所推导的 Data 记录数量与实际读取的 Data 记录数量完全一致。

## 13. Data 记录的数据区

Data 记录使用 Record Type `0x02`。

Data 记录不重复保存以下信息：

- 文件 ID。
- 大文件块序号。
- 文件内偏移。
- 原始逻辑长度。
- PACKAGE 成员映射。
- 压缩标志。

这些信息从 Manifest、公共头 Flags 和固定块大小规则推导。

AEAD 解密得到的载荷直接对应数据区：

- 禁用压缩：载荷为原始数据区。
- 启用压缩：载荷为一个完整的 Zstandard 帧。

对于 PACKAGE，原始数据区是包成员的文件内容按映射顺序拼接的结果。

对于 FILE_CHUNK，原始数据区是对应大文件的一段连续原始内容。

记录认证成功后，读取器根据 Flags 解码数据区，并核对恢复出的逻辑长度是否完全符合 Manifest 推导的预期长度。

## 14. Zstandard 压缩规则

### 14.1 独立帧

启用压缩时，每条 Data 记录的数据区必须由恰好一个完整、独立的 Zstandard 帧表示。

- PACKAGE 的全部拼接内容作为一个压缩输入数据区。
- FILE_CHUNK 的单个逻辑块作为一个压缩输入数据区。
- 不使用依赖其他 Data 记录的压缩历史或字典。
- 不允许外部或预训练字典。
- 禁用 Zstandard 帧校验和。
- 帧不要求内嵌声明原始内容长度；实际逻辑长度由 Manifest 推导。
- 如果帧声明了 Content Size，该值必须与 Manifest 推导的预期逻辑长度一致。

读取器必须拒绝：

- 不完整或损坏的帧。
- 多帧拼接。
- 可跳过帧。
- 帧结束后的尾随字节。
- 需要外部或预训练字典才能解码的帧。
- 与容器 Compression Flag 不一致的 Data 编码。

### 14.2 压缩开关与默认行为

公共头 Flags 是整个容器压缩行为的权威来源。

- Flags Bit 0 为 0 时，所有 Data 数据区均为原始数据。
- Flags Bit 0 为 1 时，每条 Data 的数据区均为一个 Zstandard 帧。
- 启用压缩时，即使压缩后比原始数据更大，也必须使用压缩帧。
- 不允许任何 Data 记录回退为原始数据。

v2 创建操作默认不压缩，启用压缩时采用等级 3。解码不依赖压缩等级，容器中不保存该值。

### 14.3 解压与长度验证

正确处理顺序为：

1. 读取并限制记录外层长度。
2. 使用预期记录序号构造 Nonce。
3. 完成 AEAD 认证。
4. 根据公共头 Flags 检查应采用的编码。
5. 若启用压缩，解码恰好一个完整 Zstandard 帧。
6. 核对实际逻辑输出长度与 Manifest 推导值完全一致。
7. 检查文件片段或块的映射及连续性。
8. 将已通过必要校验的数据写入暂存输出。

认证失败的载荷不得交给解压器或文件恢复流程。

## 15. 记录顺序与容器完整性

首版不使用 END 记录，也不单独保存全文件 SHA-256。

容器顺序固定为：

`公共头 → 全部 Manifest 记录 → 全部 Data 记录 → 可选 KDF Footer → EOF`

Footer 仅在 Flags Bit 1 为 1 时出现。它不属于记录，也不占用记录序号。

Manifest 和 Data 记录均采用各自的 Record Type 和 AEAD Key。

### 15.1 记录序号

记录序号按实际记录顺序全局递增：

- 第一条 Manifest 序号为 `0`。
- 所有 Manifest 记录连续出现。
- Data 记录的序号紧接最后一条 Manifest 记录之后。
- END 不存在。

### 15.2 Data 记录数量

Data 记录数量等于 Mapping Section 中解析得到的映射条目数。

读取器必须先完成整个 Manifest 的认证和结构校验，再根据映射逐条读取 Data 记录。不能因为文件达到 EOF 就提前宣布容器完整。

### 15.3 精确 EOF

完成全部预期记录的认证、长度和载荷检查后，根据 Bit 1 检查文件末尾。默认模式必须立即到达 EOF。自定义模式必须读取 12 字节 Footer，核对其与解锁使用的参数字节一致，随后立即到达 EOF。

以下情况均必须拒绝：

- 预期记录缺失。
- 记录被截断。
- Manifest 或 Data 顺序不符合规范。
- 出现未知记录类型。
- 任何记录认证失败。
- 映射与文件条目不一致。
- Data 记录数量与映射数量不一致。
- 缺失声明的 Footer，或规定的记录及可选 Footer 后仍有额外字节。
- Metadata Length 与 Manifest 区域实际结束偏移不符。

无 Data 时也遵守同一规则。文件总长度为 Metadata Length 加上 Footer 长度（0 或 12 字节）。

### 15.4 不保存全文件摘要

首版不额外保存全文件 SHA-256。

整体完整性依赖：

- Header HMAC。
- Manifest 记录的独立 AEAD 认证。
- Data 记录的独立 AEAD 认证。
- 由记录位置推导的 Nonce。
- 完整的 Manifest 文件映射。
- 精确的记录数量与顺序。
- 精确的逻辑长度检查。
- Metadata Length 与精确 EOF。

这些检查不能因为省略 END 或全文件摘要而被省略。

## 16. 解锁、验证与恢复流程

### 16.1 解锁顺序

读取器按照以下顺序处理公共头：

1. 检查 Magic 与 Version。
2. 解析 Flags 和 Data AEAD Suite，拒绝未知值。
3. 根据套件确定公共头字段长度及 Padding 长度。
4. 检查填充字节全部为零，检查所有长度和字段的基础合法性。
5. 将用户密码直接转换为 UTF-8 字节，不执行规范化或其他字符串修改。
6. 根据 Bit 1 取默认参数或读取 Footer。检查参数合法性和本机预算后，使用 Salt 和实际 Argon2id 参数派生密码相关材料。
7. 使用 HKDF-SHA256 分别派生 Header HMAC Key 与 Wrap Key。
8. 验证 Header HMAC。
9. HMAC 通过后，使用包装 AEAD 解开 DEK。
10. 从 DEK 派生 Manifest Key 与 Data Key。

Header HMAC 验证失败时，不继续解包 DEK或读取 Manifest。

### 16.2 Manifest 验证

1. 从公共头末尾读取第一条 Manifest 记录。
2. 使用 Manifest Key 和预期序号构造 Nonce。
3. 验证该记录的 AEAD Tag。
4. 解析首片 25 字节描述字段，并检查其长度与计数。
5. 按照 Manifest Record Count 读取剩余 Manifest 记录。
6. 认证并按序拼接正文。
7. 验证正文总长度及 Entry Section 边界。
8. 解析所有文件与目录条目。
9. 解析完整 Mapping Section。
10. 验证文件树、文件 ID、文件大小、包成员、大文件块顺序以及全部映射。
11. 检查实际 Manifest 结束偏移等于 Metadata Length。

只有所有步骤成功之后，Manifest 才能视为完整且有效。

### 16.3 数据恢复

对于每一条 Data 记录：

1. 根据当前全局记录序号构造 Nonce。
2. 检查 Record Type 与 Record Length。
3. 使用 Data Key 验证记录。
4. 根据公共头 Flags 解码原始数据区或 Zstandard 帧。
5. 根据对应映射检查逻辑长度。
6. 将已验证的数据片段写入相应暂存文件。

PACKAGE 按映射成员顺序拆分数据区；FILE_CHUNK 按推导的文件内偏移恢复相应大文件块。

恢复结果必须符合每个文件的逻辑长度，所有文件映射必须完整覆盖原始文件内容。

### 16.4 输出提交

解密过程中不能将未经完整验证的结果直接作为最终输出发布。

- 单文件恢复先使用暂存输出，完成要求的记录认证、长度检查与精确 EOF 验证后再提交。
- 目录恢复先写入受限暂存目录。
- 所有预期记录完成、映射与文件内容检查通过且精确 EOF 验证成功后，才发布最终目录。
- 任一记录认证失败、压缩失败、映射不一致、输入截断或尾随数据均应导致操作失败，并清理尚未提交的输出。
- 已认证某个 Data 记录不代表整个容器完整，不能因此提前发布完整目录。

创建文件时，如果源文件的增长、缩短或其他可检测变化导致读取长度与预期不符，必须失败，不能借此突破包或记录长度规则。

## 17. 单文件容器与目录容器

### 17.1 单文件

Container Kind 为 `0x01`。

单文件容器只包含一个 File 条目，Entry ID 为 `0`，Parent ID 为 `0xFFFFFFFF`。原始名称存于 Manifest，但不直接控制输出路径。

- 空文件：只保存 File 条目，无 Data 记录。
- 非空小文件：通过只有一个成员的 PACKAGE 映射保存。
- 大文件：通过 FILE_CHUNK 映射保存，并遵循固定块大小。

恢复时仍要求用户显式提供输出路径。容器内名称不用于自动覆盖目标，也不自动追加扩展名。

### 17.2 目录

Container Kind 为 `0x02`。

目录容器以 Entry ID `0` 的根 Directory 条目开始。根条目 Parent ID 为 `0xFFFFFFFF`，名称为空。

目录容器保存完整目录树，包括空目录和空文件。非空文件依据小文件合包或大文件分块规则组织数据。

首版拒绝符号链接、Windows 重解析点和其他特殊对象。不恢复链接、原始所有者、ACL、权限继承或时间戳等额外元数据。

### 17.3 list 与 -l

`list` 与 `-l` 完全等价，共用参数、密码输入、输出及错误行为。

- 只适用于目录容器。
- 在非目录容器使用，报错
- 必须先完成公共头认证、DEK 解包及完整 Manifest 认证和结构校验。
- 随后显示文件名称、逻辑大小和目录树。
- 不需要读取所有 Data 记录。
- 不得将清单认证成功报告为整个容器的全部数据均已验证。
- 具体显示样式和终端转义规则属于 CLI 行为，可另行规定。

## 18. 资源与格式限制原则

本设计不额外规定较低的、任意指定的固定硬上限，例如独立的最大名称长度或最大条目数量。

但字段编码天然具有表示范围：

| 项目 | 编码范围 |
|---|---|
| Record Length | `uint32` |
| Entry Count | `uint32` |
| Name Length | `uint32` |
| Member Count | `uint32` |
| File ID / Parent ID | `uint32`，其中 `0xFFFFFFFF` 为特殊值 |
| File Length | `uint64` |
| Manifest Body Length | `uint64` |
| Entry Section Length | `uint64` |
| Metadata Length | `uint64` |
| Manifest Record Count | `uint32` |

实现必须检查整数溢出、字段表示范围以及实际系统资源是否足以完成处理。

不得直接信任未经认证的长度并执行无约束内存分配。实现可以使用流式处理和增量解析，并在无法安全处理资源请求时明确失败。不得通过整数截断、无界分配或忽略多余字节来“尽力恢复”。

## 19. 压缩、密码学与数据组织的统一约束

以下规则必须同时成立：

1. 公共头 Flags 唯一决定整个容器采用原始数据还是 Zstandard 帧。
2. 每条 Data 记录恰好对应一个映射条目。
3. 映射条目数量等于 Data 记录数量。
4. 所有 Manifest 记录必须先于所有 Data 记录。
5. 记录序号全局递增，且不存入文件。
6. 同一个记录密钥下不得重复使用 Nonce。
7. 每个新容器使用独立的新 DEK。
8. Manifest Key 与 Data Key 通过 HKDF-SHA256 分别派生。
9. 记录 AAD 只包含 5 字节 Record Header；记录序号通过 Nonce 构造绑定。
10. 所有记录完成认证与必要的逻辑长度验证后，才可以发布恢复结果。
11. 不存在 END 记录。
12. 最后一条记录之后按 Flags Bit 1 检查可选 Footer，然后必须立即到达 EOF。
13. 无 Data 时，Metadata Length 等于文件总长度减去 Footer 长度。

## 20. 格式基线与发布验收

第 4.2 节规定的默认值和 Footer 布局已经确定。生产环境 KDF 成本与资源消耗须在发布前测量，后续性能优化不属于格式定义。跨平台回归不能替代跨实现互操作向量的独立复核。

4 MiB 小文件分类边界及合包目标、128 MiB 大文件块大小，以及 AES-256-GCM 的 `0x01` 和 XChaCha20-Poly1305 的 `0x02` 套件编号均为确定事项，不属于暂缓范围。

后续任何变更都应明确记录为设计变更，不得通过静默改变默认参数或忽略未知数据来改变本规范的既定语义。
