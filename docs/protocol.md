# 客户端验证协议

## 格式与初始信任

应用发行包内置从独立渠道复核的授权载荷 SHA-256 摘要 `pin`。当前正式根授权的首条摘要为 `da38909c832fb006c2430f73a2baeed3d964d2e24caff3fd3eeaf3d7d6b496fb`。摘要对应受信任历史中的一个确定位置。首次启动至少验证到该位置。发行新版本时预置最新确认的摘要，减少首次安装时接受旧历史的窗口。

工具输出紧凑 UTF-8 JSON 加一个 LF。字段顺序见 [authority.ts](../scripts/authority.ts) 和 [directory.ts](../scripts/directory.ts)。签名算法为 Ed25519，签名输入是完整载荷字节，包含末尾 LF。所有二进制信封字段采用带标准填充的 Base64。摘要使用小写十六进制 SHA-256。密钥 ID 为 `ed25519.` 加 SPKI DER 摘要，公钥用 SPKI PEM 表示。时间使用 Unix 毫秒，序号和时间均取正安全整数。

## 授权历史

`authority.json` 是按序追加的信封数组，最大 4 MiB、512 条。空数组用于建库。每个信封含 `payload` 和 `signatures`，签名数组每项包含 `keyId`、`signature`。载荷上限 8192 字节。核对编码、字段唯一性和签名长度，使用原始字节验签。

载荷公共字段依次为 `format`（`desket-authority`）、`version`（1）、`sequence`（从 1 连续递增）、`previous`（前一载荷的摘要，首条为空字符串）、`issuedAt`（按时间正序，允许相等，至多为当前时间）、`role`。

| role | 后续字段 | 签名门槛 | 生效结果 |
| --- | --- | --- | --- |
| `root` | `threshold` 固定 2，`keys` 是按 PEM 字符升序排列的三把独立公钥 | 首条由新组两签，后续由旧组和新组分别两签 | 替换根集合，清空当前目录授权 |
| `directory` | `publicKey`、`expiresAt`（签发后 365 天） | 当前根组两签 | 新授权成为唯一有效目录授权 |

每份签名按独立公钥计数。新旧组共有的有效签名可以分别计入两个集合。根轮换至少引入一把新公钥。退役公钥永久保留在历史里。当前目录密钥可在下一次目录授权中续期。角色密钥与发布者密钥分别使用独立公钥。

## 更新与防回滚

1. 按顺序重放完整历史，核对每条前序摘要、角色、签名阈值以及预置摘要。过期的历史授权可用于验证历史连续性。已保存的 `sequence` 对应位置须匹配本机 `head`，防止回滚和分叉。
2. 通过 [advance](../scripts/release.ts) 得到最新授权和检查点。先原子保存检查点。授权发生变化时，目录版本下限归零，旧目录立即退出使用。当前授权有效且角色为 `directory` 时进入目录验证。
3. `registry.json` 信封由 `keyId`、`payload`、`signature` 组成。载荷最多 1 MiB，字段顺序为 `format`（`desket-publisher-directory`）、`version`（1）、`revision`、`expiresAt`、`authority`（最新授权载荷摘要）、`issuedAt`、`keys`、`revoked`。验证签名、授权代次、发布者记录与时间窗口。签发时间位于授权开始至当前时间之间，截止时间取签发后 30 天和授权到期时间中的较早值。
4. 通过 [accept](../scripts/release.ts) 核对版本和摘要。同一代次内只接受更高版本或字节相同的当前版本。持久化获准目录、`sequence`、`head`、`revision` 及 `directory`（目录载荷摘要）。缓存读取时重新验证授权、有效期和检查点。客户端并发更新共用同一写入锁。
5. 将结果交给 `PublisherSource`。`roots` 仅含当前目录密钥 ID 与公钥，`minimumRevision` 为当前目录版本，`read()` 返回 `keyId`、原始载荷字节 `payload` 和 Base64 签名 `signature`。撤销优先于授权。缓存与授权到期均以本机可信时钟为准。

[命令行验签](../scripts/cli.ts) 在上述校验之后额外比对本地审核记录。桌面端和移动端接入时由宿主负责网络获取、持久化和过期刷新，信任起点来自应用发行包。
