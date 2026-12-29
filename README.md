# Desket 发布者信任库

本仓库登记 Desket 资源包发布者的 Ed25519 公钥、授权范围和撤销记录。桌面端、Android 和 Apple 端使用同一份 `desket-publisher-directory` v1 目录验证 `.petpkg` 签名来源。发布者身份由目录确认，资源包安装与插件权限由各端处理。

## 提交公钥

1. 准备制包工具导出的 `publisher.json`，核对 `publisherId`、`keyId` 与实际签名包一致。私钥由发布者在本地保管。
2. 将公钥文件放到 `publishers/<keyId>.json`。例如密钥 ID 为 `example.author.2026`，文件路径为 `publishers/example.author.2026.json`。
3. 在仓库根目录运行 `bun run check`，核对输出的 SHA-256 指纹。指纹按 SPKI DER 字节计算。
4. 向 `main` 发起 Pull Request，附上由发布者控制的公开主页、指纹核对地址及签名包样本链接。维护者通过独立渠道核对发布者身份、指纹与申请范围。

| 字段 | 约定 |
| --- | --- |
| `publisherId` | 发布者的固定 ID，同一发布者可登记多把密钥 |
| `keyId` | 目录内唯一的密钥 ID，与文件名对应 |
| `publicKey` | Ed25519 公钥，采用 SPKI PEM 编码 |
| `scopes` | 可选字符串数组，默认值为 `["content"]`。功能插件使用 `["plugin"]`，两种用途可联合申请 |

两类 ID 均以小写英文字母开头，使用小写英文字母和数字组成至少两段，段间以点或连字符分隔，总长最多 100 个字符。

## 轮换和撤销

轮换时为新密钥申请新的 `keyId`。撤销时将原 `keyId` 追加到 [revoked.json](revoked.json) 数组，保留原公钥文件，便于客户端按 ID 和指纹核对。PR 检查会与目标分支比对已有的发布者绑定、授权范围及撤销历史。

## 签发目录

使用 Bun 1.4.4 和审核通过的源码。目录签名密钥与发布者密钥分开管理，签发环境持有 Ed25519 私钥，客户端独立预置对应的根密钥 ID 和 SPKI PEM 公钥。CI 只执行公开数据校验和测试。

下例使用示例根密钥 ID `desket.root.1` 和版本号 `1`。每次发布（含续期）选用高于历次发布的正整数版本号。签发后有效期为 30 天，维护者在到期前重新签发。

```sh
bun test
bun run check
bun run sign 1 desket.root.1 ../keys/directory-private.pem
bun run verify dist/v1/1/registry.json desket.root.1 ../keys/directory-public.pem 1
```

签发命令在 `dist/v1/<revision>/registry.json` 创建独立产物，同一路径只写入一次。验签命令最后一个参数是最低可接受版本。命令核对指定根公钥、签名、版本、有效期，以及与当前检出记录的逐字节一致性。

将验签通过的 `registry.json` 作为对应版本的 GitHub Release 附件。镜像分发同一份文件。首次发布后的[最新目录下载地址](https://github.com/Time-Inside-Studio/desket-trust/releases/latest/download/registry.json)指向最新正式版的同名附件。

## 客户端读取

`registry.json` 是单个 JSON 信封。客户端按 `keyId` 在本地选择预置根公钥，将 `payload` 与 `signature` 从标准 Base64 解码，使用 Ed25519 对原始载荷字节验签。适配器将载荷字节和签名的 Base64 字符串交给 `PublisherSource`。

载荷为 UTF-8 JSON，末尾包含一个 LF，大小上限为 1 MiB。`format` 为 `desket-publisher-directory`，`version` 为 `1`，`revision` 为发布序号，`expiresAt` 为 Unix 毫秒时间戳。`keys` 包含全部公钥记录，`revoked` 为撤销的密钥 ID 数组，撤销优先于授权。客户端持久化已接受的最高版本，后续读取时将其作为 `minimumRevision`。
