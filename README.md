# Desket 发布者信任库

本仓库登记 Desket 资源包发布者的 Ed25519 公钥、授权范围和撤销记录。桌面端、Android 和 Apple 端使用同一份 `desket-publisher-directory` v1 目录验证 `.petpkg` 签名来源。发布者身份由目录确认，资源包安装与插件权限由各端处理。

## 提交公钥

创作者可以通过 `bun run trust keygen ../sealed/author.pem ../unlock/author.bin ../exchange/author.pem` 单独生成发布者密钥。提前准备这三个目录。前两个文件分别由创作者保管，第三个文件是公开的 SPKI PEM 公钥。根密钥用于授权，目录密钥用于签发信任目录，发布者密钥用于签署 `.petpkg`。

1. 准备 `publisher.json`，将公钥 PEM 全文写入 `publicKey`，核对 `publisherId`、`keyId` 与实际签名包一致。Desket 制包命令使用 `--key=../sealed/author.pem --key-id=example.author.2026 --key-unlock=../unlock/author.bin` 读取发布者密钥和配套解锁文件。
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

## 信任与签发

三把离线根密钥中任意两把共同授权一把目录签名密钥。日常发布由目录签名密钥完成。根轮换同时满足新、旧两组各两份签名。公开的 [authority.json](authority.json) 已包含首条 2/3 根授权记录，当前历史摘要为 `da38909c832fb006c2430f73a2baeed3d964d2e24caff3fd3eeaf3d7d6b496fb`。后续记录按顺序追加，每条记录绑定前一条记录的摘要。

维护者使用 Bun 1.4.4 运行以下检查。测试通过临时密钥演练首次签发、根密钥丢失、发布密钥泄露、过期续签和目录恢复。

~~~sh
bun run check
bun test
~~~

[离线签发与恢复手册](docs/ceremony.md) 包含密钥生成、分开保管、逐人复核、日常发布与应急操作。GitHub Actions 执行公开数据校验和临时密钥测试。正式密钥由各持有人在离线环境生成并保管。

## 分发与接入

每次发布同时分发 `authority.json` 和 `registry.json` 两份公开文件。前者提供完整授权历史，后者携带已签名的发布者目录。镜像可以直接分发这两个文件。应用发行包预置经过独立核对的授权摘要。客户端先验证授权历史并保存最新授权，再验签并保存对应的目录版本。

[客户端验证协议](docs/protocol.md) 说明签名字节、有效期、版本下限和 `PublisherSource` 适配方式。参考实现位于 [release.ts](scripts/release.ts)。
