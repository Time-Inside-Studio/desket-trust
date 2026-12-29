# 离线签发与恢复

## 准备与保管

在独立的离线系统上使用已审核的工具版本和 Bun 1.4.4，核对系统时间。每位根密钥保管人单独生成一把密钥。目录签发人在另一台设备上生成日常密钥。正式签发使用固定、已核对的代码副本，数据介质只传递公开文件。

下例中的 `../sealed` 与 `../unlock` 代表预先挂载的两份独立加密介质，`../exchange` 是公开交换目录。示例用 `a` 表示第一把根密钥，其他持有人分别使用 `b`、`c` 和 `issuer`。在各自设备上运行一次对应的命令。

~~~sh
bun run trust keygen ../sealed/a.pem ../unlock/a.bin ../exchange/a.pem
~~~

每次生成一把 Ed25519 密钥。工具将加密 PKCS#8 PEM 和 32 字节随机解锁值的 Base64 编码分别写入仓库外的两个目录，恢复自检通过后导出 SPKI PEM 公钥及 ID。目录检查只能识别文件路径，保管人负责核对介质和物理位置。解锁文件按原始 44 字节备份。两份文件合在一起即可签名。

- 三把根密钥分地点保管，各自的解锁文件和备份分别封存。按设备记录公钥 ID、保管人、生成日期和备份位置。
- Windows 上使用受控账户与加密卷。签发时只接入当次签名所需的材料，完成后卸载介质并关闭离线系统。
- 首次使用前从备份恢复到独立离线环境，使用下文的真实待签记录复核公钥 ID 并完成签名，另一台设备用 `inspect` 核验。每半年检查介质可读性，每年演练恢复。

## 首次建立根信任

以下命令假设工作目录中已有公开的 `a.pem`、`b.pem`、`c.pem`、`issuer.pem`。首次签发以仓库中的空数组 `authority.json` 为起点。示例里的大写摘要参数需替换为核对后的 64 位小写十六进制值。

~~~sh
bun run trust root authority.json a.pem b.pem c.pem root.draft
bun run trust inspect authority.json root.draft
~~~

每名签署人用独立记录核对当前序号、当前摘要、变更用途、三把新根公钥 ID 和待签摘要。A 把已签文件交给 B，B 在自己的设备上复核同一份待签摘要及 A 的签名后追加签名。每次只使用一把私钥。

~~~sh
bun run trust approve authority.json root.draft ROOT_DIGEST ../sealed/a.pem ../unlock/a.bin root.a
bun run trust inspect authority.json root.a
bun run trust approve authority.json root.a ROOT_DIGEST ../sealed/b.pem ../unlock/b.bin root.ab
bun run trust apply authority.json root.ab roots.json
bun run trust inspect roots.json
~~~

`apply` 核验阈值后创建新的完整历史。保管人通过独立渠道保存并核对 `roots.json` 的当前摘要。客户端发行时预置经过复核的最新历史摘要作为信任起点，后续发行可以提高这个下限。

## 授权日常目录密钥

~~~sh
bun run trust delegate roots.json issuer.pem grant.draft
bun run trust inspect roots.json grant.draft
bun run trust approve roots.json grant.draft GRANT_DIGEST ../sealed/a.pem ../unlock/a.bin grant.a
bun run trust inspect roots.json grant.a
bun run trust approve roots.json grant.a GRANT_DIGEST ../sealed/c.pem ../unlock/c.bin grant.ac
bun run trust apply roots.json grant.ac next.json
bun run trust inspect next.json
~~~

每位持有人核对前序摘要、目标目录公钥 ID、时间、待签摘要。每个前序摘要只批准一个后继。将确认后的 `next.json` 原样保存为仓库内的 `authority.json`，提交公开审核。仅 `authority.json` 进入授权历史，草稿和中间签名留在交换区。授权期限 365 天，建议提前半年复核续期计划。

## 签发和发布目录

在签发设备上核对 `bun run check` 输出的发布者、权限、撤销状态、指纹和授权摘要。`GRANT_DIGEST` 是当前授权摘要，`PIN` 来自独立保管的已核对历史摘要。初始根和第一次授权对应序号 1 和 2。

~~~sh
bun test
bun run check
bun run sign authority.json GRANT_DIGEST 1 ../sealed/issuer.pem ../unlock/issuer.bin
bun run verify authority.json PIN dist/v1/2/1/registry.json ../state/checkpoint.json
~~~

预先准备好本机受保护的 `../state` 目录。验签命令持久化最高授权序号、历史摘要、目录版本和目录摘要，并与当前检出的发布者数据对照。并发访问通过独占锁串行化。异常断电后核对进程状态和最近备份，确认进程结束后清理残留的 `.lock` 文件。

每个授权代次从正整数版本 1 开始，每次发布递增。签发路径为 `dist/v1/<授权序号>/<目录版本>/registry.json`。目录最长有效 30 天，截止于授权到期时间，建议每周更新。正式发布将 `authority.json` 和 `registry.json` 作为同一版本的附件同步到镜像，归档版本、摘要和复核记录。

## 应急恢复

- **根密钥 A 丢失或泄露**。生成 D，使用当前完整历史执行 `root`，新集合选 B、C、D。B 与 C 分别批准，二者同时满足新旧两组阈值。新根记录生效时立即终止当前目录授权，再用新根集合授权新的目录密钥。全组更换时分别收集旧组两签和新组两签。
- **目录密钥泄露**。生成新目录密钥并使用当前完整历史执行 `delegate`。新授权取代原授权，旧密钥永久退役。优先分发新授权历史，核对发布者名单后用新密钥从版本 1 签发。已收到新授权的设备即使目录下载失败也会保留新的授权下限。离线设备在收到更新或缓存到期时感知变化。
- **续期**。当前目录密钥仍受控时可用同一把公钥重新授权。每次授权形成新代次。目录自身到期时，在授权期限内用更高版本重新签发即可。
- **可用根密钥少于两把或两把已泄露**。通过独立的软件发行签名渠道更新客户端内置的信任起点，发布新历史和审核后的目录。
