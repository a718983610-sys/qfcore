# Production Trust（生产信任决定与工具链）

状态：2026-12-15 正式决定落地。决定已定、工具链已实现并测试；
**尚未执行生产仪式**（未生成真实根 CA、未生成真实发布密钥、
未部署），执行仪式属站长/运维动作，见 §5。

## 1. 决定

站长 2026-12-15 令「决定」后，生产信任两项正式定版：

1. **自建私有 CA**（不用公共 CA）：离线根 → 中间签发 → 服务器
   叶子证书，客户端链校验 + 证书钉扎双重把关。
2. **Ed25519 发布签名**：发布清单由 Ed25519 发布密钥签名，
   私钥只在签名环境，仓库与发布包只带公钥配给清单。

理由：

- QFRemote 是自有客户端 + 自有服务器的封闭生态，不需要浏览器
  公共信任；公共 CA 的域名验证、续期与吊销流程对自有协议
  （ALPN `qfcore/1`、非 HTTP）没有收益，反而把信任根交给外部。
- 自建 CA 的信任面最小：根离线、中间可轮换、叶子短命，
  任何一层出事都有明确的换钥路径（§3）。
- Ed25519 与现有发布清单签名接口（`release::ReleaseVerifier`）
  同算法，验签代码已在树内；缺的只是密钥生成、配给与轮换
  工具，本次补齐。
- 两条链都遵循同一条铁律：**私钥不入库、不进发布包、不上
  在线服务器**（根 CA 私钥与发布私钥尤其如此）。工具默认
  拒绝把私钥写进 git 工作区，落盘权限 0600、拒绝覆盖。

## 2. CA 层级与工具

实现：`qfcore_transport::ca` + CLI `qfcore-ca`
（`crates/qfcore-transport/src/bin/qfcore-ca.rs`）。

| 层级 | pathLen | 有效期上限 | 签什么 | 私钥位置 |
|---|---|---|---|---|
| 根 CA | 1 | 3650 天 | 只签中间 | 离线保管 |
| 中间 CA | 0 | 1825 天 | 只签服务器叶子 | 在线签发环境 |
| 叶子 | CA:FALSE | 397 天（默认 90） | serverAuth | 服务器本机 |

强制（代码执行，非约定）：

- 根不能签叶子、中间不能签中间（`CaKind` 每次签发校验；
  加载材料时从证书 basicConstraints 重新推导层级）。
- 子证书不得比签发者活得久；各级有效期上限硬编码。
- 加载材料交叉校验：证书须 CA:TRUE 且 pathLen 与声明层级
  精确一致、当前有效、私钥与证书公钥匹配，任一不符失败关闭。
- 生产 CA 的 CN 拒绝携带 TEST-ONLY 标记，实验材料与生产
  材料不可互冒充。
- 序列号 128 位 OS CSPRNG；密钥 ECDSA P-256。
- `CaIssuer` 实现既有 `CertificateIssuer` 接口：在线侧只持
  中间 + 根证书（公开锚），根私钥永不进在线进程。
  客户端 `ProductionTlsConfig.roots_der` 放根证书、`pins`
  放叶子钉扎、`crls_der` 放根 CRL 与中间 CRL。链校验、吊销
  与钉扎任一失败握手拒绝。CA 锚定客户端不带 CRL 不能建配置。

仪式命令（根在离线机执行）：

```text
qfcore-ca root --cn "QFRemote Root CA" --out-cert root.der --out-key root.key.der
qfcore-ca intermediate --root-cert root.der --root-key root.key.der \
  --cn "QFRemote Issuing CA" --out-cert issuing.der --out-key issuing.key.der
qfcore-ca leaf --intermediate-cert issuing.der --intermediate-key issuing.key.der \
  --name <服务器名> --out-cert leaf.der --out-key leaf.key.der
qfcore-ca pin --cert leaf.der
qfcore-ca crl --kind intermediate --cert issuing.der --key issuing.key.der \
  --out issuing.crl --revoke-cert leaf.der
qfcore-ca crl --kind root --cert root.der --key root.key.der --out root.crl
```

## 3. 钉扎轮换

实现：`qfcore_transport::ca::PinSet` + `qfcore-ca pins …`。
钉扎文件一行为一个 SHA-256 hex，`#` 注释，上限 4 个、禁重复。

1. 签发新叶子，`pins begin-rotation --pin <新钉>`，把双钉
   文件发布给客户端；
2. 客户端都拿到双钉后，服务器切新叶子（重叠期新旧都过）；
3. `pins complete-rotation --pin <新钉>` 退役旧钉并发布；
   旧叶子自此不再通过。不能轮换到客户端没拿到过的钉。

中间 CA 轮换同理：根签新中间 → 新中间签新叶子 → 按钉扎
轮换发布 → 旧中间叶子全部退役后销毁旧中间私钥。
根轮换是最后手段：新根证书须随客户端版本发布（roots_der
更新），旧根在全部客户端升级后退役。

## 4. Ed25519 发布签名与公钥配给

实现：`qfcore_protocol::release_signing` + CLI
`qfcore-release-sign`（`crates/qfcore-protocol/src/bin/`）。

- `ReleaseSigningKey::generate` 走 OS CSPRNG；树内固定测试钥
  在生成、导入、配给三处都被拒绝，永不能授权生产发布。
- `key_id = qfcore-release-<sha256(公钥) 前 8 字节 hex>`，
  是指纹不是标签：id 与公钥不匹配的条目即畸形。
- 公钥配给清单 `qfcore.release-key-provisioning.v1`：规范文本
  （条目按 key_id 排序）、SHA-256 摘要供带外核对；未知/重复/
  缺失/乱序字段一律拒绝。状态三档 `active` / `next` /
  `retired`，至少一个 active、至多一个 next、至多 8 条。
- 验签 `verify_any` 接受 active + next 并报命中的 key_id；
  retired 钥的签名以独立错误拒绝（与签名无效区分）。
- 私钥文件 `qfcore.release-private-key.v1` 自带保管警告；
  CLI 落盘 0600、拒覆盖、默认拒写 git 工作区。

仪式与轮换命令：

```text
qfcore-release-sign keygen --out release.key --provisioning-out release-keys.txt
qfcore-release-sign sign --key release.key --manifest manifest.txt --out manifest.sig
qfcore-release-sign verify --provisioning release-keys.txt \
  --manifest manifest.txt --signature manifest.sig
# 轮换：新钥以 next 发布 -> 改用新钥签名 -> 旧钥 retired、新钥 active
qfcore-release-sign provision --out release-keys.txt \
  --key release.key:active --key release-next.key:next
qfcore-release-sign provision --out release-keys.txt \
  --key release.key:retired --key release-next.key:active
qfcore-release-sign show --provisioning release-keys.txt
```

## 5. 未执行 / 未关项（如实登记）

- **生产仪式未执行**：真实根 CA、中间、叶子与真实发布密钥
  均未生成；生成须站长在场（根离线、发布钥进签名环境），
  本次只交付工具与测试证据，不冒充已配给。
- 二进制接线未切换：三二进制仍走 TestTls / `--test-keys`
  开发门控；`CaIssuer` 与配给清单的二进制接线随部署形态
  一起做，属正式资格剩余项。
- 吊销以 CRL 为底，OCSP 为同一离线通道上的第二份名单。CA 锚定的
  生产客户端必须配置 CRL（`ProductionTlsConfig.crls_der`），由握手
  所用的 rustls WebPKI 校验器检查信任锚以下整链：列入即拒绝，未列入
  且链与钉扎通过即接受；未知吊销状态拒绝；过期 CRL 拒绝。根 CRL
  覆盖中间，中间 CRL 覆盖叶子，由 `CaAuthority::issue_crl` /
  `qfcore-ca crl` 签发。`ocsp_der` 非空时再验 `qfcore-ca ocsp` 的
  响应：叶子由中间签名、中间由根签名，窗口内 good 才通过，revoked
  或 unknown 失败关闭，过期不算当前决定，good 不能压过 revoked。
  两份名单都随根证书与钉扎下发，握手不联网抓取。仅钉扎、尚未配置
  CA 根的预仪式路径没有签发者，不宣称做了吊销检查。rustls 0.23
  仍只记录握手装订、不核验，本路径不把装订当成通过或跳过 CRL 的
  理由；`ocsp_der` 为空只表示没配置 OCSP。短命叶子与钉扎轮换仍然保留。
- 客户端证书（mTLS）策略与账号权威衔接仍属账号线。
- PEM 加载未做：材料为 DER（与既有 `--cert-der` 路径一致）。

## 6. 测试证据

- `qfcore_transport::ca` 单测：根→中间→叶子链经 rustls
  WebPKI 校验通过、过期/异根拒绝、层级不可交叉签发、有效期
  上限与子不超父、TEST-ONLY 标记拒绝、材料加载交叉校验
  （错层级/错钥/叶子冒充 CA/过期全拒）、`CaIssuer` 接入
  `ProductionTls`、钉扎轮换重叠与退役、钉扎文件畸形拒绝、
  CRL 吊销（列入的叶子拒绝、未列入的叶子接受、被吊销的中间
  拒绝其叶子、缺 CRL / 非签发者 CRL / 过期 CRL 一律拒绝）。
- `qfcore_protocol::release_signing` 单测：生成→签名→生产
  策略全包验签、测试钥三处拒绝、私钥文件往返与篡改拒绝、
  配给清单规范文本/摘要/轮换（重叠双接受、退役独立拒绝）、
  配给不变式（无 active、双 next、重复、伪造 id、乱序）。
