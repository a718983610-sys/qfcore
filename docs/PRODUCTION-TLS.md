# Production TLS（生产 TLS）

状态：2026-12-15 正式决定落地（见 `docs/PRODUCTION-TRUST.md`）。
**定版自建私有 CA**：离线根 → 中间签发 → 叶子，工具链
`qfcore_transport::ca` + CLI `qfcore-ca` 已实现并测试；
**生产仪式未执行**（真实根/中间/叶子未生成，须站长在场），
不伪造已配给。

## 接线现状（勿高估）

- `ProductionTlsConfig` / `CertificatePin` / `CertificateIssuer` /
  `UnprovisionedIssuer` / `StaticIssuer` 目前**库外零引用**：三个
  二进制均未调用生产 TLS 模块，仍走 `TestTls`（实验身份 +
  `--server-cert-der` 钉扎服务器证书）。「已落地」只指库内实现与
  单元测试，不指二进制已切换生产 TLS。
- 因此生产 TLS 的真实状态是：库与 CA 工具链就绪、二进制未接线、
  真实 CA 未生成。接线（二进制改走 `ProductionTlsConfig` +
  `CaIssuer` 供应）与执行仪式同属正式资格未关项，完成前不得
  宣称生产 TLS 已启用。

## 已落地

- **ALPN 正式值**：`qfcore/1`（QFCORE-ADR-018 冻结值）为全仓唯一协商值，`qfcore_transport::PRODUCTION_ALPN`。实验值 `qfcore-test-v1` 已退役，仅保留常量供负测证明不再协商。
- **证书钉扎**：`CertificatePin` = 叶子证书 DER 的 SHA-256 指纹，配置形态 64 位 hex。生产客户端配置必须带至少一个 pin，空 pin 直接拒绝建配置；校验为 WebPKI 链校验 **加** pin 强制匹配，任一失败握手拒绝。
- **发放接口**：`CertificateIssuer` trait 为唯一发放入口，配置可替换：
  - `UnprovisionedIssuer`：未配给时失败关闭报 `CaNotProvisioned`，绝不自签冒充生产证书。
  - `StaticIssuer`：运维提供的 DER 材料（现有 `--cert-der`/`--key-der` 路径），人工配置通道。
  - `ca::CaIssuer`（2026-12-15）：自建 CA 在线签发，只持中间 + 根证书锚；根证书经 `ProductionTlsConfig.roots_der` 注入，transport 代码不改。
- **配置可替换**：`ProductionTlsConfig { server_name, pins, roots_der, crls_der }`。`roots_der` 为空时以被钉扎叶子为锚、pin 决定信任，且不得带 CRL（这条路径没有 CRL 签发者）。有 CA 根时链校验、CRL 吊销与 pin 三重把关：`crls_der` 至少一条，缺了直接拒绝建配置。
- **吊销（CRL + 可选 OCSP）**：根 CRL 覆盖中间、中间 CRL 覆盖叶子，由 `ca::CaAuthority::issue_crl` 与 `qfcore-ca crl` 签发，随根证书和钉扎同一配置通道下发，握手时不联网抓取。校验走生产客户端同一 rustls WebPKI 校验器：信任锚以下整链、未知吊销状态拒绝、过期 CRL 拒绝。被列入的证书拒绝，未列入且链与钉扎都通过的证书接受。钉扎不能豁免吊销。OCSP 由 `qfcore-ca ocsp` 离线签发（`issue_ocsp_response`），客户端把响应放进 `ocsp_der` 后由本库验签，不交给 rustls：rustls 0.23 仍不核验握手装订，装订字节被丢弃。`ocsp_der` 为空表示没配置 OCSP，不是 OCSP 通过，也不代替 CRL。配了 OCSP 时，叶子和中间都必须有窗口内的 good 响应；revoked 与 unknown 失败关闭，good 不能压过 revoked。
- **0-RTT**：生产配置与实验配置一致关闭（R-0）。
- **无测试密钥拒绝运行**：不变。三二进制仍须 `--test-keys`（开发模式门控）或真实材料，无材料拒绝启动；本模块不 mint 任何生产外观证书。

## 待执行

1. ~~定 CA~~ 已定版自建私有 CA（2026-12-15，`docs/PRODUCTION-TRUST.md`）；
   待站长在场执行仪式生成真实根/中间/叶子。
2. ~~证书轮换与 pin 更新流程~~ 已实现 `ca::PinSet` 双 pin 重叠轮换；
   待随真实叶子首次发布演练。
3. 二进制接线：改走 `ProductionTlsConfig` + `CaIssuer`。
4. 客户端证书（mTLS）策略与账号权威的衔接，属账号线。
5. PEM 加载（现为 DER）按部署形态决定是否需要。

## 未验证

- 真实 CA 仪式与部署后链校验（仪式未执行）；库内根→中间→叶子链
  已由 rustls WebPKI 校验单测实测，pin 强制与配置拒绝已有单元
  测试，CRL 吊销（列入拒绝、未列入接受、未知状态与过期 CRL
  失败关闭）已有单元测试。QUIC 回环仍走实验身份但已协商正式
  ALPN。握手 OCSP 装订仍未核验（rustls 0.23 不校验该响应）；
  配置进 `ocsp_der` 的离线响应由本库验签，空集合不是通过。
