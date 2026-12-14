# Production TLS（生产 TLS）

状态：2026-12-14（蜘蛛网 D-09 对齐）。接口与强制已落地于
`qfcore-transport::production` 库内；**暂无正式 CA**，真证书等产品侧
定 CA 后接入，不伪造。

## 接线现状（勿高估）

- `ProductionTlsConfig` / `CertificatePin` / `CertificateIssuer` /
  `UnprovisionedIssuer` / `StaticIssuer` 目前**库外零引用**：三个
  二进制均未调用生产 TLS 模块，仍走 `TestTls`（实验身份 +
  `--server-cert-der` 钉扎服务器证书）。「已落地」只指库内实现与
  单元测试，不指二进制已切换生产 TLS。
- 因此生产 TLS 的真实状态是：库就绪、未接线、无 CA。接线（二进制
  改走 `ProductionTlsConfig` + issuer 供应）与定 CA 同属正式资格
  未关项，完成前不得宣称生产 TLS 已启用。

## 已落地

- **ALPN 正式值**：`qfcore/1`（QFCORE-ADR-018 冻结值）为全仓唯一协商值，`qfcore_transport::PRODUCTION_ALPN`。实验值 `qfcore-test-v1` 已退役，仅保留常量供负测证明不再协商。
- **证书钉扎**：`CertificatePin` = 叶子证书 DER 的 SHA-256 指纹，配置形态 64 位 hex。生产客户端配置必须带至少一个 pin，空 pin 直接拒绝建配置；校验为 WebPKI 链校验 **加** pin 强制匹配，任一失败握手拒绝。
- **发放接口**：`CertificateIssuer` trait 为唯一发放入口，配置可替换：
  - `UnprovisionedIssuer`：当前现实（无正式 CA），失败关闭报 `CaNotProvisioned`，绝不自签冒充生产证书。
  - `StaticIssuer`：运维提供的 DER 材料（现有 `--cert-der`/`--key-der` 路径），CA 定版前的人工配置通道。
  - 产品侧定 CA 后新增一个 issuer 实现并通过 `ProductionTlsConfig.roots_der` 注入信任根，transport 代码不改。
- **配置可替换**：`ProductionTlsConfig { server_name, pins, roots_der }`。`roots_der` 为空时以被钉扎叶子为锚、pin 决定信任；有 CA 根时链校验与 pin 双重把关。
- **0-RTT**：生产配置与实验配置一致关闭（R-0）。
- **无测试密钥拒绝运行**：不变。三二进制仍须 `--test-keys`（开发模式门控）或真实材料，无材料拒绝启动；本模块不 mint 任何生产外观证书。

## 待产品侧

1. 定 CA（自建私有 CA 或公共 CA）并给出根证书与发放流程，接入新 `CertificateIssuer`。
2. 证书轮换与 pin 更新的发布流程（双 pin 过渡期）。
3. 客户端证书（mTLS）策略与账号权威的衔接，属账号线。
4. PEM 加载（现为 DER）按部署形态决定是否需要。

## 未验证

- 真 CA 链校验路径（无 CA 无法实测）；pin 强制与配置拒绝已有单元测试，QUIC 回环仍走实验身份但已协商正式 ALPN。
