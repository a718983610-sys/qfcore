# 账号权威绑定（P0-01 适配层）

决定（2026-12-15）：账号会话令牌校验对接 QFRemote 账号体系的适配层落地；
无真实服务端时失败关闭，实验室实现保留。

## 形态

- `SignedTokenAccountAuthority`（`crates/qfcore-server/src/account.rs`）：
  QFRemote 账号服务签发的会话令牌在本地验签，钉扎 Ed25519 公钥（kid 索引，
  可轮换 `pin_key`/`unpin_key`）。无钉扎钥匙、未知 kid、签名不符、过期、
  撤销，一律拒绝；无回退身份、无网络调用。
- 令牌格式：`canonical_claims || ed25519_signature(64)`，hex 编码，
  上限 16 KiB。claims 含 kid、token_id、account_id、session_id、
  issued/expires（unix 秒，issued 容忍 60 秒时钟偏差）、设备绑定表
  （上限 256 条，每条 device_id + 能力天花板，proto 编号）。
  非规范编码（重编码不逐字相等）拒绝。`automation.execute` 天花板
  恒被剔除，永不授予。
- 设备绑定：绑定只对经本适配层认证过的会话生效；注册表
  `SessionAuthorizer` 接缝同样只认已认证会话的签名天花板。
- 撤销联动：`revoke_account` / `revoke_session` / `revoke_token`
  立即失效并清除会话绑定，同时触发 `AccountRevocationHook`
  （服务器接线到 `ServerHandle::revoke_account` 拆活会话）。
- 发行侧 `issue_account_token` 仅供测试/实验室与格式对齐；
  生产发行留在 QFRemote 账号服务，不在本服务器。
  保管 CLI `qfcore-account`（`keygen` / `issue` / `show`）把同一
  签名格式放到操作员手里：私钥 0600、不覆盖、默认拒绝写进 git
  工作树；`show` 只解析、不验签；`automation.execute` 拒绝发行。
  该工具不关闭 P0-01。

## 诚实边界（勿高估）

- 适配层就绪 ≠ 生产接通：服务器可用 `--account-pubkey kid:hex`
  钉扎验签公钥，`AUTH_REQ` 携带的令牌在本地验签，账号取令牌内
  的 `account_id`（与自报不一致即拒绝）。未钉扎钥匙时令牌全拒，
  不会退回自报账号。令牌发行与撤销推送仍在 QFRemote 账号服务，
  本服务器不发起网络调用。设备准入仍走原来的 authorizer，
  令牌绑定不代替门禁。P0-01 正式资格仍待真实服务端联调与总裁决
  确认，不因本接线自动关闭。
- `LabAccountAuthority` 实验室实现保留，口径不变。
