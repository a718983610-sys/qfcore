# 部署手册：隔离构建与候选验收

**交付目标是可追溯的实验室候选，不是上线服务。** 不覆盖正式 QFRemote，不导入生产账号、设备或签名材料。本页不安装后台服务，不开放网络端口。

## 准备一份干净的源码

从维护者认可的 `feat/k-integration` 提交建立独立工作副本，记录完整提交；如有本地更改，用另外的工作目录，不丢弃别人的修改。比较各端结果时要用同一提交，而非同名分支的不同时间点。仓库根目录应有 [Cargo.lock](../../Cargo.lock) 和 [workspace 清单](../../Cargo.toml)。

在实验机记录版本与工作目录状态：

```text
git rev-parse HEAD
git status --short
rustc --version
cargo --version
protoc --version
```

按[仓内 CI](../../.github/workflows/ci.yml)的固定版本准备 Rust、rustfmt、clippy、protoc 和 Python。Windows 使用相应的 MSVC 工具链。依赖预置应来自可信分发渠道；缺依赖时保留错误，不改锁文件或降低校验来换取成功。

## 在本地构建模拟器

以下从仓库根运行；Windows 可将首行的 python3 换为 py。使用独立构建目录以便区分候选。

```text
python3 scripts/verify_layout.py
cargo fmt --all -- --check
cargo build --locked -p qfcore-sim
cargo run --locked -p qfcore-sim
```

第一步只检查布局与有限的源码隔离条件。后两步只构建、运行模拟器；不会产生整套安装验收结论。若需要完全离线构建，先由维护者准备与 Cargo.lock 匹配的依赖缓存，再给这两条 cargo build/run 命令加 `--offline`；缓存缺项应记“未运行”，不是通过。

## 交接与回退

- 附提交、树、OS/架构、工具版本、命令、退出码、预期与实际输出。标明哪些仅编译、哪些真实运行、哪些跳过。
- 正式候选还需同提交的各平台 CI 和[发布清单与签名规则](../RELEASE.md)；macOS 编译任务不证明真机功能。核对文件大小和 SHA-256 不能取代可信来源、签名及安装测试。
- 隔离模拟不修改现役产品；失败时停止试用并保留证据，回到上一份已验证的独立副本。不删除身份目录、配置、回退材料或他人的分支。涉及正式生产切换前，先独立验证升级及恢复；没有完整记录不要切换。
