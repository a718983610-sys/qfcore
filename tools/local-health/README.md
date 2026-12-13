# 离线健康快照摘要
从仓库根目录执行 `python3 -I tools/local-health/summary.py < snapshot.json`。输入为
`crates/qfcore-protocol/src/diag.rs` 的 HealthSnapshot JSON，不是日志或诊断包。
标准输出仅含运行时间、设备在线数及总数、活动会话、连接总数、会话开闭数、队列丢弃及拒绝总数。
不输出错误码维度、版本、标识符或任意未知字段。不联网、不订阅、不写文件。失败时退出码 2、标准输出为空；
不打印原文。上限 64 KiB。非负整数计数不可超过 u64；工具不校验计数的真实性，聚合输出亦非匿名保证。
测试：`python3 -IB tools/local-health/test_summary.py -v`。

## 长期增强逐项核对
基线 feat/k-integration @ 168319383de0c89a848d3a794a2aba6584414db3。
下表区分基线证据与下一项验收，不以文档、接口或模拟代替产品实测。

|方向|可定位的基线证据|下一项可验收结果|
|---|---|---|
|更多编码|crates/qfcore-agent/src/codec.rs 的编码接口；docs/MEDIA-PIPELINE.md|用同一合成图样对每个实际后端编解码，记录格式、回退及误差。|
|弱网自适应|协议 weaknet.rs 的种子故障模型|以相同丢包、抖动和带宽阶梯分别比较启停自适应后的恢复时间。|
|低功耗|docs/RESOURCE-BUDGET.md 的预算不是功耗实测|固定机型与亮度，比较空闲和同一负载的瓦时及帧率。|
|协作旁观|docs/SESSION-AUTHORIZATION-v1.md 的会话权限是基础，不是多人旁观验收|先验证只读角色不能输入、撤权后不得继续访问。|
|多目标工作台|控制端 product.rs 与服务端 registry.rs 提供产品及设备相关入口|用合成 A/B 状态验证焦点切换、隔离和退出清理。|
|外设数据|docs/DISPLAY-COMPAT-v1.md 针对显示；不能代表任意外设已支持|列出受支持类型；用合成描述符验证未知类型拒绝和能力协商。|
|多节点|docs/TRANSPORT-RELAY-SELECTION-v1.md 记录选路约定|用离线状态样本检查节点失效和恢复时的选择，不据此宣称真实故障转移。|
|安全 SDK|docs/QFCORE-IPC-SECURITY-v1.md 与协议授权模块|明确版本化接口，以拒绝优先、撤销及审计脱敏的契约测试验收。|
|高级 AI 工具|docs/QFCORE-AI-001.md 提供边界而非所有工具的运行回执|先以合成输入验收只读建议、权限不足时拒绝、无执行副作用。|
|可观测性平台|diag.rs 有快照与计数器；本件新增离线字段白名单摘要|复核指标语义并建立定期离线对比。未搭建平台、网络采集、告警或长期存储。|
