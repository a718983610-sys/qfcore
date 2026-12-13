# 多屏热插拔：本机受控实验

仅在获准的物理 Windows 实验机、普通用户可见交互会话执行。不要在远程桌面、无人值守服务或个人设备上采集。这里不抓屏、不录音、不注入输入、不监听后台事件。若没有可插拔副屏，记 NOT_RUN，不要填造数据。

1. 检出待验证提交，记完整 SHA。使用扩展显示模式，固定主副屏的位置和缩放；在本机“显示设置”核实至少两台，副屏不是主屏。
2. 三次各自**新开**普通 PowerShell 进程运行下面的脚本，避免显示枚举缓存。将输出写在仓库外已存在的私有临时目录。不要关闭系统脚本策略来运行。
   - 初始稳定后：指定 phase 为 `before`。
   - 物理拔掉一台非主屏，不改变其余配置，等待显示设置稳定：`removed`。
   - 接回同一副屏及同一接口，等待布局恢复：`restored`。如系统自动改为复制模式、改变主屏或重排布局，保留原始文件；标记不满足本受控用例的条件，不能改写记录。
3. 以各自的阶段和输出文件替换占位；工具只写一份无个人标识的 JSON，拒绝覆盖。示例从仓库根执行：
   ```powershell
   $sha = (git rev-parse HEAD).Trim()
   .\tools\display-hotplug\snapshot.ps1 -Phase before -Candidate $sha -OutputPath C:\LabEvidence\before.json
   ```
4. 读取三份文件，验证相同提交、时间严格递增、恰好少一台、其余布局不变及恢复后集合相同；枚举顺序无关：
   ```text
   python tools/display-hotplug/validate.py --candidate <SHA> before.json removed.json restored.json
   ```
5. **分两栏记录。** 工具只验证一次操作员标记的 OS 快照序列，不证明实物拔插、产品运行或硬件身份；另由实验员记录设备类型、操作顺序与同一候选产品实际结果，勿记录序列号、屏幕内容或账号。若没有已获准且可用的产品真机验收入口，产品项保持 NOT_RUN。WinForms 进程坐标不是逐屏真实 DPI 的证明；混合 DPI 单列实测，不能用该工具关闭。
6. 产品验收至少区分三阶段列表和选择状态、在副屏移除时明确失效且不误选其他屏、重新插入后重新枚举而不盲复用旧编号。按 [显示兼容设计](DISPLAY-COMPAT-v1.md) 对照；OS 判定通过但任一产品项未观察到，不得写“热插拔全绿”。

合成验证（无需接触真实显示器）：`python -m unittest discover -s tools/display-hotplug -p test_validate.py`。合成回归、真机 OS 拔插、同提交产品验收三个结果独立记分。
