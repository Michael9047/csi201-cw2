# 实验课参考代码与 CW2 对照审查

> 更新：随后检查同学整理的 `lab_code.zip`，发现新增 `controller4.py` 包含 IDS 与自动缓解。下文对最初 8 个文件的审查仍有效，但“参考代码没有 IDS/缓解”的结论仅适用于最初目录；最新替换建议以文末 ZIP 补充审查为准。

审查日期：2026-12-05。范围：`Lab code for reference/` 中全部 8 个 Python 文件、当前 `Codes/` 对应模块，以及 `Coursework II.pdf` 的 Tasks 1–5 和提交要求。

## 结论

老师代码适合成为课程实现的基础，但不是可以直接替换 CW2 的完整解答。建议下一版明确以这些实验示例为基础适配课程拓扑与策略，再加入 CW2 特有的检测、缓解和集成评估。当前版本在 Ryu/Mininet 的基本机制上与示例一致；文件拆分、流量程序的调用方式和 TCP 流量语义差异较大。

“最好用上课代码”来自本次用户转述的实验课说明。书面任务书第 2 页明确允许 Task 1 使用实验课的基础学习交换机验证连通性；Task 2 要用小组开发的控制器替换；第 6 页要求能够解释所有提交代码，并允许清楚说明的额外 Python 文件。书面要求并未要求示例逐行不变，也没有说明源代码相似度标准。

本次只审查，未替换课程实现、未变更既有测试数据。8 个参考文件均通过 Python AST 语法解析；这不代表 Mininet/Ryu 环境中的运行验收通过。原始参考文件未改动。

## 文件对应关系

| 参考文件 | 内容与现状 | 适配到 CW2 的用途 |
| --- | --- | --- |
| `controller.py` | `LearningSwitch`；OF1.3、永久 table-miss、每交换机 MAC 学习、未知目的洪泛、已知目的下发 priority=1/idle_timeout=5、PacketOut | Task 1 基础连通验证；Task 2 学习交换机的基础 |
| `controller2.py` | `PolicyLearningSwitch`；三主机地址，连接时预装 h2→h3 的 priority=100 DROP，IPv4 转发使用 IP 匹配 | Task 2 策略扩展的参考；须替换为任务书 h6→h7，补上当前包拒绝处理 |
| `controller3.py` | `MonitoringSwitch`；学习交换机和监测合在一个 RyuApp；2 秒轮询；datapath 生命周期管理；xid 关联、multipart 拼接、flow/port 都完整后处理；每端口 CSV、计数差分/速率 | Task 3 监测的主要基础；它没有继承 controller2 的策略，也没有 IDS |
| `topology2.py` | 1 交换机、3 主机、自动 MAC；显式创建 Mininet、RemoteController 和 OpenFlow13 交换机 | 早期建网示例；不如固定地址版本贴合 CW2 |
| `topology3.py` | 1 交换机、3 主机，创建主机时固定 IP/MAC | Task 1 最适合作为改写起点的拓扑示例 |
| `topology4.py` | 与 topology3 相同的固定地址和拓扑，输出更简洁 | 可作为 topology3 的精简替代；不是 4 交换机版本 |
| `traffic_generator.py` | Lab 10；命令行 `--dst --type --rate --duration --port`；ICMP 循环 ping；TCP 每次新建连接、发送短消息并关闭 | Task 3 主机内流量生成的基础；提高新连接尝试率可用于 Task 4 |
| `plot_results.py` | pandas + matplotlib，读取老师 CSV；按交换机/端口画 packet rate、throughput，按交换机画 active flows | Task 3 绘图参考；须补/明确 traffic volume 图及输入 schema |

文件名是实验阶段示例，不能把 controller3 当作同时包含 controller、controller2 所有功能的最终控制器。参考目录没有 `monitoring.py`、`experiment.py`、IDS、缓解超时、`security_events.csv` 和五轮性能评估的完整实现。

## 直接照搬会影响 CW2 的问题

### 1. 广泛转发匹配会隐藏新 TCP 五元组（优先处理）

- `controller.py:156–171` 和 `controller3.py:255–269` 的已知目的转发主要匹配 `in_port + eth_dst`。
- `controller2.py:267–281` 增加 IPv4 源/目的地址，但仍不匹配 TCP 源/目的端口。
- 这些规则存在期间，同一路径上的后续 TCP 新连接可直接匹配交换机已有规则，不再触发 table-miss。持续流量还会不断刷新 5 秒 idle timeout。
- 因此，仅在此基础增加 Packet_In 计数，不能完整观察 Task 4 要求的不同 TCP 五元组；仅看这样的流表统计也无法恢复每个 TCP 连接。
- 当前 `Codes/controller.py:79–99` 对 TCP 加入 `ip_proto/tcp_src/tcp_dst`，这项扩展应保留。每源计数、跨交换机去重、初始 SYN 筛选以及统计样本佐证也不是老师示例现成提供的功能。

### 2. 教师监测 CSV 缺少 CW2 必需的 flow duration

- `controller3.py:60–71` 的 CSV 字段没有流持续时间，处理流表时只统计非 table-miss 项数量（453–463 行）。
- Task 3 第 4 页要求至少包含 timestamp、switch identifier、packet count、byte count、flow duration、active flows。
- 端口 packet/byte 计数不能代替 flow duration。适配时应从 flow stats 加入 `duration_sec/duration_nsec`，并说明保留逐流值还是汇总值。
- 当前 `Codes/monitoring.py:134–140` 已记录平均流持续时间及流/端口计数，不能迁移时删去。

### 3. 老师 TCP 程序与当前正常 TCP 的语义不同

- 教师 `traffic_generator.py:39–76`：每个事件都新建 socket、connect、发送短消息、关闭。因此低/高速率 TCP 都是新连接流量。
- 当前 `Codes/tcp_tools.py:40–55`：正常 TCP 使用一个持续连接，每次写入 1024 字节；58–85 行另设新连接尝试模式。
- 两者都可以产生 TCP，但 `rate` 分别对应新连接事件和应用写入次数。已有数据不能在改实现后继续按同一流量定义解释。
- 教师程序是主机内 CLI，没有 `--src`：从 Mininet 的指定主机执行即选择源。例如它的 `--type tcp` 接口与当前程序的 `--mode tcp` 不兼容。当前程序还会创建整张拓扑，不能当成同一个主机内脚本直接互换。
- 教师脚本不启动 TCP 服务器，正常连接实验必须在目标主机另外提供监听服务。当前服务生命周期管理可保留为集成层扩展。

### 4. 教师流量调度与错误处理只适合基础示范

- ICMP 的单次 ping 和 TCP 的连接操作结束后才 `sleep(1/rate)`（19–34、49–74 行），实际周期是操作耗时加休眠，尤其目的不响应时会显著低于请求速率。
- `rate=0` 会除零；负值可能导致负 sleep；未拒绝 NaN/Infinity 等非法数值。
- TCP 捕获所有普通异常后静默继续（68–70 行），`count` 仍递增；“Generated events”代表尝试事件数，不能解释为成功连接或成功交付数。异常路径也没有保证 socket 及时关闭。
- 当前单调时钟、正有限参数检查、明确区分成功/尝试、上下文管理和错误退出码应保留；不能为了贴近示例恢复这些不足。

### 5. 策略示例缺少 Packet_In 路径上的显式拒绝

- `controller2.py:149–181` 连接时预装拒绝规则，正常情况下交换机直接丢弃目标流量。
- 但 Packet_In 中 denied pair 的条件只阻止安装 forwarding rule；随后仍构造 PacketOut（约 257–307 行）。若策略规则被删除或未有效存在，而拒绝流量进入该处理器，当前包仍可能被转发。
- 这是防御性缺口，不表示正常启动时已证明发生绕过。适配时应在识别 h6→h7 后安装/重申 DROP 并立即 return。当前 `Codes/controller.py:176–185` 已这样处理。

### 6. CSV 和绘图定义不能混用

- 教师每个物理端口一行，`active_flows` 在同一交换机不同端口行重复；其绘图已先按 `(time_s, dpid)` 去重（`plot_results.py:66–69`）。直接对所有行求和会把流表项放大。
- 教师 `throughput_bps` 是该端口 RX+TX 字节差分乘 8 再除实际时间；不是当前代码的物理端口 RX 字节增量之和，也不是端到端有效吞吐。
- 教师生成 packet rate、throughput、active flows 三图，但任务书要求 active flows 和 traffic volume。使用 throughput 图时不能直接把 bps 轴改名 bytes；需要单独定义/生成体积图。
- 当前 `plotting.py` 读取每交换机每完整样本一行，schema 与教师版本不兼容。迁移时须同步监测、绘图、论文图表和证据。

## 与当前版本一致的基础及有意义的差异

一致的机制包括 RyuApp/OF1.3、SwitchFeatures、Packet_In、每交换机 MAC 表、table-miss、FlowMod/PacketOut、5 秒学习规则 idle timeout、flow/port requests、xid、多段响应、计数差分和 CSV。当前实现并没有使用另一套 SDN 技术。

但机制相同不能证明当前代码确实由老师代码修改而来：当前版本先于本次参考文件审查，不应在论文中倒写来源。后续实际重构应建立清楚的“课程示例 → 适配修改 → CW2 新增功能”对应关系，并标明参考来源。

| 差异 | 老师版本 | 当前版本 | 建议 |
| --- | --- | --- | --- |
| 拓扑 | 1 交换机/3 主机，/24 | 3 交换机/8 主机，任务书 /16 地址 | 保留任务书网络；可改为教师 topology3 的显式建网风格 |
| 控制端口 | 6653 | 默认 6633 | 两者数值差异本身不是错误，启动控制器与 RemoteController 必须一致 |
| 转发优先级 | 1 | 10 | 数值本身不必照搬；保持 DROP 高于转发、table-miss 最低 |
| 策略 | h2→h3，启动时预装 | h6→h7，Packet_In 拒绝并下发 | 按任务书地址/语义适配，保留首包拒绝 |
| 应用划分 | controller3 同时安装转发、轮询 | controller + monitoring，两应用协作 | 只保留一个转发/table-miss 所有者和一个轮询所有者，不能把 controller3 原样一起加载 |
| 样本边界 | 每交换机 flow/port 都完整后写端口行 | 所有交换机完整后生成统一样本 | 教师 xid/multipart 思路可直接作为基础；保留明确样本/session 标识和缺失样本处理 |
| 计时 | 监测使用 monotonic，流量使用 time.time | 核心时序使用 monotonic | 保留单调时钟，不因改风格回退 |
| 评估与缓解 | 不提供 | 独立网络重置、五轮表、Barrier/Error/timeout、恢复检查 | 属于 CW2 必需扩展；变更核心逻辑后需重跑受影响验收/性能实验 |

教师监测第一次样本把 rate 设为 0 作为基线；当前第一次从零计数计算 delta。二者都应在论文中解释启动样本含义，不能把两种时间序列直接拼接。

教师 `plot_results.py` 额外依赖 pandas。老师提供了此脚本不等于已经确认学校镜像安装 pandas；是否安装仍需检查。当前 csv+matplotlib 绘图可以保留，没有必要只为复刻示例引入 pandas。

## 建议后续修改顺序

1. 保留 v0.2.0 作为已测基线，先做独立重构版本，不覆盖或重命名原始实验课文件。
2. 以 topology3 的固定地址示例改为课程三交换机八主机拓扑，并保留就绪等待与可靠清理。
3. 以基础学习交换机与 controller2 的策略结构整理 controller.py；将五元组匹配、首包拒绝、IDS、定时缓解与确认作为清楚标注的扩展。
4. 从 controller3 提取监测流程到任务书要求的 monitoring.py；不重复安装转发/table-miss；保留 flow duration、完整样本与跨交换机去重所需数据。
5. 将教师流量程序作为主机内工作程序的起点，统一参数名称和语义，加入校验、调度、服务启动及必要的成功/失败记录。由 experiment.py 负责选源主机和调用，不在每个主机内再建网络。
6. 重新接通绘图与集成实验，核对学校运行方式；重跑受影响功能和五轮测量，再更新论文中流量定义、源代码说明、数据与版本号。

上述为审查后的修改建议，本次尚未执行重构。老师参考代码的原始内容及来源应保持可追溯；若之后选择保留现有实现结构，也需要能清楚讲解每个扩展为何存在。

## ZIP 补充审查：新增 IDS 代码

归档：用户提供的同学整理版 `lab_code.zip`。SHA-256：`46b92f40dbabd71c7de250d90dfaad61d893472a79a52002e992a022e45ff7b8`。

ZIP 内共 12 个 Python 文件；其中 10 个与原参考目录文件逐字节一致，包括两份重复的基础 controller 和两份重复的 traffic generator。只有以下两份为新增文件，已原样加入参考目录，去除下载重复后缀，未改内容：

- `controller4 (1).py` → `Lab code for reference/controller4.py`，SHA-256 `6cf4aba40168ddc851130d845eebbe47882ce743f1949f2a322e8784ba517976`。
- `topology5 (1).py` → `Lab code for reference/topology5.py`，SHA-256 `eb161d28bbf1cce802cb9a12e07bab028b53cdf2b18966bc7c623736ef088d6a`。

同学整理版不能仅凭文件名证明作者和课程来源；复用时保留此归档来源，正式署名依据实际课件来源核对。此次没有执行参考程序或改动 `Codes/`。

### controller4：实质新增，建议成为最终控制器的主要基础

该文件定义 `IDSController`，默认检测间隔 5 s、阈值 5 flows/s、缓解 hard timeout 10 s、转发 idle timeout 5 s。参数均可修改，任务书没有要求必须采用当前代码的 2/20/30 数值。

| 新参考代码位置 | 可替换当前 CW2 部分 | 需要保留/补充的课程适配 |
| --- | --- | --- |
| `add_flow()`，70–109 行 | `Codes/controller.py:add_flow()` | 已含 DROP、hard timeout、xid；老师返回 xid，当前返回 FlowMod 对象，必须同步修改调用接口 |
| `packet_in_handler()`，193–377 行 | 当前控制器中的解析、MAC 学习、输出端口选择、五元组匹配和 PacketOut；可作为 `_build_match()` 的主要代码来源 | 保留 LLDP/空包处理；合入 controller2 的 h6→h7 策略与首包拒绝 |
| 五元组集合，239–265 行 | 当前 `_observe_syn()` 的基础五元组构建及去重 | 限定面向 h7 的初始 SYN，排除响应方向和已被策略拒绝的流量；跨窗口重传/重复的处理明确保留 |
| `_ids_monitor()`，382–466 行 | 当前 `_stats_sample()` 中按源计数、实际间隔除法、严格大于阈值的判断，以及 `_trigger_alert()` 的告警基础 | 改为与监测完整样本对接，不另起不相关的统计时间窗口；保留统计佐证、样本标识和安全 CSV |
| `_mitigate()`，471–522 行 | 当前 `_trigger_alert()` 的 DROP 下发和 `_barrier()` 的确认请求 | DROP 加目标 h7 的匹配；避免在有效缓解期内重复下发重置 hard timeout |
| `barrier_reply_handler()`，531–574 行 | 当前 `_barrier_reply()` 的事务匹配与时间差基础 | 老师逐交换机确认；当前五轮指标需等待所有目标交换机确认后记录一次总体结果 |
| `error_msg_handler()`，583–604 行，以及 pending 清理 | 当前 `_error()`、`_fail_mitigation()` 和 watchdog 的部分基础 | 保留统一失败记录、断连判定、及时超时处理和跨拓扑状态清理 |

该版本还明确按非 TCP IPv4 协议、非 IPv4 EtherType 分别匹配，避免用宽泛的非 TCP 转发规则绕过 TCP 五元组观察。这使上一轮“仅保留我们自己的五元组匹配”的建议发生变化：现在可以实际沿用 controller4 的对应代码。

### controller4 仍不能原样替换的原因

1. 239 行对所有 TCP Packet_In 计数，未限定 SYN 或目标 h7。服务器返回方向也会被作为 h7 发起的独立五元组计入；达到阈值时存在误判服务器的风险。
2. `_ids_monitor()` 每个窗口清空集合；同一五元组在后续窗口再次出现时可能被重新当作新流。它在同一窗口用集合避免多交换机重复，但不提供跨窗口的去重保留策略。
3. 没有 FlowStats/PortStats 采集，也没有用 Task 3 统计辅助检测。Task 4 要求 Packet_In 与统计共同使用，仍需与 controller3 提取的 monitoring 模块集成。
4. DROP 只按源 IP 匹配（478–481 行），会阻断该源去所有 IPv4 目的地。若沿用当前选择性阻断行为，必须增加 `ipv4_dst=h7`。
5. 日志逐交换机记录 Barrier 时间，没有总体确认状态，也不生成 `security_events.csv`、结果表或五轮评估。
6. 无已缓解源的到期状态管理；每个窗口再次检测到源时会重新调用 `_mitigate()`，可能重置 DROP 有效期。按需加入当前缓解期去重与恢复验证。
7. 断开交换机时清理 MAC/pending，但没有清空 `new_flows` 和重置检测窗口等全部实验状态。五轮独立网络实验需要补齐隔离逻辑。
8. 确认请求超过 30 s 才在 IDS 循环中清理，而默认 DROP 只存在 10 s；这只是示范性超时处理，不能直接当作有效安装及恢复的完整证明。

### topology5：没有新的网络功能

仍为 1 交换机、3 主机、固定 IP/MAC、6653 控制端口。与原 topology4 比较，去除注释和 `info()` 输出后的 AST 完全相同。仅增加注释、MAC/OF1.3 等信息输出，可不用，仍选 topology3 作为 CW2 拓扑起点。

### 更新后的最小复用来源

**topology3（建网）+ controller4（基础转发、五元组、IDS、临时缓解和确认）+ controller2（IPv4 策略）+ controller3（监测部分）+ traffic_generator + plot_results。**

基础 controller 保留用于 Task 1 无策略连通验证即可；controller2/controller3 中与 controller4 重复的学习交换代码不再重复取用；topology2/4/5 不必纳入最终实现。实验集成、五轮指标、服务端、统计联动、安全 CSV、整体确认及状态隔离仍需自行扩展。
