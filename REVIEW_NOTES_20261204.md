# CW2 v0.1.0 功能完整性与功能性审核

> 历史基线审核：本文保留 v0.1.0 的问题与原始观察。后续 v0.2.0 的修复状态及验证见 `FIXES_20261204.md`；不要把下文历史结果当作修复后的状态。

审核日期：2026-12-04（Asia/Shanghai）
基线：`6d811aa107cdf776498dc517ba9200848cf1e3c3` / `v0.1.0`
范围：`Codes/` 全部七个 Python 文件、环境脚本、运行文档，与任务书 Task 1–5 逐项核对。

## 结论

当前版本已经具备可运行的 SDN 平台骨架，Task 1 与 Task 2 的核心功能实测通过；Task 3–5 仍有影响功能正确性和评分证据的缺口。不能将“脚本执行结束”视为“全部要求完成”，也不能把当前五轮 CSV 直接作为最终报告的正式测量结果。

最应优先处理的是：IDS 攻击源误归因、监控重复统计、统计数据未参与 IDS 决策、缓解响应时间测量终点错误、流量参数不生效，以及失败结果没有正确向外报告。

本次未修改七个实现文件、环境配置或已有 Git 提交，未向 GitHub 推送修改。审核脚本和实测原始数据放在被 Git 忽略的 `vm/evidence/audit-20261204/`；本文件是本地新增审核报告。

## 审核方法和环境

- 依据本地 `Coursework II.pdf` 第 1–5 页的主机表、拓扑图、Task 1–5；第 6–8 页用于核对文件和环境要求。Fig. 1 已进行渲染目视核对。
- 所有源码均已阅读并核对接口、调用链和参数传递。
- 在 Lima `cw2` 中使用 Ubuntu 24.04.5 ARM、Python 3.12.3、Mininet 2.3.0、OVS 3.3.9、Ryu 4.34。
- 在独立目录 `/home/lima.guest/cw2-audit-20261204` 使用未修改源码副本，避免污染日常 `~/Codes` 的实验数据。
- 先运行原版 `experiment.py --runs 5`，包括一次功能验证及原版五轮循环；随后每个逐项场景均使用新的控制器进程和拓扑。
- 补充受控 Packet_In、统计回复和失败输出复现；这些受控检查与真实网络结果在下文分别注明。
- 最后核对全部源码 SHA-256 与基线一致。测试拓扑和临时控制器均已清理，Ubuntu VM 保持运行。

学校镜像尚未取得，因此本次不证明 `CSI201-Default.ova` 中的执行兼容性；这是已约定的后续移植验证范围。

## 逐项要求覆盖

| 任务要求 | 实现与实测结论 | 状态 |
|---|---|---|
| T1：1 控制器、3 交换机、8 主机、Fig. 1 链路 | 主机到交换机、s1–s2–s3 链路全部吻合 | 通过 |
| T1：全部固定 IP、MAC、/16 | 八个主机逐个核对 Table 1，全部一致 | 通过 |
| T1：OF1.3、远程控制器连接、转发规则 | 三台交换机均连接，协议及转发规则可见 | 通过 |
| T1：全网连通 | 基础 Ryu 学习交换机下，56/56 探测成功 | 通过；启动需等待，见 R10 |
| T2：按交换机学习 MAC、处理 Packet_In | 源码实现完整，日志及实际流表验证 | 通过 |
| T2：h1–h5→h7 允许 | 五台授权主机全部逐个验证，均 3/3 成功 | 通过 |
| T2：h6→h7 拒绝，h6→非保护主机允许 | h6→h7 为 0/3；h6→h1 为 3/3；priority=30 DROP 可见 | 通过 |
| T2：动态转发/策略 idle_timeout=5 | 流表可见；空闲后被测 IPv4 转发条目过期 | 通过 |
| T2：table-miss 不过期 | 等待动态规则过期后，三台交换机仍保留 priority=0 | 通过 |
| T3：ICMP、普通 TCP、高速 TCP | 三种模式能产生流量；原始 ICMP CLI 本次 10/10 成功 | 基本通过 |
| T3：速率、时长、目标、端口可配置 | 端口和 TCP 整数时长有传递；速率/ICMP 参数/目标处理不完整 | 未完整，见 R05、R08、R09 |
| T3：定期采集全部交换机流及端口统计 | 请求和回复处理均存在；CSV 覆盖 dpid 1、2、3 | 已实现 |
| T3：CSV 的必要字段 | 时间、交换机、包/字节数、平均流时长、活跃流数及端口统计均有字段 | 字段齐全，数值有错，见 R02 |
| T3：两张带标签图表 | 可生成，但活跃流图继承重复计数；流量图口径需说明 | 部分通过 |
| T4：五元组识别、去重、可配置周期与阈值 | 五元组缓存及跨重复 Packet_In 去重存在；周期=2s、阈值=20 可配置 | 结构已实现 |
| T4：结合 Packet_In 与 Task 3 统计计算速率 | 统计只存入 active_flows，实际决策从未使用 | 未满足，见 R03 |
| T4：源速率和攻击源识别 | 双向全网计数后归给单一源；混合场景实测误判 h7 | 不通过，见 R01 |
| T4：低速无告警、高速告警 | 1 conn/s 无告警；50 conn/s 触发告警；12 conn/s 记录为 24 directed flows/s | 极端样例通过，口径/归因有错 |
| T4：高优先级 DROP、合法通信、有限超时恢复 | 独立高速场景 priority=40、hard_timeout=30；h8 0/3，h1 3/3；过期后 h8 3/3 | 基本闭环通过 |
| T4：security_events.csv 必要字段 | 时间、源 IP、测得速率、阈值、动作存在 | 已实现；内容依赖 R01 |
| T5：一次集成功能验证 | 原版流程走完，但验证条件、失败判定和退出码不可靠 | 未完成可靠验收，见 R06、R07 |
| T5：五轮、四指标、均值 | 原版五轮循环和 CSV 都生成；缓解时间不是要求的生效时间 | 结构存在，结果不可直接提交，见 R04 |
| T5：独立运行 | 单个 net 和控制器复用；没有每轮重置/标识或独立性说明 | 待完善，见 R12 |

## 发现的问题（按优先级）

### R01 [P1] IDS 把全网双向总速率归到单一源，实测可误判服务器而未阻断 h8

位置：`Codes/controller.py:153–162`、`211–220`、`233–242`。

`new_flow_total` 统计所有方向、所有源和目标的首次 TCP 五元组，包括 h7 的回包；检测用该全局总量除以周期。随后选择出现次数最多的源，并把全局速率作为这个源的告警速率，还对该源安装 DROP。

真实网络复现：

- 只有 h8 以 12 connections/s 发送时，日志记录 `source_ip=10.0.3.99, measured_rate=24.00, threshold=20` 并阻断。
- 正常 h1 TCP 与 h8 12 connections/s 同时存在时，记录 `source_ip=10.0.3.40, measured_rate=24.50`，安装 `DROP 10.0.3.40 -> 10.0.3.40`。
- 此时 h8 的实际连通检查仍可通过，误归因导致缓解失效。

说明：一个 TCP 连接可产生两个方向的五元组，因此“12 连接/s 对应 24 个有向流/s”本身可以有统计解释；问题在于未明确统计口径，并把全网双向总速率当作单一源→h7 的速率。混合场景误选受保护服务器已经证明这不只是展示单位问题。

修复：明确以受保护服务的发起方向为检测范围，按源分别统计和比较；排除服务器应答方向或明确采用连接发起事件；不能用 global rate 配 top_src 的方式决定阻断对象。

证据：`results/medium/results.json`、`results/mixed/results.json` 及对应 `Codes/security_events.csv`；受控复现 `deterministic.py` 也得到相同攻击源误选。

### R02 [P1] 两个统计请求者的回复被同时累加，活跃流和流量统计重复

位置：`Codes/controller.py:208–210`；`Codes/monitoring.py:66–69`、`87–98`。

控制器和监控每 2 秒都发 FlowStatsRequest；监控没有使用 xid 区分本次请求，也没有将另一个请求者的回复排除。它对收到的所有回复直接 `+=`。

真实 OVS 复现：在每台交换机加入一条固定审核用非 table-miss 规则，等待其他动态规则过期。连续三个采样点，实际每台均为 1 条，CSV 每台均为 2 条；三台交换机的活跃流总数因此从实际 3 被画成 6。受控回复中，一个真实条目重复回复也被记录为两个。

修复：统一轮询入口，或按请求 xid/采样周期关联回复，并正确处理 multipart 完成标记。先修正原始数据，再重新画图和取证。

证据：`results/monitor/results.json`、`results/monitor/Codes/monitoring.csv`。

### R03 [P1] Task 3 的统计没有实际参与 IDS 的速率计算或决策

位置：`Codes/controller.py:193–201`、`203–224`。

FlowStatsReply 仅更新 `self.active_flows`。该字典在后续计算或判断中没有任何读取；所谓“corroborate with statistics”只是发出请求。实际触发只依赖 `new_flow_total / MONITOR_INTERVAL`，不符合 Task 4 明确要求的 “Using Packet_In events together with the OpenFlow statistics collected in Task 3”。

修复：设计并说明 Packet_In 新五元组与对应统计样本之间的联合验证关系，让采集结果确实参与算法；不能仅额外请求统计或补注释。

此项通过完整数据流静态审查确认；不应为了表面“用了统计”而把不同单位的 active-entry 数直接加进 new-flow rate。

### R04 [P1] 缓解响应时间记录的是异步发送调用耗时，而非阻断规则有效安装时间

位置：`Codes/controller.py:233–243`；`Codes/experiment.py:150–159`、`261–264`。

`mitigation_epoch` 在 `send_msg()` 后立即记录，没有交换机确认、错误检查或实际阻断确认。原版五轮最终 CSV 中缓解响应时间全部为 `0.0 s`；原始 epoch 的差值约为 0.000159–0.000186 秒，只能说明控制器完成了入队/发送调用，不能证明交换机此时已安装规则。

修复：以受影响交换机的 BarrierReply（配合 ErrorMsg 处理）或有界的实际阻断验证定义测量终点，并解释其精度；保存足够精度，不在写原始值时过早四舍五入。

[Ryu 官方 Barrier 文档](https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html#barrier-message)说明此消息用于确认相关操作完成。Barrier 仍是控制平面处理确认，若声称数据平面已实际阻断，还需相应验证和测量口径说明。

证据：`results/baseline/Codes/results.csv`、`results/baseline/Codes/security_events.csv`；受控假交换机不应用规则时，原函数仍立即写入 mitigation_epoch。

### R05 [P1] 普通 TCP 速率参数没有作用，ICMP 的速率/时长参数也未传递

位置：`Codes/traffic_generator.py:35–45`、`63–78`；`Codes/tcp_tools.py:50–65`。

普通 TCP 分支只传 destination、port、duration；发送逻辑固定每 0.1 秒发送 1024 字节。真实 CLI 分别设 `--rate 1` 与 `--rate 100`，`--duration 3`，两次都发送 30,720 字节。

ICMP 分支只使用 count，interval 固定 0.2；用户传入的 `--rate` 与 `--duration` 没有参与该分支。Task 3 要求的可配置发送速率未完整实现。

修复：先明确各模式速率单位（packets/s、bytes/s 或 new connections/s），实际传到发送端并控制节奏；按要求实现时长控制，参数不适用时应明确拒绝而不是静默忽略。

证据：`results/cli-tcp-rate1/cli.log`、`results/cli-tcp-rate100/cli.log`；受控调用确认参数未进入子进程命令。

### R06 [P1] 子进程/功能验证失败不会可靠传递，脚本退出 0 不能用于验收

位置：`Codes/traffic_generator.py:41–54`；`Codes/experiment.py:188–233`、`251–276`、`304–312`。

真实复现：设置 TCP `--dst 10.0.2.23` 后，子进程打印 ConnectionRefusedError，但 `traffic_generator.py` 仍正常退出 0。`Host.cmd()` 的字符串输出没有被检查退出状态。

集成功能验证仅打印布尔值；缺少监控 CSV 时仍打印“data accumulating”，没有核对存在、字段和有效数据。无告警时只是 `return`，主流程仍可以继续跑评测。受控输入让全网不通、策略失败、无监控和无告警同时出现时，函数仍无显式失败状态或异常。

评测的失败轮被写成 NaN 后仍进入均值计算，`_mean` 只排除 None、不排除 NaN；因此即使写出“average”行，也不代表得到五个有效结果。

修复：为每项验收设置明确条件和失败状态；读取子进程 returncode；失败必须非零退出或明确标记整次审核无效。正式评测应保留失败尝试并补足五个有效轮次，不能把失败轮当作完成。

证据：`results/cli-tcp-other-dst/cli.log` 与 `exit-code.txt`；`results/deterministic-results.json`。

### R07 [P2] 缓解验证条件过宽，部分丢包或错误目标的规则会被当作成功

位置：`Codes/experiment.py:50–55`、`75–86`、`178–182`。

`blocked = not ping_ok(...)` 把“未达到 0% 丢包”都当作完全阻断：3 发 2 收也得到 blocked=True。`drop_rule_present` 虽接收 dst_ip，但从未检查 nw_dst；只要源、优先级及 drop 动作匹配，即使 DROP 的目标是 h1，也会对“h8→h7 的 DROP 已存在”返回 True。

受控复现均已确认。这两个条件会掩盖 R01 类缓解故障。

修复：解析发送数与接收数，阻断要求全部测试包无法到达；规则检查必须精确匹配源、目的、优先级、动作及需要的有效超时。

### R08 [P2] 小数速率被截断为整数，0.5 会变成 0 并导致超长等待

位置：`Codes/traffic_generator.py:49–52`；`Codes/experiment.py:128–130`；`Codes/tcp_tools.py:74–90`。

CLI 把 rate 解析为 float，但两处构造子进程命令都使用 `%d`。`--rate 0.5` 因而变成 0；helper 用 `1/max(rate,1e-9)` 得到约 10^9 秒间隔，并且 sleep 没有按剩余 duration 截断。

真实 CLI：`--mode attack --src h8 --rate 0.5 --duration 1` 未在 1 秒结束，被审核外层的 15 秒 timeout 终止，退出码 124。

修复：使用参数数组和保留浮点值的格式；验证 rate、duration、count、port、runs 的范围；等待不得超过剩余实验时长。

证据：`results/cli-fractional/cli.log`、`exit-code.txt`。

### R09 [P2] TCP 的目标参数可更改，但服务端始终部署在 h7

位置：`Codes/traffic_generator.py:28–32`、`41–52`。

`--dst` 改变了客户端目标，`_start_server()` 却始终只在 h7 启动服务。真实测试中选择拓扑内 h5 的 IP 10.0.2.23 后发生连接拒绝。

Task 3 写有 configurable destination host。应把目标 IP/主机映射到相应 Mininet host 并在该处启动服务；若课程只期望 TCP 指向 h7，至少应明确限制支持范围、拒绝无效组合，并在报告说明，不能表现为支持任意目标却静默失败。

证据：`results/cli-tcp-other-dst/cli.log`。

### R10 [P2] build_net 返回时交换机尚未连接，实验直接开始包含启动抖动

位置：`Codes/topology.py:60–73`、`83–85`；所有直接调用 build_net 后立即发流量的入口。

独立场景中，build_net 返回后多次观察到 `[False, False, False]`，等待后全部连接。原始 ICMP CLI 本次虽 10/10 成功，但首批 RTT 最高 1078.745 ms，平均 337.159 ms，包含控制器连接/初始化时段；不能据此声称稳态 RTT 如此高。

修复：在发布网络就绪前，等待所有交换机连接、OF1.3 和 table-miss 安装完成，超时明确失败；将连通预热与正式测量分开。此问题没有否定等待就绪后的 Task 1 全连通结果。

证据：各 `results/*/results.json` 的 initial_connections 检查、`results/cli-icmp/cli.log`。

### R11 [P2] pingall 返回值再次乘 100，错误展示集成连通性

位置：`Codes/experiment.py:193–197`。

Mininet 的 pingAll 已返回百分比。原始日志为 54/56 成功，返回约 3.5714；代码显示 `357.1%`。这里两条失败路径来自 h6→h7 及其反向 ping 的受限回包；在带策略的集成模式下，不能要求全网 pingall 为 0%。

修复：移除重复乘 100，并把集成可达性验收改成符合策略的预期矩阵。Task 1 的全连通仍使用基础学习交换机单独证明。

证据：`results/baseline/experiment.log`。

### R12 [P2] 五轮循环没有建立独立运行的重置边界与记录

位置：`Codes/experiment.py:244–270`、`304–312`；`Codes/controller.py:45–52`。

五次循环共用一个 net 和同一个控制器，只等待 DROP 超时。MAC 表、五元组缓存（TTL=60 秒）、控制器统计/冷却和追加 CSV 均可能跨轮保留。当前没有 run_id 或每轮状态快照，也没有说明这些状态为何不会影响独立性。

这不意味着每次都必须重启整个 Ubuntu；但目前仅有“循环五次”不足以证明题目要求的独立实验边界。

修复：为每轮规定并验证状态重置（或重建拓扑与控制器）、一致的就绪/预热阶段、独立输出和 run_id；记录失败重试与正式轮次的区别。修复 R01–R06 后再生成正式五轮结果。

## 需要澄清或同步的事项

1. `monitoring.py:114–127` 的 volume 是“采样时当前活跃流条目的累计 byte_count 之和”，不是每周期字节增量，也不是从实验开始累积的总量。条目过期后历史字节会从快照中消失，跨交换机汇总还会多跳重复计数。若保留这一指标，标题和报告必须明确；若想展示每周期网络流量，应按选定端口做计数差分，并说明方向及重置处理。
2. 监控/控制器未处理 DEAD_DISPATCHER 清理 datapaths；拓扑销毁后的失效对象可能继续收到轮询。当前新连接同 dpid 会覆盖对象，但断连期间应清理，避免日志和采样污染。
3. Task 2 的“所有动态规则 idle_timeout=5”与 Task 4 的“有限缓解超时”在文字上有交叉；当前 IDS 使用 hard_timeout=30、idle_timeout=0。不要未经分析直接把 IDS idle_timeout 改为 5，导致 30 秒缓解提前失效；应在报告说明两类规则，必要时向教学团队确认。
4. 现有测试指南的 Task 2 把策略 DROP 写为 priority=40，应为 30；低速新建流实验不应靠一个持续 TCP 连接证明；Task 4 不应在已有 topology.py 运行时另开会自行建网的流量生成入口。
5. 学校环境版本未知。当前 Ryu 构建适配 Python 3.12 只用于本地环境，不应要求课程镜像重装依赖后才能运行；需在获得学校镜像后复验。

## 原版五轮诊断输出（不是正式有效成绩数据）

| 原版循环 | RTT/ms | 活跃流数（原脚本口径） | 检测时间/s | 缓解响应/s（错误测量口径） |
|---|---:|---:|---:|---:|
| 1 | 0.380 | 165 | 0.993 | 0.000 |
| 2 | 0.719 | 309 | 1.892 | 0.000 |
| 3 | 0.456 | 319 | 1.937 | 0.000 |
| 4 | 0.405 | 329 | 2.001 | 0.000 |
| 5 | 0.722 | 352 | 2.166 | 0.000 |
| average | 0.536 | 294.8 | 1.798 | 0.000 |

这组表说明程序可以完成原始循环、写 CSV 和计算平均值，不证明缓解时间定义正确或五轮状态独立。此处活跃流数来自 experiment.py 的 ovs-ofctl 读取，不应与 R02 中重复累加的 monitoring.csv 活跃流数混为一谈。

## 证据与复现入口

本机证据根目录：`vm/evidence/audit-20261204/`。

| 路径（相对证据根目录） | 内容 |
|---|---|
| `run-baseline.sh` | 原版集成验证与五轮诊断运行 |
| `runtime.py`、`run-runtime.sh` | 独立真实拓扑、策略、统计、安全及混合流量检查 |
| `run-cli.sh` | 真实原始命令行入口检查 |
| `deterministic.py` | 参数、计数、错误判定等受控函数/事件复现 |
| `results/baseline/` | 原版全量日志、源码哈希、CSV、退出码 |
| `results/topology/`、`results/policy/` | Fig. 1、Table 1、OF1.3、策略及超时记录 |
| `results/monitor/` | 实际规则数与 CSV 比较、监控图 |
| `results/low/`、`medium/`、`high/`、`mixed/` | 各流量场景的日志、真实告警和流表 |
| `results/cli-*/` | 各 CLI 场景的 stdout/stderr 和退出码 |
| `results/deterministic-results.json` | 受控复现的逐项预期与观察值 |
| `evidence.tar.gz` | 排除 Python 缓存后的原始结果归档 |

复现时保持其他 Mininet 拓扑和控制器停止；运行环境仍需先按配置指南进入 Lima。审核脚本会在独立路径创建源代码副本、启动临时控制器、运行 sudo Mininet 并清理。它们是审核工具，不属于已提交的七个实现文件，也不是最终评分证据采集脚本。

## 建议修复顺序

1. 统一统计入口和采样归属，修正 IDS 的检测范围、按源速率和攻击源选择，让 Task 3 数据参与检测。
2. 修正有效安装时间测量及失败判定，确保“通过”和“退出 0”有明确含义。
3. 完成流量参数、目标主机、小数速率和就绪等待。
4. 完成独立轮次、原始数据与图表口径；同步测试指南。
5. 在修正后的新提交上重跑 Task 1–5，重新保存完整取证；保留 v0.1.0 作为修改前基线。
