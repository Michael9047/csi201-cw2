# CSI201 CW2 — NetGuardian

Python 3、Mininet、Open vSwitch / OpenFlow 1.3 与 Ryu 实现的企业 SDN 管理平台。

`v0.1.0` 是全量审核前的原始基线；`v0.2.0` 修复了审核中发现的检测归因、重复统计、测量时机、流量参数和失败判定问题。历史问题见 [v0.1.0 审核报告](REVIEW_NOTES_20261204.md)，修复与验证记录见 [修复说明](FIXES_20261204.md)。

## 报告协作

[下载 Overleaf 导入包](https://raw.githubusercontent.com/Michael9047/csi201-cw2/main/NetGuardian_Overleaf.zip) · [第五节 Testing and Results](paper/evaluation.tex) · [截图位置](paper/screenshots/README.txt)

这是与 12 月 6 日代码配套的工作稿。ZIP 是本次上传的快照，后续修改以 paper 目录为准。请在组内共享的 Overleaf 项目中填写个人信息。当前仓库公开，请勿在此提交姓名、学号或私人截图。

## 实现

| 文件 | 作用 |
|---|---|
| `Codes/topology.py` | Fig. 1 拓扑、固定 IP/MAC、OF1.3、控制器/规则就绪等待与清理 |
| `Codes/controller.py` | 按交换机 MAC 学习、h6→h7 策略、按源新建流检测、Barrier 确认及恢复 |
| `Codes/monitoring.py` | 唯一统计轮询入口，按 xid/周期组装 flow/port multipart 回复，输出 CSV |
| `Codes/traffic_generator.py` | 可配置源、目标、速率、时长、端口的 ICMP/TCP/新连接实验 |
| `Codes/tcp_tools.py` | 标准库 TCP 服务、同一短连接工作函数的兼容入口 |
| `Codes/experiment.py` | 严格集成验收、逐轮重建及状态重置、四项指标和独立证据 |
| `Codes/config.py` | 地址、阈值、周期、超时和输出路径 |
| `Codes/common.py` | 参数、子进程、CSV 及原子状态文件辅助函数 |
| `Codes/sdn_events.py` | 两个 Ryu 应用共享的完整统计采样事件类型 |
| `Codes/plotting.py` | 无需导入 Ryu 的 CSV 绘图入口 |

当前版本沿用[课堂代码](CLASSROOM_CODE_SOURCES.md)。12 月 5 日的测试记录描述历史版本。新版普通 TCP 要求每次发送成功，五轮都验证自然恢复。详见[正式复跑与报告更新](HANDOFF.md)。

`SHA256SUMS.txt` 对应 Codes 的十个 Python 文件。新版报告的可编辑源码在 [paper](paper/README.md)。保留原始日志供组内核查。

## 运行

在课程 Ubuntu 中进入 Codes 并使用已有软件。以下启动命令只适用于原开发者的 Lima 配置。

```bash
limactl start cw2 --tty=false
limactl shell cw2
cd ~/Codes
source ~/cw2-env/venv/bin/activate
```

Task 1：Ubuntu 终端 A 启动基础控制器，终端 B 启动拓扑：

```bash
# A
ryu-manager --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13
# B
sudo python3 topology.py
# mininet> nodes / net / dump / pingall
```

Task 2–5：退出旧拓扑、停止旧控制器后，在 A 启动两个项目应用：

```bash
ryu-manager --ofp-tcp-listen-port 6633 controller.py monitoring.py
```

B 中选择一个入口：

```bash
sudo python3 topology.py
# 或：独立流量实验（会自行创建/销毁拓扑）
sudo python3 traffic_generator.py --mode tcp --src h1 --dst h7 --rate 5 --duration 5 --port 5001
# 或：一次严格功能验证 + 五轮独立评测
sudo python3 experiment.py --runs 5
```

同一时间只运行一个拓扑入口。控制器需要同时加载 `controller.py monitoring.py`，避免监控缺失时安全检测静默失效。

## 统计和测量口径

- 检测：只统计向 h7 发起的 TCP SYN（无 ACK）的唯一五元组，按源分别计数；同一五元组经过多个交换机仍计一次。h7 应答及被策略拒绝的 h6 不作为攻击发起源计数。
- 每个观察必须由该交换机完整 flow/port 采样中的对应转发条目或接收计数推进佐证；缺失/超时的统计窗口会记录异常，不冒充正常零流量。
- 阈值：`MONITOR_INTERVAL=2` 秒，`DETECT_THRESHOLD=20` new flows/s；严格大于阈值才触发。真实周期使用单调时钟的实际时长。
- 速率单位：ICMP packets/s；普通和高速 TCP 均为每秒短连接尝试数，每次连接发送 `Network traffic\n` 后关闭；普通默认 5 attempts/s，高速默认 80 attempts/s。`TRAFFIC_RESULT` 区分尝试、成功、发送字节与实际速率；ACK、重传不算额外新连接。
- 主监测 CSV 每交换机每完整采样一行；另有 `port_monitoring.csv` 保存每物理端口计数、RX+TX 包速率及吞吐。两个文件均带样本和会话编号。
- 活跃流：每次完整采样对三台交换机的非 table-miss 表项求和，取从部署到恢复后首次完整采样之间的最大值。
- 流量图：每周期物理交换机端口 RX 字节差分之和，表示交换机入站工作量；多跳链路可能重复统计同一端到端报文，不能当成唯一业务字节总量。
- 缓解响应时间：从告警到全部受影响交换机 BarrierReply 的单调时钟间隔，并检查 ErrorMsg/超时；数据平面阻断和合法可达性另行实测。
- 独立运行：每轮销毁旧拓扑，确认控制器所有交换机断开且五元组/冷却/待处理状态清空，再重建、预热和测量。每轮有独立 run_id、控制器 session、源码哈希和原始输出。

## 验证和证据

```bash
# Mac：完整自动验收，可包含一次集成验证及五轮评测
limactl shell cw2 python3 /mnt/cw2/vm/validate.py --performance-runs 5
```

详见 [自动验收说明](vm/VALIDATION.md)、[测试指南](测试指南.md)、[本机环境说明](虚拟机配置指南.md)。验收失败会返回非零状态，不以“执行完毕”代替“通过”。

`experiment.py` 将每轮原始 CSV、图表、攻击输出和元数据保存在 `Codes/runs/<batch>/run-XX/`；批次汇总保存在该批目录和 `Codes/results.csv`（最近一次成功批次）。当前运行以日志打印的批次目录和退出码为准。中途失败的轮次保留 `FAIL` 元数据，不写出假装完整的五轮均值。

本地 ARM 环境用于开发。学校 `CSI201-Default.ova` 尚未取得，提交前仍需在课程提供的 Ubuntu 中完成兼容验证。
