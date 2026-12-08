# 自动验收（第 3–5 阶段）

Mac 终端运行：

```bash
limactl shell cw2 python3 /mnt/cw2/vm/validate.py --performance-runs 5
```

运行前需退出已有 Mininet 拓扑并停止控制器。脚本检查现有 OVS 拓扑和控制器端口，发现占用就退出，不会先清除已有实验。

每次创建 `~/cw2-validation-YYYYMMDD-HHMMSS`，启动时将当前 `/mnt/cw2/Codes/*.py` 冻结到本次 `source/`，记录 SHA-256，各场景都从同一冻结副本复制；每个真实网络场景使用独立控制器和拓扑。不会修改源码、复用冻结的旧审核副本，也不会覆盖旧结果。

- 阶段 3：ICMP 源/目标、TCP 速率对比、时长对比、替代端口、替代目的主机、小数速率。
- 阶段 4：不可达目的地的退出码；受控事件检查规则目标、部分丢包判定、无效均值、规则确认时机、集成失败状态及百分比显示。
- 阶段 5：完整拓扑/IP/MAC/OF1.3/连通性；全部授权主机与访客策略；超时；统计值对照与绘图；低速、高速、阈值附近、正常 TCP 与低/高速流量并发；缓解和恢复。

`summary.json` 保存每项判断及原始观察值，`summary.md` 为表格。`metadata.json` 记录源码版本指纹。各场景保存控制器、测试及清理日志，监控与安全 CSV 位于各自 `Codes/` 中。

退出码 0 表示所有验收项通过；1 表示执行结束但仍有失败项。必须查看 JSON 中 `completed` 与 `passed`，不能把“调度完毕”当作“产品正确”。

受控检查用于复现和检验当前函数接口，与真实 Mininet 网络测试在目录和汇总中分别标记。修复时若改变接口或采用不同但合理的流量统计定义，应同步审查测试预期，避免为了迎合旧测试而保留错误设计。

不加 `--performance-runs` 时只做阶段 3–5 功能验收；加 `--performance-runs 5` 时，在前面场景结束后启动独立控制器，调用原生 `experiment.py --runs 5`，执行一次严格集成验收和五轮独立测量，并检查结果有限、确认时间为正、各轮 session 不同及结束状态清空。学校 Ubuntu 镜像兼容性仍需另外验证。

可定向复测：

```bash
limactl shell cw2 python3 /mnt/cw2/vm/validate.py --stages 4
limactl shell cw2 python3 /mnt/cw2/vm/validate.py --stages 5 --modes topology monitor medium
```

受控检查覆盖 SYN 方向/去重、两秒 40/41 条的阈值边界、统计必需性、xid/multipart、端口差分、所有交换机确认、ErrorMsg、Barrier 超时、状态重置和失败子进程。

所有测试命令在独立进程组中运行；超时会清理该进程组（包括 sudo 启动的子进程），并清理测试拓扑。不要把早期审核脚本的固定输出路径用作日常重复验收入口。


## 课堂代码重构后的流量定义

普通 TCP 与高速 TCP 现在共用课堂短连接流程：新建 socket、连接、发送短消息、关闭。
`--rate` 为 attempts/s，普通默认 5，高速默认 80；ICMP 仍为 packets/s。
程序用 `TRAFFIC_RESULT` JSON 输出尝试数、成功数、发送字节数、实际时长和实际尝试率。
不得用旧的 `client sent N bytes` 正则或 writes/s 解释新版本结果。

已运行拓扑中的主机内程序使用 `--in-host --type tcp/icmp`，监听由用户或集成层先启动。
主监测 CSV 字段保持兼容，端口明细另存 `port_monitoring.csv`。
绘图使用真实相对秒数，按交换机和网络会话分开；流量体积是 RX bytes/interval。
最终五轮结果必须来自重构后的同一源码快照，旧版性能表不能直接当作新版数据。

## 本版补充

优先参阅根目录 HANDOFF.md。运行环境可以使用系统 Ryu 或显式指定 NG_RYU_MANAGER 和 NG_RYU_PYTHON。独立实验每轮都验证恢复。vm/test_regression.py 另外检查部分发送、ICMP 上限、等待时间、完整采样及峰值。vm/report_data.py 只接受与当前 Codes 版本一致且包含完整五轮的验收目录。
