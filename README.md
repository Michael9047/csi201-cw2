# CSI201 CW2 — NetGuardian

CSI201 Coursework II: Python-based enterprise SDN management using Mininet,
Open vSwitch, OpenFlow 1.3 and Ryu.

## 当前版本

`v0.1.0` 保存全量复核与正式测试之前的初始代码基线。
本次建仓未修改 `Codes/` 中的 Python 实现。`SHA256SUMS.txt` 记录这七个源码文件的校验值。

本地 Ubuntu ARM 开发环境已完成基础验证：8 主机 pingall 56/56 成功，
h1→h7 可通、h6→h7 阻断、h6→h1 可通，监控 CSV 与图表可生成。
尚未完成全量代码复核、高流率安全实验、五轮独立性能评测和学校环境兼容验证。

## 目录

- `Codes/`：拓扑、控制器、监控、流量生成、TCP 工具、评测与公共配置。
- `setup.sh`：本地自建 Ubuntu 的依赖安装脚本；不要在 macOS 或学校镜像上直接运行。
- `vm/cw2.yaml`：本地 Lima Ubuntu 24.04 ARM 虚拟机配置。
- `vm/requirements-lock.txt`、`vm/ryu-build.patch`：开发环境依赖版本及 Ryu 构建修改。
- `vm/verify.py`：基础连通与访问策略环境检查。
- [虚拟机配置指南](虚拟机配置指南.md)：当前本机环境、启动、同步与关闭方法。
- [现有测试指南](测试指南.md)：待根据代码复核结果修订的测试步骤。
- [代码原附说明](Codes/README.md)：模块与运行入口说明。

课程任务书、报告草稿、虚拟机磁盘、缓存及实验生成文件不纳入仓库。
本地指南中提及的原版备份和环境检查输出保留在本机，未上传。

## 本地运行

当前 Mac 已配置的实例名为 `cw2`。Mac 终端：

```bash
limactl start cw2 --tty=false
limactl shell cw2
```

在 Ubuntu 中，每个终端执行：

```bash
cd ~/Codes
source ~/cw2-env/venv/bin/activate
```

Task 1 使用基础学习交换机验证全连通：

```bash
# Ubuntu 终端 A
ryu-manager --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13

# Ubuntu 终端 B
sudo python3 topology.py
# 等待交换机连接后，在 mininet> 中执行 nodes / net / dump / pingall
```

后续任务先退出原拓扑并停止原控制器，再启动：

```bash
# Ubuntu 终端 A
ryu-manager --ofp-tcp-listen-port 6633 controller.py monitoring.py

# Ubuntu 终端 B
sudo python3 topology.py
```

同一时间只运行一个 Mininet 拓扑。`traffic_generator.py` 和 `experiment.py`
会自行创建拓扑，运行它们之前必须退出 `topology.py`。

## 复核前已知事项

- 普通 TCP 模式当前未使用 `--rate`；低新建流速率实验应采用受控的新建连接。
- 监控与控制器的统计请求需要检查回复归属及重复计数，明确流量图统计口径。
- 缓解时间目前记录控制器发送规则的时间差，尚未确认交换机实际生效时间。
- 集成验证需补充明确失败判定，并修正 pingall 百分比显示。
- 正式五轮评测需建立独立运行的重置流程，保留每轮原始证据。

上述问题将在后续提交中处理；本版本用于保留修改前的可追溯基线。
本地 ARM 环境用于开发，提交前仍需在课程提供的 Ubuntu 环境中验证。
