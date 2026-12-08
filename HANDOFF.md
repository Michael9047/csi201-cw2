# NetGuardian 组内交接

当前实现以 8a517b2 为基础，保留课堂代码和模块接口。旧版长连接手册及 12 月 5 日的表格不适用于本版。请在组内私有位置交换材料。整份开发仓库不能直接作为提交 ZIP。

## 1　课程 Ubuntu 复跑

在课程提供的独立 Mininet 虚拟机里操作。使用已装的 Python 3、Ryu、Mininet、Open vSwitch 和绘图库。先退出其他拓扑并停止其他控制器。自动验收会创建临时网络，结束每个场景时运行 Mininet 清理，不能与他人的实验共用同一个系统。无需另开控制器。

在仓库根目录执行以下命令，保留首行 EVIDENCE 指向的完整目录。若 Ryu 使用单独环境，先激活该环境。普通用户需要可用的 sudo。脚本沿用实验环境的 sudo -n，若权限缓存会过期，可在独立课程 VM 中使用下方第二种方式。

```bash
sha256sum -c SHA256SUMS.txt
python3 vm/test_regression.py
sudo -v
python3 vm/validate.py --performance-runs 5
```

如果课程 VM 要求管理员运行，使用下面的命令替代最后一行。结果会保存在管理员的主目录。请使用对应权限读取或复制到自己的实验目录。

```bash
sudo -H env NG_RYU_MANAGER="$(command -v ryu-manager)" NG_RYU_PYTHON="$(command -v python3)" /usr/bin/python3 vm/validate.py --performance-runs 5
```

控制器环境必须能导入 Ryu，系统 Python 必须能运行 Mininet 和绘图。缺依赖时先核对课程环境，未获许可不要额外安装。完整验证需要数分钟，每轮等待 30 秒封禁自然到期。若失败，保留失败记录，修复后重跑整批。

## 2　从同一批实验更新报告

将下方路径换成 EVIDENCE 实际目录。可把完整目录复制回 Mac，在同版本项目中执行。默认更新仓库中的 paper 目录。若另有组内共享的 Overleaf 源码，将其解压目录作为第二个参数。建议先备份原始工作稿。

```bash
python3 vm/report_data.py "/path/to/cw2-validation-..." "/path/to/NetGuardian_Overleaf"
```

脚本核对源码、五轮会话、重置、恢复、交换机确认、逐样本峰值和平均值，重建表格、曲线输入及来源清单。原始 CSV 的缓解时间为秒，报告以毫秒显示。不要把不同批次拼成一张表。检查正文对波动、超时和并发的解释是否符合新记录。核对 environment.tex 中的初次部署环境和本批实际环境。将新 data 同步到共享项目，核实后把单独一行的 `\verifiedfalse` 改为 `\verifiedtrue`，再核对摘要、表格、曲线和结论。

截图按新版 Overleaf 项目的 screenshots/README.txt 放入。填写 team.tex，核对姓名学号、实际比例和 AI 使用说明。使用 XeLaTeX 编译 main.tex，确认封面加六页、图注和引用。图中示意结构来自拓扑及程序，折线数据来自原始监控记录。

## 3　组内分工与证据

| 成员 | 报告与演示 | 对应证据 |
|---|---|---|
| 1 | 拓扑、地址与连接 | stage5-topology，另录 Mininet 的 nodes、net、dump、pingall |
| 2 | 学习、访客策略和规则过期 | stage5-policy 的控制器与运行日志 |
| 3 | 三种流量、监测、两张曲线 | stage3-icmp-destination、stage3-tcp-duration4-port5002、stage5-high |
| 4 | 阈值、选择性封禁、恢复 | stage5-low、medium、high、mixed-high 各场景的结果与安全日志 |
| 5 | 集成、五轮、差异和局限 | stage6-integration 的 experiment.log、Codes/runs 下每轮证据及汇总 |

成员序号是建议分工。请按实际工作填写贡献。演示共十分钟，每人讲解自己的实现和实测。手动演示时按 Codes/README.md 分别启动控制器与拓扑。Task 1 单独使用基础学习交换机。普通 TCP 要求全部尝试成功，高速模式允许阻断后的部分失败。日志按 Source=10.0.3.99 NewFlows= 检索，注意区分实际 interval 和配置 nominal。

## 4　最后提交

团队负责人按任务书姓名顺序命名 ZIP，根目录只保留 Codes、Report、Video。Codes 包含十份 Python 文件及必要说明，Report 放 Report_Coursework_II.pdf，Video 放五人参与的演示。原始日志、开发仓库、核验工具、补丁和 Overleaf 源包单独保留。提交前由全组核实数据、截图和文字，并按课程要求说明 AI 使用。
