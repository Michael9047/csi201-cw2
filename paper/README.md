# CW2 LaTeX 论文主稿

当前排版路线已改为 **LaTeX + IEEEtran conference 双栏**。不再以 Google Docs 为论文主稿。

格式依据：[任务书指定 IEEE Conference Template](https://www.overleaf.com/latex/templates/ieee-conference-template/grfzhhncsfqn)。`main.tex` 使用 `\documentclass[conference]{IEEEtran}`，保留类文件的字号、双栏、栏宽与页边距；不使用 `geometry`、负间距或缩小正文字体凑页。

## 文件与构建

- `main.tex`：英文评审初稿，章节覆盖任务书结构；**不是可提交终稿**。
- `references.bib`：IEEE 编号参考文献。
- `build_assets.py`：从已归档真实 CSV 生成结果表与三张矢量图。
- `data/`：本次使用的最小 CSV 副本、结果表及源路径/SHA-256 记录。
- `figures/`：矢量 PDF 图，可直接用于 Overleaf。
- 桌面 LaTeX 编辑器的正文预览：已编译成功；封面未生成，作者信息等待确认。

在 `paper` 目录使用 `tectonic --keep-logs --outdir ../output/pdf main.tex` 编译。安装了 TeX Live / MacTeX 的组员也可以用 `latexmk -pdf main.tex`。本机为避免写入系统缓存，可先设置 `TECTONIC_CACHE_DIR=/private/tmp/cw2-tectonic-cache`。

本机重建图表：

```bash
PYTHONPATH=/private/tmp/cw2-paper-python MPLCONFIGDIR=/private/tmp/cw2-paper-mpl /Users/Admin/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/bin/python3 build_assets.py
```

脚本重建需原始证据目录存在；所有已生成的 CSV、图和表均放在本目录内，因此只拿 `paper` 文件夹也能直接编译，不要求组员持有本机证据目录。三个图由普通绘图程序生成，没有合成测试结果或伪造终端截图。

## 当前内容与待办

已纳入：课堂代码重构后的系统实现描述、实际环境、阈值与超时、统计口径、真实五轮性能表、正常/高连接速率的监测曲线，以及实验独立性和测量限制。两条曲线来自独立场景，使用各自时间原点，没有拼接成同一次实验。

提交前依次完成：

1. 对照任务书 Task 1–5，补齐可读的 `nodes/net/dump/pingall`、OpenFlow 1.3、MAC 学习、策略/缓解流表、CSV 与告警/恢复证据；已有验收结果不等于呈现材料已组装完。
2. 复核全文技术描述、引用记录及所有图表；补充一篇实际读过的安全检测原始研究更有利于相关工作讨论。
3. 确认成员姓名、学号和贡献比例；制作单独封面，移除草稿作者块和待办段落。
4. 取得学校 `CSI201-Default.ova` 后运行兼容验证；当前数据来自 Lima Ubuntu ARM，不能写成学校镜像实测。
5. 内容与证据齐备后，在 IEEE 默认排版下整理为恰好六页正文，另加封面；逐页渲染检查，最后生成 `Report_Coursework_II.pdf`。
6. 最后检查代码、报告、十分钟视频中的版本、参数和演示说法一致，再按任务书打包。

参考 Google Docs 规划已被此路线取代；不要继续将其中的 Google Docs 排版步骤当成执行要求。


本次数据更新：来自 `../vm/evidence/classroom-refactor-20261205/final/`，与当前源码哈希一致；103/103 验收通过，五轮重新测量。图和结果由 build_assets.py 生成，正文指标使用 data/metrics.tex，性能表使用 data/results_table.tex。旧 results_rows.tex 已移除。正常 TCP 已改为 5 attempts/s 的短连接，不能继续引用旧持续连接图表。GitHub 的 v0.2.0 引用仅作历史版本说明。
