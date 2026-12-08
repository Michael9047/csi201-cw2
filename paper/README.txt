NetGuardian 报告工作稿

主文件 main.tex。选择 XeLaTeX，参考文献使用 BibTeX。编译后核对封面加六页正文。
正文优先使用 Times New Roman。若在线环境没有该字体，可在许可允许时把常规、粗体、斜体、粗斜体四份字体分别放到 fonts/times.ttf、timesbd.ttf、timesi.ttf、timesbi.ttf。缺少字体时回退到 TeX Gyre Termes。数学公式使用 Termes Math。

1. 在私有项目的 team.tex 填写五人的姓名、学号和实际贡献比例。已有共享项目时先保存同学的最新修改，再合并本次更新。GitHub 不会自动更新 Overleaf。
2. environment.tex 记录初次部署。正式复跑时核对实际系统、虚拟机和软件版本。若环境不同，分别说明两次实验。正文只保留有记录支持的版本和结果。
3. 用最终代码在课程 Ubuntu 上完成同一批测试和五轮实验。按仓库 HANDOFF.md 在仓库根目录运行
   python3 vm/report_data.py "/path/to/evidence" "/path/to/NetGuardian_Overleaf"
   将生成的 data 目录同步到 Overleaf，移走旧批次文件。对照日志和截图核实后，在 environment.tex 将单独一行的 \verifiedfalse 改为 \verifiedtrue。该开关只控制显示，不能代替核验。未启用时，曲线留框，空白结果用短横线表示。
4. 按 screenshots/README.txt 放入八处真实截图。逐项核对初次部署记录、测试参数、结果表、图注、摘要与结论。根据本批观测补写波动和局限，特别核查低速告警、并发发送与恢复结果。
5. 全组核查贡献、引用与 AI 使用说明。确认所有图片清晰，表格完整，无占位符，编译后导出 Report_Coursework_II.pdf。在线源包不含商业字体。
