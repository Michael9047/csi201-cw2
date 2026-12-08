NetGuardian 报告工作稿

主文件 main.tex。选择 XeLaTeX，参考文献使用 BibTeX。编译后核对封面加六页正文。
正文优先使用 Times New Roman。若在线环境没有该字体，可在许可允许时把常规、粗体、斜体、粗斜体四份字体分别放到 fonts/times.ttf、timesbd.ttf、timesi.ttf、timesbi.ttf。缺少字体时回退到 TeX Gyre Termes。数学公式使用 Termes Math。

1. 在 team.tex 填写五人的姓名、学号、实际贡献比例，封面和致谢同步更新。
2. 目前数据来自修改后代码的本地 Debian 验证。课程 Ubuntu 整批复跑后，按项目 HANDOFF.md 使用 vm/report_data.py 刷新 data，核对正文解释及图表。用 environment.tex 填写真实环境，完成核实后再清除封面草稿提示。
3. 按 screenshots/README.txt 插入八处真实截图。图注已写好，插图等比例缩放。截图不得用生成图或手动改写日志替代。
4. 全组核查文字、贡献比例、引用与 AI 使用说明。确认所有截图清晰、无占位符，导出 Report_Coursework_II.pdf。

在线源包不含商业字体文件。随附 PDF 已嵌入 Times New Roman 正文子集。若复跑结果变化，特别检查首尾两轮是否仍符合部分窗口解释，以及最低检测时间和最慢确认时间的比较。
