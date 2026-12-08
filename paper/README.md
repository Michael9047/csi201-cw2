# NetGuardian 报告协作

[下载可直接导入 Overleaf 的 ZIP](https://raw.githubusercontent.com/Michael9047/csi201-cw2/main/NetGuardian_Overleaf.zip)

在 Overleaf 选择 New Project → Upload Project，上传 ZIP。主文件为 `main.tex`，编译器选择 XeLaTeX。建议由一人导入，再邀请其他成员编辑同一个私有项目。GitHub 与 Overleaf 不会自动同步。ZIP 是本次导入快照，后续以最新编辑的源码为准。

## 负责 Testing and Results 的同学

1. 在 [evaluation.tex](evaluation.tex) 编辑第五节。结论也在这个文件末尾，合并时请保留其他成员的修改。
2. 按 [截图说明](screenshots/README.txt) 将真实截图放入 screenshots。文件名匹配后占位框自动替换。
3. 第四节和第五节中的初次部署以同学提供的 Ubuntu 实验记录为准。请用最终代码在课程 Ubuntu 上复跑，按[交接说明](../HANDOFF.md)更新 data，核对实际环境、原始记录和图注。核对完成后在 environment.tex 将单独一行的 `\verifiedfalse` 改为 `\verifiedtrue`，再根据本批结果更新讨论。
4. 在组内私有项目中填写 team.tex。不要将个人信息上传到公开仓库。

字体和提交前检查见 [README.txt](README.txt)。ZIP 保留图表版式，未附历史数据、商业字体或个人截图。
