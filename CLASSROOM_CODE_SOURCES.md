# 课堂代码使用记录

参考来源为用户提供的课堂参考目录和同学整理的 lab_code.zip。原始文件保持不变；ZIP/文件哈希见 LAB_CODE_REVIEW_20261205.md。以下映射描述实际取用的代码块，最终仍按任务书模块组织。

| 当前实现 | 取用的课堂代码 | 课程适配与小组扩展 |
| --- | --- | --- |
| topology.build_net | topology3.myTopo 的显式 Mininet、controller、固定 IP/MAC host、OF1.3 switch、links、build/start | 三交换机八主机、配置表、就绪等待、失败/子进程清理、返回 net 给集成层 |
| controller.add_flow / table-miss | controller4.add_flow / switch_features_handler | 共享优先级、发送失败检查；保留返回 FlowMod 对象；会话与就绪 Barrier |
| controller._packet_in_handler | controller4 的包解析、MAC 学习、TCP/非 TCP/非 IPv4 转发分支、PacketOut | 日志、任务书策略、TCP 初始 SYN 筛选、细粒度 MAC/IP/UDP 匹配 |
| controller.denied_pairs 和拒绝规则 | controller2 的地址对、IPv4 源/目的匹配、空动作 DROP | h6→h7、按包下发、idle=5、当前包 return；不采用课堂永久预装策略 |
| controller._observe_syn / _stats_sample | controller4 的 TCP 五元组、按源 set、len/elapsed、严格大于阈值和日志 | h7 方向/初始 SYN、跨交换机和跨窗口去重；完整监测样本与统计佐证取代独立无关窗口 |
| controller._mitigate / 确认与错误 | controller4 的临时 DROP、FlowMod xid、Barrier xid/回复、Error xid 匹配和单调时间差 | h7 目标、配置化优先级/超时、全交换机汇总、安全 CSV、断连/超时失败、恢复与独立实验清理 |
| monitoring._request_stats / 两个回复处理器 | controller3 的 flow/port 请求、xid、multipart 拼接和完整响应标志 | 全交换机完整采样、重复终包/旧请求拒绝、统计超时、共享事件 |
| monitoring._process_stats / _port_rows / _complete | controller3 的 flow/port 都完成才处理、非 table-miss 计数、端口过滤、计数差分与 RX+TX 速率、CSV 写出 | 主 CSV 保留 flow duration 与汇总字段；端口明细另存；sample/session；IDS 五元组证据；主图 RX 字节增量 |
| traffic_generator.icmp_traffic / tcp_traffic / CLI | 课堂 traffic_generator 的逐次 ping、逐连接 socket/connect/send/close 和参数界面 | 单调时钟调度、校验、自动关闭、实际计数 JSON、受控失败；--in-host 主机内入口和单网络集成层 |
| plotting.plot_monitoring | plot_results 的逐交换机绘图、active flows step、时间轴/标签/legend/grid/tight_layout/savefig/close | 环境无 pandas，CSV/分组由标准库实现；主 CSV 已无端口重复行；真实秒数、会话隔离、必需的 RX volume 图 |

experiment.py、common.py、config.py、sdn_events.py、TCP 服务端、统计关联与 CSV 兼容/归档为小组扩展，课堂参考目录没有同功能的完整实现。

控制器和监测保留异步失败处理，不能把发出 FlowMod、任意单个 Barrier 回复或端口计数直接称为实际业务成功。流量生成的失败尝试也不算成功连接。最终部署要求和额外依赖以课程任务书为准。

## 本版小组扩展

沿用课堂短连接模型，普通模式检查全部发送，高速模式容许阻断后的部分失败。告警同时给出实际与设定周期。每轮均检查恢复并归档端口记录，使用完整采样总和计算流表峰值。组员应对照真实代码理解和核实这些修改，报告致谢中列明 AI 辅助。
