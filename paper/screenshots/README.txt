截图放在此目录，使用下列同名 PNG、PDF 或 JPG。优先级 PDF、PNG、JPG，每处只留一个文件。框宽约 89 mm。可裁切或并排、上下拼接同一实验的真实输出，保留命令、时间、来源与关键结果。插入后检查放大阅读效果。

01-topology.png     35 mm。基础学习交换机下的 nodes、net、dump，显示八台主机、三台交换机与地址。
02-connectivity.png 32 mm。pingall、三台交换机连接、OpenFlow13 和转发项。全通应在加载访客限制之前录制。
03-policy.png       35 mm。按交换机学习 MAC 的日志，以及 h1 到 h7、h6 到 h7、h6 到 h1 的对照。
04-expiry.png       34 mm。对比空闲前后的表，展示优先级 30 的访客 DROP、动态规则 idle_timeout=5、保留的 table-miss。
05-traffic.png      46 mm。h2 到 h5 的 ICMP，h1 到 h7 端口 5002 的普通短连接，h8 到 h7 的高速短连接。截 TRAFFIC_RESULT 和同一 sample 的三台交换机 CSV 关键列。完整数值见正文表格。
06-alert.png        33 mm。低速无告警、高速 Source 与 NewFlows 行、IDS ALERT、security_events.csv 表头及对应记录。按 session_id 与 sample_id 核对速率和实际间隔。
07-recovery.png     36 mm。优先级 40、hard_timeout=30 的临时 DROP，阻断期 h8 不通而 h1 仍通，超时后 h8 恢复。
08-integration.png  50 mm。experiment.log 中一次集成核验、恢复、五轮 RUN 和 AVERAGE。结果应与表格同批。

截图替换后框高保持不变。不要用旧手册中 1024 字节长连接的预期值。普通 TCP 与高速 TCP 每次成功发送 16 字节，实际以本次日志为准。
