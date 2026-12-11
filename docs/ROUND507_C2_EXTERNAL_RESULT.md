# Round 507 结果：TON-IoT backdoor 上的第二处 C2 外部测试（失败）

日期：2026-12-04  
协议：`docs/PREREGISTRATION_ROUND507_C2_EXTERNAL.md`（已冻结）  
脚本：`annotation/toniot_c2_round507.py`  
结果：`results/round507_c2_external/summary.json`

## 1. 数据与恢复方式

TON-IoT 的 `Raw_datasets.zip` 下载不完整（21,251,460,034 字节，
中央目录缺失）。archive 内条目为 stored（method 0）且带 ZIP64 本地头，
因此用 `tools/extract_truncated_zip_entry.py` 从本地头恢复了截断点之前
的条目；恢复文件的字节数与 7z 列出的 ZIP64 大小一致。

| 用途 | 文件 | 大小 |
|---|---|---:|
| Backdoor 场景 | `normal_backdoor/conn.csv` | 67,850,323 B |
| 良性参考（9 个场景） | `normal_1..4, 8..10, normal_IoT_1..2/conn.csv` | ~10.6 MB |
| 标签 | `GroundTruth_Network_18.csv` | 801,188 行 |

`conn.csv` 无表头，按 Zeek conn 21 列解析；标签文件按
`(ts, src_ip, src_port, dst_ip, dst_port, proto)` 连接。
607,157 行中 508,119 行匹配到 backdoor/mitm 标签（83.7%）。

## 2. 资格门 G1–G6

| 门 | 结果 | 依据 |
|---|---|---|
| G1 未使用 | ✅ | 本项目此前未使用 TON-IoT |
| G2 绝对时间戳 | ✅ | backdoor 与 normal 场景 missing_ts=0；`#close` 指令行不计 |
| G3 C2 代理窗口 ≥20 | ✅ | 111 个正例实体窗口 |
| G4 良性窗口 ≥1,000 | ✅ | 16,322 个正常场景实体窗口 |
| G5 字段完整 | ✅ | src/dst/port/bytes/ts 均可解析 |
| G6 SHA-256 | ✅ | 见 §5 |

**结论：唯一捕获合格，进入主终点评分。**

## 3. 主终点结果（C2 v2 冻结，阈值 0.7）

| 指标 | 结果 |
|---|---:|
| 正例实体窗口 | 111 |
| 告警正例窗口（score≥0.7） | **0** |
| 窗口级 C2 召回 | **0.0000** |
| 对级 C2 召回 | **0.0000** |
| 正常场景良性告警 | **0 / 16,322 = 0.0000** |

阈值 0.5 与 0.9 结果相同：召回 0，良性告警 0。正例窗口的 C2 分数最高
约 0.10，远低于 0.7。

## 4. 边界：为什么失败

| 事实 | 数值 |
|---|---:|
| Backdoor 场景总流 | 607,157 |
| 其中 backdoor 标签 | 508,119 |
| 外部 backdoor 窗口-对 | 113 |
| 不同外部队 | 8 |
| 正例窗口 | 111 |
| 外部流 / 正例窗口 | ≈1.02 |

外部 backdoor 对是 8 个不同 `(src,dst,dport)`，主要是 `:443` 的
HTTPS CDN 流量，另有 `192.168.1.37 → 121.0.0.42:123` 的 NTP 端口流量。
它们平均每窗口约 1 条流，既没有持久度，也没有稳定的每小时速率；
C2 v2 的持久低载荷对规则按设计不会命中。

更根本的是标签粒度：`GroundTruth_Network_18.csv` 的 `backdoor`
是**场景级/粗粒度**标签，包含被感染主机在场景内的正常 HTTPS 外部流量，
不等于逐流 C&C 真值。把 443 CDN 流量当作 C2 正例，本身就会稀释信号。

## 5. 哈希与完整性

| 文件 | SHA-256 |
|---|---|
| `Raw_datasets.zip`（截断包） | `7a688316267436f23f0805cf242cbd8568cab7ca2551b3cfc31863d0c1d2f345` |
| `normal_backdoor__conn.csv` | `cdc0c5fda2ed8d89b9d809334beec2e2d80813843d34986ceefae142e8f99e7a` |
| `SecuityEvents_GroundTruth_datasets.zip` | `9c72039b6639f0b51e52bb4a8e44408536985a3d65602ea4d5a4e131a904fe09` |

注意：raw zip 的哈希是**截断文件**的哈希，不是官方完整包的哈希。
恢复条目的字节数与 ZIP64 头一致；未做官方校验和比对。

## 6. 判定

按预注册规则：

> 失败：所有合格捕获对级召回 < 0.20。

**Round 507 判定为失败。** 第二处 C2 外部测试已执行，结果不支持
C2 v2 在 TON-IoT backdoor 流量上的泛化；不能把 A 级缺口写成
“缺数据未测”。C2 证据仍为三处：CTU-34、CTU-IDSEVAL、IoT-23 8-1。

## 7. 对论文的含义

1. C2 主张继续限定为**持久、低载荷、低响应外部对**；
2. TON-IoT 结果作为**边界反例**写入：粗粒度 backdoor 标签 +
   低体积/多 HTTPS 对，不满足持久对假设；
3. 不新增“固定端口/一次性 C2”分支来抢救这个数据集；Round502 已
   证明该分支会把扫描扇出误命名为 C2；
4. 下一步若要再试，应寻找带**逐流 C&C 真值**的捕获，而不是
   场景级 backdoor 标签。

## 8. 复现

```bash
python -I annotation/toniot_c2_round507.py
```

前置：用 `tools/extract_truncated_zip_entry.py` 恢复 backdoor 与
normal 场景的 `conn.csv`（截断点在 21,251,460,034 字节处）。
