# 最终主张-证据矩阵（2026-12-04）

只列有代码、数据与可复现产物支撑的主张；每条都给出适用边界。

## 1. 系统形态

```
连续 conn 日志
  ├─ 5-min 实体窗口（历史行为特征）
  ├─ 通道 A：ECRS 角色（本地良性 CDF + 角色 q + top-1）
  ├─ 通道 B：C2 持久外联对（跨窗口记忆 + 载荷/响应门）
  └─ 通道 C：IsolationForest 信任（辅助）
       ├─ 扫描链
       └─ 实体→C2 对时间线
```

无答案键、无攻击标签；良性参考来自本地良性期。

## 2. 角色主张

| 主张 | 证据 | 状态 | 边界 |
| --- | --- | --- | --- |
| scanner 跨环境 | UWF 2025 1.0/FPR0.2%；CTU 1.0；CTU-34 1.0；Data4Cyber 1/1；AIT-NDS 1/1；IoT-SFC 0.900 | ✅ | 需要良性参考 |
| scanner 低误报操作点（v2.1） | UWF 2024 @1% 良性预算 0.392→**0.743**（五周一致）；@5% 0.999 不变；CTU-IDSEVAL 1.0、CTU-34 1.0、IoT-SFC 0.9、UWF 2025 1.0；CTU-13 @1% v2 已 0.983/0.73%、v2.1 无收益 | ✅ 开发集 | 权重 0.045 在 UWF 2024 选择；2025 holdout 仅 8 正例已饱和；Data4Cyber/AIT 各仅 1 个 scanner 正例，不可评估；CTU-13 说明收益是 UWF 0.99 并列结构特定，故不冻结默认 |
| flooder 跨环境 | CICIDS 0.875；UWF T1110 0.813；CTU-34 1.0；IoT-SFC 0.732 @5% | ✅ | 5% 预算 |
| exfil 跨环境 | UWF 时间留出 0.9575/FPR0.27%；AIT-NDS DNSteal 0.9736 @0.95 | ✅ 分数召回 | 体量型/低响应外传 |
| 角色归属（top-1 / gate / priority） | top-1：UWF 0.908、CICIDS 0.364；gate：开发集 UWF 0.997/CICIDS 0.485，**外部失败**（AIT exfil 0.006）；**priority：UWF 0.919、CICIDS 0.758、AIT exfil 0.974、IoT-SFC 0.522、CTU 1.0** | ✅ priority 跨环境 / ⚠️ 代价 | 良性误标 6.6–7.4%；UWF exfil 精度 0.183；gate 仅开发集；c2/brute 未建模 |
| C2 持久外部对 | CTU-34 0.9125（良性 0/129，上界 2.9%）；IDSEVAL 1.0（0/4,648，上界 0.08%）；**IoT-23 盲测 8-1 0.953、36-1 0.955、49-1 0.865，对级归属均 1.0**；33-1 固定 0.7 为 0、本地校准 0.3 为 0.969；**本地 Honeypot 5 校准 τ=0.3：36/49/33 0.979/0.944/0.969，0/246（上界 1.54%）** | ✅ 本地校准召回 / ⚠️ FPR 样本小 / ❌ 跨环境固定阈值 | UWF benign @0.7 50.15/50.31/59.60%；IDSEVAL 0/4,648 不代表 UWF-like；固定 0.7 不可移植，需本地校准；TON-IoT 失败 |
| C2 短时交互 | 任意角色覆盖 **292/292=1.000**（仅检测覆盖）；Round502 对级归属：3-1 窗口 0.8 但 C2 对级 0.0，1-1/42-1/44-1 未检出 | ❌ 角色归属 | 一次性固定端口、高载荷固定端口、HTTP 下载均不覆盖；需良性域名基线或威胁情报 |
| C2 vs 扫描 | 实体 peers≥1000 仲裁为 scanner：3-1 5/5、1-1 8/8 | ✅ | 扇出阈值 |
| C2 内网 | 本地无真标签；botnetSim 实为扫描 | ❌ | 需内网方向特征 |
| 恒定载荷 DNS 隧道 | santos 268 B/流，exfil 分数 ~0.83 | ❌ | 需负载熵 |
| 凭据爆破 | UWF T1110/Hydra 由 flooder 覆盖；AIT online_cracking 不可分 | ❌ | 需认证日志 |
| victim / lateral | 无独立标签 | ❌ | — |

## 3. 链主张

| 主张 | 证据 | 状态 |
| --- | --- | --- |
| 扫描链 | CTU 3/3，precision 1.0 | ✅ |
| C2 对时间线 | IDSEVAL malware-1/2 对级纯度 1.0 | ✅ |
| scanner→flooder 顺序 | IoT-SFC 14 天，5/5 个双角色天一致 | ✅ |
| 完整 scan→brute→flood→C2 | brute 并入 flooder；C2 短时归属不精确 | ❌ |
| 多阶段顺序（C2→scan→DDoS） | CTU-34 **顺序不可识别**：C&C 标签跨 160 窗口，scan/flood 各 3/3 全在 C&C 范围内；预测顺序 scanner→flooder→C2 | ❌ 不可识别 |
| 完整链真值资格 | Data4Cyber S3 阶段 0 重叠，但 pcap recon=0 流、只有 impact 415 流，顺序不可评；S1/S2 各 1 个重叠；S4 5 对、S5 8 对；CICAPT 58/58 步骤 PID 映射到 provenance Process，但前向 5 跳 0/58、双向 5 跳 58/58 含 benign；因果+label=1+±300s 后 identified 0/58、unidentifiable 58/58 | ⚠️ 部分 / S3 不可评 / CICAPT 需过滤 |
| 容器 testbed 逐步真值 | Docker attacker/victim + tcpdump + `strace -yy`（connect/getsockname/write/close/sendto，fd 五元组注释，双向流聚合）；full 6 步 recon→ssh_brute→c2_connect→exfil_post→reverse_shell→dns_exfil ×3（A1–A3），heldout 4 步 dns_exfil→recon→reverse_shell→c2_connect ×3（B1–B3）；**主实验 30 步/54 边全部 identified，顺序 6/6、方向 54/54**；盲化消融 3 runs/16 步/25 边：6 identified + 6 silver + 4 candidate，三角色 LLM 11 样本、8 consensus、3 abstain、1 非法票；`c2_connect` 3/3 supports，`reverse_shell` 2/3 或 unknown，`ssh_brute` 两次 unknown；合并 9 runs/46 步/79 边：36 identified + 6 silver + 4 candidate；DNS 32 块、反向 shell 8 marker；无人工 | ✅ 原型 | 非生产网络；两端 syscall 使锚点偏强；LLM 在相同 JSON 上跨调用不稳定，只能作保守 fallback，生产单侧 syscall 仍有 4/16 无法判定 |
| 网络-only LLM 标注（Round531） | 去 auditd/PID，A1 20 + B1–B3 各 10 = 50 候选/36 真流；端口+方向规则 **P0.947/R1.000/F1 0.973**；三角色 LLM **P0.842/R0.889/F1 0.865**（6 FP、4 FN、5 abstain）；LLM 只在 A1 同端口 recon/ssh 歧义上 2/2 完美并补回 2 条锚点漏掉的 hydra 流，其余把相邻步反向流误标 supports、漏 A1 exfil 真流；锚点覆盖 34/36 无 FP | ❌ LLM 不优于规则 | 技术名已知；容器 lab；schema 校验只防编造字段，不防语义误绑；LLM 只能做同方向同端口歧义的 tie-breaker |
| 混合标注（Round532） | 方向/端口不符→not_support；同端口组全部在步骤窗内→support；仅同方向同端口且时间窗混合的组交给 3 角色 LLM。开发回放 A1+B1–B3（50/36）**P/R/F1 1.000，6 条流调用 LLM**；未见 A2 w0.5 12/12（0 LLM）、A2/A3 w0.8 各 12/12（各 6 LLM）；规则单独 0.973、LLM-only 0.865 | ✅ 受控条件 | 使用脚本步骤窗；技术端口/方向已知；容器两主机；tie-breaker 非确定、样本小 |
| 时钟抖动（Round533） | `+0.3s` 公共偏移 + `±0.1s` 每步抖动，truth 原始。绝对窗口容差不可行（tol=0 全部走 LLM；tol=0.5 clean F1 0.923、2 FP）；改用组内首包跨度 ≤0.25s：clean 36/36/6 LLM；抖动 A2/A3 合计 24 真流 **TP21/FP0/FN3，P1.000/R0.875/F1 0.933**，miss 全为 abstain | ⚠️ 条件性 | span 阈值在 lab 选择（0.2–0.3 clean 稳定）；仅 +0.3s 偏移；召回损失来自负相对时间 abstain；需 skew-aware prompt |
| 单侧 syscall（Round534） | 用混合记录模拟单侧 auditd 丢失：both 6/6 identified；attacker_only 4 identified + 2 silver；victim_only 2 identified + 4 silver；**resolved 1.0，无 candidate/unidentifiable**；抖动叠加后 A2 2/6、A3 1/6 步 partial，仍 resolved 1.0 | ⚠️ 条件性 | post-hoc 模拟，未重跑采集；混合标签为网络-only；单侧时 identified 仅 0.33–0.67 |
| 持续学习 reset（Round535） | UWF 2024 7 周界重置：frozen scanner recall **0.997**；full reset **0.422**；guard factor 2.0 全接受攻击 warmup→崩溃；factor 1.5 拒绝 5 攻击 warmup，recall **0.998**；benign 11-03 FPR 3.02→5.18% | ✅ 条件性 | 捕获顺序非时间序；warmup=前半；replay 模拟非部署；FPR 自适应代价 |
| 步骤重叠（Round536） | O1 并发 recon+ssh_brute，s01/s02 窗口重叠。规则+span：8 correct/2 missed/2 cross，5/6 resolved；聚焦 LLM 修复 4 条 22 端口流→10 correct/0 missed/2 cross，6/6；锚点仲裁→10 correct/0 cross/2 ambiguous。顺序不可识别（s01 与 s02/s04 重叠） | ✅ 条件性 | 单场景、2 主机；全池 LLM 运行因后端挂起停止，仅 4 条决定流；span/延迟为 lab 选择 |
| 横向移动（Round537） | 新增 victim2；victim1→victim2 SSH 横向。7 步链，13 流/13 auditd，**11/11 边、7/7 步 identified**；lateral 边双源确认；网络-only 规则 10/11 correct，lateral 无需 LLM；reverse/lateral 相差 0.43s，相对顺序不可识别 | ✅ 受控条件 | 单场景；已知 SSH 凭据；无 TLS/DoH/内网 C2；victim2 无 tcpdump |
| TLS 加密 C2（Round538） | victim→attacker:443 三 beacon；6 步/14 流，**12/12 边、6/6 步 identified**；TLS 三条边双源。网络-only 规则 8/12（ssh 3 条、TLS 3 条 span 超阈值 → abstain）；聚焦 LLM 补 3 SSH 但只支持 1/3 TLS → 10/12、6/6 resolved、2 extra | ✅ 锚点条件 / ⚠️ 网络-only | 单 run；自签名 TLS、无 DoH/持久通道；span 规则不适合多 beacon；LLM 对加密多流保守 |
| Conformal/ACI（Round539） | UWF 2024，α=0.05。Split conformal：scanner 阈值 0.9222、FPR 3.97%、recall 0.999；exfil 0.9300、FPR 5.24%、recall 0.962；与 fixed 一致。ACI（γ=0.01）长期 FPR 5.02%/5.00%，但 scanner recall 0.137、exfil 0.811；阈值饱和到 1.0 | ✅ conformal FPR / ❌ ACI recall | 单一环境/分数；exchangeability 跨周不成立；ACI 只保证边际 FPR；部分识别上下界未做 |
| 部分识别上下界（Round540） | 50 对（A1+B1–B3）：经验精度 identified 1.000、anchor 1.000、silver 0.250、candidate 0.000。LP 固定联合、anchor TPR≥0.85/FPR≤0.10、不假设条件独立：identified 下界 0.941–0.998、上界 1.000；silver 下界 0–0.714、上界 0.750 | ✅ 原型 | T 为场景语义；两源共享网络特征；n=50；sharp bound 非置信区间 |
| UWF 部分识别（Round541） | UWF 2024：S1=ECRS 95th、S2=peers_out/bytes_per_flow 95th。scanner both n=8213、P=0.685、bounds [0.574,1.0]；exfil both n=1216、P=0.084、bounds [0,1]；neither 0.000 | ⚠️ 环境依赖 | lab 的 identified 1.0 不迁移；两源共享特征、95th 阈值、无 CI；identified 是证据而非真值 |
| CIDDS-001/002 独立 benign C2（Round542–543） | CIDDS-001 week3/4 全 normal（12.5M 流）：@0.7 对级 0.193%/0.264%、**实体级 15/26=57.7%**（[0.389,0.745]）；5% 校准实体级 76.9%。CIDDS-002 week1/2 normal（15.6M 流）：@0.7 对级 0.445%/0.392%、**实体级 16/28=57.1%、14/27=51.9%**（[0.391,0.735]/[0.340,0.693]）；5% 校准实体级 85.2% | ✅ 两处独立 benign | 合计约 55 个 gated 实体；同一 lab/collector；无 response gate；只有 benign，无 C2 recall |
| CIDDS 实体窗口 C2（Round545） | 71,845 benign 实体窗口（CIDDS-001 42,615 + CIDDS-002 29,230）；因果窗口 @0.7：**30.68% / 30.74%，合并 30.70% [30.37,31.04]**；@0.9 28.73%/23.19% | ✅ ≥10k 独立 benign 窗口 | 仅 ~28 实体；无 response gate；无 C2 recall；窗口来自同一环境 |
| CIC-DDoS 角色（Round546） | Portmap/UDPLag 5-min source 窗口：85 benign、10 scanner、7 flooder；scanner recall 0.40@0.95/0.99，flooder 0.00；benign 4.7%/3.5% | ❌ 样本不足/负结果 | victim-centric DDoS；source 窗口不是正确单元；不能作 ECRS 失败证据 |
| 部分识别 bootstrap（Round547） | UWF 200 次重采样：scanner identified 0.685 [0.674,0.697]，LP 下界 0.574 [0.564,0.584]；exfil 0.084 [0.068,0.100]，LP [0,1] | ✅ 原型 | 实体级重采样；两源共享特征；宽界来自假设/基率 |
| IoT-23 未用捕获（Round548） | 48-1 Mirai：45 窗口/46 对，@0.5/0.7/0.9 召回 0.800/0.711/0.622，归属 1.0；39-1 IRCBot：63 窗口/280 对，召回 0/0/0；C2 外部捕获 3→5，3 正例 2 零 | ✅ 外部召回 / ❌ 通用性 | 39/48 无本地 benign；固定阈值；IRCBot 短命对不满足 persistence |

## 4. 信任通道

| 主张 | 证据 | 状态 |
| --- | --- | --- |
| 候选级恶意富集 | CTU-20 67.6×、CTU-21 79.7×、IDSEVAL 15.5×；**Round517 六环境 6.7–20.2×**（UWF 6.7、AIT 7.3/10.7、CTU 20.2、CICIDS 16.4、IoT-SFC 16.4）；top-5% 精度 UWF 76.4%、AIT UDP 63.1%，稀疏集 0.8–1.6% | ✅ 候选池 | 高富集≠高绝对精度；链级信任 3 个新捕获 0/3 |
| 最早连通链 precision 1.0 | 仅 2 个 IDSEVAL 捕获，3 个新捕获 0/3 | ❌ 未复现 |
| 实体级最大信任 | top 实体常为多播/唯一设备 | ❌ 不可用 |

## 5. 持续学习

| 主张 | 证据 | 状态 |
| --- | --- | --- |
| 伪标签参考更新 | 截断良性上尾，FPR 3.02%→5.18% | ❌ 有害 |
| 中位数位置漂移锚点 | UWF 2024 scanner 召回=fixed、良性 FPR 5.0%；exfil FPR 0.94–0.99%；UWF 2025 FPR 7.04→4.57%、召回 1.0；IoT-SFC flooder FPR 误差 1.74pp | ✅ 条件性 |
| 预热可校准性守卫 | 外部 τ=0.95、预算 5%：AIT 前四天 ratio 2.75–2.98 拒绝，良性日 1.06–1.07 通过；UWF 2025 纯良性预热 exfil 0.003、scanner 1.225 通过；已接入 UWF 2024/2025、IoT-SFC 回放，除新增字段外指标零变化 | ✅ 有先验时 | 回放内分数以预热自身为参考，属自洽性检查；无外部先验返回 `undetermined`，不得自动校准 |
| 前提 | 需要通过守卫的良性预热；AIT-NDS shaw 预热 100% 含攻击，判 not_admissible | ⚠️ |

实现：`annotation/calibration_policy.py`。

## 6. 基线对比

| 方案 | 跨数据集 scanner 操作召回 |
| --- | ---: |
| 全局监督模型 | 0 |
| 良性百分位 + 全局阈值 | 0 / 0.308 |
| 纯比例特征 | 0.189 / 0.077 |
| **ECRS 本地校准** | **UWF 2025 1.0 / FPR 0.2%** |

同协议无监督基线（Round510：同 12 特征、同良性预算）：

| 任务 | ECRS | IsolationForest | One-Class SVM | LOF |
|---|---:|---:|---:|---:|
| UWF scanner @1% | 0.743 (v2.1) / 0.392 (v2) | 0.088 | 0.391 | **0.950** |
| UWF exfil @1% | 0.919 | 0.703 | 0.946 | **0.991** |
| CICIDS flooder @5% | 0.875 | 0.917 | **1.000** | 0.458 |
| CICIDS scanner @1% | 0.556 | 0.000 | 0.556 | 0.444 |
| CTU scanner @1% | 1.000 | 0.250 | 1.000 | 0.000 |

结论：**ECRS 不是最优的通用异常排序**；LOF/OCSVM 在部分任务上匹配或超过
ECRS 召回。ECRS 的可辩护价值是角色归属、每角色良性预算、C2 对级证据，
不是检测 SOTA。

## 7. 工程可行性

| 指标 | 结果 |
| --- | ---: |
| 流式吞吐（端到端） | 97k flows/s |
| 窗口速率（端到端） | 413 windows/s |
| 实体打分（端到端） | 5,697 entities/s |
| 实体打分（仅 scoring 阶段） | 69k entities/s |
| 每窗口 scoring 延迟 | p50 0.17 ms / p95 0.44 ms / p99 0.57 ms |

## 8. 自评

- 方法创新：**82–85%**（角色证据协议 + score-priority 跨环境归属 +
  每角色预算 + C2 对级归属；同协议无监督基线在 UWF scanner/exfil、
  CICIDS flooder 上匹配或超过 ECRS 召回，因此不能把 ECRS 写成检测 SOTA）；
- 原始目标整体：约 **78–80%**；
- C2 证据边界（Round502）：Round500 的“IoT-23 5 捕获”不能写成验证；
  只有 8-1 的窗口/对级同时成立，3-1 的 0.8 是扫描对伪命中；
  因此不因 5 捕获扩展上调自评；
- 角色归属（Round511–515）：top-1 UWF 0.908、CICIDS 0.364；gate 开发集
  UWF 0.997/CICIDS 0.485 但外部失败；**score-priority 跨环境**：
  UWF 0.919、CICIDS 0.758、AIT exfil 0.974、IoT-SFC 0.522、CTU 1.0；
  代价是良性误标 6.6–7.4%、UWF exfil 精度 0.183；c2/brute 未建模；
- C2 召回（Round519）：8-1 0.953、36-1 0.955、49-1 0.865，三捕获
  对级归属均 1.0；33-1 0.5 阈值 0.944、0.7 阈值 0（边界）；
  36/49 无本地 benign，FPR 共享 IDSEVAL 0/4,648，不是独立；
- C2 良性证据分母（Round509）：8-1 为 0/15（上界 20.4%），
  只能支撑召回；CTU-34 为 0/129（上界 2.9%）；IDSEVAL 为 0/4,648
  （上界 0.08%）才是强良性证据；
- 实体信任（Round517）：六环境候选富集 6.7–20.2×；top-5% 精度
  UWF 76.4%、AIT 63.1%，稀疏集 0.8–1.6%；链级信任仍未复现；
- 多阶段链顺序（Round516）：CTU-34 的 C&C 标签跨 160 窗口且包含
  scan/flood 各 3/3，顺序不可识别；链主张保持扫描链、scanner→flooder、
  C2 对时间线；
- 网络-only 标注（Round531）：50 候选/36 真流；端口+方向规则
  P0.947/R1.000/F1 0.973，三角色 LLM P0.842/R0.889/F1 0.865；
  LLM 只在同端口歧义上占优，不能写成无端点真值的可靠标注器；
  schema 校验≠语义正确；
- 混合标注（Round532）：规则预过滤 + 同端口混合组 LLM；开发回放
  36/36、未见 A2/A3 各 12/12，均 P/R/F1 1.0，仅 6/50 流调用 LLM；
  规则 0.973、LLM-only 0.865。边界：脚本步骤窗；
- 时钟抖动（Round533）：`+0.3s` 偏移下跨度规则 P1.000/R0.875/F1 0.933，
  所有 miss 为 abstain；绝对窗口容差不可行（tol=0.5 clean F1 0.923）；
- 单侧 syscall（Round534）：attacker_only 4 identified + 2 silver，
  victim_only 2 identified + 4 silver，resolved 1.0，无 candidate；
  抖动叠加后 1–2/6 步 partial，但仍 resolved；
- 持续学习 reset（Round535）：frozen scanner 0.997，full reset 0.422，
  guard 1.5 保持 0.998；benign 重置 FPR 3.02→5.18%；
- 步骤重叠（Round536）：规则+span 8/10、2 missed、2 cross；LLM 修复
  22 端口 → 10/10、2 cross；锚点仲裁 → 10/10、0 cross、2 ambiguous；
  重叠步骤的总序不可识别；
- 横向移动（Round537）：三主机 7 步链，11/11 边、7/7 步 identified；
  lateral 边双源；网络-only 规则 10/11；reverse/lateral 顺序不可识别；
- TLS 加密 C2（Round538）：12/12 边、6/6 步 anchor；规则 8/12；
  LLM 补 3 SSH 但只支持 1/3 TLS；多 beacon 加密 C2 网络-only 仍弱；
- Conformal/ACI（Round539）：conformal scanner FPR 3.97%/recall 0.999、
  exfil 5.24%/0.962；ACI 长期 FPR 5% 但 scanner recall 0.137、
  exfil 0.811；ACI 只保证边际 FPR，不保证 recall；
- 部分识别（Round540）：identified 下界 0.941–0.998、上界 1.0；
  silver 下界 0–0.714、上界 0.75；经验 1.000/0.250；silver 不可识别；
- UWF 部分识别（Round541）：scanner both 0.685 [0.574,1.0]，
  exfil both 0.084 [0,1]；lab 的 1.0 是受控构造结果，不迁移；
- CIDDS-001 独立 benign（Round542）：@0.7 对级 0.19–0.26%，实体级
  57.7%（15/26，Wilson 0.389–0.745）；5% 对级校准实体级 76.9%；
  固定 0.7 在实体级不可移植；
- CIDDS-002 独立 benign（Round543）：@0.7 对级 0.39–0.45%，实体级
  51.9–57.1%；5% 校准实体级 85.2%；第二处复核一致；
- CIDDS 实体窗口（Round545）：71,845 窗口；@0.7 **30.70%**
  [30.37,31.04]；@0.9 26.48%；≥10k 独立 benign 窗口目标达成；
- CIC-DDoS 角色（Round546）：85/10/7 窗口，scanner 0.40、flooder 0.0；
  victim-centric，样本不足，不作 ECRS 失败证据；
- 部分识别 bootstrap（Round547）：scanner 0.685 [0.674,0.697]，
  LP 下界 0.574 [0.564,0.584]；exfil 0.084 [0.068,0.100]；
- IoT-23 未用捕获（Round548）：48-1 0.711、39-1 0；C2 外部捕获
  3→5，3 正例 2 零；persistent-pair 边界；
- 未覆盖（公开数据）：完整链、内网 C2、短时 C2 角色归属、
  victim/lateral、凭据爆破。

## 9. 关键产物

| 内容 | 位置 |
| --- | --- |
| 架构与冻结参数 | `docs/ARCHITECTURE_CURRENT.md` |
| 角色方法 | `docs/METHODOLOGY_ECRS.md` |
| 链顺序 | `docs/IOT_SFC_CHAIN.md` |
| C2 盲测 | `docs/IOT23_C2_BLIND.md` |
| 持续学习 | `docs/ONLINE_CALIBRATION.md` |
| 目标核对 | `docs/GOAL_COMPLETION_20261203.md` |
| 创新评估 | `docs/INNOVATION_ASSESSMENT_20261203.md` |
| C2 对级归属更正 | `docs/ROUND502_C2_PAIR_ATTRIBUTION.md` |
| scanner 并列打破 | `docs/ROUND503_SCANNER_TIEBREAK.md` |
| 预热可校准性守卫 | `docs/ROUND504_WARMUP_ADMISSIBILITY.md` |
| 守卫接入与 v2.1 边界 | `docs/ROUND505_GUARD_INTEGRATION_AND_V21_BOUNDARY.md` |
| CTU-13 scanner 对照 | `docs/ROUND506_CTU13_SCANNER_HOLDOUT.md` |
| 第二处 C2 盲测协议 | `docs/PREREGISTRATION_ROUND507_C2_EXTERNAL.md` |
| 第二处 C2 盲测结果（失败） | `docs/ROUND507_C2_EXTERNAL_RESULT.md` |
| Round530 容器链主实验+消融 | `docs/ROUND530_LAB_CHAIN_RESULTS.md` |
| Round530 逐步数据集（46 行） | `lab/chain_lab_20261205/out/runs/lab_chain_dataset.jsonl` |
| Round531 网络-only LLM 负结果 | `docs/ROUND531_NETWORK_ONLY.md` |
| Round531 网络-only 表格 | `docs/ROUND531_NETWORK_ONLY_TABLE.md` |
| Round532 混合标注协议 | `docs/ROUND532_HYBRID.md` |
| Round532 回放表 | `docs/ROUND532_HYBRID_REPLAY.md` |
| Round533 时钟抖动 | `docs/ROUND533_JITTER.md` |
| Round534 单侧 syscall | `docs/ROUND534_ONE_SIDED_CLEAN.md` · `docs/ROUND534_ONE_SIDED_JITTER.md` |
| Round535 持续学习 reset | `docs/ROUND535_RESET.md` |
| Round536 步骤重叠 + 仲裁 | `docs/ROUND536_OVERLAP.md` |
| Round537 三主机横向移动 | `docs/ROUND537_LATERAL.md` |
| Round538 TLS 加密 C2 | `docs/ROUND538_TLS.md` |
| Round539 conformal/ACI | `docs/ROUND539_CONFORMAL_ACI.md` |
| Round540 部分识别上下界 | `docs/ROUND540_PARTIAL_ID.md` |
| Round541 UWF 部分识别 | `docs/ROUND541_PARTIAL_ID_UWF.md` |
| Round542 CIDDS-001 benign C2 | `docs/ROUND542_CIDDS_BENIGN.md` |
| Round543 CIDDS-002 benign C2 | `docs/ROUND543_CIDDS002_BENIGN.md` |
| Round545 CIDDS entity-window FPR | `docs/ROUND545_CIDDS_WINDOW_FPR.md` |
| Round546 CIC-DDoS role test | `docs/ROUND546_CICDDOS_ROLES.md` |
| Round547 partial-ID bootstrap | `docs/ROUND547_BOOTSTRAP.md` |
| Round548 IoT-23 39-1/48-1 | `docs/ROUND548_IOT23_UNUSED_C2.md` |
| 整合稿（ECRS 角色/C2/守卫） | `paper/ecrs_roles/manuscript.tex` |

## Revision 2026-12-06 (final review)

| 主张 | 证据 | 状态 |
|---|---|---|
| UWF 角色区间按天聚类，Wilson 仅描述 | `results/round551_cluster_intervals/summary.json` | 已写入 Table 12 / §5.6 |
| C2 规则有 84 flows/h 节律下限 | `docs/ROUND551_553_REVIEW_EXPERIMENTS.md` | 已写入 §3.3 / Table 4 |
| TON-IoT 为结构外，不作为 benign 证据 | 同上 | 已改 Table 8 / §5.3 |
| 学习型 beaconing 基线 | `results/round553_ctu13_beacon/summary.json` | 已写入 Table 9 |
| ε=0.1 认证拆分 | `results/round540_partial_id/summary.json` | 已改 Table 10 / §3.4 |
| Bot-IoT / TQH-C2 未运行 | 本地缺数据 | 明确声明，不声称覆盖 |
| TQH-C2 profile C 节律/载荷边界 | `results/round556_tqh_c2/summary.json` | 0/399，已写入 Table 8/§5.3 |
| Mondrian vs marginal conformal | `results/round554_mondrian_conformal/summary.json` | 已写入 Table 13/§5.6 |
| q/margin/priority/weight 敏感性 | `results/round555_sensitivity/summary.json` | 已写入 §5.2 |
| Bot-IoT 未运行 | 本地无数据 | 明确声明 |

## Revision 2026-12-09 (second-review follow-up)

| 主张 | 证据 | 状态 |
|---|---|---|
| 实体窗口 top-1 保留 C2 源：583/583 GT 窗口 | `results/round563_entity_window_recall/summary.json` | 已写入 §5.5 / 摘要；每窗口恰有 1 个正分实体，属保留测试，非排序测试；33-1 未跑 |
| ABC 风格监督基线：域内 0.889–1.000，LODO 0.000–0.500 | `results/round564_abc_budget/summary.json` | 已写入 §5.2；明确为适配协议，非官方实现 |
| PairFlow 风格适配基线：macro-F1 0.894–0.992 @ 0.74% FPR | `results/round565_pairflow_adapted/summary.json` | 已写入 C2 结果段；非官方 APT 结果 |
| 吞吐口径修正：端到端 97k flows/s、413 windows/s、5,697 entities/s | `results/round496_streaming_benchmark.json` | 已替换旧 122k/286/6,849；scoring 阶段 69k entities/s |
| Round 510 参数写入 summary.json | `results/round510_baselines/summary.json` | 已加 `params` 块；PIPELINE 的 200 trees 已改 100 |
| 可复现入口补齐 559–567 | `paper/ecrs_roles/manuscript.tex` Reproducibility | 已列；仓库 commit `b483fda` / tag `v1.2.1-jnca-revision` |
| 基线兼容性表 | `docs/BASELINE_COMPATIBILITY.md` | 新建；ABC/PairFlow 已跑，NetVAD/NetSight 明确 scope |

## Revision 2026-12-10 (OSP review)

| 主张 | 证据 | 状态 |
|---|---|---|
| LP 源误差敏感性：scanner 0.041–0.798，0/360 达 0.9；exfil 0–0.024 | `results/round566_lp_sensitivity/summary.json`; `docs/ROUND566_LP_SENSITIVITY.md` | 360 点网格覆盖 b2=0.20–0.70；FPR 界是约束项，TPR 界不绑定 |
| CSE-CIC-IDS2018 2017→2018 flooder 自然漂移 | `results/round567_cse2018_natural_shift/summary.json`; `docs/ROUND567_CSE2018_NATURAL_SHIFT.md` | 已写入 §5.2/摘要；17 正例，recall 0.941 [0.730,0.990]；22,777 校准前缀排除，held-out 160,160；benign 7.07%→5.16% |
| RITA-style 组件移植（CTU-13） | `results/round568_rita_style_ctu13/summary.json`; `docs/ROUND568_RITA_STYLE.md` | 已写入 §5.3；AUC 0.564，0/16 @0.5–1% FPR；非完整 RITA 栈，非有利对比 |
| CTU-13 列索引审计 | `results/round569_ctu13_column_audit/summary.json`; `docs/ROUND569_CTU13_COLUMN_AUDIT.md` | rule AUC 0.219→0.385，0/16 @0.7，FP 124→15；learned 0.782→0.794，12/16→13/16，55,299→51,647 |
| LP lab 源误差实测 | `lab/chain_lab_20261205/out/runs`; `docs/LP_LAB_SOURCE_ERROR_20261212.md` | anchor TPR 0.882/FPR 0.000；LLM TPR 0.889/FPR 0.429；lab 用 b2=0.60，L_s=0.94；UWF 仍为假设 |
| 无标签方法对比（仅已发表、全文分析） | manuscript Table 1；Mahboubi 2025、Yilmaz 2026、NetVAD 2026；AutoGraphAD 2026、CND-IDS 2025 作为更广 NIDS 讨论；Amara Korba 2024 半监督单独说明；`docs/LABEL_FREE_LITERATURE_AUDIT_20261211.md` | 已加入 Related Work；无预印本；CEDAR/ConFID 因全文不可得移除；RITA 作为工具单独 boundary check |
| Role 表补齐 realised q / benign / n | `paper/ecrs_roles/manuscript.tex` Table 2 | 已填 13 行；CTU-IDSEVAL n=4，UWF T1110 n=4,868 |
| 小样本计数与 false-role 范围 | 同上 §5.2 | 改为六个 scanner + 一个 flooder cell；范围 4.71–7.41% 含 IoT-SFC |
| 指标定义 | 同上 Results 开头 | 新增 Metric names 段；摘要改 “C2 entity-window recall” |
| CIDDS 区间 | 同上 §5.3 | Wilson 标为 descriptive；CIDDS-001 30.68% (13,075/42,615)，CIDDS-002 30.74% (8,985/29,230)，pooled 30.70% (22,060/71,845) |
| 保留测试措辞 | 同上 §5.5 | 改为 retention check；rule scores pairs, cap ranks entities |
| TQH-C2 30s/0% 解释 | 同上 §5.5 | 120 flows/h 但 payload 2,555/2,434 > 200/100 gates |
| 图 2 n 标签、图 3 pair bar、图 1/6 引用 | `annotation/round550_paper_figures_v2.py` | 已重生成；正文已引用 |
| Bootstrap 口径 | 同上 Reproducibility | role B=10,000/seed 551；partial-ID B=1,000/seed 562 |
| Queue precision | `results/round571_queue_precision/summary.json`; `docs/ROUND571_QUEUE_PRECISION.md` | 新增 K=50/100/500；K=100 时 UWF scanner/exfil 1.00/1.00，CICIDS flooder 0.18，CICIDS scanner 0.05，CTU 0.04 |
