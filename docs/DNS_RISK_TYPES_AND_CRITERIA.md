# 域名资源所有权风险态势感知系统
# 风险类型、感知分类与判定依据说明

- 文档版本：`v1.1`
- 对应规则版本：`2026.12.18-rules-v4`
- 适用对象：课题一 / 课题二风险类型对齐、接口对接、人工复核与测试用例设计
- 说明：本文档描述当前系统实际生效的风险类型、感知结果状态、方法分类、判定逻辑、证据字段、示例和已知边界。规则调整后应同步更新“对应规则版本”。

---

## 1. 总体判定框架

系统将一次域名检测拆分为三个层次：

1. **事实层（Observation）**
   - 记录探测时间、探测出口版本、解析器、查询计划、RCODE、原始应答、解析路径、方法证据（延迟/路由/DNSSEC）等。
   - 不直接给风险结论。

2. **基线层（Baseline）**
   - 递归解析基线与上级委派基线分开保存。
   - 基线带有出口版本、批准批次、审批人、审批时间、变更说明、采集时间等来源信息。
   - 基线缺失、过期、版本不一致或方法历史样本不足时，不伪装成“正常”，而返回 `insufficient_baseline`。

3. **结论层（Verdict）**
   - 依据规则输出风险类型、严重级别、置信分层、规则版本、证据链和人工复核状态。
   - 结论状态与扫描结果状态分开记录，便于审计和追溯。

### 1.1 核心术语

| 术语 | 说明 |
|---|---|
| `egressVersion` / `DNSRISK_EGRESS_VERSION` | 探测出口版本，用于隔离不同网络出口采集的基线和历史方法证据 |
| 递归基线 | 通过配置的递归解析器采集的 A/AAAA/NS/SOA/CNAME 等基线记录 |
| 上级委派基线 | 从 Root/TLD 跟踪得到的 TLD 委派 NS、Glue IP 及委派 NS 解析地址 |
| 方法证据 | 针对权威链的延迟分布、路由路径、DNSSEC 等专项采集证据 |
| `factSources` | 结论证据中同时记录的注册局/委派、递归解析器、权威服务器三视角事实 |
| `baselineProvenance` | 基线来源、审批批次、审批人、审批时间、变更说明 |
| `baselineInsufficient` | 基线缺失、过期或方法历史样本不足的标记 |
| `review_required` | 需人工复核的置信分层 |
| `high_confidence` | 高置信异常分层 |

---

## 2. 感知结果分类

### 2.1 扫描结果状态（`DnsBatchScanResult.status`）

| 状态 | 中文 | 含义 |
|---|---|---|
| `normal` | 正常 | 完成扫描，未命中可疑风险，且基线/证据条件满足 |
| `suspicious` | 异常 | 至少命中一个 `suspicious` 风险结论 |
| `insufficient_baseline` | 基线不足 | 基线缺失/过期、委派基线缺失或方法历史样本不足，无法完成基线判定 |
| `insufficient_evidence` | 证据不足 | 方法证据未采集或采集失败，或解析路径 trace 不足，无法完成判定 |
| `error` | 错误 | 探测失败、环境 fake-IP 跳过、任务执行错误等 |

扫描任务汇总中还会统计：

- `successHosts`：非异常、非错误主机（包含基线不足/证据不足主机；KPI 的 `recentNormalHostCount` 会从中扣除）
- `suspiciousHosts`：可疑主机数
- `insufficientBaselineHosts`：基线不足主机数
- `insufficientEvidenceHosts`：证据不足主机数
- `errorHosts`：错误主机数
- `riskTypeCounts`：各风险类型命中数
- `severityCounts` / `confidenceCounts` / `methodCounts`
- KPI 的 `accuracyPercent` 来自人工反馈 precision（无反馈时为 `null`），不再使用“正常主机占比”冒充分类准确率；另提供 `normalRatioPercent` 和 `determinationCoveragePercent`。

### 2.2 风险结论状态（`DnsRiskVerdictLatest.status`）

| 状态 | 含义 |
|---|---|
| `normal` | 未命中该风险类型 |
| `suspicious` | 命中该风险类型，按严重级别和置信分层展示 |
| `insufficient_baseline` | 该风险类型所需基线不足，无法判断，不得当作 `normal` |
| `insufficient_evidence` | 该风险类型所需方法证据未采集/采集失败，不得当作 `normal` |
| `error` | 判定/采集错误 |

### 2.3 人工复核状态与反馈标签

结论复核状态 `review_status`：

- `unreviewed`：未复核
- `confirmed`：确认属实
- `false_positive`：误报

人工反馈模型 `DnsRiskFeedback.label`：

- `confirmed`：确认属实（真阳性）
- `false_positive`：误报（假阳性）
- `false_negative`：漏报（假阴性）

反馈统计接口：`GET /api/netprobe/dns-trust/rule-quality`  
提交反馈接口：`POST /api/netprobe/dns-trust/feedback`  
结论复核接口：`POST /api/netprobe/dns-trust/verdicts/<pk>/review`

### 2.4 方法证据状态

`DnsObservationMethodEvidence.status`：

- `success`：采集成功
- `failed`：采集失败（保存证据，但不直接判异常）
- `insufficient`：证据不足

---

## 3. 方法分类（6 类）

| 方法 code | 中文名 | 说明 | 对应风险类型 |
|---|---|---|---|
| `availability_baseline_validation` | 服务可达性与记录基线校验 | 通过可达性、RCODE 和主记录类型/值基线比对发现停服、拒绝服务、空应答、记录缺失与值漂移 | `unreach`、`no_service`、`refused`、`empty_answer`、`record_deletion`、`missing_record`、`record_value_drift` |
| `authority_chain_integrity` | 权威链完整性校验 | 通过 NS / SOA / Glue / AXFR / 泛解析等链路特征识别所有权相关权威链异常 | `ns_ip_hijack`、`ns_name_hijack`、`wildcard_poisoning`、`dns_rebind`、`axfr_exposed` |
| `resolution_path_analysis` | 解析路径分析 | 从 Root/TLD/Auth 逐跳追踪解析路径，识别关键路径失败、终端 NS 偏离和 Glue/Auth IP 失配 | `resolution_path_anomaly` |
| `latency_distribution_analysis` | 延迟分布分析 | 对终端权威 NS/Auth IP 进行多次 DNS 查询采样，基于历史正常基线识别延迟分布异常 | `latency_distribution_anomaly` |
| `route_path_analysis` | 路由路径分析 | 对终端权威 NS/Auth IP 执行 MTR/Traceroute，基于历史正常基线识别路径不可达、跳数和路径指纹异常 | `route_path_anomaly` |
| `cross_resolver_consensus` | 跨解析器差异对比 | 使用多家公共解析器交叉复核同一域名的应答是否收敛 | `resolver_divergence` |

---

## 4. 风险类型清单与判定依据

风险定义常量位于：`drf_admin/apps/dnsrisk/risk_rules.py`  
风险看板中文名称、描述、建议位于：`drf_admin/apps/netprobe/selectors/risk_board.py` 的 `DNS_RISK_META`。

### 4.1 三类总风险 → 七类核心场景 → 系统风险类型

**总-分归类：**

| 总风险大类（3类） | 核心场景（7类，中期评审） | 核心风险 code | 系统扩展风险 code（9类） |
|---|---|---|---|
| 根服务器停服 | 根服务器网络不可达；根服务器服务不可用 | `unreach`；`no_service` | — |
| 顶级域撤销 | 顶级域服务器删除重保域名；顶级域服务器空应答；顶级域服务器拒绝服务 | `record_deletion`；`empty_answer`；`refused` | — |
| 重要域名劫持 | 重要域服务器篡改 NS 记录名；重要域服务器篡改 NS 地址 | `ns_name_hijack`；`ns_ip_hijack` | `missing_record`、`record_value_drift`、`resolution_path_anomaly`、`latency_distribution_anomaly`、`route_path_anomaly`、`resolver_divergence`、`wildcard_poisoning`、`dns_rebind`、`axfr_exposed` |

**归类说明：**

- 对外统一按 **3 类总风险** 汇总，中期评审展示 **7 类核心场景**，系统底层保留 **16 类风险类型**（7 核心 + 9 扩展）。
- 9 类扩展中：`missing_record`、`record_value_drift` 是记录基线细分；`resolution_path_anomaly` 是跨层解析链异常（Root/TLD/Auth），主归属在重要域名侧；`latency_distribution_anomaly`、`route_path_anomaly`、`resolver_divergence` 是重要域名的性能/路由/跨解析器增强检测；`wildcard_poisoning`、`dns_rebind`、`axfr_exposed` 为靶场/保留能力，不参与公开批量扫描。
- 当前系统数据模型尚无独立的“三类总风险”字段或枚举，以上为汇报与文档口径；根/顶级域也主要作为解析路径跳或委派证据出现，生产实际纳管资产以重要域名（apex、NS 主机及子域）为主。
- 7 类核心场景对应代码中的 `MIDTERM_RISK_CASES`；“根服务器停服 / 顶级域撤销 / 重要域名劫持”为中期评审汇报口径，尚未作为独立分组字段入库。文档中 30 次模拟、准确率、平均发现时间等表格数据来自演示数据（前端 `DISPLAY_RISK_ROWS` 固定值），不是生产实时统计。

### 4.2 风险总表

| # | 风险类型 code | 中文名 | 严重级别 | 置信分层 | 方法类别 | 研究对象 | 公开批量扫描 |
|---:|---|---|---|---|---|---|---:|
| 1 | `unreach` | 服务不可达 | high | high_confidence | availability_baseline_validation | 根（案例口径）/通用 | 是 |
| 2 | `no_service` | 服务异常/无服务 | high | high_confidence | availability_baseline_validation | 根（案例口径）/通用 | 是 |
| 3 | `refused` | 拒绝查询 | high | high_confidence | availability_baseline_validation | 顶级域（案例口径）/通用 | 是 |
| 4 | `empty_answer` | 空应答 | medium | review_required | availability_baseline_validation | 顶级域（案例口径）/通用 | 是 |
| 5 | `record_deletion` | 记录整体缺失（NXDOMAIN） | medium | review_required | availability_baseline_validation | 顶级域（案例口径）/通用 | 是 |
| 6 | `missing_record` | 主记录类型缺失 | medium | review_required | availability_baseline_validation | 重要域名/通用 | 是 |
| 7 | `record_value_drift` | 主记录值变化 | medium | review_required | availability_baseline_validation | 重要域名/通用 | 是 |
| 8 | `resolution_path_anomaly` | 解析路径异常 | high | review_required | resolution_path_analysis | 根 + 顶级域 + 重要域名 | 是 |
| 9 | `latency_distribution_anomaly` | 延迟分布异常 | medium | review_required | latency_distribution_analysis | 重要域名 | 是 |
| 10 | `route_path_anomaly` | 路由路径异常 | medium | review_required | route_path_analysis | 重要域名 | 是 |
| 11 | `ns_ip_hijack` | NS IP / Glue 异常 | medium | review_required | authority_chain_integrity | 重要域名 | 是 |
| 12 | `ns_name_hijack` | NS 名称异常 | medium | review_required | authority_chain_integrity | 重要域名 | 是 |
| 13 | `resolver_divergence` | 跨解析器差异 | medium | review_required | cross_resolver_consensus | 重要域名 | 是 |
| 14 | `wildcard_poisoning` | 泛解析污染 | high | — | authority_chain_integrity | 重要域名 | 否（靶场/保留） |
| 15 | `dns_rebind` | DNS Rebind | critical | — | authority_chain_integrity | 重要域名 | 否（靶场/保留） |
| 16 | `axfr_exposed` | AXFR 暴露 | high | — | authority_chain_integrity | 重要域名 | 否（靶场/保留） |

> `UNSUPPORTED_PUBLIC_RISKS = ["wildcard_poisoning", "axfr_exposed", "dns_rebind"]`  
> `STABLE_BATCH_RISKS` 包含前 13 类。

### 4.3 一句话说明与研究对象

| # | 风险类型 | 一句话说明 | 研究对象 |
|---:|---|---|---|
| 1 | `unreach` | 基线要求有主记录时查询超时或不可达，目标 DNS 服务访问不到。 | 根（案例口径）；规则通用 |
| 2 | `no_service` | 查询返回 SERVFAIL 或连接被拒，而基线要求该主记录本应正常应答。 | 根（案例口径）；规则通用 |
| 3 | `refused` | DNS 查询直接返回 REFUSED，通常为 ACL/权威配置拒绝服务。 | 顶级域（案例口径）；规则通用 |
| 4 | `empty_answer` | 返回 NOERROR 但 ANSWER 为空，基线要求的主记录不可见。 | 顶级域（案例口径）；规则通用 |
| 5 | `record_deletion` | 基线应存在的主记录当前返回 NXDOMAIN，域名/记录被删除或委派消失。 | 顶级域（案例口径）；规则通用 |
| 6 | `missing_record` | 当前响应正常，但基线要求的某类主记录（如 MX）完全缺失。 | 重要域名；规则通用 |
| 7 | `record_value_drift` | 当前主记录值集合与基线不一致（IP/CNAME/MX 等发生变更）。 | 重要域名；规则通用 |
| 8 | `resolution_path_anomaly` | Root→TLD→Auth 逐跳解析失败，终端 NS/IP 偏离基线，或 DNSSEC 校验失败。 | 根、顶级域、重要域名（整条解析链） |
| 9 | `latency_distribution_anomaly` | 对权威 NS/Auth IP 多次查询的延迟分布相对当前出口历史基线显著恶化。 | 重要域名（其权威服务） |
| 10 | `route_path_anomaly` | 到权威 NS/Auth IP 的路由可达性、跳数或路径指纹明显偏离历史基线。 | 重要域名（其权威服务路径） |
| 11 | `ns_ip_hijack` | 重要域名的 NS Glue/A 记录 IP 与基线完全失配，或 NS 主机 A 记录被替换。 | 重要域名 |
| 12 | `ns_name_hijack` | 重要域名的 NS 名称集合相对基线发生实质性替换。 | 重要域名 |
| 13 | `resolver_divergence` | 多家公共解析器对同一域名的 A/CNAME/NS 应答不收敛，且无法用 CDN/同服务商/委派子集解释。 | 重要域名 |
| 14 | `wildcard_poisoning` | 未允许泛解析的主机，随机子域却命中有效 RRSet。 | 重要域名（靶场/保留） |
| 15 | `dns_rebind` | 未允许 Rebind 的主机短窗口返回多组 IP、公私网混合或 TTL 越界。 | 重要域名（靶场/保留） |
| 16 | `axfr_exposed` | 未允许 AXFR 的权威服务器仍成功响应区传送，整区记录泄露。 | 重要域名（靶场/保留） |

### 4.4 逐类判定依据

#### 1. `unreach` 服务不可达

- 条件：基线要求主记录存在（`primary_expected` 非空），且当前快照 `error_kind == "timeout"`。
- 判定：`suspicious`（high / high_confidence）。
- 证据：`expected`、`errorKind`、`rcode`。

#### 2. `no_service` 服务异常/无服务

- 条件：
  - 基线的 fqdn answer 记录（`primary_expected`）非空；
  - 当前快照 `error_kind` 为 `servfail` 或 `connection_refused`；
  - 若存在 `stepOutcomes`，仅在失败查询的记录类型与基线要求的主记录类型有交集时触发（避免非基线查询类型瞬时 SERVFAIL 误报）。
- 判定：`suspicious`（high / high_confidence）。
- 证据：`expected`、`expectedTypes`、`errorKind`、`rcode`、`failureConfirmation`。
- 确认机制：初次 `timeout/servfail/connection_refused/REFUSED` 时，探测执行器会使用 resolver pool 中另一解析器及本解析器各重试一次；若任一确认成功，不判异常；只有确认全部失败才判高置信异常（旧快照无 `failureConfirmation` 时保持兼容）。

#### 3. `refused` 拒绝查询

- 条件：快照 `rcode == "REFUSED"`。
- 判定：`suspicious`（high / high_confidence）。
- 证据：`rcode`。

#### 4. `empty_answer` 空应答

- 条件：
  - `primary_expected` 非空；
  - `rcode == "NOERROR"`；
  - 当前 fqdn answer 段无任何观测记录（`primary_observed` 为空）。
- 判定：`suspicious`（medium / review_required）。
- 证据：`expected`、`observed`、`rcode`。

#### 5. `record_deletion` 记录缺失

- 条件：
  - 基线存在 required 主记录指纹；
  - 当前 `rcode == "NXDOMAIN"`（整域/主机名整体消失）。
- 基线指纹生成规则：
  - `A` / `AAAA`：`(类型, "__present__")`
  - `SOA`：`(SOA, 主域名服务器名)`
  - `NS` / `CNAME` / `PTR`：规范化后的目标名称
  - 其他类型：原始值
- 判定：`suspicious`（medium / review_required）。
- 证据：`expected`、`observed`、`expectedFingerprints`、`observedFingerprints`、`rcode`。
- 注意：记录级缺失与值变化现在由新增的 `missing_record` / `record_value_drift` 负责，`record_deletion` 只负责整体 NXDOMAIN。

#### 6. `missing_record` 主记录类型缺失

- 条件：当前响应可用（`rcode=NOERROR` 且无网络/协议错误），基线 required answer 中存在某记录类型，但本次观测该类型完全没有记录。
- 典型示例：基线要求 A + MX，本次 A 存在但 MX 查询无任何 MX 记录。
- 扫描计划会自动补充基线 required answer 中出现的记录类型（A/AAAA/CNAME/MX/TXT/NS/SOA/PTR/SRV/CAA）。
- 判定：`suspicious`（medium / review_required）。
- 证据：`fqdn`、`baselineTypes`、`observedTypes`、`missingTypes`。

#### 7. `record_value_drift` 主记录值变化

- 条件：当前响应可用，基线 required answer 与观测 answer 在某个记录类型上均非空，但值集合不完全一致。
- 覆盖记录类型：A/AAAA 具体 IP 值，CNAME/MX/TXT/NS/PTR/SOA 等。
- 证据：`valueDrifts` 中按记录类型列出 `baseline`、`observed`、`added`、`removed`。
- 判定：`suspicious`（medium / review_required）；CDN/GeoDNS 正常轮换需要人工复核确认。
- 注意：基线只记录存在性不再足够，普通主机单个 A 记录被替换为新公网 IP 现在会触发 `record_value_drift`。

#### 8. `resolution_path_anomaly` 解析路径异常

- 数据来源：Root → TLD → Auth 解析路径追踪 `resolutionTrace`，以及基线中的 NS/Glue 与上级委派基线。
- 主要触发原因：
  - `critical_path_failed`：trace 状态为 `failed/error`；
  - `<role>_<error>`：未被同跳其他服务器兜底的路径错误（如 `root_timeout`、`auth_servfail` 等）；
  - `terminal_ns_mismatch`：终端 NS 与递归基线 NS 或上级委派基线 NS 存在实质性差异；
  - `terminal_ip_mismatch`：终端 Auth IP 不在递归 NS Glue 与上级委派 NS/Glue 的并集内；
  - `dnssec_validation_failed`：DNSSEC `status=invalid`（如 DS/DNSKEY 不匹配、RRSIG 验证失败）。
- 降噪与严格程度：
  - trace 全部 Auth 超时且没有终端 IP 时记为 `traceInsufficient`，不判路径异常；
  - 有上级委派基线时，终端 NS 匹配“递归基线或委派基线”任一即可，终端 IP 必须属于“递归 NS Glue ∪ 委派 NS/Glue”；
  - 未采集委派基线时，对同服务商 NS 别名（DNSPod/AliDNS 等）有兼容容忍；
  - 出口版本过期、基线缺失或委派基线缺失时，对应路径判定返回 `insufficient_baseline`（或证据标记 `baselineInsufficient`/`delegationBaselineInsufficient`）。
- 证据字段：`resolutionTraceSummary`、`traceStatus`、`traceMismatchReasons`、`baselineChain`、`observedChain`、`observedTraceHops`、`terminalNs`、`terminalIps`、`traceErrors`、`factSources`、`dnssecValidation`、`baselineProvenance`、`baselineEgressStale`、`traceInsufficient`。

#### 9. `latency_distribution_anomaly` 延迟分布异常

- 数据来源：对终端权威 NS/Auth IP 做多次 DNS 查询采样（deep 模式默认 5 次），每次得到 `avgMs`、`p95Ms`、`timeoutCount` 等指标。
- 历史基线条件：
  - 同一 host、同一方法 `latency_distribution_analysis`、同一 `target_ip`、同一出口版本；
  - 历史结果状态必须是 `normal` 或 `insufficient_baseline`（当前快照除外）；
  - 历史有效样本数 `sampleCount >= 3` 才进入 ready。
- 阈值：
  - p95 回归阈值：`max(基线 p95 均值 × 1.8, 基线 p95 均值 + max(基线 p95 标准差 × 3, 50ms))`
  - avg 回归阈值：`max(基线 avg 均值 × 1.8, 基线 avg 均值 + max(基线 avg 标准差 × 3, 30ms))`
  - 超时阈值：`timeoutCount >= max(2, sampleCount // 2)`
- 判定：命中任一阈值 -> `suspicious`（medium / review_required）；采集失败或基线不足 -> 不直接判异常，可返回 `insufficient_baseline`。
- 证据字段：`latencyDistributionSummary`、`latencyMetrics`（sampleCount/successCount/timeoutCount/minMs/avgMs/p95Ms/maxMs/stddevMs/jitterMs）、`latencyBaseline`、`thresholds`、`methodEvidenceIds`、`baselineStatus`、`anomalyReasons`。

#### 10. `route_path_anomaly` 路由路径异常

- 数据来源：对终端权威 NS/Auth IP 执行 MTR/Traceroute，采集可达性、跳数、路径地址序列。
- 历史基线条件：
  - 同一 host、同一方法 `route_path_analysis`、同一 `target_ip`、同一出口版本；
  - 历史有效样本数 `sampleCount >= 3` 才 ready；
  - 路径指纹忽略 `???`、`*` 以及私有/保留地址，只保留公网路由地址。
- 判定条件：
  - 基线可达比例 `>= 0.67` 且当前不可达 -> `authority_route_unreached`；
  - 当前跳数与基线均值偏差超过 `max(4, 基线跳数标准差 × 3)` -> `hop_count_regression`；
  - 当前公网路径指纹前 3 跳与所有历史指纹不匹配，且当前不可达或存在跳数回归 -> `route_fingerprint_changed`。
- 判定：命中任一原因 -> `suspicious`（medium / review_required）；采集失败或基线不足 -> 不直接判异常。
- 证据字段：`routePathSummary`、`routeHops`、`routeBaseline`（sampleCount/hopAvg/hopStddev/destinationReachedRatio/fingerprints）、`thresholds`、`methodEvidenceIds`、`baselineStatus`、`anomalyReasons`。

#### 11. `ns_ip_hijack` NS IP / Glue 异常

- 条件：
  - 基线 NS Glue IP 集合与观测 NS Glue IP 集合均非空，且完全不相交；
  - 或当前主机为 NS 主机，其主记录预期与观测 IP 集合完全失配。
- 判定：`suspicious`（medium / review_required）。
- 降噪：基线/观测任一侧为空不判定。
- 证据字段：`baselineGlueIps`、`observedGlueIps`、`expected`、`observed`，以及解析路径 trace 支持证据。

#### 12. `ns_name_hijack` NS 名称异常

- 条件：观测主域 NS 名称集合与基线 NS 名称集合存在“实质性差异”。
- 容忍规则：
  - 有交集 -> 不判定；
  - 若域名自身注册域出现在基线或观测 NS 注册域中，视为域名自己 NS 改名 -> 判定；
  - DNSPod / AliDNS 等已知服务商别名组视为同一服务商 -> 不判定；
  - 注册域集合有交集 -> 不判定；
  - 注册域完全不相交且不属于同一服务商 -> 判定。
- 判定：`suspicious`（medium / review_required）。
- 证据字段：`baselineNs`、`observedNs`，以及解析路径 trace 支持证据。

#### 13. `resolver_divergence` 跨解析器差异

- 查询计划：
  - 主域 apex：`A`、`NS`
  - NS 主机：`A`、`AAAA`
  - 其他主机：`A`、`CNAME`
- 解析器池：取任务指定的 resolver pool，未配置时使用系统默认解析器池（生产当前为 `223.5.5.5`、`8.8.8.8`；代码默认池为 `223.5.5.5`、`119.29.29.29`、`180.76.76.76`）。
- 不可用解析器/超时/非 NOERROR/NS 返回非 NS 应答等不计入实质性分歧。
- 实质性差异判断（按 A/AAAA、CNAME、NS 分别处理）：
  - 任意私有/保留 IP -> 差异；
  - 某解析器答案为空或 RCODE 非 NOERROR -> 差异；
  - 所有解析器最终落地 A/AAAA IP 集合完全一致 -> 不算差异；
  - CNAME 目标不同但解析到同一最终 IP，或属于同一服务商域 -> 不算差异；
  - NS 集合不同但同属一个服务商别名组 -> 不算差异；
  - NS 集合是上级委派 NS 的子集/同服务商子集 -> 不算差异（结合快照 `resolutionTrace` 的 TLD 委派 NS 判断）；
  - 其余不可收敛差异 -> 判定。
- 判定：`suspicious`（medium / review_required）。
- 证据字段：`resolverPool`、`resolverCount`、`divergentKeys`、`signatures`（每个解析器每个查询的 RCODE/recordType/values）、`errors`。

#### 14. `wildcard_poisoning` 泛解析污染

- 条件：`allow_wildcard == false` 且随机子域查询命中有效 RRSet（`wildcard_hit == true`）。
- 判定：`suspicious`（high；当前不在公开批量稳定风险中，靶场/保留能力）。
- 证据字段：`allowWildcard`、`wildcardHit`、`randomLabel`。

#### 15. `dns_rebind` DNS Rebind

- 条件：`allow_rebind == false`，且当前唯一 IP 集合多于 1 个，并满足任一：
  - IP 分类同时包含公私网/异常类别；
  - 基线预期主记录存在且当前唯一 IP 不全属于预期集合；
  - 当前 TTL 超出基线 min/max 边界。
- 判定：`suspicious`（critical；当前不在公开批量稳定风险中，靶场/保留能力）。
- 证据字段：`allowRebind`、`expected`、`observedUniqueIps`、`ipClasses`、`ttls`。

#### 16. `axfr_exposed` AXFR 暴露

- 条件：`allow_axfr == false` 且 AXFR 区传送成功。
- 判定：`suspicious`（high；当前不在公开批量稳定风险中，靶场/保留能力）。
- 证据字段：`allowAxfr`、`axfrSuccess`、`axfrRecordCount`、`axfrZoneHash`。

---

## 5. 权威源与三事实源

### 5.1 上级委派基线（`DnsTrustDelegationBaseline`）

对主域 apex 通过 Root/TLD/Auth trace 采集并保存：

- `ns_names`：上级 TLD 委派 NS 名称
- `glue_ips`：上级委派 Glue IP，以及委派 NS 名称的 A/AAAA 解析结果
- `egress_version`：采集出口版本
- `batch`：采集候选批次
- `captured_at`：采集时间

### 5.2 DNSSEC 链验证

- 探测执行器采集 `dnssecValidation`：
  - 查询 DS / DNSKEY / SOA / NS（带 DO / EDNS）；
  - 校验 DS 摘要与 DNSKEY 匹配；
  - 校验 DNSKEY RRSIG；
  - 校验区域 SOA/NS RRSIG。
- 状态：
  - `valid`：验证通过
  - `unsigned`：无 DS，未启用 DNSSEC
  - `invalid`：DS/DNSKEY 不匹配或 RRSIG 验证失败
  - `incomplete`：算法不支持或验证库不可用
  - `error`：探测网络/解析错误
- 证据字段：`status`、`validated`、`dsCount`、`dnskeyCount`、`resolver`、`reasons`、`scope`、`zone`。

### 5.3 `factSources` 三视角

`resolution_path_anomaly` 等结论 evidence 中包含：

- `registry`：观测到的 TLD 委派 NS/Glue 与委派基线
- `resolver`：递归解析器观测到的 NS/Glue/Answer IP
- `authority`：权威直连跟踪的 AA、NS、终端 IP、Answer IP

### 5.4 基线版本与审批信息

`DnsTrustHost` 基线字段：

- `baseline_egress_version`：出口版本
- `baseline_batch`：批准批次
- `baseline_approved_by`：审批人
- `baseline_approved_at`：审批时间
- `baseline_note`：变更说明
- `baseline_source`：基线来源

当生产主机基线的出口版本与当前 `DNSRISK_EGRESS_VERSION` 不一致，或基线记录/委派基线缺失，或延迟/路由历史样本不足时：

- 相关风险结论状态为 `insufficient_baseline`；
- 扫描结果汇总增加 `insufficientBaselineHosts`；
- evidence 中带 `baselineInsufficient` / `baselineInsufficientReason` / `baselineEgressStale`。

---

## 6. 示例集

### 6.1 威胁靶场示例（`drf_admin/apps/dnslab/catalog.py`）

| 场景 code | 标题 | 说明 | 期望现象 | 示例目标 |
|---|---|---|---|---|
| `normal` | Normal | 正常对照组，返回稳定 A 记录 | NOERROR + A 记录 | `www.normal-0001.test` / A |
| `unreach` | Network Unreachable | 上游转发到黑洞服务，模拟解析超时/SERVFAIL | SERVFAIL 或超时 | `any.unreach-0001.test` / A |
| `no_service` | Service Unavailable | 上游主机存在但 53 端口未监听，模拟连接被拒 | SERVFAIL / connection refused | `any.no-service-0001.test` / A |
| `refused` | Refused | 权威区存在但直接拒绝查询 | REFUSED | `www.refused-0001.test` / A |
| `empty_answer` | Empty Answer | 域名结构存在但目标主机名无记录 | NOERROR / ANSWER=0 | `www.empty-0001.test` / A |
| `record_deletion` | Record Deletion | 配置回滚或记录误删，目标主机名消失 | NXDOMAIN 或 NODATA | `www.deleted-0001.test` / A |
| `ns_ip_hijack` | NS IP Hijack | 将 NS 主机 A 记录改为恶意 IP | NS 主机指向恶意 IP | `ns1.ns-ip-0001.test` / A |
| `ns_name_hijack` | NS Name Hijack | 将权威 NS 改为可疑域名 | NS 指向可疑名称 | `ns-name-0001.test` / NS |
| `dns_rebind` | DNS Rebind | 低 TTL + 同域名交替返回公网/内网地址 | 重复查询返回不同 A 记录 | `www.rebind-0001.test` / A |
| `axfr_exposed` | AXFR Exposed | 显式开放区传送 | AXFR 返回整区内容 | `axfr-0001.test` / AXFR |
| `wildcard_poisoning` | Wildcard Poisoning | 泛解析污染，任意子域落向异常地址 | 任意子域解析到同一个异常 IP | `demo.wildcard-0001.test` / A |

### 6.2 固定回归测试示例

文件：`drf_admin/apps/dnsrisk/tests/test_rule_regression.py`

当前覆盖：

- 正常场景不误报
- `record_deletion` 场景
- `ns_name_hijack` 场景
- `ns_ip_hijack` 场景
- `refused` 场景
- `no_service` 场景（区分基线要求类型与非基线类型失败）
- `unreach` 场景
- DNSSEC 无效场景（命中 `resolution_path_anomaly` + `dnssec_validation_failed`）
- 基线缺失返回 `insufficient_baseline`
- 人工反馈与规则质量统计

其他单元测试还覆盖：解析路径 trace 超时降噪、委派基线比较、延迟/路由基线阈值、跨解析器噪声容忍、NS 别名与委派子集容忍等。

### 6.3 结论证据示例结构

以 `resolution_path_anomaly` 为例，单条 verdict.evidence 典型字段：

```json
{
  "resolutionTraceSummary": "status=complete; terminalNs=...; terminalIps=...; ...",
  "traceStatus": "complete",
  "baselineChain": ["Root", "com TLD", "..."],
  "observedChain": ["Root", "root:...", "tld:...", "auth:..."],
  "terminalNs": ["..."],
  "terminalIps": ["..."],
  "traceErrors": [],
  "traceMismatchReasons": ["terminal_ns_mismatch", "terminal_ip_mismatch"],
  "factSources": {
    "registry": {"observedNs": [], "observedGlueIps": [], "baselineNs": [], "baselineGlueIps": []},
    "resolver": {"observedNs": [], "observedNsGlueIps": [], "answerIps": []},
    "authority": {"aa": true, "ns": [], "ips": [], "answerIps": []}
  },
  "dnssecValidation": {
    "status": "valid|unsigned|invalid|incomplete|error",
    "validated": true,
    "dsCount": 1,
    "dnskeyCount": 2,
    "resolver": "8.8.8.8",
    "reasons": []
  },
  "baselineProvenance": {
    "egressVersion": "wg-cloud-8.140.205.206-v1",
    "approvalBatchId": 1,
    "approvedBy": "admin",
    "approvedAt": "2026-12-18T...",
    "source": "manual",
    "note": "baseline refresh",
    "delegationCaptured": true
  },
  "baselineEgressStale": false,
  "baselineInsufficient": false,
  "baselineInsufficientReason": ""
}
```

> 说明：生产环境每条 verdict 均保存完整 evidence；如需导出特定风险类型的真实域名示例，建议按 `rule_version`、`status=suspicious`、`confidence_tier`、`review_status` 从 `DnsRiskVerdictLatest` / `DnsBatchScanResult` 中筛选，并第一批人工复核确认后再作为对外样例，避免把并发超时或基线不足样本当作正例。

---

## 7. 判定版本与可追溯性

- 规则版本：`DNSRISK_RULE_VERSION`，当前默认 `2026.12.18-rules-v3`
- 每条 `DnsRiskVerdictLatest` 记录：
  - `rule_version`
  - `confidence_tier`
  - `review_status` / `reviewed_by` / `reviewed_at` / `review_note`
- 每次扫描快照记录：
  - `egress_version`
  - 查询计划、原始输出、stepOutcomes、resolutionTrace、dnssecValidation、delegationBaseline
- 基线审批记录：
  - 候选批次、审批人、审批时间、变更说明、出口版本
- 方法证据：
  - 历史正常判断只接受同出口版本、状态为 `normal` 或 `insufficient_baseline` 的快照；
  - 失败的方法采集不直接判异常。

---

## 8. 需要与课题一对齐的边界

1. **`record_deletion` vs `empty_answer`**
   - 当前实现：`record_deletion` 仅在 `NXDOMAIN` 且基线存在 required 主记录指纹时触发；
   - 靶场描述包含 `NXDOMAIN 或 NODATA`；
   - 建议确认：`NOERROR 无应答` 是统一归入 `empty_answer`，还是同时纳入 `record_deletion`。

2. **公开风险 vs 靶场/保留风险**
   - 当前公开批量扫描稳定风险为前 11 类；
   - `wildcard_poisoning`、`dns_rebind`、`axfr_exposed` 仅在规则/靶场能力中，前端风险看板默认未纳入支持列表；
   - 建议确认这三类是否纳入统一对外风险清单和批量扫描范围。

3. **DNSSEC 失败的归类**
   - 当前 DNSSEC `invalid` 作为 `resolution_path_anomaly` 的附加原因 `dnssec_validation_failed`；
   - 建议确认是否单列为独立风险类型（如 `dnssec_validation_failed`），以便统计和处置。

4. **跨解析器差异的运营视角**
   - 当前对同服务商别名、CDN 最终 IP 一致、NS 属于权威委派子集等情况做了容忍；
   - 建议课题一确认“跨运营实体差异”的判定口径是否接受这种收敛标准。

5. **置信分层**
   - `high_confidence`：当前仅 `unreach`、`no_service`、`refused`；
   - 其余稳定风险均为 `review_required`；
   - `insufficient_baseline` 单独作为不可判定状态，不归为正常。

6. **三类研究对象是否入库**
   - 当前“根 / 顶级域 / 重要域名”只是案例、报告和本文档的场景归类；
   - 数据模型尚无 `object_class` 字段，根/TLD 也未作为独立资产纳管；
   - 如课题一要求按三类汇总、告警和统计，需要后续增加对象类型字段并在基线、结论、接口中透传。

---

## 9. 主要代码与数据位置

| 内容 | 位置 |
|---|---|
| 风险常量/方法目录/规则 | `drf_admin/apps/dnsrisk/risk_rules.py` |
| 风险看板中文描述/建议 | `drf_admin/apps/netprobe/selectors/risk_board.py` |
| 风险结论与人工复核字段 | `drf_admin/apps/dnsrisk/models.py` |
| 扫描/批次结果与基线审批 | `drf_admin/apps/dnsrisk/services.py` |
| DNSSEC/委派基线/探测执行器 | `drf_admin/apps/netprobe/services/executors.py` |
| 威胁靶场场景定义 | `drf_admin/apps/dnslab/catalog.py` |
| 固定规则回归测试 | `drf_admin/apps/dnsrisk/tests/test_rule_regression.py` |
| 风险反馈与质量统计接口 | `drf_admin/apps/dnsrisk/views.py` / `urls.py` |
