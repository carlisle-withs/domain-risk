# 域名资源所有权风险态势感知系统
# 风险类型与判定说明（三类总风险 / 七类核心场景）

- 文档版本：`v1.7`
- 对应规则版本：`2026.12.18-rules-v4`
- 适用范围：课题一 / 课题二风险类型对齐、接口对接、人工复核与测试设计

---

## 1. 系统当前输出什么

系统当前只对外输出 **三类总风险、七类核心场景**：

| 三类总风险 | 简称 | 七类核心场景 | 风险类型 code |
|---|---|---|---|
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器网络不可达 | `unreach` |
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器服务不可用 | `no_service` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器删除重保域名 | `record_deletion` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器空应答 | `empty_answer` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器拒绝服务 | `refused` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 记录名 | `ns_name_hijack` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 地址 | `ns_ip_hijack` |

> 说明：根和顶级域在案例中按场景归类；系统底层对“被监控主机”执行相同的 DNS 比对规则。当前生产环境主要纳管的是重要域名（主域 apex、NS 主机及子域）。

---

## 2. 判定的基本思路

可以把系统理解成“先拍底片，再按固定规则比对”：

1. **事实层：这次探测看到了什么**
   - 记录探测出口、解析器、查询时间、RCODE、应答记录、权威 NS/Glue、解析路径 trace、DNSSEC 等。
   - 这一层只记录事实，不直接下结论。

2. **基线层：正常情况下应该是什么**
   - 递归基线：在干净出口采集的 A/AAAA/NS/SOA 等记录，经审批后生效。
   - 上级委派基线：从 Root/TLD 方向采集的委派 NS 和 Glue IP。
   - 基线必须带有采集出口版本、审批批次、审批人、审批时间和说明。
   - 出口变了以后，旧出口的基线不再参与比较，避免网络环境变化造成误报。

3. **结论层：这次和“应该的样子”比，发生了什么**
   - 输出风险类型、是否异常、严重级别、置信分层、证据和人工复核状态。

### 2.1 输出状态和置信分层

扫描结果/风险结论状态：

| 状态 | 含义 |
|---|---|
| `normal` | 本次未命中该风险 |
| `suspicious` | 命中风险，需要关注或人工复核 |
| `insufficient_baseline` | 缺少当前出口的有效基线，无法判断，不当作正常 |
| `insufficient_evidence` | 关键证据未采集或采集失败，无法判断，不当作正常 |
| `error` | 探测失败、环境 fake-IP 或任务错误 |

置信分层：

- `high_confidence`：证据比较直接，误报空间小。当前 7 类中为 `unreach`、`no_service`、`refused`。
- `review_required`：规则命中但可能需要结合业务变更确认。当前 7 类中为 `record_deletion`、`empty_answer`、`ns_name_hijack`、`ns_ip_hijack`。

人工复核状态：`unreviewed`（未复核）、`confirmed`（确认属实）、`false_positive`（误报）。

---

## 3. 三类总风险怎么理解

### 3.1 根服务孤立/致盲风险（孤立/致盲）

关注的是：**解析链最上游的根服务是否还能正常访问和响应**。

- 如果根服务网络不可达，归为根服务不可达（`unreach`）；
- 如果根服务还在但 DNS 服务异常，归为根服务不可用（`no_service`）。

判断根因优先看独立 Root 服务探测，其次看解析路径 trace 的 Root 跳：

1. 独立 Root 服务探测对至少 2 台不同根服务器查询根区 `. NS`，全部失败；
2. 失败形态：全部超时 → `unreach`；全部 SERVFAIL/连接拒绝/REFUSED → `no_service`；
3. 独立探测缺失时，回退到 trace Root 跳 + 目标主查询失败 + 失败确认重试全部失败。

如果 Root 探测任一成功，不归因根服务；缺少证据或失败根服务器不足 2 台返回 `insufficient_evidence`。独立 Root 探测可在递归缓存让目标查询成功时仍发现根服务不可达。

> 当前是单探针视角下的层级归因；若需进一步排除“单个探针出口无法直连根服务器”的局部网络问题，应再结合多探针节点是否一致失败做最终确认。

### 3.2 顶级域消失风险（消失）

关注的是：**顶级域这一层是否把重要域名的委派/记录弄丢了，或者拒绝、空口应答**。

- 顶级域返回 NXDOMAIN，域名委派消失：`record_deletion`；
- 顶级域返回 NOERROR 但没有委派信息，主查询 ANSWER 为空：`empty_answer`；
- 顶级域直接返回 REFUSED：`refused`。

判断顶级域原因时，不能只看递归解析器最终查询失败，还要看解析路径 trace 的 **TLD 跳** 和多解析器复核：

- 如果 TLD 跳仍然返回正常委派（有 NS/Glue referral），说明顶级域还在，问题在权威或下游，不归因顶级域消失；
- 如果 TLD 跳返回 NXDOMAIN、无委派空应答或 REFUSED，才归因顶级域层；
- 探针会对主查询出现 NXDOMAIN/空应答/REFUSED 的情况用解析器池中其他解析器复核，若其他解析器给出正常应答，返回 `insufficient_evidence`（`resolver_view_conflict`）；
- 如果缺少 TLD 跳证据，返回 `insufficient_evidence`，不猜。

> 当前是单探针视角下的层级归因；若需进一步排除单个探针出口到 TLD 的局部网络问题，应结合多探针节点是否一致失败做最终确认。

### 3.3 重要域名劫持风险（劫持）

关注的是：**重要域名的权威 NS 是否被替换了名称或地址**。

- NS 名称集合相对基线发生实质性替换：`ns_name_hijack`；
- NS 对应的 Glue/A 记录 IP 与基线完全失配：`ns_ip_hijack`。

判断重要域名劫持时，要以权威链路证据为准，而不是只看递归解析器的一次返回：

- 优先看解析路径 trace 中的终端 NS/权威应答 NS，以及 TLD 跳的委派 NS/Glue；
- 如果 trace 显示 NS 名称和地址仍与基线一致，即使递归返回里出现异常值，也不归因重要域名劫持（可能是缓存/CDN 等噪声）；
- 如果 trace 观测到的 NS/Glue 已出现在近 30 天同一主机的正常扫描历史中，视为已知变化，不判劫持；
- 如果缺少 trace 权威链路证据，返回 `insufficient_evidence`，不猜；
- 系统会容忍一些合法变化（例如同一 NS 服务商的不同域名别名、同一集合内的子集），只有“实质性变化”才告警。

> 当前是单探针视角下的层级归因；若需进一步排除单个探针出口到权威服务的局部网络或 Anycast 差异，应结合多探针节点和上级委派基线做最终确认。

---

## 4. 七类核心风险逐类说明

### 4.1 `unreach` 根服务器网络不可达

属于：**孤立/致盲风险**；级别 `high`，置信分层 `high_confidence`。

**怎么判断（根因归属）：**

1. 基线里这台主机本来就有主记录（A/AAAA/NS 等）；
2. 独立 Root 服务探测至少 2 台不同根服务器全部超时失败；
3. 若独立探测缺失，则要求目标主查询失败、失败确认重试全部失败且 trace Root 跳多服务器全部超时。

**什么情况不报：**

- 基线本来就没有主记录；
- 主查询重试有一次成功（瞬时抖动/已恢复）；
- Root 跳有任意根服务器成功应答——说明问题发生在 TLD/Auth 或目标侧，不归因根服务；
- Root 跳失败只覆盖 1 台服务器，证据不足，不直接判根服务原因。

**结果里能看到什么：**

`expected`、`errorKind`、`rcode`、`failureConfirmation`、`primaryQueryFailed`、`rootLayer`（根跳探测摘要，包含 `failureMode`、`rootServerCount`、`rootFailureCount`、`failures` 等）；缺少根跳证据时带 `insufficientReason`。

---

### 4.2 `no_service` 根服务器服务不可用

属于：**孤立/致盲风险**；级别 `high`，置信分层 `high_confidence`。

**怎么判断（根因归属）：**

1. 基线里本来就有主记录；
2. 独立 Root 服务探测至少 2 台不同根服务器全部返回 SERVFAIL/连接拒绝（含 REFUSED）；
3. 若独立探测缺失，则要求目标查询错误类型为 SERVFAIL 或连接被拒绝、失败查询类型与基线要求的记录类型有交集、失败确认重试全部失败，且 trace Root 跳多服务器全部为服务异常。

**什么情况不报：**

- 只有非基线要求的查询类型瞬时 SERVFAIL；
- 重试有一次成功；
- 基线没有主记录；
- Root 跳正常，或根跳失败证据不足。

**结果里能看到什么：**

`expected`、`expectedTypes`、`errorKind`、`rcode`、`failureConfirmation`、`primaryQueryFailed`、`rootLayer`；缺少根跳证据时带 `insufficientReason`。

---

### 4.3 `refused` 顶级域服务器拒绝服务

属于：**消失风险**；级别 `high`，置信分层 `high_confidence`。

**怎么判断（顶级域归因）：**

1. 主查询 RCODE 直接是 `REFUSED`；
2. 失败确认重试全部失败；
3. 解析路径 trace 的 TLD 跳对至少 2 台不同 TLD 服务器探测，返回 `REFUSED`。

**什么情况不报：**

- 第一次 REFUSED，但重试恢复为正常应答；
- TLD 跳返回正常委派，REFUSED 来自权威服务器或更下游；
- 缺少 TLD 跳证据或失败服务器不足 2 台。

**结果里能看到什么：**

`rcode`、`failureConfirmation`、`tldLayer`（TLD 跳探测摘要，包含 `mode`、`referralPresent`、`tldServerCount`、`failures` 等）；缺少证据时带 `insufficientReason`。

---

### 4.4 `empty_answer` 顶级域服务器空应答

属于：**消失风险**；级别 `medium`，置信分层 `review_required`。

**怎么判断（顶级域归因）：**

1. 基线里该主机有要求存在的主记录；
2. 主查询返回 `NOERROR`，但其 ANSWER 段完全没有记录；
3. 解析路径 trace 的 TLD 跳返回 `NOERROR`，且没有 NS/Glue 委派信息（`mode=empty_referral`）；
4. 多解析器复核不得出现正常应答。

**什么情况不报：**

- 基线本来就没有主记录；
- 返回 NXDOMAIN（归 `record_deletion`）；
- TLD 跳返回正常委派，空应答来自权威区；
- 缺少 TLD 跳证据。

**结果里能看到什么：**

`expected`（基线应有记录）、`observed`（本次观测为空）、`rcode`、`tldLayer`；缺少证据时带 `insufficientReason`。

---

### 4.5 `record_deletion` 顶级域服务器删除重保域名

属于：**消失风险**；级别 `medium`，置信分层 `review_required`。

**怎么判断（顶级域归因）：**

1. 基线里存在 `required` 主记录指纹（例如 A/AAAA 记一个“存在”标记，NS/CNAME 记目标名称等）；
2. 主查询直接返回 `NXDOMAIN`；
3. 解析路径 trace 的 TLD 跳对至少 2 台不同 TLD 服务器探测，全部返回 `NXDOMAIN`；
4. 多解析器复核不得出现正常应答。

**什么情况不报：**

- `NOERROR + 空应答` 归 `empty_answer`，不归这里；
- TLD 委派仍然正常，NXDOMAIN 来自权威区（不归因顶级域撤销）；
- 基线里没有 required 主记录；
- 缺少 TLD 跳证据或失败 TLD 服务器不足 2 台。

**结果里能看到什么：**

`expected`、`observed`、`expectedFingerprints`、`observedFingerprints`、`rcode`、`tldLayer`；缺少证据时带 `insufficientReason`。

---

### 4.6 `ns_name_hijack` 重要域服务器篡改 NS 记录名

属于：**劫持风险**；级别 `medium`，置信分层 `review_required`。

**怎么判断（权威链路归因）：**

1. 基线里有 NS 名称集合（递归基线 NS 或已批准上级委派基线）；
2. 解析路径 trace 的终端 NS 或 TLD 委派 NS 中，至少有一组和基线存在“实质性差异”；
3. 比较时仍然执行容忍规则。

**容忍规则（避免把合法变化当劫持）：**

- 两边有交集：不报；
- 如果域名自己的注册域出现在基线或观测的 NS 主机域中，视为域名自己的 NS 改名：要报；
- 同一 NS 服务商的不同别名（例如 DNSPod 的 `dnspod.net` / `dnsv2.com`，阿里 DNS 的 `alidns.com` / `alibabadns.com`）视为同一服务商：不报；
- 两边注册域有交集：不报；
- 注册域完全不相交且不属于同一服务商：报。

**什么情况不报/证据不足：**

- 递归返回里 NS 变了，但 trace 权威链路 NS 与基线一致：不报；
- 缺少 trace 的权威 NS 证据，但递归返回出现差异：`insufficient_evidence`；
- 基线缺失/过期：`insufficient_baseline`。

**结果里能看到什么：**

`baselineNs`、`observedNs`、`nsLayer`（包含 `traceTerminalNs`、`tldDelegationNs`、`baselineNs`、`delegationBaselineNs` 等）；还附带 trace 支持证据（`resolutionTraceSummary`、`baselineChain`、`observedChain`、`traceMismatchReasons`、`terminalNs`、`terminalIps` 等）。

---

### 4.7 `ns_ip_hijack` 重要域服务器篡改 NS 地址

属于：**劫持风险**；级别 `medium`，置信分层 `review_required`。

**怎么判断（权威链路归因）：**

1. **主域 NS Glue 场景**：基线 NS Glue IP（递归基线 Glue ∪ 已批准上级委派基线 Glue）与 trace 观测到的权威 Glue IP（优先 TLD 委派 Glue，其次 trace 终端权威 IP）都非空且完全不相交；
2. **NS 主机场景**：当前主机本身是 NS 主机，基线主记录 IP 与 trace 权威应答中的 IP 完全不相交。

**什么情况不报/证据不足：**

- 基线或权威观测任一侧没有 IP 集合；
- 两个集合有重合（只扩容/只换掉部分地址不算完全失配）；
- 递归返回的 IP 变了，但 trace 权威链路 IP 仍与基线一致：不报；
- 缺少 trace 权威 IP 证据（例如递归返回 IP 差异但 trace 没有权威应答 IP）：`insufficient_evidence`。

**结果里能看到什么：**

`baselineGlueIps`、`observedGlueIps`、`expected`、`observed`、`nsLayer`（包含 `traceTerminalIps`、`tldDelegationGlueIps`、`authorityAnswerIps`、`baselineGlueIps`、`delegationBaselineGlueIps` 等），以及 trace 支持证据。

---

## 5. 基线和证据的几个关键规则

### 5.1 什么时候会显示“基线不足”

对于依赖基线的风险（`unreach`、`no_service`、`empty_answer`、`record_deletion`、`ns_name_hijack`、`ns_ip_hijack`）：

- 生产环境缺少基线记录：`insufficient_baseline`；
- 当前出口版本与基线出口版本不一致，且基线还是旧出口采集的：`insufficient_baseline`；
- 上述情况都不会显示成 `normal`。

另外：

- `unreach`、`no_service` 在主查询已失败但缺少 Root 跳 trace、或 Root 跳只探测到 1 台根服务器时，返回 `insufficient_evidence`，避免把其他层级问题误判成根服务问题；
- `refused`、`empty_answer`、`record_deletion` 在主查询条件命中但缺少 TLD 跳 trace、或 TLD 跳失败服务器不足 2 台时，返回 `insufficient_evidence`，避免把权威侧问题误判成顶级域问题；
- `ns_name_hijack`、`ns_ip_hijack` 在递归观测出现差异但缺少 trace 权威链路 NS/IP 证据时，返回 `insufficient_evidence`，避免把解析器缓存或 CDN 噪声误判成重要域名劫持；
- `refused` 不需要基线。

### 5.2 为什么会有“重试确认”

探针第一次遇到超时、SERVFAIL、连接被拒或 REFUSED 时，会自动再试最多两台解析器：

- 任意一次确认成功：判定为已恢复，不告警；
- 全部确认失败：才进入高置信异常。

这样可以把“瞬时网络抖动/解析器临时错误”挡在告警之外。

### 5.3 证据字段怎么理解

每条风险结论都会保存 `evidence` JSON，常见字段：

- `expected` / `observed`：基线期望值、本次观测值；
- `baselineNs` / `observedNs`：基线 NS 名称、观测 NS 名称；
- `baselineGlueIps` / `observedGlueIps`：基线 Glue IP、观测 Glue IP；
- `rcode` / `errorKind`：本次查询返回码和错误类型；
- `failureConfirmation`：失败重试确认过程和结果；
- `primaryQueryFailed`：目标主查询是否失败；
- `rootLayer`：根跳探测证据（是否可用、探测根服务器数、失败数、失败形态、失败服务器列表等）；
- `tldLayer`：TLD 跳探测证据（是否可用、`mode`、是否有委派 `referralPresent`、探测 TLD 服务器数、失败列表等）；
- `nsLayer`：权威链路 NS/Glue 证据（trace 终端 NS、TLD 委派 NS/Glue、权威应答 IP、基线 NS/Glue、委派基线等）；
- `historicalVariation`：近 30 天正常扫描中出现的 NS/Glue 历史变化值；
- `resolverConfirmation`：多解析器结果复核；`dnssecValidation`：DNSSEC 验证结果；`supportingSources`：结论用到的证据来源列表；
- `expectedTypes` / `expectedFingerprints` / `observedFingerprints`：记录类型和主记录指纹；
- trace 支持证据（如采集）：解析路径摘要、基线链、观测链、终端 NS 和 IP。

---

## 6. 七类场景速查表

| 场景 | code | 一句话判断 | 主要证据 | 置信分层 |
|---|---|---|---|---|
| 根服务器网络不可达 | `unreach` | 主查询失败且重试全失败，多个根服务器 Root 跳全部超时 | `rootLayer`、`primaryQueryFailed`、`failureConfirmation` | high_confidence |
| 根服务器服务不可用 | `no_service` | SERVFAIL/连接被拒影响基线记录类型，重试全失败，多个根服务器 Root 跳全部服务异常 | `rootLayer`、`expectedTypes`、`failureConfirmation` | high_confidence |
| 顶级域服务器拒绝服务 | `refused` | 主查询 REFUSED 且重试全失败，多个 TLD 服务器 TLD 跳全部 REFUSED | `tldLayer`、`rcode`、`failureConfirmation` | high_confidence |
| 顶级域服务器空应答 | `empty_answer` | 基线有记录且主查询 NOERROR 空应答，TLD 跳无委派返回 | `tldLayer`、`expected`、`observed`、`rcode` | review_required |
| 顶级域服务器删除重保域名 | `record_deletion` | 基线有 required 主记录，主查询 NXDOMAIN，多个 TLD 服务器 TLD 跳全部 NXDOMAIN | `tldLayer`、`expectedFingerprints`、`rcode` | review_required |
| 重要域服务器篡改 NS 记录名 | `ns_name_hijack` | trace 终端/TLD 委派 NS 名称与基线实质性不一致（排除同服务商/子集） | `nsLayer`、`baselineNs`、`observedNs` | review_required |
| 重要域服务器篡改 NS 地址 | `ns_ip_hijack` | trace 权威 Glue/IP 或权威应答 IP 与基线完全失配 | `nsLayer`、`baselineGlueIps`、`observedGlueIps`、`expected`、`observed` | review_required |

---

## 7. 人工复核与反馈

- 复核结论可标记为：确认属实（`confirmed`）、误报（`false_positive`）。
- 反馈标签支持：确认属实（`confirmed`）、误报（`false_positive`）、漏报（`false_negative`）。
- 系统按风险类型统计确认数、误报数、漏报数、精确率、召回率和复核覆盖率，用于持续校准规则。
- 相关接口：
  - `POST /api/netprobe/dns-trust/verdicts/<pk>/review`
  - `POST /api/netprobe/dns-trust/feedback`
  - `GET /api/netprobe/dns-trust/rule-quality`

---

## 8. 主要代码位置

| 内容 | 位置 |
|---|---|
| 风险常量、三类风险分组、判定规则 | `drf_admin/apps/dnsrisk/risk_rules.py` |
| 扫描、基线审批、扫描结果 | `drf_admin/apps/dnsrisk/services.py` |
| 风险结论、复核与反馈模型 | `drf_admin/apps/dnsrisk/models.py` |
| 开放情报与集合分析过滤 | `drf_admin/apps/dnsrisk/intel_open.py` / `set_analysis.py` |
| 风险看板描述 | `drf_admin/apps/netprobe/selectors/risk_board.py` |
| 探测执行与失败重试确认 | `drf_admin/apps/netprobe/services/executors.py` |
| 规则回归测试 | `drf_admin/apps/dnsrisk/tests/test_rule_regression.py` |
