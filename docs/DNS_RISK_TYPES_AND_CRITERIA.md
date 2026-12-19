# 域名资源所有权风险态势感知系统
# 风险判定说明（三类总风险 / 七类核心场景）

- 文档版本：`v2.0`
- 对应规则版本：`2026.12.18-rules-v4`
- 说明：本文按当前 `main` 代码口径整理；若与实现不一致，以 `drf_admin/apps/dnsrisk/risk_rules.py` 为准。

---

## 1. 输出范围

系统对外只输出 **三类总风险、七类核心场景**：

| 三类总风险 | 简称 | 七类核心场景 | code | 严重级别 | 置信分层 |
|---|---|---|---|---|---|
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器网络不可达 | `unreach` | high | high_confidence |
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器服务不可用 | `no_service` | high | high_confidence |
| 顶级域消失风险 | 消失风险 | 顶级域服务器删除重保域名 | `record_deletion` | medium | review_required |
| 顶级域消失风险 | 消失风险 | 顶级域服务器空应答 | `empty_answer` | medium | review_required |
| 顶级域消失风险 | 消失风险 | 顶级域服务器拒绝服务 | `refused` | high | high_confidence |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 记录名 | `ns_name_hijack` | medium | review_required |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 地址 | `ns_ip_hijack` | medium | review_required |

> 公开批量扫描、接口、风险看板、情报导出、集合分析只使用上述 7 类（`STABLE_BATCH_RISKS`）。`missing_record`、`record_value_drift`、`resolution_path_anomaly`、`latency_distribution_anomaly`、`route_path_anomaly`、`resolver_divergence`、`wildcard_poisoning`、`axfr_exposed`、`dns_rebind` 属于内部/靶场扩展能力，不参与公开输出。

---

## 2. 判定流程

### 2.1 三层结构

1. **事实层**：探针执行 DNS 查询并落库观测快照，采集：
   - 主查询 RCODE、error_kind、ANSWER/AUTHORITY/ADDITIONAL 记录；
   - 解析路径 trace 的 Root / TLD / Auth 跳；
   - 独立 Root 服务探测 `rootServiceProbe`；
   - 失败确认 `failureConfirmation`、多解析器结果确认 `resultConfirmation`；
   - NS / Glue / 权威应答 IP、DNSSEC 结果等。
2. **基线层**：
   - 递归基线：该主机 `answer` 段的 A/AAAA/NS/SOA 等记录；
   - 上级委派基线：主域 apex 的委派 NS 和 Glue IP；
   - 基线带出口版本 `egress_version`；生产环境中缺少基线或基线出口版本过期时，依赖基线的风险返回 `insufficient_baseline`，旧出口基线不参与比较。
3. **结论层**：`evaluate_snapshot` 将快照与基线比对，写入 `DnsRiskVerdictLatest`（每台主机每类风险只保留最新一条），批量扫描结果再按当前快照的 verdict 聚合。

只有同时满足以下条件才执行判定：

- `snapshot.compare_with_trust` 为真；
- 快照关联到可信主机且 `baseline_status == trusted`；
- 未检测到 fake-IP（fake-IP 快照跳过判定，见 §2.3）。

### 2.2 状态定义

`DnsRiskVerdictLatest` 与 `DnsBatchScanResult` 共用以下状态：

| 状态 | 含义 |
|---|---|
| `normal` | 未命中该风险 |
| `suspicious` | 命中风险，需关注或人工复核 |
| `insufficient_baseline` | 缺少当前出口的有效基线，无法判断，不等同于正常 |
| `insufficient_evidence` | 关键证据缺失、采集失败或结果冲突，无法判断，不等同于正常 |
| `error` | 探测失败、fake-IP、任务错误等 |

说明：

- `insufficient_baseline` 只对**生产环境**中缺少基线或基线过期的生产主机生效；把已有的 `normal` 结论改为 `insufficient_baseline`。
- 依赖基线的核心风险：`unreach`、`no_service`、`empty_answer`、`record_deletion`、`ns_name_hijack`、`ns_ip_hijack`；`refused` 不依赖基线。
- 批量结果状态优先级：`suspicious` > fake-IP `error` > `insufficient_baseline` > `insufficient_evidence` > `normal` > 探测无快照时的 `error`。

### 2.3 特殊跳过规则

- **fake-IP**：观测记录中出现保留段 fake-IP（如 `198.18.0.0/15`、`2001:2::/48`）时，快照写入 `error_kind=environment_fake_ip`，跳过风险判定，扫描结果记为 `error`。
- **草稿主机/未启用比对**：不执行风险判定。

---

## 3. 公共判断机制

### 3.1 Root 层归因（`unreach` / `no_service`）

`rootLayer` 优先使用独立 Root 服务探测；缺失时回退到解析路径 trace 的 Root 跳。

- **独立 Root 探测**：
  - 对根区 `. NS` 查询最多 5 台不同根服务器；
  - `evaluable`：至少 1 台成功，或至少 2 台不同根服务器；
  - `failureMode`：所有失败均为超时 → `timeout`；所有失败均为 SERVFAIL / 连接拒绝 / REFUSED → `service_error`；混合或其他 → `unknown`；
  - 存在任意成功根服务器时，不归因根服务。
- **trace Root 跳回退**：
  - 要求 Root 跳有多台（≥2 台不同服务器）且全部失败；
  - 失败类型中出现 `timeout` → `timeout`；全部为 SERVFAIL / 连接拒绝 / REFUSED → `service_error`；
  - 任一根服务器成功则不归因根服务。
- 独立 Root 探测可绕过递归缓存，因此**即使目标主查询成功，只要独立 Root 探测全部失败，仍可判 `unreach` / `no_service`**。
- 回退到 trace Root 跳时，还必须满足：基线存在主记录、主查询失败、失败确认全部失败。

### 3.2 失败确认（`failureConfirmation`）

- 触发条件：主查询失败，且失败形态为 timeout、SERVFAIL、连接拒绝或 REFUSED。
- 复核对象：从 `confirmation_resolvers` 中取第一台不同于主解析器的备用解析器，再加主解析器，最多共 2 台。
- 结论：
  - 任意一台复核成功 → `allFailed=false`，视为已恢复，不告警；
  - 全部复核失败 → `allFailed=true`，才允许命中失败类风险；
  - 快照没有 `failureConfirmation` 字段或 `attempted=false` 时，按兼容规则视为允许告警。
- 仅 `unreach`、`no_service`、`refused` 的命中条件检查该确认结果。

### 3.3 TLD 层归因（`refused` / `empty_answer` / `record_deletion`）

`tldLayer` 来自解析路径 trace 的 TLD 跳：

| mode | 条件 |
|---|---|
| `delegation_ok` | 有成功 TLD 跳，且返回 NS/Glue referral |
| `empty_referral` | 有成功 TLD 跳，但无 NS/Glue referral |
| `nxdomain` | 无成功 TLD 跳，且所有失败 TLD 跳均为 NXDOMAIN |
| `refused` | 无成功 TLD 跳，且所有失败 TLD 跳均为 REFUSED |
| `mixed` / 其他 | 多种失败形态混合或其他错误 |

- 失败型 mode（`nxdomain` / `refused`）要求至少 2 台不同 TLD 服务器才 `evaluable`；
- 有成功 TLD 跳（`delegation_ok` / `empty_referral`）时可评估，不强制 2 台；
- 无 TLD 跳或证据不足时 `evaluable=false`，对应风险返回 `insufficient_evidence`。

### 3.4 多解析器结果确认（`resultConfirmation`）

- 触发：主查询出现 `NXDOMAIN`、`REFUSED` 或 `NOERROR` 且 ANSWER 为空。
- 使用 `confirmation_resolvers` 中最多 2 台不同于主解析器的解析器复核。
- 状态：
  - `agree`：复核结果与主查询同形态；
  - `conflict`：复核出现正常应答、应答非空或形态相反（如主查询空应答但复核返回 NXDOMAIN/有答案）；
  - `unknown`：未复核或结果无法归类。
- TLD 消失类风险在 `conflict` 时返回 `insufficient_evidence`，不判异常。

### 3.5 NS 名称“实质性差异”规则

用于 `ns_name_hijack`：比较基线 NS 集合与 trace 观测 NS 集合时，按以下顺序判断：

1. 两边有交集 → 不构成实质差异；
2. 域名自身注册域出现在基线或观测 NS 主机域中 → 构成差异（视为域名所有者自己的 NS 改名）；
3. 两边属于同一 NS 服务商家族（同一注册域，或已知别名组：`dnspod.net/dnspod.com/dnsv2.com/dnsv4.com/dnsv6.com`、`alidns.com/alidns.cn/alibabadns.com/hichina.com`）→ 不构成差异；
4. 两边注册域完全不相交 → 构成差异；否则不构成差异。

### 3.6 历史变化容忍（`historicalVariation`）

- 仅在同一主机近期出现 NS/Glue 候选差异时查询；
- 取该主机近 30 天内最近最多 5 条 `normal` 批量扫描结果（排除当前快照）；
- 提取这些快照中该 zone 的 NS 名称及对应 Glue IP，合并进比较集合：
  - 名称比较集合 = 递归基线 NS ∪ 委派基线 NS ∪ 历史 NS；
  - 主域 Glue IP 比较集合 = 递归基线 Glue ∪ 委派基线 Glue ∪ 历史 Glue；
- 该历史 Glue 豁免只用于主域 NS/Glue 场景，**不用于 NS 主机的 primary IP 场景**。

### 3.7 DNSSEC 的当前作用

- 扫描会采集 `dnssecValidation` 并附在证据中；
- `status=invalid` 只用于内部扩展风险 `resolution_path_anomaly`；
- **DNSSEC 不会直接触发或豁免公开的七类核心风险**。

---

## 4. 七类核心风险判定规则

### 4.1 `unreach` 根服务器网络不可达

- 分组/级别/置信：孤立/致盲风险，high，high_confidence。
- **命中条件**：
  1. 基线中该 fqdn 的 `answer` 段存在主记录；
  2. Root 层 `root_unreachable=true`：
     - 独立 Root 探测源：多台根服务器全部失败且 `failureMode=timeout`；或
     - trace Root 回退：根跳全部失败、≥2 台不同根服务器、`failureMode=timeout`，且主查询失败、失败确认全部失败。
- **不命中/恢复**：
  - 基线无主记录；
  - 任一根服务器成功应答；
  - 主查询失败但失败确认有一次成功（已恢复）；
  - 失败根服务器不足 2 台（证据不足，不是根服务原因）。
- **证据不足**：主查询失败且失败确认全部失败，但缺少可评估的 Root 证据 → `insufficient_evidence`；生产环境缺少基线/基线过期 → `insufficient_baseline`。
- **证据字段**：`expected`、`errorKind`、`rcode`、`failureConfirmation`、`primaryQueryFailed`、`rootLayer`。

### 4.2 `no_service` 根服务器服务不可用

- 分组/级别/置信：孤立/致盲风险，high，high_confidence。
- **命中条件**：
  1. 基线中该 fqdn 的 `answer` 段存在主记录；
  2. Root 层 `root_no_service=true`：
     - 独立 Root 探测源：多台根服务器全部失败且 `failureMode=service_error`（SERVFAIL / 连接拒绝 / REFUSED）；或
     - trace Root 回退：根跳全部失败、≥2 台不同根服务器、`failureMode=service_error`，主查询失败、失败确认全部失败，且满足记录类型条件：
       - `snapshot.error_kind ∈ {servfail, connection_refused}`；
       - 若存在 `stepOutcomes`，失败查询类型与基线要求的记录类型（`expectedTypes`）有交集；不存在 `stepOutcomes` 时仅按 `error_kind` 判断。
- **不命中/恢复**：
  - 非基线要求的查询类型瞬时 SERVFAIL；
  - 失败确认有一次成功；
  - 基线无主记录；
  - Root 层有成功服务器或失败根服务器不足 2 台。
- **证据不足**：同 `unreach` 的 Root 证据不足条件。
- **证据字段**：`expected`、`expectedTypes`、`errorKind`、`rcode`、`failureConfirmation`、`primaryQueryFailed`、`rootLayer`。

### 4.3 `refused` 顶级域服务器拒绝服务

- 分组/级别/置信：消失风险，high，high_confidence。
- **命中条件**：
  1. 主查询 `rcode=REFUSED`；
  2. 失败确认全部失败；
  3. TLD 跳 `mode=refused`（无成功 TLD 跳，所有失败 TLD 跳均为 REFUSED，且 ≥2 台不同 TLD 服务器）；
  4. 多解析器复核不存在 `conflict`。
- **不命中/恢复**：主查询 REFUSED 但失败确认有一次成功；TLD 跳正常委派（`delegation_ok`）或存在成功 TLD 跳。
- **证据不足**：缺少可评估的 TLD 证据，或 `resultConfirmation.state=conflict` → `insufficient_evidence`。
- **基线**：`refused` 不需要基线。
- **证据字段**：`rcode`、`failureConfirmation`、`tldLayer`、`resolverConfirmation`。

### 4.4 `empty_answer` 顶级域服务器空应答

- 分组/级别/置信：消失风险，medium，review_required。
- **命中条件**：
  1. 基线中该 fqdn 的 `answer` 段存在主记录；
  2. 主查询 `rcode=NOERROR`，且该 fqdn 的应答记录为空（`primary_observed` 为空）；
  3. TLD 跳 `mode=empty_referral`（有成功 TLD 跳，但无 NS/Glue referral）；
  4. 多解析器复核不存在 `conflict`。
- **不命中**：基线无主记录；主查询为 NXDOMAIN（归 `record_deletion`）；TLD 跳为正常委派（问题在权威或下游）。
- **证据不足**：缺少可评估的 TLD 证据，或复核冲突 → `insufficient_evidence`；生产缺少/过期基线 → `insufficient_baseline`。
- **证据字段**：`expected`、`observed`、`rcode`、`tldLayer`、`resolverConfirmation`。

### 4.5 `record_deletion` 顶级域服务器删除重保域名

- 分组/级别/置信：消失风险，medium，review_required。
- **命中条件**：
  1. 基线中存在该 fqdn 的 **required** 主记录指纹（A/AAAA 记为存在标记；SOA 取 MNAME；NS/CNAME/PTR 归一化域名；其他记录按值）；
  2. 主查询 `rcode=NXDOMAIN`；
  3. TLD 跳 `mode=nxdomain`（无成功 TLD 跳，所有失败 TLD 跳均为 NXDOMAIN，且 ≥2 台不同 TLD 服务器）；
  4. 多解析器复核不存在 `conflict`。
- **不命中**：`NOERROR + 空应答` 归 `empty_answer`；TLD 委派正常，NXDOMAIN 来自权威区；基线没有 required 主记录。
- **证据不足**：缺少可评估 TLD 证据，或复核冲突 → `insufficient_evidence`；生产缺少/过期基线 → `insufficient_baseline`。
- **证据字段**：`expected`、`observed`、`expectedFingerprints`、`observedFingerprints`、`rcode`、`tldLayer`、`resolverConfirmation`。

### 4.6 `ns_name_hijack` 重要域服务器篡改 NS 记录名

- 分组/级别/置信：劫持风险，medium，review_required。
- **命中条件**：
  1. 比较集合存在 NS 名称：递归基线 NS ∪ 委派基线 NS ∪ 历史变化 NS；
  2. trace 观测集合存在：`nsLayer.traceTerminalNs` 或 `nsLayer.tldDelegationNs`；
  3. 任一 trace 观测集合与比较集合存在 §3.5 所述“实质性差异”。
- **不命中**：
  - trace 权威 NS 与比较集合无实质差异（即使递归观测有差异）；
  - 差异被交集、同服务商别名或历史变化容忍规则排除。
- **证据不足**：
  - 递归观测出现候选差异，但缺少 trace 的 NS 证据 → `insufficient_evidence`；
  - 生产缺少/过期基线 → `insufficient_baseline`。
- **证据字段**：`baselineNs`（比较集合，含历史）、`observedNs`（递归观测 NS）、`nsLayer`、`historicalVariation`；可附带 trace 支持证据（`resolutionTraceSummary`、`baselineChain`、`observedChain`、`terminalNs`、`terminalIps` 等）。

### 4.7 `ns_ip_hijack` 重要域服务器篡改 NS 地址

- 分组/级别/置信：劫持风险，medium，review_required。
- **主域 NS/Glue 场景命中条件**：
  1. 期望 IP 集合存在：递归基线 Glue ∪ 委派基线 Glue ∪ 历史 Glue；
  2. 权威观测 IP 集合存在：`tldDelegationGlueIps` 优先，为空时取 `traceTerminalIps`；
  3. 两边均非空且完全不相交。
- **NS 主机场景命中条件**：
  1. 当前主机被识别为 NS 主机（`notes` 含 `role=ns_host` / 以 `ns host` 开头，或非主域且首标签以 `ns` 开头）；
  2. 基线主记录 IP（`primary_expected`）与 trace 权威应答 IP（`authorityAnswerIps`）均非空且完全不相交。
- **不命中**：
  - 两边有重合（只扩容或只换部分地址不算完全失配）；
  - 递归返回 IP 变化但 trace 权威 IP 仍与基线一致；
  - 历史 Glue 命中主域场景的比较集合。
- **证据不足**：
  - 递归观测出现 IP 候选差异，但缺少权威链路 IP 证据 → `insufficient_evidence`；
  - 生产缺少/过期基线 → `insufficient_baseline`。
- **证据字段**：`baselineGlueIps`（比较集合，含历史）、`observedGlueIps`、`expected`、`observed`、`nsLayer`、`historicalVariation`；可附带 trace 支持证据。

---

## 5. 输出、复核与接口

### 5.1 结论聚合

- `DnsRiskVerdictLatest` 每台主机每类风险只保留最新一条；
- 批量扫描结果只统计当前快照对应的 `verdict`；
- 任一核心风险 `suspicious` → 扫描结果 `suspicious`，严重级别取最高，摘要区分“高置信异常 / 需复核异常”；
- 无 suspicious 但有 insufficient verdict 时，按 §2.2 优先级输出对应状态。

### 5.2 人工复核与反馈

- 复核状态：`unreviewed`、`confirmed`、`false_positive`；
- 反馈标签：`confirmed`、`false_positive`、`false_negative`；
- 置信级别统计见 `rule-quality` 接口。

接口（前缀 `/api/netprobe/dns-trust/`）：

- `POST verdicts/<pk>/review`
- `POST feedback`
- `GET rule-quality`

---

## 6. 主要代码位置

| 内容 | 位置 |
|---|---|
| 三类风险分组、7 类风险常量、完整判定规则 | `drf_admin/apps/dnsrisk/risk_rules.py` |
| 观测落库、基线采集/审批、扫描任务与结果聚合 | `drf_admin/apps/dnsrisk/services.py` |
| 风险结论、复核、反馈模型 | `drf_admin/apps/dnsrisk/models.py` |
| 探测执行、失败确认、结果确认、Root 探测、trace、DNSSEC | `drf_admin/apps/netprobe/services/executors.py` |
| 开放情报与集合分析过滤 | `drf_admin/apps/dnsrisk/intel_open.py` / `set_analysis.py` |
| 风险看板描述 | `drf_admin/apps/netprobe/selectors/risk_board.py` |
| 规则回归测试 | `drf_admin/apps/dnsrisk/tests/test_rule_regression.py` |
