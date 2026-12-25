# domain-risk

域名资源所有权风险态势感知系统。系统围绕“域名 / 主机是否仍归我方所有”维护信任基线，周期性向分布式探针下发 DNS / HTTP / ping / mtr / traceroute 探测任务，对解析结果做基线比对与风险判定，并输出风险大盘、情报和报告。

## 风险范围

当前公开批量扫描、接口、风险看板和扫描页只返回三类总风险、七类核心场景：

| 三类总风险 | 简称 | 七类核心场景 | 风险类型 code |
|---|---|---|---|
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器网络不可达 | `unreach` |
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器服务不可用 | `no_service` |
| 顶级域被删除风险 | 消失风险 | 根区中该顶级域的委派被删除/缺失 | `tld_deleted` |
| 顶级域被删除风险 | 消失风险 | 根区中该顶级域的委派 NS/Glue 被篡改 | `tld_tampered` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 记录名 | `ns_name_hijack` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 地址 | `ns_ip_hijack` |
| 重要域名劫持风险 | 劫持风险 | 重要域名权威应答内容/注册信息被篡改 | `domain_answer_hijack` |

## 核心判定逻辑

### 通用前提

- 每个被监控主机有已审批基线（记录正常情况下应该有哪些主记录、NS、Glue 等）；
- 判定时对比“基线”和“本次探测结果”，并结合解析路径 trace 归因到具体层级；
- 超时/SERVFAIL/连接被拒/REFUSED 首次出现时不立即告警，探针会用解析器池中另一台解析器及本解析器各重试一次；任意一次成功则不告警，全部失败才确认异常；
- 多视角/变化容忍：根服务优先使用独立 Root 探测；TLD 删除/空应答/拒绝用多解析器复核；NS/Glue 变化允许近 30 天正常扫描中出现过的历史变化值；
- 输出状态：`normal`、`suspicious`、`insufficient_evidence`、`error`；无可用基线时不再输出 `insufficient_baseline`，改用无基线兜底判定（`insufficient_baseline` 仅作为历史兼容状态保留）；高置信风险为 `unreach`、`no_service`、`tld_deleted`、`tld_tampered`，其余 3 类为 `review_required`。

### 1. 根服务孤立/致盲风险（孤立/致盲）

判定必须同时有“目标主查询失败/确认”和“Root 跳多服务器失败”两层证据：

- `unreach` 根服务器网络不可达：
  1. 基线里该主机要求有主记录；
  2. **优先**使用独立 Root 服务探测：对至少 2 台不同根服务器查询根区 ` . NS `，全部超时失败，则直接判根服务不可达（即使递归缓存让目标主查询成功也能检出）；
  3. 未采集独立 Root 探测时回退到 trace 的 Root 跳：要求目标主查询失败且失败确认重试全部失败，同时至少 2 台不同根服务器全部超时失败。
- `no_service` 根服务器服务不可用：
  1. 基线里该主机要求有主记录；
  2. **优先**使用独立 Root 服务探测：至少 2 台不同根服务器全部返回 SERVFAIL/连接被拒绝（根服务器 REFUSED 按服务异常处理）；
  3. 回退到 trace 的 Root 跳时：目标主查询错误为 SERVFAIL/连接被拒绝，若记录了 stepOutcomes，失败类型要与基线要求的记录类型有交集，且失败确认重试全部失败。

不归因根服务的情况：根服务探测或 Root 跳有任一成功；缺少根跳证据或失败根服务器不足 2 台（此时若主查询失败，返回 `insufficient_evidence`）；基线缺失/过期时不再返回基线不足，直接使用独立根服务探测/Root 跳多根服务器证据做无基线兜底判定。

### 2. 顶级域被删除风险（消失）

判定看的是**根区中该顶级域的委派数据**，不是 TLD 服务器对某个具体域名的响应异常：

- `tld_deleted` 根区顶级域被删除：
  1. 存在该 TLD 的根区委派基线（正常 NS/Glue）；
  2. 直接向至少 2 台不同根服务器查询 `<tld> NS`；
  3. 根服务器一致返回 NXDOMAIN、或 NOERROR 但没有任何 TLD NS/Glue 委派；
  4. 多根服务器结果冲突或响应根服务器不足 2 台时返回 `insufficient_evidence`。
- `tld_tampered` 根区顶级域被篡改：
  1. 存在该 TLD 的根区委派基线；
  2. 至少 2 台根服务器返回的 TLD NS 集合与基线不一致，或 Glue IP 与基线完全不相交；
  3. 多根服务器一致判为篡改时输出 `tld_tampered`。

不归因顶级域的情况：根服务器返回正常委派 `delegation_ok`；根服务器结果冲突或证据不足；根区 TLD 基线缺失/过期时不再返回基线不足，改用多台根服务器响应一致性做无基线兜底判定（根服务器一致返回 NXDOMAIN/无委派 → 删除；根服务器之间委派不一致 → 篡改；一致返回正常委派 → 正常）。根服务器本身超时/SERVFAIL 属于第一类 `unreach` / `no_service`。

### 3. 重要域名劫持风险（劫持）

判定以权威链路证据为准，不只看递归解析器的一次返回：

- `ns_name_hijack` 重要域服务器篡改 NS 记录名：
  1. 基线有 NS 名称集合（递归基线 NS ∪ 已批准上级委派基线 NS）；
  2. trace 的终端权威 NS 或 TLD 委派 NS 中，至少有一组与基线实质性不一致；
  3. 容忍规则：两边有交集不报；域名自己的注册域出现在 NS 主机域中视为域名自有 NS 改名要报；同服务商别名（如 DNSPod `dnspod.net`/`dnsv2.com`、阿里 DNS `alidns.com`/`alibabadns.com`）不报；注册域有交集不报；否则报；
  4. 历史变化容忍：如果 trace 观测值已出现在近 30 天同一主机的正常扫描结果中，视为已知变化，不判劫持。
- `ns_ip_hijack` 重要域服务器篡改 NS 地址：
  1. 主域 NS Glue 场景：基线 NS Glue IP（递归基线 Glue ∪ 已批准委派基线 Glue ∪ 近 30 天正常历史 Glue）与 trace 观测权威 Glue IP（优先 TLD 委派 Glue，其次 trace 终端权威 IP）都非空且完全不相交；
  2. NS 主机场景：当前主机是 NS 主机，基线主记录 IP 与 trace 权威应答 IP 完全不相交。

不归因劫持的情况：递归返回出现 NS/IP 差异，但 trace 权威链路与基线一致；命中历史正常变化值；缺少 trace 权威 NS/IP 证据时返回 `insufficient_evidence`（NS 主机场景在递归候选差异但无权威应答 IP 时同样返回 `insufficient_evidence`）；基线缺失/过期时不再返回基线不足，改用上级委派 NS 与权威 NS 自洽性、委派 Glue 与权威地址一致性、递归应答与权威应答一致性、注册状态与 TTL 路径劫持等无基线信号做兜底判定。

### 无基线兜底判定

当可信库里没有可用宿主基线（缺失或出口版本过期）时，判定不再输出 `insufficient_baseline`，而是启用无基线兜底：

- 根服务层：直接使用独立多根服务器探测/Root 跳证据判断 `unreach` / `no_service`；
- TLD 层：复用生产 TLD 基线；仍不可用时，用多台根服务器对 `<tld> NS` 的响应一致性判断删除/篡改；
- NS 名称/地址：用“上级委派 NS vs 权威自报 NS”“TLD Glue vs 权威实际 IP”“递归 Glue vs 权威 IP”的自洽性判断；
- 应答内容/注册信息：用“递归解析结果 vs 权威链路应答”的一致性、注册状态（hold/pendingDelete/redemption）和 TTL 路径劫持检测判断；
- 证据中会带 `evaluationMode: baseline_free` 和 `fallbackMethods/fallbackReasons`，便于区分兜底判定与基线比对。

### 关键证据字段

- `rootLayer`：根跳探测摘要（来源 `rootServiceProbe` 或 `resolutionTrace`、探测根服务器数、成功/失败数、失败形态、失败列表等）；
- `tldLayer`：TLD 跳探测摘要（同时用于 TLD 服务器停服/不可达的第一类扩展检测）；
- `rootTldLayer`：根区 TLD 委派证据（`tld`、基线与观测 NS/Glue、根服务器数、正常/删除/篡改分类、失败列表等）；
- `nsLayer`：权威链路 NS/Glue 证据（trace 终端 NS/IP、TLD 委派 NS/Glue、权威应答 IP、基线与委派基线等）；
- `historicalVariation`：近 30 天正常扫描中出现的 NS/Glue 历史变化值；
- `failureConfirmation`：失败重试确认过程；`resolverConfirmation`：多解析器结果复核；`dnssecValidation`：DNSSEC 验证结果；`supportingSources`：本次结论用到的证据来源列表；`insufficientReason`：证据不足原因。

> 当前已完成多根服务器探测、多解析器复核和历史变化容忍；跨探针节点的实时共识（区分全局故障与单节点出口限制）仍需要多节点同时探测能力进一步补齐。

## 架构与执行链路

| 组件 | 说明 | 入口 |
|---|---|---|
| 后端 API | Django 2.2 + DRF，监听 `:8000`，Swagger `/api/swagger/`、ReDoc `/api/redoc/` | `deploy/remote/serve_backend.py` |
| Celery worker / beat | 任务执行与周期调度 | `celery_tasks/main.py` |
| 前端 | Vue 3 + Vite + Element Plus，监听 `:5173`，`/api` 反代到后端 | `frontend/` |
| probe-agent | 探针，从 Celery 队列领取并执行探测步骤 | `probe-agent/` |
| mqtt-bridge / EMQX | 探针任务与结果的 MQTT 收发通道 | `deploy/mqtt-probe/` |
| dns-threat-lab | DNS 威胁靶场（BIND），用于演示与回归测试 | `deploy/dns-threat-lab/` |

执行链路：beat 触发 `dnsrisk.tasks.run_due_monitor_profiles` → `dnsrisk/services.py` 生成探测任务 → `netprobe/services/probe_control.py` 投递到探针 → probe-agent 执行 → 结果回传 → `record_dns_observation` → `evaluate_snapshot` 产出风险判定。

## 目录

```
.
├── manage.py
├── requirements.txt
├── drf_admin/
│   ├── settings/               # dev.py（线上）/ local_demo.py（本地离线）/ mqtt_bridge.py
│   └── apps/
│       ├── dnsrisk/            # 域名信任基线与风险判定（核心）
│       ├── netprobe/           # 探测调度、执行器、风险大盘
│       ├── dnslab/             # DNS 威胁靶场
│       └── domaininfo/ 等      # 域名解析 / GeoIP / 鉴权等
├── celery_tasks/               # Celery 应用与 beat 调度
├── probe-agent/                # 探针
├── frontend/                   # Vue 3 前端（dist/ 为构建产物）
├── deploy/
│   ├── remote/                 # 宿主机启停与守护脚本
│   ├── mqtt-probe/             # EMQX + mqtt-bridge
│   ├── probe-agent/            # probe-agent compose
│   └── dns-threat-lab/         # 靶场 compose 与运行时 zone
├── docker-compose.yml          # 全 Docker 部署入口
└── docker/                     # 后端 / 前端镜像与 MySQL 初始化
```

## 配置

所有凭据通过环境变量注入，复制 `.env.example` 为 `.env` 后填写：

- Django / MySQL / Redis / Celery：`SECRET_KEY`、`DB_*`、`PASSIVE_ALERTS_DB_*`、`MYSQL_HOST`、`REDIS_*`、`CELERY_BROKER_URL`
- 探针与节点：`PROBE_REGISTER_SHARED_TOKEN`（必填）、`PROBE_NODE_1_IP` / `PROBE_NODE_2_IP`、`PUBLIC_HOST`、`ALLOWED_HOSTS`
- 靶场：`DNSLAB_NORMAL_IP`、`DNSLAB_PUBLIC_API_ENABLED`、`DNSLAB_HOST_ROOT`
- 安全开关：`CARD_TASK_API_ENABLED`、`SWAGGER_REQUIRE_AUTH`、`TRUSTED_PROXY_IPS`、`EMQX_BIND_IP`
- 情报接口：`INTEL_OPEN_API_KEYS`（请求头 `X-Intel-Key`）；未配置时回退读取 `run_logs/intel_open_api_key`，两者都缺失时 `/api/netprobe/dns-trust/intel/*` 返回 401

GeoIP 库 `IP2LOCATION-LITE-DB5.IPV6.BIN` 体积较大不入库，需放到 `drf_admin/apps/domaininfo/views/`。

## 运行

### 本地开发

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env

export DJANGO_SETTINGS_MODULE=drf_admin.settings.local_demo
.venv/bin/python manage.py migrate
.venv/bin/python manage.py runserver

cd frontend && npm ci && npm run build
```

### 全 Docker 部署

```bash
cp .env.example .env
docker compose up -d --build
docker compose ps
```

- 默认端口：前端 `5173`、后端 `8000`、MySQL `3306`、Redis `6379`、EMQX `1883/8083/8084/8883/18083`；MySQL / Redis 默认只绑 `127.0.0.1`。
- 持久化目录：`./data/mysql`、`./data/redis`，以及挂载的 `drf_admin/media`、`run_logs`、`logs`、`deploy/dns-threat-lab/runtime`。
- EMQX 认证（可选）：设置 `EMQX_REQUIRE_AUTH=true` 及 MQTT 账号后，使用 `docker compose -f docker-compose.yml -f docker-compose.emqx-auth.yml up -d`。
- 靶场共享网络 `domain-risk-dnslab`（`10.250.30.0/24`）；容器内探测任务通过该网络访问靶场解析器 `10.250.30.53`。

### 宿主机部署

```bash
bash deploy/remote/start_remote_stack.sh
bash deploy/remote/install_remote_guard.sh   # 可选：crontab 守护
```

### 根区 TLD 委派基线同步

默认只同步受保护域名涉及的 TLD；覆盖全球根区全部 TLD 时使用 `--scope all`：

```bash
python manage.py sync_tld_root_baselines --environment prod --scope all --timeout 2 --workers 8
```

`--scope all` 从 IANA TLD 列表（失败回退解析 `root.zone`）枚举全部 TLD，再逐一向多台根服务器查询 `<tld> NS`，至少 2 台根服务器返回一致 NS 才写入基线。无外网环境可用 `--tld-list-file` 指定本地列表文件。

## 测试

```bash
# 后端
DJANGO_SETTINGS_MODULE=drf_admin.settings.local_demo .venv/bin/python manage.py test netprobe dnsrisk dnslab
# 探针
.venv/bin/python -m unittest discover -s probe-agent/tests -v
# 前端
cd frontend && npm run lint && npm run typecheck && npm run test
```

## 镜像构建

`docker/backend/Dockerfile`、`docker/frontend/Dockerfile`、`deploy/mqtt-probe/Dockerfile.bridge` 与 `probe-agent/Dockerfile` 均以仓库根目录为构建上下文；`.dockerignore` 负责排除 venv、node_modules、日志、构建产物和 GeoIP 大文件。
