<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/domain-risk-logo-dark.png">
    <img src="logo/domain-risk-logo.png" alt="domain-risk" width="560">
  </picture>
</p>

# domain-risk

域名资源所有权风险态势感知系统（Domain Resource Ownership Risk Situational Awareness System）

## 简介

### 背景与目标

域名是组织对外提供服务的基础入口。域名到期被他人抢注、注册商或权威 DNS 账号失窃、解析记录被删除或改指向、权威服务器不可用，这类事件一旦发生，业务会直接中断或被引流到仿冒站点，而且往往要等到用户投诉才被发现。

domain-risk 从 DNS 解析结果出发，持续回答一个问题：**我方名下的域名和关键主机，现在的解析结果是否仍然和预期一致？**系统围绕"域名 / 主机是否仍归我方所有"维护信任基线，周期性向探测节点下发探测任务，对结果做多解析器比对与风险判定，并以风险大盘、报告和情报接口的形式输出。

### 工作原理

1. **建立信任基线**：登记需要守护的主域和关键主机，记录其预期的 A / AAAA / CNAME / NS / SOA 等解析记录，以及是否允许泛解析、区传送、Rebinding 等策略。
2. **周期性主动探测**：按监测配置定时对这些主机发起 DNS 查询，由本地执行器或远程探针完成；每次观测的原始应答、解析路径和方法证据都会留存。
3. **多方法比对判定**：把观测结果与基线比对，并辅以解析路径追踪、跨解析器交叉复核、权威链延迟与路由基线分析，给出每台主机在每类风险上的最新结论。
4. **态势呈现与输出**：风险大盘、集合分析、PDF 报告，以及面向第三方情报平台的开放接口。

只有经过审核的可信主机会参与判定；异常恢复后，对应结论会自动回到正常。

### 核心功能

- **信任基线管理**：手工维护、主清单（JSON / YAML）导入、候选记录自动发现与逐条审核，也支持从域名排行文件分片构建大规模基线；生产与靶场两套环境相互独立。
- **主动探测**：DNS（A / AAAA / CNAME / NS / SOA / AXFR，UDP / TCP，递归 / 权威模式）、HTTP、Ping、MTR、Traceroute 五种协议；本地执行与远程探针按权重混合调度；支持单目标、批量（文本 / CSV）和定时任务。
- **风险判定**：覆盖网络不可达、服务不可用、拒绝解析、空应答、记录删除、解析路径异常、延迟分布异常、路由路径异常、NS 地址篡改、NS 名称篡改、跨解析器差异、泛解析污染、DNS Rebinding、AXFR 区传送暴露共 14 类风险。按证据性质分为"高置信异常"和"需复核异常"两级，每条结论附带结构化证据和对应的检测方法。
- **连续监测**：以 30 秒到 1 小时的间隔持续扫描，可回溯每一次观测的原始记录。
- **DNS 威胁靶场**：内置一套仿真的 DNS 层级（根、顶级域、权威 / 解析器），可一键构造和恢复 11 类场景（含正常对照）；动态演示按时间线注入风险，并展示从构造到检出的证据链。
- **评审实验**：按固定剧本重复"注入 → 检测 → 归档"，统计 TP / TN / FP / FN、准确率、平均发现时间和有效方法数。
- **态势呈现**：风险大盘（三维地球、节点分布、批量风险）、集合分析（对主动检测结果与被动测量告警做并 / 交 / 差 / 补运算）、被动测量告警查询。
- **报告与情报输出**：扫描任务和演示运行的 PDF 报告；面向第三方情报平台的开放接口，支持增量拉取、异步导出 JSON / NDJSON / CSV，以及一次性域名检测任务。

### 技术栈

| 层 | 技术 |
|---|---|
| 后端 | Django 2.2、Django REST Framework、Celery、django-celery-beat |
| 存储 | MySQL（业务数据、被动测量告警库）、Redis（消息队列、缓存） |
| 前端 | Vue 3、TypeScript、Vite、Element Plus、ECharts / echarts-gl |
| 探针与消息 | Python、paho-mqtt、Celery；EMQX（MQTT over WebSocket） |
| 靶场 | BIND9、Python DNS 应答器 |
| 部署 | Docker Compose、宿主机启停与守护脚本 |

### 适用场景

关键域名资产的持续守护、域名或解析变更后的核查、DNS 安全能力的演示与测评、为第三方情报平台提供域名风险数据。

## 架构

| 组件 | 说明 | 入口 |
|---|---|---|
| 后端 API | Django 2.2 + DRF，监听 `:8000` | `deploy/remote/serve_backend.py` |
| Celery worker / beat | 任务执行与周期调度（netprobe / dnsrisk / dnslab 任务） | `celery_tasks/main.py` |
| 前端 | Vue 3 + Vite + Element Plus，监听 `:5173`，`/api` 反代到后端 | `frontend/`，静态服务 `deploy/remote/serve_frontend_node.mjs` |
| probe-agent | 探针（Docker），从 Celery 队列领取并执行探测步骤 | `probe-agent/` |
| mqtt-bridge | MQTT 桥接（Docker），经 EMQX 与探针收发任务与结果 | `deploy/mqtt-probe/` |
| EMQX | MQTT broker（1883 / 8083 / 8084 / 8883 / 18083） | `deploy/mqtt-probe/docker-compose.yml` |
| dns-threat-lab | DNS 威胁靶场（BIND），用于威胁案例演示与回归测试 | `deploy/dns-threat-lab/` |

执行链路：beat 触发 `dnsrisk.tasks.run_due_monitor_profiles` → `dnsrisk/services.py` 生成探测任务 → `netprobe/services/probe_control.py` 投递到探针队列 → probe-agent 执行（`netprobe/services/executors.py`）→ 结果回传 → `record_dns_observation` → `evaluate_snapshot` / `evaluate_resolver_divergence` 产出风险判定。

接口文档由后端内置的 Swagger（`/api/swagger/`）与 ReDoc（`/api/redoc/`）提供。

## 目录

```
.
├── manage.py
├── requirements.txt            # 后端依赖（pinned）
├── drf_admin/
│   ├── settings/               # dev.py（线上）/ local_demo.py（本地离线）/ mqtt_bridge.py（桥接容器）
│   ├── urls.py
│   └── apps/
│       ├── dnsrisk/            # 域名信任基线与风险判定（核心）
│       ├── netprobe/           # 探测任务调度、执行器、风险大盘
│       ├── dnslab/             # DNS 威胁靶场
│       ├── domaininfo/         # 域名解析 / GeoIP
│       └── oauth/ 等           # 用户鉴权及平台基础 app
├── celery_tasks/               # Celery 应用与 beat 调度表
├── probe-agent/                # 探针（Dockerfile + 运行时）
├── deploy/
│   ├── remote/                 # 宿主机启停与守护脚本（start / ensure / stop / status）
│   ├── mqtt-probe/             # EMQX + mqtt-bridge compose
│   ├── probe-agent/            # probe-agent compose
│   └── dns-threat-lab/         # 靶场 compose、镜像与运行时 zone
├── frontend/                   # Vue 3 前端（dist/ 为构建产物，不入库）
├── migration_bundle/           # 迁移到新机器的打包工具与说明
├── logo/                       # 项目 Logo（SVG 源文件与 PNG）
└── tools/                      # 压测等辅助脚本
```

## 配置

所有凭据都通过环境变量注入，代码里不含任何口令；服务器地址、节点 IP 等环境信息同样只在 `.env` 里配置。复制 `.env.example` 为 `.env` 并填写：

- Django `SECRET_KEY`
- MySQL：`DB_*`、`PASSIVE_ALERTS_DB_*`、`MYSQL_HOST`（mqtt-bridge 容器连库用）
- Redis / Celery：`REDIS_*`、`CELERY_BROKER_URL`
- 探针注册令牌：`PROBE_REGISTER_SHARED_TOKEN`
- 环境地址：`PUBLIC_HOST`（对外地址）、`ALLOWED_HOSTS`、`PROBE_NODE_1_IP` / `PROBE_NODE_2_IP`（探测节点）、`DNSLAB_NORMAL_IP`（靶场"正常"解析结果；修改后运行 `deploy/dns-threat-lab/scripts/generate_lab.py` 重新生成 zone）

`.env` 的加载方式：

- Python 侧由 `drf_admin/settings/__init__.py` 读取，只做 `setdefault`（真实环境变量优先；容器内没有这个文件）。
- `deploy/remote/*.sh` 启动时 `source` 它，并据此生成 `deploy/mqtt-probe/.env` 与 `deploy/probe-agent/.env`。

**GeoIP 库**：`drf_admin/apps/domaininfo/views/IP2LOCATION-LITE-DB5.IPV6.BIN`（约 145MB）因体积原因不入库。从 IP2Location 下载 LITE DB5（IPv6，BIN 格式，遵守其许可）后放到该路径即可。

## 运行

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env                                    # 按环境填写

# 本地开发：local_demo 使用 sqlite + 内存缓存，不连任何外部服务
export DJANGO_SETTINGS_MODULE=drf_admin.settings.local_demo
.venv/bin/python manage.py migrate
.venv/bin/python manage.py seed_demo_data               # 可选：演示数据，账号口令用 SEED_DEMO_PASSWORD 指定
.venv/bin/python manage.py runserver

# 前端
cd frontend && npm ci && npm run build                  # 产物在 frontend/dist/

# 完整远端栈（后端 + celery + 前端 + Docker 组件），需要先构建好 frontend/dist
bash deploy/remote/start_remote_stack.sh
bash deploy/remote/install_remote_guard.sh              # 可选：安装 crontab 守护，每分钟自愈
```

## 测试

```bash
# 后端（local_demo：sqlite + 内存缓存 + celery eager，不连任何外部服务）
DJANGO_SETTINGS_MODULE=drf_admin.settings.local_demo .venv/bin/python manage.py test netprobe dnsrisk dnslab
# 探针
.venv/bin/python -m unittest discover -s probe-agent/tests -v
# 前端
cd frontend && npm run lint && npm run typecheck && npm run test
```

## 构建 Docker 镜像

`deploy/mqtt-probe/Dockerfile.bridge` 与 `probe-agent/Dockerfile` 都以仓库根目录为 context；根目录的 `.dockerignore` 负责把 venv、node_modules、日志、构建产物排除在镜像之外。

## 来源

本仓库于 2026-12-02 从线上运行目录整理导入：剔除依赖、日志、数据库、打包产物与内部文档；凭据、服务器地址与节点 IP 一律改为从 `.env` 读取；目录结构与包名保持不变。
