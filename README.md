# domain-risk

域名资源所有权风险态势感知系统（Domain Resource Ownership Risk Situational Awareness System）。

系统围绕"域名 / 主机是否仍归我方所有"维护信任基线，周期性向分布式探针下发 DNS / HTTP / ping / mtr / traceroute 探测任务，对解析结果做多解析器一致性比对与风险判定，并以风险大盘、情报导出、报告等形式输出。

## 风险范围（三类总风险 / 七类核心场景）

当前公开批量扫描、接口、风险看板和扫描页只返回以下三类总风险、七类核心场景：

| 三类总风险 | 简称 | 七类核心场景 | 风险类型 code |
|---|---|---|---|
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器网络不可达 | `unreach` |
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器服务不可用 | `no_service` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器删除重保域名 | `record_deletion` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器空应答 | `empty_answer` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器拒绝服务 | `refused` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 记录名 | `ns_name_hijack` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 地址 | `ns_ip_hijack` |

其余 9 类扩展风险（记录细分、解析路径、延迟/路由、跨解析器及靶场保留能力）规则保留在内部/靶场，不参与公开返回。详细判定依据、证据字段和边界见 `docs/DNS_RISK_TYPES_AND_CRITERIA.md`。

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
├── docker-compose.yml          # 全 Docker 部署入口
├── docker/                     # 后端 / 前端镜像与 MySQL 初始化脚本
└── tools/                      # 压测等辅助脚本
```

## 配置

所有凭据都通过环境变量注入，代码里不含任何口令；服务器地址、节点 IP 等环境信息同样只在 `.env` 里配置。复制 `.env.example` 为 `.env` 并填写：

- Django `SECRET_KEY`
- MySQL：`DB_*`、`PASSIVE_ALERTS_DB_*`、`MYSQL_HOST`（mqtt-bridge 容器连库用）
- Redis / Celery：`REDIS_*`、`CELERY_BROKER_URL`（broker 与缓存分库，见下）
- 探针注册令牌：`PROBE_REGISTER_SHARED_TOKEN`（**必填**，留空则该注册通道被禁用）
- 环境地址：`PUBLIC_HOST`（对外地址）、`ALLOWED_HOSTS`、`PROBE_NODE_1_IP` / `PROBE_NODE_2_IP`（探测节点）、`DNSLAB_NORMAL_IP`（靶场"正常"解析结果；修改后运行 `deploy/dns-threat-lab/scripts/generate_lab.py` 重新生成 zone）
- 安全开关：`CARD_TASK_API_ENABLED`（硬件探测卡接口，默认关闭）、`DNSLAB_PUBLIC_API_ENABLED` / `DNSLAB_PUBLIC_API_THROTTLE_RATE`（公开演示接口）、`SWAGGER_REQUIRE_AUTH`（API 文档）、`TRUSTED_PROXY_IPS`（可信代理）、`EMQX_BIND_IP`（MQTT broker 绑定地址）
- 运维可选：`FLOWER_API_URL` / `FLOWER_AUTH_USER` / `FLOWER_AUTH_PASSWORD`（节点监控，未配置时跳过）、`PROBE_CELERY_TASK_TIMEOUT_SECONDS`（探针单次 Celery 执行超时，默认 600s）、`TRUSTED_PROXY_IPS`（只有来自这些地址的请求才采信 `X-Forwarded-For`）
- 情报开放接口：`INTEL_OPEN_API_KEYS`（逗号分隔的 API Key，第三方平台请求头 `X-Intel-Key` 需与其一致）；未配置该变量时回退读取 `run_logs/intel_open_api_key` 文件。**两者都缺失时 `/api/netprobe/dns-trust/intel/*` 会全部返回 401**，迁移/重建部署时必须把 key 文件或该环境变量一并带上。

### 安全默认（与旧版本的行为差异，升级时请检查 `.env`）

| 项 | 旧行为 | 现行为 |
|---|---|---|
| API 全局认证 | 被注释，平台遗留接口（`domaininfo` / `showsql` / `card_task`）匿名可访问 | 默认 `IsAuthenticated`；需要公开的端点必须显式声明 `AllowAny` |
| Swagger / ReDoc | `public=True`，完整接口地图匿名可见 | 默认需要登录；浏览器用 `?token=<JWT>` 打开 |
| 探针注册令牌 | 内置默认值 `change-this-token` | 默认留空（必须显式配置），比对使用常量时间比较 |
| 回环免证注册 | 默认开启 | 默认关闭（`PROBE_ALLOW_INSECURE_LOCAL_REGISTER=false`） |
| EMQX 端口 | 默认绑 `0.0.0.0` 且允许匿名连接 | 默认绑 `127.0.0.1`；需要对外时改 `EMQX_BIND_IP` 为隧道/内网地址；开启认证见 `docker-compose.emqx-auth.yml` |
| 硬件探测卡接口 | 内置 RSA 私钥入库、任何人都能自助建卡 | 默认关闭；启用需注入 `CARD_TASK_RSA_PRIVATE_KEY` / `CARD_TASK_SIGN_SALT`，且不再自动建卡 |
| Celery broker | 与 `user_info` 缓存共用 Redis DB 2 | 默认独立 DB（`REDIS_BROKER_DB=5`），需同步修改 `CELERY_BROKER_URL` |
| Redis broker DB | `.../2` | `.../5`（与缓存分离） |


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

# 完整远端栈（宿主机方式：后端 + celery + 前端 + Docker 组件），需要先构建好 frontend/dist
bash deploy/remote/start_remote_stack.sh
bash deploy/remote/install_remote_guard.sh              # 可选：安装 crontab 守护，每分钟自愈
```

## 全 Docker 部署

根目录的 `docker-compose.yml` 包含完整核心栈：MySQL、Redis、backend、celery-worker、celery-beat、frontend、EMQX、mqtt-bridge、probe-agent。所有镜像都以仓库根目录为构建上下文，镜像内已带 PDF 报告渲染所需的 Node + Playwright Chromium。

```bash
cp .env.example .env                  # 按环境填写 SECRET_KEY、口令、PUBLIC_HOST 等
docker compose up -d --build
docker compose ps
docker compose logs -f backend
```

说明：

- 容器内部地址（`mysql` / `redis` / `emqx` / `backend`）由 `docker-compose.yml` 自动覆盖，`.env` 里继续填宿主机部署用的地址即可；对外地址仍使用 `PUBLIC_HOST`。
- 服务端口默认：前端 `5173`、后端 `8000`、EMQX `1883/8083/8084/8883/18083`、MySQL `3306`、Redis `6379`；MySQL / Redis 默认只绑定 `127.0.0.1`，前端/后端/EMQX 默认绑定 `0.0.0.0`，可通过 `*_BIND_IP` 与 `*_PORT` 覆盖。
- 持久化：MySQL / Redis 数据默认绑定在 `./data/mysql`、`./data/redis`（可用 `MYSQL_DATA_DIR` / `REDIS_DATA_DIR` 改到更大磁盘）；`drf_admin/media`、`run_logs`、`logs`、`deploy/dns-threat-lab/runtime` 挂载宿主机目录。
- **GeoIP 库**：把 `IP2LOCATION-LITE-DB5.IPV6.BIN` 放到 `drf_admin/apps/domaininfo/views/` 后，compose 会以只读方式挂载进后端容器。
- **EMQX 认证（可选）**：MQTT broker 默认只绑定回环且允许匿名连接。要开启"内置数据库认证 + 只允许访问 `probe/#` 主题"，在 `.env` 里设 `EMQX_REQUIRE_AUTH=true`、`PROBE_MQTT_USERNAME` / `PROBE_MQTT_PASSWORD`、`EMQX_DASHBOARD__DEFAULT_PASSWORD`，然后：

  ```bash
  docker compose -f docker-compose.yml -f docker-compose.emqx-auth.yml up -d
  ```

  初始化容器 `emqx-seed` 会创建内置用户并生成 ACL（`deploy/mqtt-probe/seed_emqx_user.py`）。该叠加文件未经生产验证，启用前请先在测试环境确认探针链路正常。
- **DNS 威胁靶场**：后端 / celery-worker 挂载了 `/var/run/docker.sock` 并安装 Docker CLI + Compose 插件，容器内的后端会继续用 `deploy/dns-threat-lab/docker-compose.yml` 启停靶场；根 compose 会创建共享网络 `domain-risk-dnslab`（`10.250.30.0/24`，避开 Docker 默认 `172.30.0.0/24` 冲突），backend / celery-worker / probe-agent 也在该网络中，因此容器内的探测任务可以直接访问靶场解析器 `10.250.30.53`。若不需要靶场，可移除服务里的 docker.sock 挂载；如果不在仓库根目录执行 `docker compose`，请在 `.env` 中设置 `DNSLAB_HOST_ROOT=/绝对路径/domain-risk`。从旧版宿主机栈迁移时，如提示 `10.250.30.0/24` 网段冲突，先停止旧的 `dns-threat-lab` 容器并删除旧网络后重新启动。
- `celery-worker` 与 `probe-agent` 带 `NET_RAW` 以支持 ping / traceroute / mtr；探针通过 `http://backend:8000` 注册并连接 EMQX。
- 宿主机方式（`deploy/remote/*.sh`）仍然保留，可继续使用。
- **云端只做前端 / 请求转发**：nginx、WireGuard（frp 备用）、前端发布脚本和完整迁移清单见 `deploy/cloud/`，入口配置见 `deploy/cloud/README.md`，迁移步骤见 `deploy/cloud/MIGRATION.md`。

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

`docker/backend/Dockerfile`、`docker/frontend/Dockerfile`、`deploy/mqtt-probe/Dockerfile.bridge` 与 `probe-agent/Dockerfile` 都以仓库根目录为 context；根目录的 `.dockerignore` 负责把 venv、node_modules、日志、构建产物、GeoIP 大文件排除在镜像之外。`probe-agent` 镜像可独立构建，不再依赖本地 `mqtt-probe-mqtt-bridge` 标签。

## 来源

本仓库于 2026-12-02 从线上运行目录整理导入：剔除依赖、日志、数据库、打包产物与内部文档；凭据、服务器地址与节点 IP 一律改为从 `.env` 读取；目录结构与包名保持不变。
