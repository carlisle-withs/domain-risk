# domain-risk

域名资源所有权风险态势感知系统。系统围绕“域名 / 主机是否仍归我方所有”维护信任基线，周期性向分布式探针下发 DNS / HTTP / ping / mtr / traceroute 探测任务，对解析结果做基线比对与风险判定，并输出风险大盘、情报和报告。

## 风险范围

当前公开批量扫描、接口、风险看板和扫描页只返回三类总风险、七类核心场景：

| 三类总风险 | 简称 | 七类核心场景 | 风险类型 code |
|---|---|---|---|
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器网络不可达 | `unreach` |
| 根服务孤立/致盲风险 | 孤立/致盲风险 | 根服务器服务不可用 | `no_service` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器删除重保域名 | `record_deletion` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器空应答 | `empty_answer` |
| 顶级域消失风险 | 消失风险 | 顶级域服务器拒绝服务 | `refused` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 记录名 | `ns_name_hijack` |
| 重要域名劫持风险 | 劫持风险 | 重要域服务器篡改 NS 地址 | `ns_ip_hijack` |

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
