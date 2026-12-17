# DRF Admin / NetProbe 新机 Docker 部署方案

## 1. 交付内容

本迁移包包含：

- 项目完整业务源码副本
- `migration_bundle/docker-compose.yml`（新机部署入口）
- 根目录 `docker/backend/Dockerfile`、`docker/frontend/Dockerfile`（后端 / 前端镜像）、`docker/backend/run-*.sh`（Celery / 后端启动脚本）
- `docker/mysql/init/01-create-passive-alerts-db.sh`（按 `PASSIVE_ALERTS_DB_*` 初始化 `dns_app_proxy` 库和用户）
- `.env`、`.env.mqtt_bridge`、`.env.probe_agent` 模板
- 数据库导入导出脚本，支持源机单独流式压缩导出，避免源机磁盘爆满

## 2. 新机器要求

- Ubuntu 20.04/22.04
- Docker 24+
- Docker Compose v2 或 `docker-compose`
- 至少 8 CPU / 16 GB RAM
- 至少 150 GB 可用磁盘

建议端口：

- `5173`: 前端
- `8000`: Django API
- `3306`: MySQL
- `6379`: Redis
- `8083`: MQTT over WebSocket
- `18083`: EMQX 控制台

## 3. 目录结构

解压后目录示意：

```text
drf_admin_migration_bundle/
  docker-compose.yml              # 根目录全 Docker 部署入口（可选）
  docker/                         # 后端 / 前端 Dockerfile、MySQL 初始化脚本
  migration_bundle/
  drf_admin/
  frontend/
  celery_tasks/
  deploy/
  probe-agent/
  manage.py
  requirements.txt
```

部署时进入：

```bash
cd drf_admin_migration_bundle/migration_bundle
```

## 4. 环境变量准备

复制模板：

```bash
cp .env.example .env
cp .env.mqtt_bridge.example .env.mqtt_bridge
cp .env.probe_agent.example .env.probe_agent
```

至少修改这些值：

- `SECRET_KEY`
- `ALLOWED_HOSTS`
- `MYSQL_ROOT_PASSWORD`
- `DB_PASSWORD`
- `PASSIVE_ALERTS_DB_PASSWORD`
- `REDIS_PWD`
- `PROBE_REGISTER_SHARED_TOKEN`
- `PROBE_MQTT_PUBLIC_WSS_URL`
- `PROBE_CONTROLLER_REGISTER_URL`
- `PROBE_REGISTER_TOKEN`

并保持：

- `.env` 里的 `DB_HOST=mysql`
- `.env` 里的 `REDIS_HOST=redis`
- `.env` 里的 `CELERY_BROKER_URL=redis://:...@redis:6379/5`
- `.env.probe_agent` 里的 `PROBE_CONTROLLER_REGISTER_URL=http://backend:8000/api/probe-agents/register`
- `.env` 里的 `DNSRISK_REPORT_NODE_BIN` / `DNSRISK_REPORT_PLAYWRIGHT_SCRIPT` / `DNSRISK_REPORT_NODE_MODULES` 已由模板填好（后端镜像内置 Node + Playwright）

> 后端镜像包含 PDF 渲染所需的 Node + Playwright Chromium，并挂载了宿主机 `/var/run/docker.sock` 来管理 DNS 威胁靶场；如新机不运行靶场，可以移除 compose 中 backend/celery-worker 对应的 `docker.sock` 挂载。GeoIP 库仍需放到 `drf_admin/apps/domaininfo/views/IP2LOCATION-LITE-DB5.IPV6.BIN`（compose 会只读挂载该目录）。

## 5. 数据库迁移策略

### 方案 A：带历史数据迁移，推荐

源机执行：

```bash
cd migration_bundle
bash docker/scripts/export_databases.sh ./artifacts/db
```

这会生成：

- `artifacts/db/dns.sql.gz`
- `artifacts/db/dns_app_proxy.sql.gz`

数据库备份文件不会自动打进迁移包。

你需要把导出的 `sql.gz` 文件单独上传到新机器，再放到：

```bash
artifacts/db/
```

注意：

- 当前源机 `dns` 库体量很大，必须使用这个流式压缩脚本，不要先导出成未压缩 `.sql`
- 如果源机磁盘很紧，建议直接把脚本输出写到挂载盘或通过 `scp`/`rsync` 传输

### 方案 B：只迁结构，不迁数据

如果只需要先把系统跑起来：

1. 不放 `dns.sql.gz`
2. 仅执行 Django migration
3. 用 `python manage.py createsuperuser` 新建管理员

## 6. 启动步骤

首次部署：

```bash
docker compose build
docker compose up -d mysql redis
```

确认健康：

```bash
docker compose ps
```

如果你单独准备了数据库备份文件，导入：

```bash
bash docker/scripts/import_databases.sh ./artifacts/db
```

然后启动全部服务：

```bash
docker compose up -d
```

## 7. 初始化与校验

查看日志：

```bash
docker compose logs -f backend
docker compose logs -f celery-worker
docker compose logs -f frontend
```

访问：

- 前端：`http://<server-ip>:5173`
- API：`http://<server-ip>:8000`
- EMQX：`http://<server-ip>:18083`

中期评审任务、远程探针、DNS 风险检测依赖 Celery，必须确认：

```bash
docker compose logs celery-worker | tail -n 50
```

应能看到：

- worker 已连接 Redis
- 监听 `netprobe_default,node_1,node_2`

## 8. 管理员账号

如果单独导入了生产库，原有管理员账号会保留。

如果没有导入生产库，手工创建：

```bash
docker compose exec backend python manage.py createsuperuser
```

## 9. 常见问题

### 9.1 开启评测后没有探测

原因通常是 Celery worker 没消费到 `dnslab.tasks.*` 或 `dnsrisk.tasks.*`。

本迁移包已经修正路由，确认文件：

- `celery_tasks/main.py`

确认 worker 正常：

```bash
docker compose logs celery-worker | grep -E "ready|Connected|dnslab.tasks.run_midterm_review_run"
```

### 9.2 MySQL 导入很慢

大库导入时间可能较长，属于正常现象。建议：

- 新机磁盘使用 SSD
- 导入时不要同时压测
- 先导库，再启动完整业务服务

### 9.3 探针注册失败

检查：

- `.env` 的 `PROBE_REGISTER_SHARED_TOKEN`
- `.env.probe_agent` 的 `PROBE_REGISTER_TOKEN`
- `PROBE_CONTROLLER_REGISTER_URL`（compose 内部探针应为 `http://backend:8000/api/probe-agents/register`）

三者要一致。

### 9.4 PDF 报告下载失败

确认后端使用的 `.env` 已包含 `DNSRISK_REPORT_NODE_BIN`、`DNSRISK_REPORT_PLAYWRIGHT_SCRIPT`、`DNSRISK_REPORT_NODE_MODULES`（模板已提供容器内路径），并检查 `docker compose logs backend` 是否有 Chromium 依赖或超时错误。

## 10. 推荐上线顺序

1. 安装 Docker / Compose
2. 上传并解压迁移包
3. 配置 `.env` 系列文件
4. `docker compose build`
5. `docker compose up -d mysql redis`
6. 导入数据库
7. `docker compose up -d`
8. 校验后台、前台、Celery、EMQX
9. 登录系统验证核心页面
10. 触发一次中期评审或拨测任务确认链路
