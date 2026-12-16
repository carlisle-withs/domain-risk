# 迁移清单：云服务器旧混合部署 → 本地全量 Docker + 云端入口

本文针对当前云服务器（`8.140.205.206`）上已运行的探测系统，迁移到：

- **本地服务器**：MySQL、Redis、backend、celery-worker、celery-beat、EMQX、mqtt-bridge、probe-agent、DNS 威胁靶场等全部服务
- **云服务器**：nginx + 前端静态文件 + HTTPS/WSS 入口 + WireGuard 隧道

> 迁移前请完整阅读并先做备份。下述停止旧服务、切换入口的步骤会短暂中断线上服务。

## 0. 当前线上现状（迁移前记录）

检查时间：2026-12-16。

- 部署目录：`/home/wx/drf_admin-master`（用户 `wx`，**不是 git 仓库**）
- 宿主机进程：
  - `deploy/remote/serve_backend.py` 监听 `:8000`
  - `deploy/remote/serve_frontend_node.mjs` 监听 `:5173`
  - Celery worker（prefork、concurrency 8，队列 `netprobe_default,node_1,node_2`）
  - Celery beat
  - MySQL `/www/server/mysql` 监听 `:3306`
  - Redis `/www/server/redis` 监听 `:6379`
- Docker：
  - `mqtt-probe` compose：EMQX 5.7.0 + mqtt-bridge
  - `probe-agent` compose：probe-agent 容器，队列 `probe-agent-probe-public-001`
  - DNS 靶场当前未运行（guard 环境 `ENABLE_DNS_LAB=false`）
- 守护：`drf-admin-guard.service`，每 60 秒执行 `ensure_remote_stack.sh`
- 配置注意：
  - 部署目录下没有 `.env` 文件，部分配置在 systemd unit 中，unit 里有明文 Redis 密码
  - 当前 Celery / probe-agent 使用 Redis `db 5`（`redis://...@127.0.0.1:6379/5` 与 `host.docker.internal:6379/5`）
  - 磁盘使用率约 79%，迁移前清理旧 `tmp_*.tgz` 备份包或准备外挂盘
- 当前云上还有其他业务（SafeLine、ARL、RustDesk、宝塔面板等），迁移时不要误停

## 1. 迁移前准备

### 1.1 域名与网络

- 准备一个指向 `8.140.205.206` 的域名（下文以 `domain-risk.example.com` 为例）
- 云服务器安全组放行：
  - TCP `80`、`443`
  - UDP `51820`（WireGuard；若用 frp 则放行对应 TCP 端口）
  - 保持现有其他业务端口不变
- 本地服务器：
  - 建议至少 4 核 / 8GB 内存 / 150GB 磁盘（含 PDF Chromium、MySQL、媒体文件、靶场）
  - 能正常访问互联网（外部探针、报告渲染与依赖构建需要）
  - 能主动访问云服务器 UDP 51820

### 1.2 确定切流窗口

- 先完成本地服务器 Docker 镜像构建和空库启动验证，再停旧服务
- 迁移期间暂停修改域名信任基线、周期任务和靶场演示
- 旧服务器数据库、媒体目录在确认新环境稳定前**不要删除**

## 2. 备份旧环境（云服务器）

建议先把备份放到云服务器之外的存储或单独目录，并确认校验值。

```bash
# 云服务器
mkdir -p /root/domain-risk-backup-$(date +%Y%m%d)
cd /root/domain-risk-backup-$(date +%Y%m%d)

# 1) 数据库（停写或低峰期导出；用实际口令，不要把密码留在脚本里）
mysqldump --single-transaction --quick --routines --triggers --events \
  -u root -p dns | gzip -1 > dns.sql.gz
mysqldump --single-transaction --quick --routines --triggers --events \
  -u root -p dns_app_proxy | gzip -1 > dns_app_proxy.sql.gz

# 2) 媒体文件与 GeoIP 大文件
tar -C /home/wx/drf_admin-master -czf media.tar.gz drf_admin/media
ls -lh /home/wx/drf_admin-master/drf_admin/apps/domaininfo/views/IP2LOCATION-LITE-DB5.IPV6.BIN
# 如果存在则一并备份：
cp /home/wx/drf_admin-master/drf_admin/apps/domaininfo/views/IP2LOCATION-LITE-DB5.IPV6.BIN .

# 3) 当前运行配置（只用于迁移对照，注意保密，不要提交到仓库）
cp /etc/systemd/system/drf-admin-guard.service systemd-drf-admin-guard.service.txt
cp /home/wx/drf_admin-master/deploy/mqtt-probe/.env mqtt-probe.env
cp /home/wx/drf_admin-master/deploy/probe-agent/.env probe-agent.env

# 4) 记录当前版本文件与进程（便于回滚/对比）
ps -eo pid,lstart,cmd > processes.txt
tar -C /home/wx -czf drf_admin-master-config.tar.gz \
  drf_admin-master/deploy drf_admin-master/run_logs/dns-threat-lab 2>/dev/null || true

sha256sum *.gz *.sql* 2>/dev/null | tee checksums.txt
```

同时确认是否需要额外迁移：

- `drf_admin/apps/domaininfo/views/IP2LOCATION-LITE-DB5.IPV6.BIN`（约 145MB，Git 不跟踪，必须单独复制）
- 如果当前系统里已有 `ENABLE_DNS_LAB` 相关靶场状态/日志，按需复制 `run_logs/dns-threat-lab`
- 旧 Redis 中未完成的 Celery 队列/任务：切流前等待队列清空即可，不迁移 Redis RDB；切流后队列从干净状态开始

## 3. 本地服务器准备

### 3.1 拉取代码与环境变量

```bash
# 本地服务器
git clone <仓库地址> /opt/domain-risk   # 或解压迁移包
cd /opt/domain-risk
cp .env.example .env
chmod 600 .env
```

在 `.env` 中填写（示例，按实际值替换）：

```env
SECRET_KEY=<足够长的随机串>
DEBUG=false

DB_NAME=dns
DB_USER=dns
DB_PASSWORD=<主库口令>
PASSIVE_ALERTS_DB_NAME=dns_app_proxy
PASSIVE_ALERTS_DB_USER=dns_app_proxy
PASSIVE_ALERTS_DB_PASSWORD=<被动告警库口令>
MYSQL_ROOT_PASSWORD=<MySQL root 口令>

REDIS_PWD=<Redis 口令>
CELERY_RESULT_BACKEND=django-db

PUBLIC_HOST=domain-risk.example.com
ALLOWED_HOSTS=domain-risk.example.com,localhost,127.0.0.1,host.docker.internal
TRUST_X_FORWARDED_PROTO=true

# 云端入口场景：只监听隧道地址，避免直接暴露
BACKEND_BIND_IP=10.88.0.2
EMQX_BIND_IP=10.88.0.2
FRONTEND_BIND_IP=127.0.0.1

PROBE_REGISTER_SHARED_TOKEN=<探针共享令牌>
PROBE_MQTT_PUBLIC_WSS_URL=wss://domain-risk.example.com/mqtt
PROBE_CONTROLLER_REGISTER_URL=https://domain-risk.example.com/api/probe-agents/register
```

> 注意：根目录 `docker-compose.yml` 会覆盖容器内部地址为 `mysql` / `redis` / `emqx` / `backend`；`CELERY_BROKER_URL` 也由 compose 用 `REDIS_PWD` 生成（Redis DB 2）。旧环境的 Redis DB 5 队列数据不需要迁移。

### 3.2 启动本地 WireGuard

按 `deploy/cloud/README.md` 配置本地 `wg0.conf` 后：

```bash
wg-quick up wg0
systemctl enable wg-quick@wg0
wg show
```

确认本地 `10.88.0.2` 已存在，再启动 Docker 端口绑定到该地址。

### 3.3 启动 MySQL / Redis 并导入数据库

```bash
cd /opt/domain-risk
docker compose up -d mysql redis
docker compose ps
```

把云服务器上的 `dns.sql.gz`、`dns_app_proxy.sql.gz` 传到本地服务器后导入。两个库的结构和被动告警库用户需要保持一致：

```bash
# 在本地服务器，基于 .env 的 MYSQL_ROOT_PASSWORD / DB_PASSWORD 操作
set -a; source .env; set +a

gunzip -c dns.sql.gz | docker compose exec -T mysql \
  mysql -uroot -p"${MYSQL_ROOT_PASSWORD}" dns

gunzip -c dns_app_proxy.sql.gz | docker compose exec -T mysql \
  mysql -uroot -p"${MYSQL_ROOT_PASSWORD}" dns_app_proxy
```

如果担心 `dns_app_proxy` 用户口令与旧环境不一致，导入后检查 `docker compose exec mysql mysql ...` 中的授权，或重新执行授权 SQL：

```sql
ALTER USER 'dns_app_proxy'@'%' IDENTIFIED BY '<新的 PASSIVE_ALERTS_DB_PASSWORD>';
GRANT ALL PRIVILEGES ON dns_app_proxy.* TO 'dns_app_proxy'@'%';
FLUSH PRIVILEGES;
```

### 3.4 复制媒体文件和 GeoIP 库

```bash
# 在本地服务器仓库根目录执行
mkdir -p drf_admin/media
# 将云上的 media.tar.gz 解压到仓库根目录
tar -xzf media.tar.gz

# 复制 GeoIP 文件（必须）
cp /path/to/IP2LOCATION-LITE-DB5.IPV6.BIN \
   drf_admin/apps/domaininfo/views/IP2LOCATION-LITE-DB5.IPV6.BIN
```

### 3.5 启动本地完整服务

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f backend
```

首次构建 backend 镜像会安装 Python 依赖、Node + Playwright Chromium，耗时取决于网络和磁盘。

本地自检：

```bash
curl -sS -m 5 -o /dev/null -w 'swagger=%{http_code}\n' http://10.88.0.2:8000/api/swagger/
docker compose logs celery-worker | tail -n 40
docker compose logs probe-agent | tail -n 40
```

启动后在本地检查：

- 登录前端（本地可直接访问 `http://127.0.0.1:5173` 或经临时端口转发）
- 查看历史域名、探测任务、报告 PDF、头像媒体是否正常
- DNS 威胁靶场能启动、查询并停止（首次启动 BIND 镜像可能需要生成 zone 与构建镜像）
- 探针队列 `probe-agent-probe-public-001` 正常消费、状态为 online

## 4. 云服务器配置 WireGuard + nginx + 前端

### 4.1 云服务器 WireGuard

按 `deploy/cloud/README.md` 配置 `/etc/wireguard/wg0.conf` 并启动：

```bash
wg-quick up wg0
systemctl enable wg-quick@wg0
ping -c 2 10.88.0.2
curl -sS -m 5 -o /dev/null -w 'backend=%{http_code}\n' http://10.88.0.2:8000/api/swagger/
```

必须看到 `backend=200` 再做入口切换。

### 4.2 发布前端静态文件

在本地服务器仓库根目录执行：

```bash
bash deploy/cloud/scripts/publish_frontend.sh root@8.140.205.206
```

或在云端准备 `/var/www/domain-risk/frontend/dist/index.html`（内容由 `frontend/dist` 同步而来）。

### 4.3 配置 nginx（当前云服务器为宝塔 nginx）

先在本地服务器把云端配置模板同步到云服务器：

```bash
# 本地服务器执行
ssh root@8.140.205.206 'mkdir -p /opt/domain-risk-cloud-config'
scp -r deploy/cloud/nginx deploy/cloud/wireguard deploy/cloud/frp   root@8.140.205.206:/opt/domain-risk-cloud-config/
```

当前云服务器 nginx 主配置已 include `/www/server/panel/vhost/nginx/*.conf`，把配置放到该目录即可。

首次证书申请（如已有证书可跳过，直接用宝塔面板证书路径）：

```bash
# 云服务器执行
cd /opt/domain-risk-cloud-config
cp nginx/domain-risk-bootstrap.conf /www/server/panel/vhost/nginx/domain-risk.conf
# 编辑 server_name 为实际域名
nginx -t && systemctl reload nginx

apt-get update && apt-get install -y certbot
mkdir -p /var/www/certbot
certbot certonly --webroot -w /var/www/certbot -d domain-risk.example.com
```

切换正式 HTTPS 配置（云服务器执行）：

```bash
cd /opt/domain-risk-cloud-config
rm -f /www/server/panel/vhost/nginx/domain-risk-bootstrap.conf
cp nginx/domain-risk.conf /www/server/panel/vhost/nginx/domain-risk.conf
# 编辑：server_name、ssl_certificate、ssl_certificate_key
nginx -t && systemctl reload nginx
```

如果证书不是 Let's Encrypt 路径，例如宝塔面板申请/上传的证书，替换 `ssl_certificate` / `ssl_certificate_key` 为宝塔面板显示的路径即可。

验证云端入口：

```bash
curl -sS -I https://domain-risk.example.com/
curl -sS -m 5 -o /dev/null -w 'api=%{http_code}\n' https://domain-risk.example.com/api/swagger/
# WebSocket 可用 wscat/浏览器/探针日志验证 wss://domain-risk.example.com/mqtt
```

## 5. 切换旧服务（短暂停机）

确认新本地栈已经启动、数据和页面验证通过后，停止旧云上的业务进程/容器。**不要删除旧数据和数据库**。

```bash
# 云服务器
systemctl disable --now drf-admin-guard.service

# 停止旧宿主机进程（使用旧部署脚本；若脚本不可用，按 run_logs/*.pid 停止）
cd /home/wx/drf_admin-master
bash deploy/remote/stop_remote_stack.sh

# 停止旧 Docker 组件
docker compose -f deploy/mqtt-probe/docker-compose.yml down
docker compose -f deploy/probe-agent/docker-compose.yml down
```

注意：

- 旧 MySQL / Redis 宿主服务可以先保留运行，确认新环境稳定后再关闭
- 旧 `dns-threat-lab` 如果之后有启动需求，确认私有网络网段不冲突；新本地栈使用 `domain-risk-dnslab`
- 旧 `drf-admin-guard.service` 的 unit 文件里含明文密钥，迁移完成后建议清理

## 6. 外部探针配置更新

外部探针需要改成通过云端入口连接，而不是直连旧服务器端口：

- `PROBE_CONTROLLER_REGISTER_URL=https://domain-risk.example.com/api/probe-agents/register`
- `PROBE_REGISTER_TOKEN=<与本地 .env 的 PROBE_REGISTER_SHARED_TOKEN 一致>`
- `PROBE_MQTT_PUBLIC_WSS_URL=wss://domain-risk.example.com/mqtt`（由主控注册响应下发；探针本身不要改成内部地址）
- 本地服务器 `.env` 设置 `PROBE_MQTT_PUBLIC_WSS_URL=wss://domain-risk.example.com/mqtt`

重启外部探针后检查：

- 探针注册成功
- 探针在页面/接口中显示 online
- MQTT bridge 能收到状态和任务结果

## 7. 验收清单

- [ ] `https://<域名>/` 前端可打开、刷新子路由不 404
- [ ] `https://<域名>/api/swagger/` 返回 200
- [ ] 登录、用户信息、头像 `/media/` 正常
- [ ] 历史域名、探测任务、报告 PDF 下载正常
- [ ] Celery worker / beat 正常连接本地 Redis
- [ ] 外部探针注册成功并在线，MQTT 任务能下发、结果能回传
- [ ] DNS 威胁靶场可启动、可查询、可停止
- [ ] MySQL 两个库数据一致，GeoIP 查询正常
- [ ] 浏览器/探针无法直接访问公网 `3306 / 6379 / 8000 / 8083 / 18083`
- [ ] 云服务器只保留 nginx/静态前端与隧道入口

## 8. 回滚方案

如果本地新环境出现无法快速修复的问题：

1. 保持本地新服务不动（不要写入新数据，避免双写）
2. 云服务器重新启用旧栈：
   ```bash
   systemctl enable --now drf-admin-guard.service
   # 旧部署脚本会自动启动旧 backend/celery/frontend 以及 Docker 组件
   ```
3. 旧 nginx 入口如果已改配置，切回旧入口或临时停止新 `domain-risk.conf`
4. 外部探针配置改回旧地址和旧端口

注意：切流后新环境写入的数据不会出现在旧库中；回滚前评估数据差异，必要时导出新增数据。

## 9. 迁移后清理与加固

- 云服务器安全组仅保留必要公网端口
- 本地服务器防火墙限制 `8000 / 8083` 只经 WireGuard 访问
- 本地 `.env` 权限 `600`，不要把密码提交到 Git
- 删除/清理旧 systemd unit 中的明文密码
- 为本地 MySQL 配置定期备份，备份文件异地保存
- 配置 Docker 日志轮转，避免 `run_logs` / 容器日志占满磁盘
- 清理旧云服务器上无用的 `tmp_*.tgz`、旧迁移包和不再使用的备份（确认已异地备份后再删）
