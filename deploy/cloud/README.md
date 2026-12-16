# 云端入口部署（前端静态站 + 请求转发）

这个目录用于“**核心服务全部在本机/内网服务器，云服务器只保留前端静态文件与反向代理**”的部署方式。

```text
用户 / 外部探针
        │ HTTPS 443 / WSS
        ▼
云服务器（当前：8.140.205.206）
  nginx：
   ├─ /            → 静态前端 /var/www/domain-risk/frontend/dist
   ├─ /api/        → 本地服务器 backend:8000
   ├─ /media/      → 本地服务器 backend:8000
   ├─ /static/     → 本地服务器 backend:8000
   └─ /mqtt        → 本地服务器 EMQX 8083（WebSocket）
        │
        WireGuard 加密隧道（默认 10.88.0.1 ↔ 10.88.0.2）
        ▼
本地服务器 Docker Compose：
  mysql、redis、backend、celery-worker、celery-beat、frontend
  emqx、mqtt-bridge、probe-agent
  以及 DNS 威胁靶场 deploy/dns-threat-lab/docker-compose.yml
```

## 文件说明

| 文件 | 用途 |
|---|---|
| `nginx/domain-risk.conf` | 正式云端 nginx 配置：HTTPS、静态前端、`/api` `/media` `/static` 反代、`/mqtt` WebSocket 反代 |
| `nginx/domain-risk-bootstrap.conf` | 首次申请 HTTPS 证书时的 80 端口引导配置 |
| `wireguard/wg0-cloud.conf.example` | 云服务器 WireGuard 配置模板（`/etc/wireguard/wg0.conf`） |
| `wireguard/wg0-local.conf.example` | 本地服务器 WireGuard 配置模板 |
| `frp/frps.toml.example` / `frp/frpc.toml.example` | WireGuard 不可用时的 frp 备用隧道模板 |
| `scripts/publish_frontend.sh` | 构建前端并 rsync 到云服务器 |
| `MIGRATION.md` | 从当前云服务器混合部署迁移到新架构的完整清单和回滚方案 |

## 快速步骤

### 1. 云服务器：准备入口

当前云服务器是宝塔环境的 nginx，配置文件目录为 `/www/server/panel/vhost/nginx/`，主配置 `/www/server/nginx/conf/nginx.conf` 已自动 include 该目录。

```bash
# 安装 WireGuard（frp 备用方案则按 frp 文档安装）
apt-get update && apt-get install -y wireguard certbot

# 创建目录
mkdir -p /var/www/domain-risk/frontend /var/www/certbot
```

端口/安全组：

- 开放 TCP `80`、`443`
- 开放 UDP `51820`（WireGuard）
- 不向公网开放 `3306 / 6379 / 8000 / 8083 / 18083`
- 如果保留现有其他业务（SafeLine、ARL、RustDesk 等），不要改它们已有端口

### 2. 建立 WireGuard 隧道

云服务器和本地服务器都安装 wireguard 后生成密钥：

```bash
umask 077
wg genkey | tee cloud_private.key | wg pubkey > cloud_public.key
wg genkey | tee local_private.key | wg pubkey > local_public.key
```

模板：

- 云服务器：复制 `wireguard/wg0-cloud.conf.example` 为 `/etc/wireguard/wg0.conf`，填入 `CLOUD_PRIVATE_KEY`、`LOCAL_PUBLIC_KEY`
- 本地服务器：复制 `wireguard/wg0-local.conf.example` 为 `/etc/wireguard/wg0.conf`，填入 `LOCAL_PRIVATE_KEY`、`CLOUD_PUBLIC_KEY`

两端启动并设置开机自启：

```bash
chmod 600 /etc/wireguard/wg0.conf
wg-quick up wg0
systemctl enable wg-quick@wg0
```

验证：

```bash
# 在云服务器执行
wg show
ping -c 2 10.88.0.2
curl -sS -m 5 -o /dev/null -w '%{http_code}\n' http://10.88.0.2:8000/api/swagger/
```

看到 `200` 说明云服务器已经能通过隧道访问本地后端。

> 如果内网服务器 UDP 51820 / WireGuard 被运营商封禁，使用 `frp/` 下的模板走 TCP 隧道；此时把 `nginx/domain-risk.conf` 的 upstream 从 `10.88.0.2:8000` / `10.88.0.2:8083` 改成 `127.0.0.1:18000` / `127.0.0.1:18003`，本地 `.env` 把 `BACKEND_BIND_IP`、`EMQX_BIND_IP` 设为 `127.0.0.1`。

### 3. 本地服务器：启动全部服务

```bash
cd /path/to/domain-risk
cp .env.example .env
```

本地 `.env` 重点配置（示例）：

```env
PUBLIC_HOST=domain-risk.example.com
ALLOWED_HOSTS=domain-risk.example.com,localhost,127.0.0.1,host.docker.internal
TRUST_X_FORWARDED_PROTO=true

# 只监听隧道地址，避免把后端/EMQX 暴露到本地公网或局域网
BACKEND_BIND_IP=10.88.0.2
EMQX_BIND_IP=10.88.0.2
FRONTEND_BIND_IP=127.0.0.1
# MYSQL_BIND_IP / REDIS_BIND_IP 默认已是 127.0.0.1

PROBE_MQTT_PUBLIC_WSS_URL=wss://domain-risk.example.com/mqtt
# 外部探针注册接口
PROBE_CONTROLLER_REGISTER_URL=https://domain-risk.example.com/api/probe-agents/register
```

然后：

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f backend
```

注意：

- `BACKEND_BIND_IP=10.88.0.2` 要求本机 WireGuard 接口已经先启动（`wg-quick up wg0`），否则 Docker 绑定该地址会失败
- `emqx`、`mqtt-bridge`、`probe-agent` 都会保留；DNS 靶场通过页面启动，backend 容器通过挂载的 `docker.sock` 管理 `deploy/dns-threat-lab/docker-compose.yml`
- 第一次启动 backend 会自动执行 migrate / collectstatic；迁移历史数据库步骤见 `MIGRATION.md`

### 4. 云服务器：发布前端并启用 nginx

先在本地服务器把仓库里的云端配置文件同步到云服务器（不要只执行本地路径命令）：

```bash
# 本地服务器执行
ssh root@8.140.205.206 'mkdir -p /opt/domain-risk-cloud-config'
scp -r deploy/cloud/nginx deploy/cloud/wireguard deploy/cloud/frp   root@8.140.205.206:/opt/domain-risk-cloud-config/
```

从本地构建并同步前端：

```bash
bash deploy/cloud/scripts/publish_frontend.sh root@8.140.205.206
```

首次申请证书（或使用宝塔面板 SSL 功能上传已有证书）：

```bash
# 在云服务器执行，以下路径为已同步的配置目录
cd /opt/domain-risk-cloud-config
cp nginx/domain-risk-bootstrap.conf /www/server/panel/vhost/nginx/domain-risk.conf
# 修改其中 server_name 为实际域名
nginx -t && systemctl reload nginx

mkdir -p /var/www/certbot
certbot certonly --webroot -w /var/www/certbot -d domain-risk.example.com
```

证书就绪后换成正式配置（在云服务器执行）：

```bash
cd /opt/domain-risk-cloud-config
# 删除/移走 bootstrap 配置，避免重复
rm -f /www/server/panel/vhost/nginx/domain-risk-bootstrap.conf
cp nginx/domain-risk.conf /www/server/panel/vhost/nginx/domain-risk.conf
# 编辑 server_name、ssl_certificate / ssl_certificate_key，以及 upstream 地址
nginx -t && systemctl reload nginx
```

如果使用宝塔面板申请证书，把 `ssl_certificate` / `ssl_certificate_key` 改成面板里的证书路径即可。

### 5. 外部探针 / MQTT 连接

外部探针统一通过云服务器域名接入：

- 注册接口：`https://domain-risk.example.com/api/probe-agents/register`
- MQTT：`wss://domain-risk.example.com/mqtt`

本地 backend 的 `.env` 设置：

```env
PROBE_MQTT_PUBLIC_WSS_URL=wss://domain-risk.example.com/mqtt
PUBLIC_HOST=domain-risk.example.com
```

本地 compose 内部仍使用：

- `PROBE_MQTT_WSS_URL=ws://emqx:8083/mqtt`（compose 自动覆盖）
- `PROBE_CONTROLLER_REGISTER_URL=http://backend:8000/api/probe-agents/register`（compose 自动覆盖容器内探针）

如果未来想保留“公网云服务器视角”的探针，可以在云上单独跑一个 `probe-agent` 容器，经隧道连接本地 Redis/后端；不要把整套服务都搬回云上。

### 6. DNS 威胁靶场

- 靶场只在本地服务器 Docker 中运行，不对外开放
- 通过前端页面调用本地 backend 的 API 启停；backend 用 `deploy/dns-threat-lab/docker-compose.yml` 和共享网络 `domain-risk-dnslab` 管理
- 云服务器 nginx 只转发 `/api/`，不需要访问 `10.250.30.x` 靶场网段

## 安全建议

- 云服务器只暴露 `80/443`（和 WireGuard 的 `UDP 51820`，或 frp 的必要端口）
- 本地服务器防火墙只允许 `wg0` 接口访问 `8000/8083`；MySQL/Redis 只监听 `127.0.0.1` 或 Docker 内部网络
- 不要把 EMQX 管理台 `18083` 或 `1883/8884/8883` 直接暴露公网
- 云上 nginx 配 HTTPS，证书到期前自动续期（`certbot` timer 或宝塔计划任务）
- 迁移完成后清理旧 systemd 服务中的明文密码，统一放到权限受控的 `.env`（`chmod 600`）
- 定期备份本地 MySQL 两个库、`drf_admin/media` 和 GeoIP 文件
