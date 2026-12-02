# Probe Agent Docker Bundle

这个目录用于“只有公网 IP、暂时没有域名和证书”的探针部署。

当前模式是临时联调模式：

- 注册：`HTTP + X-Probe-Token`
- MQTT：`WS + 用户名密码`
- 不启用 `mTLS / WSS`

这能先把公网探针跑起来，但不适合长期公网生产。后续有证书后，再切回 `HTTPS + WSS + mTLS`。

## 1. 主控侧必须先配置

主控机器现在已经在 `drf_admin/settings/dev.py` 里带了这组默认值：

```bash
PROBE_MQTT_WSS_URL=ws://127.0.0.1:8083/mqtt
PROBE_MQTT_USERNAME=probe_user
PROBE_MQTT_PASSWORD=probe_pass
PROBE_REGISTER_SHARED_TOKEN=change-this-token
PROBE_ALLOW_INSECURE_LOCAL_REGISTER=false
```

如果你的主控不是本机联调，而是公网 IP，请把 `PROBE_MQTT_WSS_URL` 改成：

```bash
ws://<主控公网IP>:8083/mqtt
```

如果你用 `EMQX`，还要在 broker 里创建同名用户名密码。

## 2. 探针侧准备

目录里已经放了一份可直接编辑的 `.env`，也保留了 `.env.example` 模板。

如果你想从模板重新生成：

```bash
cd deploy/probe-agent
cp .env.example .env
```

至少改这几个值：

- `PROBE_AGENT_CODE`
- `PROBE_AGENT_PUBLIC_IP`
- `PROBE_CONTROLLER_REGISTER_URL`
- `PROBE_REGISTER_TOKEN`

`PROBE_REGISTER_TOKEN` 必须和主控 `PROBE_REGISTER_SHARED_TOKEN` 一致。

## 3. 启动

```bash
cd deploy/probe-agent
docker compose up -d --build
```

查看日志：

```bash
docker compose logs -f
```

## 4. 验证

启动成功后，主控接口里应该能看到：

- `GET /api/netprobe/agents`
- 页面 `/network-probe/agents`

探针应显示：

- `status = online`
- `transport = mqtt`
- `node.isSchedulable = true`

## 5. 说明

- 镜像已经内置 `ping / traceroute / mtr`
- `docker compose` 已加 `NET_RAW`，否则 `ping/mtr` 无法工作
- 这套镜像默认从仓库根目录构建

## 6. 切回安全模式

拿到域名和证书后，改回：

- `PROBE_CONTROLLER_REGISTER_URL=https://...`
- `PROBE_VERIFY_TLS=true`
- 主控 `PROBE_MQTT_WSS_URL=wss://...`
- 配置 `PROBE_CA_CERT / PROBE_CLIENT_CERT / PROBE_CLIENT_KEY`
