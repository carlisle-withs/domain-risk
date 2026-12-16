# DNS Threat Lab

## Local smoke flow

1. 启动 Django:
   `python manage.py runserver 0.0.0.0:8000 --settings drf_admin.settings.test_sqlite`
2. 登录前端后打开:
   `/network-probe/dns-threat`
3. 在页面里点 `启动环境`，或直接：
   `docker network inspect domain-risk-dnslab >/dev/null 2>&1 || docker network create --driver bridge --subnet 10.250.30.0/24 --ip-range 10.250.30.128/25 domain-risk-dnslab`
   `docker compose -f deploy/dns-threat-lab/docker-compose.yml up -d --build`
4. 验证代表样例：
   `dig @127.0.0.1 -p 8053 www.normal-0001.test A`
   `dig @127.0.0.1 -p 8053 any.unreach-0001.test A`
   `dig @127.0.0.1 -p 8053 any.no-service-0001.test A`
   `dig @127.0.0.1 -p 8053 www.refused-0001.test A`
   `dig @127.0.0.1 -p 8053 ns1.ns-ip-0001.test A`
   `dig @127.0.0.1 -p 8053 www.rebind-0001.test A`
   `dig @127.0.0.1 -p 8053 axfr-0001.test AXFR +tcp`
   `dig @127.0.0.1 -p 8053 demo.wildcard-0001.test A`
5. 停止环境：
   `docker compose -f deploy/dns-threat-lab/docker-compose.yml down --remove-orphans`

## 容器内调用说明

根目录 `docker-compose.yml` 启动时，后端 / celery-worker 容器会通过挂载的 `docker.sock` 调用本目录的 compose。此时 compose 会传入宿主机绝对路径：

- `DNSLAB_RUNTIME_MOUNT`：宿主机 `deploy/dns-threat-lab/runtime`
- `DNSLAB_LOG_MOUNT`：宿主机 `run_logs/dns-threat-lab`

直接在本机使用本 compose 时不设置这两个变量即可，默认仍使用相对路径。
