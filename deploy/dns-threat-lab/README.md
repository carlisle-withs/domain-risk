# DNS Threat Lab

## Local smoke flow

1. 启动 Django:
   `python manage.py runserver 0.0.0.0:8000 --settings drf_admin.settings.test_sqlite`
2. 登录前端后打开:
   `/network-probe/dns-threat`
3. 在页面里点 `启动环境`，或直接：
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
