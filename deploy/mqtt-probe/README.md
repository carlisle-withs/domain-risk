# MQTT Bridge Deploy

## Local Docker Test

1. Start EMQX:
   `docker compose -f deploy/mqtt-probe/docker-compose.yml up -d emqx`
2. Start Django controller on host:
   `.\.venv\Scripts\python.exe manage.py runserver 0.0.0.0:8000 --noreload`
3. Copy bridge env:
   `Copy-Item deploy/mqtt-probe/.env.example deploy/mqtt-probe/.env`
4. Adjust `.env` for local test:
   `PROBE_MQTT_WSS_URL=ws://emqx:8083/mqtt`
   `PROBE_MQTT_PUBLIC_WSS_URL=ws://host.docker.internal:8083/mqtt`
   `PROBE_REGISTER_SHARED_TOKEN=change-this-token`
   `PROBE_ALLOW_INSECURE_LOCAL_REGISTER=true`
5. Start bridge:
   `docker compose -f deploy/mqtt-probe/docker-compose.yml up -d mqtt-bridge`
6. Start probe:
   `docker compose -f deploy/probe-agent/docker-compose.yml up -d --build`

## Public Controller

1. Open firewall:
   `8000/tcp` for controller HTTP API
   `8083/tcp` for MQTT over WS
   `18083/tcp` only if you need EMQX dashboard
2. Prepare bridge env:
   `cp deploy/mqtt-probe/.env.example deploy/mqtt-probe/.env`
3. Set `.env`:
   `MYSQL_HOST=<controller-db-host>`
   `MYSQL_PORT=3306`
   `MYSQL_DATABASE=dns`
   `MYSQL_USER=dns`
   `MYSQL_PASSWORD=<db-password>`
   `PROBE_MQTT_WSS_URL=ws://emqx:8083/mqtt`
   `PROBE_MQTT_PUBLIC_WSS_URL=ws://<controller-public-ip>:8083/mqtt`
   `PROBE_REGISTER_SHARED_TOKEN=<shared-token>`
4. Start broker and bridge:
   `docker compose -f deploy/mqtt-probe/docker-compose.yml up -d emqx mqtt-bridge`
5. Start controller web/worker/beat on host:
   `export PROBE_MQTT_WSS_URL=ws://127.0.0.1:8083/mqtt`
   `export PROBE_MQTT_PUBLIC_WSS_URL=ws://<controller-public-ip>:8083/mqtt`
   `export PROBE_REGISTER_SHARED_TOKEN=<shared-token>`
   `python manage.py runserver 0.0.0.0:8000 --noreload`
   `celery -A celery_tasks.main worker -l info -Q netprobe_default,node_1,node_2`
   `celery -A celery_tasks.main beat -l info`

## Public Probe

1. Copy probe env:
   `cp deploy/probe-agent/.env.example deploy/probe-agent/.env`
2. Set probe `.env`:
   `PROBE_CONTROLLER_REGISTER_URL=http://<controller-public-ip>:8000/api/probe-agents/register`
   `PROBE_REGISTER_TOKEN=<shared-token>`
   `PROBE_AGENT_PUBLIC_IP=<probe-public-ip>`
3. Start probe:
   `docker compose -f deploy/probe-agent/docker-compose.yml up -d --build`
