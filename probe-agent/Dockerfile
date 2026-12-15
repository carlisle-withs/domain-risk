FROM python:3.8-slim

WORKDIR /app

RUN apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=3 update \
    && apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends \
        ca-certificates \
        iputils-ping \
        traceroute \
        mtr-tiny \
    && rm -rf /var/lib/apt/lists/*

# 独立构建探针镜像，不再依赖本地先打好的 mqtt-probe-mqtt-bridge 标签。
COPY deploy/mqtt-probe/requirements.bridge.txt /tmp/requirements.bridge.txt
COPY probe-agent/requirements.txt /tmp/probe-agent-requirements.txt
RUN python -m pip install --no-cache-dir \
        -r /tmp/requirements.bridge.txt \
        -r /tmp/probe-agent-requirements.txt

COPY . /app

ENV PYTHONPATH=/app/drf_admin/apps:/app/probe-agent \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=drf_admin.settings.mqtt_bridge

RUN chmod +x /app/probe-agent/start_probe_agent.sh

CMD ["/app/probe-agent/start_probe_agent.sh"]
