FROM mqtt-probe-mqtt-bridge

WORKDIR /app

COPY probe-agent/requirements.txt /tmp/probe-agent-requirements.txt

RUN apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=3 update \
    && apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends \
        ca-certificates \
        iputils-ping \
        traceroute \
        mtr-tiny \
    && python -m pip install --no-cache-dir -r /tmp/probe-agent-requirements.txt \
    && rm -rf /var/lib/apt/lists/*

COPY . /app

ENV PYTHONPATH=/app/drf_admin/apps:/app/probe-agent
ENV PYTHONUNBUFFERED=1

RUN chmod +x /app/probe-agent/start_probe_agent.sh

CMD ["/app/probe-agent/start_probe_agent.sh"]
