FROM node:20-bookworm-slim AS report-builder

WORKDIR /app

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# PDF 报告渲染依赖：root package.json 只包含 playwright
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
    && ./node_modules/.bin/playwright install chromium \
    && rm -rf /root/.npm

FROM python:3.10-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        default-libmysqlclient-dev \
        pkg-config \
        default-mysql-client \
        curl \
        ca-certificates \
        gnupg \
        netcat-openbsd \
        iputils-ping \
        traceroute \
        mtr-tiny \
    && rm -rf /var/lib/apt/lists/*

# 后端容器需要调用 `docker compose` 启停 DNS 威胁靶场（通过挂载宿主机 docker.sock）。
RUN install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable" > /etc/apt/sources.list.d/docker.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends docker-ce-cli docker-compose-plugin docker-buildx-plugin \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
# drf_yasg 依赖 pkg_resources（setuptools 81 起已移除），固定 setuptools 版本
RUN pip install --upgrade pip wheel "setuptools<81" \
    && pip install -r /app/requirements.txt

COPY --from=report-builder /usr/local/bin/node /usr/local/bin/node
COPY --from=report-builder /app/node_modules /app/node_modules
COPY --from=report-builder /ms-playwright /ms-playwright
RUN node /app/node_modules/playwright/cli.js install-deps chromium \
    && apt-get install -y --no-install-recommends fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*

COPY manage.py /app/manage.py
COPY drf_admin /app/drf_admin
COPY celery_tasks /app/celery_tasks
COPY deploy /app/deploy
COPY probe-agent /app/probe-agent
COPY china_top_30000_domains.txt /app/china_top_30000_domains.txt

COPY docker/backend/entrypoint.sh /app/docker/backend/entrypoint.sh
COPY docker/backend/run-backend.sh /app/docker/backend/run-backend.sh
COPY docker/backend/run-celery-worker.sh /app/docker/backend/run-celery-worker.sh
COPY docker/backend/run-celery-beat.sh /app/docker/backend/run-celery-beat.sh
RUN chmod +x /app/docker/backend/*.sh

ENV DJANGO_SETTINGS_MODULE=drf_admin.settings.dev \
    PYTHONPATH=/app/drf_admin/apps

EXPOSE 8000

ENTRYPOINT ["/app/docker/backend/entrypoint.sh"]
CMD ["/app/docker/backend/run-backend.sh"]
