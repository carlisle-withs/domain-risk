FROM python:3.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        default-libmysqlclient-dev \
        pkg-config \
        default-mysql-client \
        curl \
        netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --upgrade pip setuptools wheel \
    && pip install -r /app/requirements.txt

COPY manage.py /app/manage.py
COPY drf_admin /app/drf_admin
COPY celery_tasks /app/celery_tasks
COPY deploy /app/deploy
COPY probe-agent /app/probe-agent
COPY check_lab.py /app/check_lab.py
COPY china_top_30000_domains.txt /app/china_top_30000_domains.txt

COPY migration_bundle/docker/scripts/entrypoint.sh /app/migration_bundle/docker/scripts/entrypoint.sh
COPY migration_bundle/docker/scripts/run_backend.sh /app/migration_bundle/docker/scripts/run_backend.sh
COPY migration_bundle/docker/scripts/run_celery_worker.sh /app/migration_bundle/docker/scripts/run_celery_worker.sh
COPY migration_bundle/docker/scripts/run_celery_beat.sh /app/migration_bundle/docker/scripts/run_celery_beat.sh

RUN chmod +x /app/migration_bundle/docker/scripts/*.sh

ENV DJANGO_SETTINGS_MODULE=drf_admin.settings.dev \
    PYTHONPATH=/app/drf_admin/apps

ENTRYPOINT ["/app/migration_bundle/docker/scripts/entrypoint.sh"]
CMD ["/app/migration_bundle/docker/scripts/run_backend.sh"]
