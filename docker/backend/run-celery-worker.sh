#!/usr/bin/env bash
set -euo pipefail

cd /app
exec python -m celery -A celery_tasks.main worker \
  --loglevel="${CELERY_WORKER_LOG_LEVEL:-INFO}" \
  --pool="${CELERY_WORKER_POOL:-prefork}" \
  --concurrency="${CELERY_WORKER_CONCURRENCY:-4}" \
  -n "${CELERY_WORKER_NAME:-worker}@%h" \
  -Q "${CELERY_QUEUES:-netprobe_default,node_1,node_2}"
