#!/usr/bin/env bash
set -euo pipefail

cd /app
exec python -m celery -A celery_tasks.main worker --loglevel=INFO --pool="${CELERY_WORKER_POOL:-prefork}" --concurrency="${CELERY_WORKER_CONCURRENCY:-4}" -n "migration-worker@%h" -Q "${CELERY_QUEUES:-netprobe_default,node_1,node_2}"
