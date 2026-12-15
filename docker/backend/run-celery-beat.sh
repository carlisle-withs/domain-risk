#!/usr/bin/env bash
set -euo pipefail

cd /app
exec python -m celery -A celery_tasks.main beat \
  --loglevel="${CELERY_BEAT_LOG_LEVEL:-INFO}" \
  --schedule=/tmp/celerybeat-schedule
