#!/usr/bin/env bash
set -euo pipefail

cd /app
python manage.py migrate --noinput
python manage.py collectstatic --noinput
exec python deploy/remote/serve_backend.py \
  --host 0.0.0.0 \
  --port 8000 \
  --settings "${DJANGO_SETTINGS_MODULE:-drf_admin.settings.dev}"
