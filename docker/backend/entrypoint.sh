#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${DB_HOST:-}" ]]; then
  echo "waiting for mysql at ${DB_HOST}:${DB_PORT:-3306}"
  until nc -z "${DB_HOST}" "${DB_PORT:-3306}"; do
    sleep 2
  done
fi

if [[ -n "${REDIS_HOST:-}" && "${SKIP_REDIS_WAIT:-false}" != "true" ]]; then
  echo "waiting for redis at ${REDIS_HOST}:${REDIS_PORT:-6379}"
  until nc -z "${REDIS_HOST}" "${REDIS_PORT:-6379}"; do
    sleep 2
  done
fi

exec "$@"
