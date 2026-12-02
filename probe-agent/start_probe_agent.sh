#!/usr/bin/env bash
set -euo pipefail

CELERY_QUEUE="${PROBE_AGENT_CELERY_QUEUE:-probe-agent-${PROBE_AGENT_CODE:-probe-agent-001}}"
CELERY_POOL="${PROBE_AGENT_CELERY_POOL:-prefork}"
CELERY_CONCURRENCY="${PROBE_AGENT_CELERY_CONCURRENCY:-${PROBE_AGENT_STEP_WORKERS:-32}}"
CELERY_LOG_LEVEL="${PROBE_AGENT_CELERY_LOG_LEVEL:-INFO}"
CELERY_HOSTNAME="${PROBE_AGENT_CELERY_HOSTNAME:-probe-agent-${PROBE_AGENT_CODE:-probe-agent-001}@%h}"

python -m celery -A probe_agent.celery_app worker \
  --loglevel="${CELERY_LOG_LEVEL}" \
  --pool="${CELERY_POOL}" \
  --concurrency="${CELERY_CONCURRENCY}" \
  -Q "${CELERY_QUEUE}" \
  -n "${CELERY_HOSTNAME}" &
CELERY_PID=$!

sleep 3
if ! kill -0 "${CELERY_PID}" 2>/dev/null; then
  wait "${CELERY_PID}"
fi

cleanup() {
  kill "${CELERY_PID}" 2>/dev/null || true
  kill "${RUNTIME_PID:-}" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

python -m probe_agent.main &
RUNTIME_PID=$!

wait -n "${CELERY_PID}" "${RUNTIME_PID}"
STATUS=$?
exit "${STATUS}"
