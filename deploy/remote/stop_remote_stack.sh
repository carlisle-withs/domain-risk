#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG_DIR="${ROOT_DIR}/run_logs"
GUARD_DISABLE_FILE="${LOG_DIR}/remote_guard.disabled"

mkdir -p "${LOG_DIR}"
touch "${GUARD_DISABLE_FILE}"

stop_host_proc() {
  local name="$1"
  local pid_file="$2"

  if [[ ! -f "${pid_file}" ]]; then
    echo "[stop-remote] ${name} pid file missing"
    return
  fi

  local pid
  pid="$(cat "${pid_file}")"
  if kill -0 "${pid}" 2>/dev/null; then
    kill "${pid}" || true
    sleep 1
    if kill -0 "${pid}" 2>/dev/null; then
      kill -9 "${pid}" || true
    fi
    echo "[stop-remote] ${name} stopped"
  else
    echo "[stop-remote] ${name} already stopped"
  fi
  rm -f "${pid_file}"
}

stop_host_proc "frontend" "${LOG_DIR}/frontend.pid"
stop_host_proc "celery-beat" "${LOG_DIR}/celery-beat.pid"
stop_host_proc "celery-worker" "${LOG_DIR}/celery-worker.pid"
stop_host_proc "backend" "${LOG_DIR}/backend.pid"

docker compose -f "${ROOT_DIR}/deploy/probe-agent/docker-compose.yml" down || true
docker compose -f "${ROOT_DIR}/deploy/mqtt-probe/docker-compose.yml" down || true
docker compose -f "${ROOT_DIR}/deploy/dns-threat-lab/docker-compose.yml" down || true

echo "[stop-remote] stack stopped"
