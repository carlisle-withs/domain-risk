#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG_DIR="${ROOT_DIR}/run_logs"

show_pid() {
  local name="$1"
  local pid_file="$2"

  if [[ -f "${pid_file}" ]] && kill -0 "$(cat "${pid_file}")" 2>/dev/null; then
    echo "${name}: running (pid=$(cat "${pid_file}"))"
  else
    echo "${name}: stopped"
  fi
}

show_pid "backend" "${LOG_DIR}/backend.pid"
show_pid "celery-worker" "${LOG_DIR}/celery-worker.pid"
show_pid "celery-beat" "${LOG_DIR}/celery-beat.pid"
show_pid "frontend" "${LOG_DIR}/frontend.pid"

echo "--- docker ---"
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' | grep -E 'emqx|mqtt-bridge|probe-agent|resolver|blackhole|malicious|rebind|no-service|query' || true
