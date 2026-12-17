#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# 本地配置（数据库口令、令牌等凭据）放在仓库根目录的 .env，已被 .gitignore 忽略，模板见 .env.example
if [[ -f "${ROOT_DIR}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT_DIR}/.env"
  set +a
fi
LOG_DIR="${ROOT_DIR}/run_logs"
LOCK_FILE="${LOG_DIR}/ensure_remote_stack.lock"
GUARD_DISABLE_FILE="${LOG_DIR}/remote_guard.disabled"
HOST_PYTHON="${HOST_PYTHON:-python3}"
VENV_PY="${ROOT_DIR}/.venv/bin/python"
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
PUBLIC_HOST="${PUBLIC_HOST:-}"  # 对外地址，在 .env 里配置
REGISTER_TOKEN="${PROBE_REGISTER_SHARED_TOKEN:-}"
CELERY_WORKER_NAME="${CELERY_WORKER_NAME:-remote-demo}"
PROBE_AGENT_CONTAINER="${PROBE_AGENT_CONTAINER:-probe-agent}"
# 健康检查连续失败多少次才重启（guard 每分钟跑一次），避免一次抖动就重启
UNHEALTHY_STREAK="${UNHEALTHY_STREAK:-3}"
# celery inspect ping 等待回复的秒数
CELERY_PING_TIMEOUT="${CELERY_PING_TIMEOUT:-5}"
# beat 日志超过这么多分钟没有新内容就视为卡死（当前周期任务最密 3 分钟写一行日志）
BEAT_LOG_STALE_MINUTES="${BEAT_LOG_STALE_MINUTES:-10}"

mkdir -p "${LOG_DIR}"
mkdir -p "${ROOT_DIR}/run_logs/dns-threat-lab"

exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
  exit 0
fi

if [[ -f "${GUARD_DISABLE_FILE}" ]]; then
  echo "[guard] disabled"
  exit 0
fi

cd "${ROOT_DIR}"

if [[ -x "${VENV_PY}" ]]; then
  HOST_PYTHON="${VENV_PY}"
fi

export DJANGO_SETTINGS_MODULE=drf_admin.settings.dev
export PYTHONPATH="${ROOT_DIR}/drf_admin/apps${PYTHONPATH:+:${PYTHONPATH}}"
export ALLOWED_HOSTS="${ALLOWED_HOSTS:-127.0.0.1,localhost,host.docker.internal${PUBLIC_HOST:+,${PUBLIC_HOST}}}"
export PROBE_REGISTER_SHARED_TOKEN="${REGISTER_TOKEN}"
export PROBE_ALLOW_INSECURE_LOCAL_REGISTER="${PROBE_ALLOW_INSECURE_LOCAL_REGISTER:-false}"
export PROBE_MQTT_USERNAME="${PROBE_MQTT_USERNAME:-}"
export PROBE_MQTT_PASSWORD="${PROBE_MQTT_PASSWORD:-}"
export PROBE_MQTT_WSS_URL="${PROBE_MQTT_WSS_URL:-ws://127.0.0.1:8083/mqtt}"
export PROBE_MQTT_PUBLIC_WSS_URL="${PROBE_MQTT_PUBLIC_WSS_URL:-ws://${PUBLIC_HOST}:8083/mqtt}"
export PROBE_AGENT_CODE="${PROBE_AGENT_CODE:-probe-public-001}"
export PROBE_AGENT_VERSION="${PROBE_AGENT_VERSION:-0.1.0}"
export PROBE_AGENT_REGION="${PROBE_AGENT_REGION:-global}"
export PROBE_AGENT_RUNTIME="${PROBE_AGENT_RUNTIME:-linux-docker}"
export PROBE_AGENT_PUBLIC_IP="${PROBE_AGENT_PUBLIC_IP:-${PUBLIC_HOST}}"
export PROBE_AGENT_HOST="${PROBE_AGENT_HOST:-host.docker.internal}"
export PROBE_AGENT_CLIENT_ID="${PROBE_AGENT_CLIENT_ID:-probe-public-001}"
export PROBE_CONTROLLER_REGISTER_URL="${PROBE_CONTROLLER_REGISTER_URL:-http://${PUBLIC_HOST}:${BACKEND_PORT}/api/probe-agents/register}"
export PROBE_REGISTER_TOKEN="${PROBE_REGISTER_TOKEN:-${REGISTER_TOKEN}}"
export PROBE_VERIFY_TLS="${PROBE_VERIFY_TLS:-false}"

pid_matches() {
  local pid_file="$1"
  local expected="$2"
  local pid
  local args

  [[ -f "${pid_file}" ]] || return 1
  pid="$(tr -d '[:space:]' < "${pid_file}")"
  [[ -n "${pid}" ]] || return 1
  kill -0 "${pid}" 2>/dev/null || return 1
  args="$(ps -p "${pid}" -o args= 2>/dev/null || true)"
  [[ "${args}" == *"${expected}"* ]]
}

find_pid_by_expected() {
  local expected="$1"
  local pid
  local args

  ps -eo pid=,args= | while read -r pid args; do
    [[ "${pid}" != "$$" ]] || continue
    [[ "${args}" == *"${expected}"* ]] || continue
    echo "${pid}"
    return 0
  done
}

http_ok() {
  local url="$1"
  local status

  status="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "${url}" || true)"
  [[ "${status}" =~ ^[0-9]{3}$ ]] && (( status >= 200 && status < 500 ))
}

stop_pidfile_proc() {
  local pid_file="$1"
  local pid
  local children
  local waited=0

  [[ -f "${pid_file}" ]] || return 0
  pid="$(tr -d '[:space:]' < "${pid_file}")"
  if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
    # celery 的 prefork 子进程也要一起停：broker 连接坏掉时主进程的 warm shutdown 会卡在等子进程上
    children="$(pgrep -P "${pid}" 2>/dev/null || true)"
    kill ${pid} ${children} 2>/dev/null || true
    while kill -0 "${pid}" 2>/dev/null && (( waited < 20 )); do
      sleep 0.5
      waited=$((waited + 1))
    done
    kill -9 ${pid} ${children} 2>/dev/null || true
  fi
  rm -f "${pid_file}"
}

wait_for_http() {
  local url="$1"
  local retries="${2:-10}"
  local delay="${3:-2}"
  local attempt

  for ((attempt = 1; attempt <= retries; attempt += 1)); do
    if http_ok "${url}"; then
      return 0
    fi
    sleep "${delay}"
  done
  return 1
}

# ---- 存活检测 -----------------------------------------------------------------
# 10-09 的教训：worker/beat 进程都在，但到远端 broker 的连接已是半开，进程永远阻塞在读写上，
# 不报错也不退出。只看 PID 不够，得问一句"还在干活吗"。

# 健康检查失败时记一次，连续 UNHEALTHY_STREAK 次才返回非 0（不健康）；通过则清零并返回 0
record_health() {
  local name="$1"
  local ok="$2"
  local count_file="${LOG_DIR}/unhealthy.${name}.count"
  local count=0

  if [[ "${ok}" == "1" ]]; then
    rm -f "${count_file}"
    return 0
  fi
  if [[ -f "${count_file}" ]]; then
    count="$(tr -d '[:space:]' < "${count_file}" 2>/dev/null || true)"
    [[ "${count}" =~ ^[0-9]+$ ]] || count=0
  fi
  count=$((count + 1))
  echo "${count}" > "${count_file}"
  echo "[guard] ${name} check failed (${count}/${UNHEALTHY_STREAK})"
  if (( count >= UNHEALTHY_STREAK )); then
    return 1
  fi
  return 0
}

# 主 worker 和探针共用一次 ping：向 broker 上所有 worker 广播，记下回复 pong 的节点名。
# broker 本身连不上时返回 1：这时谁死谁活无从判断，本轮跳过，不记失败。
PING_REPLIES=""
PING_STATE="pending"

load_ping_replies() {
  local out

  case "${PING_STATE}" in
    ready) return 0 ;;
    unreachable) return 1 ;;
  esac
  out="$(cd "${ROOT_DIR}" && "${HOST_PYTHON}" -m celery -A celery_tasks.main inspect ping --timeout "${CELERY_PING_TIMEOUT}" 2>&1 || true)"
  if ! grep -qE "pong|No nodes replied" <<< "${out}"; then
    PING_STATE="unreachable"
    return 1
  fi
  PING_REPLIES="$(awk '/^-> /{node=$2} /[[:space:]]pong/{print node}' <<< "${out}" | tr -d ':')"
  PING_STATE="ready"
}

node_replied() {
  awk -v prefix="$1" 'index($0, prefix) == 1 {found=1} END {exit found ? 0 : 1}' <<< "${PING_REPLIES}"
}

liveness_celery_worker() {
  load_ping_replies || return 0
  node_replied "${CELERY_WORKER_NAME}@"
}

# beat 没有 ping 可问，看日志：每次调度都会写一行，长时间没有新内容说明卡在 broker 读写上了
liveness_celery_beat() {
  [[ -n "$(find "${LOG_DIR}/celery-beat.log" -mmin -"${BEAT_LOG_STALE_MINUTES}" 2>/dev/null)" ]]
}

# 存活检查：有 health_url 的先过 HTTP；再跑组件专属检查（liveness_<name>，没有定义就跳过）。
# 任一项不过都记一次失败，连续 UNHEALTHY_STREAK 次才返回不健康。
proc_is_healthy() {
  local name="$1"
  local health_url="$2"
  local ok=1

  if [[ -n "${health_url}" ]] && ! http_ok "${health_url}"; then
    ok=0
  fi
  if declare -F "liveness_${name//-/_}" >/dev/null 2>&1; then
    "liveness_${name//-/_}" || ok=0
  fi
  record_health "${name}" "${ok}"
}

start_proc() {
  local name="$1"
  local pid_file="$2"
  local log_file="$3"
  shift 3

  nohup "$@" >> "${log_file}" 2>&1 9>&- &
  echo $! > "${pid_file}"
  sleep 2
  if ! kill -0 "$(cat "${pid_file}")" 2>/dev/null; then
    echo "[guard] ${name} exited early, inspect ${log_file}" >&2
    return 1
  fi
  echo "[guard] ${name} started pid=$(cat "${pid_file}")"
}

ensure_proc() {
  local name="$1"
  local pid_file="$2"
  local log_file="$3"
  local expected="$4"
  local health_url="$5"
  shift 5

  if pid_matches "${pid_file}" "${expected}"; then
    if proc_is_healthy "${name}" "${health_url}"; then
      echo "[guard] ${name} healthy"
      return 0
    fi
    echo "[guard] ${name} unhealthy, restarting"
  else
    local existing_pid
    existing_pid="$(find_pid_by_expected "${expected}" | head -n 1)"
    if [[ -n "${existing_pid}" ]]; then
      echo "${existing_pid}" > "${pid_file}"
      if proc_is_healthy "${name}" "${health_url}"; then
        echo "[guard] ${name} healthy pid=${existing_pid}"
        return 0
      fi
      echo "[guard] ${name} existing pid=${existing_pid} unhealthy, restarting"
    else
      echo "[guard] ${name} missing, starting"
    fi
  fi

  stop_pidfile_proc "${pid_file}"
  rm -f "${LOG_DIR}/unhealthy.${name}.count"
  start_proc "${name}" "${pid_file}" "${log_file}" "$@"
  if [[ -n "${health_url}" ]] && ! wait_for_http "${health_url}"; then
    echo "[guard] ${name} health check failed" >&2
    return 1
  fi
}

# 探针容器靠 docker 的 restart 策略保活，但那只管"进程退出"，不管"活着却不消费"。
# 它的 celery worker 和主 worker 共用同一次 ping 的结果。
ensure_probe_agent() {
  local name="probe-agent"

  if [[ "$(docker inspect -f '{{.State.Running}}' "${PROBE_AGENT_CONTAINER}" 2>/dev/null)" != "true" ]]; then
    return 0
  fi
  load_ping_replies || return 0
  if node_replied "probe-agent-${PROBE_AGENT_CODE}@"; then
    record_health "${name}" 1
    echo "[guard] ${name} healthy"
    return 0
  fi
  if record_health "${name}" 0; then
    return 0
  fi
  echo "[guard] ${name} worker not consuming, restarting container"
  rm -f "${LOG_DIR}/unhealthy.${name}.count"
  docker restart "${PROBE_AGENT_CONTAINER}" >/dev/null 2>&1 || echo "[guard] ${name} restart failed" >&2
}

ensure_dns_lab_network() {
  if docker network inspect domain-risk-dnslab >/dev/null 2>&1; then
    return 0
  fi
  docker network create --driver bridge --subnet 10.250.30.0/24 --ip-range 10.250.30.128/25 domain-risk-dnslab >/dev/null 2>&1 || true
}

ensure_docker_stack() {
  if ! command -v docker >/dev/null 2>&1; then
    return 0
  fi
  ensure_dns_lab_network
  docker compose -f "${ROOT_DIR}/deploy/dns-threat-lab/docker-compose.yml" up -d >/dev/null 2>&1 || true
  docker compose -f "${ROOT_DIR}/deploy/mqtt-probe/docker-compose.yml" up -d emqx mqtt-bridge >/dev/null 2>&1 || true
  docker compose -f "${ROOT_DIR}/deploy/probe-agent/docker-compose.yml" up -d >/dev/null 2>&1 || true
}

ensure_docker_stack

ensure_proc \
  "backend" \
  "${LOG_DIR}/backend.pid" \
  "${LOG_DIR}/backend.log" \
  "deploy/remote/serve_backend.py --host 0.0.0.0 --port ${BACKEND_PORT} --settings drf_admin.settings.dev" \
  "http://127.0.0.1:${BACKEND_PORT}/api/netprobe/meta" \
  "${HOST_PYTHON}" "${ROOT_DIR}/deploy/remote/serve_backend.py" --host 0.0.0.0 --port "${BACKEND_PORT}" --settings drf_admin.settings.dev

ensure_proc \
  "celery-worker" \
  "${LOG_DIR}/celery-worker.pid" \
  "${LOG_DIR}/celery-worker.log" \
  "celery -A celery_tasks.main worker" \
  "" \
  "${HOST_PYTHON}" -m celery -A celery_tasks.main worker --loglevel=INFO --pool="${CELERY_WORKER_POOL:-prefork}" --concurrency="${CELERY_WORKER_CONCURRENCY:-8}" -n "${CELERY_WORKER_NAME}@%h" -Q netprobe_default,node_1,node_2

ensure_proc \
  "celery-beat" \
  "${LOG_DIR}/celery-beat.pid" \
  "${LOG_DIR}/celery-beat.log" \
  "celery -A celery_tasks.main beat" \
  "" \
  "${HOST_PYTHON}" -m celery -A celery_tasks.main beat --loglevel=INFO --schedule="${LOG_DIR}/celerybeat-schedule.remote"

ensure_probe_agent

ensure_proc \
  "frontend" \
  "${LOG_DIR}/frontend.pid" \
  "${LOG_DIR}/frontend.log" \
  "deploy/remote/serve_frontend_node.mjs --root ${ROOT_DIR}/frontend/dist --host 0.0.0.0 --port ${FRONTEND_PORT}" \
  "http://127.0.0.1:${FRONTEND_PORT}/api/netprobe/meta" \
  node "${ROOT_DIR}/deploy/remote/serve_frontend_node.mjs" --root "${ROOT_DIR}/frontend/dist" --host 0.0.0.0 --port "${FRONTEND_PORT}" --api-proxy "http://127.0.0.1:${BACKEND_PORT}"
