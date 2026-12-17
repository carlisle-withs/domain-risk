#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# 本地配置（数据库口令、令牌等凭据）放在仓库根目录的 .env，已被 .gitignore 忽略，模板见 .env.example。
# 必须在下面各变量取默认值之前加载，.env 里的值才能生效。
if [[ -f "${ROOT_DIR}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT_DIR}/.env"
  set +a
fi
LOG_DIR="${ROOT_DIR}/run_logs"
GUARD_DISABLE_FILE="${LOG_DIR}/remote_guard.disabled"
VENV_PY="${ROOT_DIR}/.venv/bin/python"
HOST_PYTHON="${HOST_PYTHON:-python3}"
PUBLIC_HOST="${PUBLIC_HOST:-}"  # 对外地址，在 .env 里配置
REGISTER_TOKEN="${PROBE_REGISTER_SHARED_TOKEN:-}"
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
SKIP_DOCKER_COMPONENTS="${SKIP_DOCKER_COMPONENTS:-false}"
CELERY_WORKER_POOL="${CELERY_WORKER_POOL:-prefork}"
CELERY_WORKER_CONCURRENCY="${CELERY_WORKER_CONCURRENCY:-8}"
LOCAL_CELERY_REDIS_PORT="${LOCAL_CELERY_REDIS_PORT:-6380}"
CELERY_BROKER_URL="${CELERY_BROKER_URL:-}"  # 必须在 .env 里配置（含口令的完整 URL）
CELERY_RESULT_BACKEND="${CELERY_RESULT_BACKEND:-django-db}"
RESTART_EXISTING_PROCS="${RESTART_EXISTING_PROCS:-true}"
PROBE_JOB_CHUNK_SIZE="${PROBE_JOB_CHUNK_SIZE:-128}"
PROBE_AGENT_MAX_INFLIGHT_JOBS="${PROBE_AGENT_MAX_INFLIGHT_JOBS:-128}"
PROBE_AGENT_JOB_WORKERS="${PROBE_AGENT_JOB_WORKERS:-32}"
PROBE_AGENT_STEP_WORKERS="${PROBE_AGENT_STEP_WORKERS:-8}"
PROBE_AGENT_JOB_QUEUE_SIZE="${PROBE_AGENT_JOB_QUEUE_SIZE:-256}"
PROBE_AGENT_EXECUTION_BACKEND="${PROBE_AGENT_EXECUTION_BACKEND:-celery}"
PROBE_AGENT_CELERY_POOL="${PROBE_AGENT_CELERY_POOL:-prefork}"
PROBE_AGENT_CELERY_CONCURRENCY="${PROBE_AGENT_CELERY_CONCURRENCY:-32}"
PROBE_AGENT_CELERY_TASK_TIMEOUT="${PROBE_AGENT_CELERY_TASK_TIMEOUT:-60}"
PROBE_AGENT_CELERY_PREFETCH_MULTIPLIER="${PROBE_AGENT_CELERY_PREFETCH_MULTIPLIER:-1}"
PROBE_AGENT_CELERY_BROKER_URL="${PROBE_AGENT_CELERY_BROKER_URL:-${CELERY_BROKER_URL}}"
PROBE_AGENT_CELERY_RESULT_BACKEND="${PROBE_AGENT_CELERY_RESULT_BACKEND:-${PROBE_AGENT_CELERY_BROKER_URL}}"
PROBE_MQTT_PUBLISH_BATCH_SIZE="${PROBE_MQTT_PUBLISH_BATCH_SIZE:-128}"
PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS="${PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS:-0.02}"
PROBE_MQTT_RESULT_WORKERS="${PROBE_MQTT_RESULT_WORKERS:-8}"
PROBE_MQTT_RESULT_QUEUE_SIZE="${PROBE_MQTT_RESULT_QUEUE_SIZE:-4096}"
NETPROBE_BATCH_EXECUTION_MODE="${NETPROBE_BATCH_EXECUTION_MODE:-mixed}"
NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND="${NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND:-celery}"
NETPROBE_BATCH_LOCAL_MAX_WORKERS="${NETPROBE_BATCH_LOCAL_MAX_WORKERS:-256}"
NETPROBE_BATCH_RESULT_FLUSH_SIZE="${NETPROBE_BATCH_RESULT_FLUSH_SIZE:-1000}"
NETPROBE_SINGLE_EXECUTION_MODE="${NETPROBE_SINGLE_EXECUTION_MODE:-remote}"
NETPROBE_BATCH_REMOTE_NODE_WEIGHT="${NETPROBE_BATCH_REMOTE_NODE_WEIGHT:-64}"
NETPROBE_BATCH_LOCAL_NODE_WEIGHT="${NETPROBE_BATCH_LOCAL_NODE_WEIGHT:-64}"
DNSRISK_EXECUTION_MODE="${DNSRISK_EXECUTION_MODE:-mixed}"
DNSRISK_LOCAL_NODE_WEIGHT="${DNSRISK_LOCAL_NODE_WEIGHT:-64}"
DNSRISK_REMOTE_NODE_WEIGHT="${DNSRISK_REMOTE_NODE_WEIGHT:-64}"
DNSRISK_LOCAL_MAX_WORKERS="${DNSRISK_LOCAL_MAX_WORKERS:-64}"
DNSRISK_REMOTE_CHUNK_SIZE="${DNSRISK_REMOTE_CHUNK_SIZE:-64}"
DNSRISK_PROBE_TASK_TIMEOUT_SECONDS="${DNSRISK_PROBE_TASK_TIMEOUT_SECONDS:-180}"
DNSRISK_DISPATCH_MAX_WORKERS="${DNSRISK_DISPATCH_MAX_WORKERS:-32}"
DNSRISK_TRUST_BUILD_MAX_WORKERS="${DNSRISK_TRUST_BUILD_MAX_WORKERS:-2}"
DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE="${DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE:-100}"
DNSRISK_TRUST_REVIEW_BATCH_SIZE="${DNSRISK_TRUST_REVIEW_BATCH_SIZE:-100}"
DNSRISK_DISABLE_GLOBAL_MONITOR_BEAT="${DNSRISK_DISABLE_GLOBAL_MONITOR_BEAT:-true}"
PASSIVE_ALERTS_DB_NAME="${PASSIVE_ALERTS_DB_NAME:-dns_app_proxy}"
PASSIVE_ALERTS_DB_USER="${PASSIVE_ALERTS_DB_USER:-dns_app_proxy}"
PASSIVE_ALERTS_DB_PASSWORD="${PASSIVE_ALERTS_DB_PASSWORD:-}"
PASSIVE_ALERTS_DB_HOST="${PASSIVE_ALERTS_DB_HOST:-127.0.0.1}"
PASSIVE_ALERTS_DB_PORT="${PASSIVE_ALERTS_DB_PORT:-3306}"
# mqtt-bridge 容器连库用的口令，默认与主库相同
MYSQL_PASSWORD="${MYSQL_PASSWORD:-${DB_PASSWORD:-}}"
# mqtt-bridge 容器连库用的地址，默认与本机对外地址相同
MYSQL_HOST="${MYSQL_HOST:-${PUBLIC_HOST}}"

mkdir -p "${LOG_DIR}"
mkdir -p "${ROOT_DIR}/run_logs/dns-threat-lab"
rm -f "${GUARD_DISABLE_FILE}"
cd "${ROOT_DIR}"

if ! command -v "${HOST_PYTHON}" >/dev/null 2>&1; then
  echo "Python interpreter not found: ${HOST_PYTHON}" >&2
  exit 1
fi

if [[ -x "${VENV_PY}" ]]; then
  HOST_PYTHON="${VENV_PY}"
fi

if [[ ! -f "${ROOT_DIR}/frontend/dist/index.html" ]]; then
  echo "Missing frontend/dist/index.html; build the frontend locally before deploying." >&2
  exit 1
fi

export DJANGO_SETTINGS_MODULE=drf_admin.settings.dev
export PYTHONPATH="${ROOT_DIR}/drf_admin/apps${PYTHONPATH:+:${PYTHONPATH}}"
export ALLOWED_HOSTS="${ALLOWED_HOSTS:-127.0.0.1,localhost,host.docker.internal${PUBLIC_HOST:+,${PUBLIC_HOST}}}"
export CELERY_BROKER_URL
export CELERY_RESULT_BACKEND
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
export PROBE_JOB_CHUNK_SIZE
export PROBE_AGENT_MAX_INFLIGHT_JOBS
export PROBE_AGENT_JOB_WORKERS
export PROBE_AGENT_STEP_WORKERS
export PROBE_AGENT_JOB_QUEUE_SIZE
export PROBE_AGENT_EXECUTION_BACKEND
export PROBE_AGENT_CELERY_POOL
export PROBE_AGENT_CELERY_CONCURRENCY
export PROBE_AGENT_CELERY_TASK_TIMEOUT
export PROBE_AGENT_CELERY_PREFETCH_MULTIPLIER
export PROBE_AGENT_CELERY_BROKER_URL
export PROBE_AGENT_CELERY_RESULT_BACKEND
export PROBE_MQTT_PUBLISH_BATCH_SIZE
export PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS
export PROBE_MQTT_RESULT_WORKERS
export PROBE_MQTT_RESULT_QUEUE_SIZE
export NETPROBE_BATCH_EXECUTION_MODE
export NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND
export NETPROBE_BATCH_LOCAL_MAX_WORKERS
export NETPROBE_BATCH_RESULT_FLUSH_SIZE
export NETPROBE_SINGLE_EXECUTION_MODE
export NETPROBE_BATCH_REMOTE_NODE_WEIGHT
export NETPROBE_BATCH_LOCAL_NODE_WEIGHT
export DNSRISK_EXECUTION_MODE
export DNSRISK_LOCAL_NODE_WEIGHT
export DNSRISK_REMOTE_NODE_WEIGHT
export DNSRISK_LOCAL_MAX_WORKERS
export DNSRISK_REMOTE_CHUNK_SIZE
export DNSRISK_PROBE_TASK_TIMEOUT_SECONDS
export DNSRISK_DISPATCH_MAX_WORKERS
export DNSRISK_TRUST_BUILD_MAX_WORKERS
export DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE
export DNSRISK_TRUST_REVIEW_BATCH_SIZE
export DNSRISK_DISABLE_GLOBAL_MONITOR_BEAT
export PASSIVE_ALERTS_DB_NAME
export PASSIVE_ALERTS_DB_USER
export PASSIVE_ALERTS_DB_PASSWORD
export PASSIVE_ALERTS_DB_HOST
export PASSIVE_ALERTS_DB_PORT

# Docker-mounted BIND runtime files must be world-readable so the container's
# non-root bind user can read them.
if [[ -d "${ROOT_DIR}/deploy/dns-threat-lab/runtime" ]]; then
  find "${ROOT_DIR}/deploy/dns-threat-lab/runtime" -type d -exec chmod 755 {} +
  find "${ROOT_DIR}/deploy/dns-threat-lab/runtime" -type f -exec chmod 644 {} +
fi

ensure_local_celery_redis() {
  if [[ "${CELERY_BROKER_URL}" != *"127.0.0.1:${LOCAL_CELERY_REDIS_PORT}"* && "${CELERY_BROKER_URL}" != *"localhost:${LOCAL_CELERY_REDIS_PORT}"* ]]; then
    return 0
  fi
  if command -v redis-cli >/dev/null 2>&1 && redis-cli -h 127.0.0.1 -p "${LOCAL_CELERY_REDIS_PORT}" ping >/dev/null 2>&1; then
    return 0
  fi

  local redis_bin
  redis_bin="$(command -v redis-server || true)"
  if [[ -z "${redis_bin}" && -x "/www/server/redis/src/redis-server" ]]; then
    redis_bin="/www/server/redis/src/redis-server"
  fi
  if [[ -z "${redis_bin}" ]]; then
    echo "redis-server not found for local Celery broker" >&2
    exit 1
  fi

  local conf="${LOG_DIR}/celery-redis.conf"
  cat > "${conf}" <<EOF
bind 127.0.0.1
port ${LOCAL_CELERY_REDIS_PORT}
protected-mode no
daemonize yes
pidfile ${LOG_DIR}/celery-redis.pid
logfile ${LOG_DIR}/celery-redis.log
dir ${LOG_DIR}
dbfilename celery-redis.rdb
appendonly no
save ""
EOF
  "${redis_bin}" "${conf}"
  sleep 0.5
  if ! redis-cli -h 127.0.0.1 -p "${LOCAL_CELERY_REDIS_PORT}" ping >/dev/null 2>&1; then
    echo "local Celery redis failed to start on ${LOCAL_CELERY_REDIS_PORT}" >&2
    exit 1
  fi
}

ensure_local_celery_redis

cat > "${ROOT_DIR}/deploy/mqtt-probe/.env" <<EOF
DJANGO_SETTINGS_MODULE=drf_admin.settings.mqtt_bridge
LOG_LEVEL=INFO
MYSQL_HOST=${MYSQL_HOST}
MYSQL_PORT=3306
MYSQL_DATABASE=dns
MYSQL_USER=dns
MYSQL_PASSWORD=${MYSQL_PASSWORD}
PROBE_MQTT_WSS_URL=ws://emqx:8083/mqtt
PROBE_MQTT_PUBLIC_WSS_URL=${PROBE_MQTT_PUBLIC_WSS_URL}
PROBE_MQTT_TOPIC_PREFIX=probe
PROBE_MQTT_BRIDGE_CLIENT_ID=netprobe-bridge
# MQTT 账号口令：EMQX 开启认证（docker-compose.emqx-auth.yml）时必填，
# 这里写实际值而不是空值，避免启用认证后桥接连不上。
PROBE_MQTT_USERNAME=${PROBE_MQTT_USERNAME}
PROBE_MQTT_PASSWORD=${PROBE_MQTT_PASSWORD}
PROBE_MQTT_QOS=1
PROBE_MQTT_KEEPALIVE=60
PROBE_REGISTER_SHARED_TOKEN=${REGISTER_TOKEN}
# 回环免证注册默认关闭（容器网络里 REMOTE_ADDR 不是回环地址），需要时显式打开
PROBE_ALLOW_INSECURE_LOCAL_REGISTER=${PROBE_ALLOW_INSECURE_LOCAL_REGISTER:-false}
PROBE_HEARTBEAT_INTERVAL_SECONDS=30
PROBE_JOB_CHUNK_SIZE=${PROBE_JOB_CHUNK_SIZE}
PROBE_JOB_LEASE_SECONDS=900
PROBE_EXECUTION_DEADLINE_SECONDS=600
PROBE_AGENT_MAX_INFLIGHT_JOBS=${PROBE_AGENT_MAX_INFLIGHT_JOBS}
PROBE_AGENT_JOB_WORKERS=${PROBE_AGENT_JOB_WORKERS}
PROBE_AGENT_STEP_WORKERS=${PROBE_AGENT_STEP_WORKERS}
PROBE_AGENT_JOB_QUEUE_SIZE=${PROBE_AGENT_JOB_QUEUE_SIZE}
PROBE_MQTT_PUBLISH_BATCH_SIZE=${PROBE_MQTT_PUBLISH_BATCH_SIZE}
PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS=${PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS}
PROBE_MQTT_RESULT_WORKERS=${PROBE_MQTT_RESULT_WORKERS}
PROBE_MQTT_RESULT_QUEUE_SIZE=${PROBE_MQTT_RESULT_QUEUE_SIZE}
ALLOWED_HOSTS=*
TIME_ZONE=Asia/Shanghai
DEBUG=false
EOF

cat > "${ROOT_DIR}/deploy/probe-agent/.env" <<EOF
PROBE_AGENT_CODE=${PROBE_AGENT_CODE}
PROBE_AGENT_VERSION=${PROBE_AGENT_VERSION}
PROBE_AGENT_REGION=${PROBE_AGENT_REGION}
PROBE_AGENT_RUNTIME=${PROBE_AGENT_RUNTIME}
PROBE_AGENT_PUBLIC_IP=${PROBE_AGENT_PUBLIC_IP}
PROBE_AGENT_HOST=${PROBE_AGENT_HOST}
PROBE_AGENT_CLIENT_ID=${PROBE_AGENT_CLIENT_ID}
PROBE_CONTROLLER_REGISTER_URL=${PROBE_CONTROLLER_REGISTER_URL}
PROBE_REGISTER_TOKEN=${PROBE_REGISTER_TOKEN}
PROBE_VERIFY_TLS=${PROBE_VERIFY_TLS}
PROBE_CA_CERT=
PROBE_CLIENT_CERT=
PROBE_CLIENT_KEY=
PROBE_AGENT_JOB_WORKERS=${PROBE_AGENT_JOB_WORKERS}
PROBE_AGENT_STEP_WORKERS=${PROBE_AGENT_STEP_WORKERS}
PROBE_AGENT_JOB_QUEUE_SIZE=${PROBE_AGENT_JOB_QUEUE_SIZE}
PROBE_AGENT_EXECUTION_BACKEND=${PROBE_AGENT_EXECUTION_BACKEND}
PROBE_AGENT_CELERY_QUEUE=probe-agent-${PROBE_AGENT_CODE}
PROBE_AGENT_CELERY_POOL=${PROBE_AGENT_CELERY_POOL}
PROBE_AGENT_CELERY_CONCURRENCY=${PROBE_AGENT_CELERY_CONCURRENCY}
PROBE_AGENT_CELERY_TASK_TIMEOUT=${PROBE_AGENT_CELERY_TASK_TIMEOUT}
PROBE_AGENT_CELERY_PREFETCH_MULTIPLIER=${PROBE_AGENT_CELERY_PREFETCH_MULTIPLIER}
PROBE_AGENT_CELERY_BROKER_URL=${PROBE_AGENT_CELERY_BROKER_URL}
PROBE_AGENT_CELERY_RESULT_BACKEND=${PROBE_AGENT_CELERY_RESULT_BACKEND}
EOF

"${HOST_PYTHON}" manage.py migrate --settings=drf_admin.settings.dev

start_host_proc() {
  local name="$1"
  local pid_file="$2"
  local log_file="$3"
  shift 3

  if [[ -f "${pid_file}" ]] && kill -0 "$(cat "${pid_file}")" 2>/dev/null; then
    if [[ "${RESTART_EXISTING_PROCS}" == "true" ]]; then
      kill "$(cat "${pid_file}")" || true
      sleep 1
      if kill -0 "$(cat "${pid_file}")" 2>/dev/null; then
        kill -9 "$(cat "${pid_file}")" || true
      fi
      rm -f "${pid_file}"
      echo "[start-remote] ${name} restarted"
    else
      echo "[start-remote] ${name} already running, pid=$(cat "${pid_file}")"
      return
    fi
  fi

  nohup "$@" >> "${log_file}" 2>&1 &
  echo $! > "${pid_file}"
  sleep 1
  if ! kill -0 "$(cat "${pid_file}")" 2>/dev/null; then
    echo "[start-remote] ${name} exited early, inspect ${log_file}" >&2
    exit 1
  fi
  echo "[start-remote] ${name} started, pid=$(cat "${pid_file}")"
}

ensure_dns_lab_network() {
  if docker network inspect domain-risk-dnslab >/dev/null 2>&1; then
    return 0
  fi
  docker network create --driver bridge --subnet 10.250.30.0/24 --ip-range 10.250.30.128/25 domain-risk-dnslab >/dev/null 2>&1 || true
}

if [[ "${SKIP_DOCKER_COMPONENTS}" != "true" ]]; then
  ensure_dns_lab_network
  docker compose -f "${ROOT_DIR}/deploy/dns-threat-lab/docker-compose.yml" up -d
  docker compose -f "${ROOT_DIR}/deploy/mqtt-probe/docker-compose.yml" up -d --build emqx mqtt-bridge
else
  echo "[start-remote] skipping Docker-based dns-lab, EMQX, mqtt-bridge, and probe-agent"
fi

start_host_proc \
  "backend" \
  "${LOG_DIR}/backend.pid" \
  "${LOG_DIR}/backend.log" \
  "${HOST_PYTHON}" "${ROOT_DIR}/deploy/remote/serve_backend.py" --host 0.0.0.0 --port "${BACKEND_PORT}" --settings drf_admin.settings.dev

start_host_proc \
  "celery-worker" \
  "${LOG_DIR}/celery-worker.pid" \
  "${LOG_DIR}/celery-worker.log" \
  "${HOST_PYTHON}" -m celery -A celery_tasks.main worker --loglevel=INFO --pool="${CELERY_WORKER_POOL}" --concurrency="${CELERY_WORKER_CONCURRENCY}" -n remote-demo@%h -Q netprobe_default,node_1,node_2

start_host_proc \
  "celery-beat" \
  "${LOG_DIR}/celery-beat.pid" \
  "${LOG_DIR}/celery-beat.log" \
  "${HOST_PYTHON}" -m celery -A celery_tasks.main beat --loglevel=INFO --schedule="${LOG_DIR}/celerybeat-schedule.remote"

if command -v node >/dev/null 2>&1; then
  start_host_proc \
    "frontend" \
    "${LOG_DIR}/frontend.pid" \
    "${LOG_DIR}/frontend.log" \
    node "${ROOT_DIR}/deploy/remote/serve_frontend_node.mjs" --root "${ROOT_DIR}/frontend/dist" --host 0.0.0.0 --port "${FRONTEND_PORT}" --api-proxy "http://127.0.0.1:${BACKEND_PORT}"
elif command -v nginx >/dev/null 2>&1; then
  NGINX_MIME_TYPES="/etc/nginx/mime.types"
  if [[ ! -f "${NGINX_MIME_TYPES}" && -f "/www/server/nginx/conf/mime.types" ]]; then
    NGINX_MIME_TYPES="/www/server/nginx/conf/mime.types"
  fi
  mkdir -p "${LOG_DIR}/nginx-frontend/client_body_temp" \
    "${LOG_DIR}/nginx-frontend/proxy_temp" \
    "${LOG_DIR}/nginx-frontend/fastcgi_temp" \
    "${LOG_DIR}/nginx-frontend/uwsgi_temp" \
    "${LOG_DIR}/nginx-frontend/scgi_temp"
  cat > "${LOG_DIR}/nginx-frontend.conf" <<EOF
worker_processes 1;
pid ${LOG_DIR}/nginx-frontend.pid;
error_log ${LOG_DIR}/nginx-frontend-error.log warn;

events {
  worker_connections 1024;
}

http {
  include ${NGINX_MIME_TYPES};
  default_type application/octet-stream;
  access_log ${LOG_DIR}/nginx-frontend-access.log;
  sendfile on;
  tcp_nopush on;
  keepalive_timeout 65;
  gzip on;
  gzip_comp_level 5;
  gzip_min_length 1024;
  gzip_types text/plain text/css application/json application/javascript text/xml application/xml application/xml+rss image/svg+xml;
  client_body_temp_path ${LOG_DIR}/nginx-frontend/client_body_temp;
  proxy_temp_path ${LOG_DIR}/nginx-frontend/proxy_temp;
  fastcgi_temp_path ${LOG_DIR}/nginx-frontend/fastcgi_temp;
  uwsgi_temp_path ${LOG_DIR}/nginx-frontend/uwsgi_temp;
  scgi_temp_path ${LOG_DIR}/nginx-frontend/scgi_temp;

  server {
    listen 0.0.0.0:${FRONTEND_PORT};
    server_name _;
    root ${ROOT_DIR}/frontend/dist;
    index index.html;

    location /api/ {
      proxy_pass http://127.0.0.1:${BACKEND_PORT};
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_set_header X-Real-IP \$remote_addr;
      proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
      proxy_read_timeout 120s;
      proxy_connect_timeout 5s;
      proxy_send_timeout 120s;
    }

    location /assets/ {
      expires 1h;
      add_header Cache-Control "public, max-age=3600";
      try_files \$uri =404;
    }

    location / {
      add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0";
      try_files \$uri \$uri/ /index.html;
    }
  }
}
EOF
  start_host_proc \
    "frontend" \
    "${LOG_DIR}/frontend.pid" \
    "${LOG_DIR}/frontend.log" \
    nginx -p "${LOG_DIR}/nginx-frontend" -c "${LOG_DIR}/nginx-frontend.conf" -g "daemon off;"
else
  start_host_proc \
    "frontend" \
    "${LOG_DIR}/frontend.pid" \
    "${LOG_DIR}/frontend.log" \
    python3 "${ROOT_DIR}/deploy/remote/serve_frontend.py" --root "${ROOT_DIR}/frontend/dist" --host 0.0.0.0 --port 5173
fi

if [[ "${SKIP_DOCKER_COMPONENTS}" != "true" ]]; then
  docker compose -f "${ROOT_DIR}/deploy/probe-agent/docker-compose.yml" up -d --build
fi

echo "[start-remote] stack started"
echo "  frontend: http://${PUBLIC_HOST}:5173"
echo "  backend:  http://${PUBLIC_HOST}:8000"
if [[ "${SKIP_DOCKER_COMPONENTS}" != "true" ]]; then
  echo "  mqtt ws:  ${PROBE_MQTT_PUBLIC_WSS_URL}"
fi
