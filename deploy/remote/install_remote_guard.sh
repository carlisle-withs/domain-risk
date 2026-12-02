#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG_DIR="${ROOT_DIR}/run_logs"
GUARD_LOG="${LOG_DIR}/remote_guard.log"
GUARD_DISABLE_FILE="${LOG_DIR}/remote_guard.disabled"
BEGIN_MARKER="# BEGIN drf_admin_remote_guard"
END_MARKER="# END drf_admin_remote_guard"
TMP_FILE="$(mktemp)"

mkdir -p "${LOG_DIR}"
rm -f "${GUARD_DISABLE_FILE}"

(crontab -l 2>/dev/null || true) | sed "/^${BEGIN_MARKER}$/,/^${END_MARKER}$/d" > "${TMP_FILE}"

{
  cat "${TMP_FILE}"
  echo "${BEGIN_MARKER}"
  echo "@reboot cd ${ROOT_DIR} && bash deploy/remote/start_remote_stack.sh >> ${GUARD_LOG} 2>&1"
  echo "* * * * * cd ${ROOT_DIR} && bash deploy/remote/ensure_remote_stack.sh >> ${GUARD_LOG} 2>&1"
  echo "${END_MARKER}"
} | crontab -

rm -f "${TMP_FILE}"

echo "[guard] installed"
crontab -l
