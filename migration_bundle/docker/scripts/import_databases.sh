#!/usr/bin/env bash
set -euo pipefail

: "${TARGET_DB_HOST:=127.0.0.1}"
: "${TARGET_DB_PORT:=3306}"
: "${TARGET_DB_ROOT_USER:=root}"
: "${TARGET_DB_ROOT_PASSWORD:=}"

ARTIFACT_DIR="${1:-./artifacts/db}"

if [[ -f "${ARTIFACT_DIR}/dns.sql.gz" ]]; then
  gunzip -c "${ARTIFACT_DIR}/dns.sql.gz" | mysql -h"${TARGET_DB_HOST}" -P"${TARGET_DB_PORT}" -u"${TARGET_DB_ROOT_USER}" -p"${TARGET_DB_ROOT_PASSWORD}"
fi

if [[ -f "${ARTIFACT_DIR}/dns_app_proxy.sql.gz" ]]; then
  gunzip -c "${ARTIFACT_DIR}/dns_app_proxy.sql.gz" | mysql -h"${TARGET_DB_HOST}" -P"${TARGET_DB_PORT}" -u"${TARGET_DB_ROOT_USER}" -p"${TARGET_DB_ROOT_PASSWORD}"
fi
