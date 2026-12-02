#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./artifacts/db}"
mkdir -p "${OUT_DIR}"

: "${SRC_DB_HOST:=127.0.0.1}"
: "${SRC_DB_PORT:=3306}"
: "${SRC_DB_NAME:=dns}"
: "${SRC_DB_USER:=dns}"
: "${SRC_DB_PASSWORD:=}"  # 口令通过环境变量传入；留空时 mysqldump 会交互式询问

: "${SRC_PASSIVE_DB_HOST:=127.0.0.1}"
: "${SRC_PASSIVE_DB_PORT:=3306}"
: "${SRC_PASSIVE_DB_NAME:=dns_app_proxy}"
: "${SRC_PASSIVE_DB_USER:=dns_app_proxy}"
: "${SRC_PASSIVE_DB_PASSWORD:=}"

mysqldump --no-tablespaces \
  -h"${SRC_DB_HOST}" -P"${SRC_DB_PORT}" \
  -u"${SRC_DB_USER}" -p"${SRC_DB_PASSWORD}" \
  --single-transaction --quick --routines --triggers --events \
  "${SRC_DB_NAME}" | gzip -1 > "${OUT_DIR}/${SRC_DB_NAME}.sql.gz"

mysqldump --no-tablespaces \
  -h"${SRC_PASSIVE_DB_HOST}" -P"${SRC_PASSIVE_DB_PORT}" \
  -u"${SRC_PASSIVE_DB_USER}" -p"${SRC_PASSIVE_DB_PASSWORD}" \
  --single-transaction --quick --routines --triggers --events \
  "${SRC_PASSIVE_DB_NAME}" | gzip -1 > "${OUT_DIR}/${SRC_PASSIVE_DB_NAME}.sql.gz"

ls -lh "${OUT_DIR}"
