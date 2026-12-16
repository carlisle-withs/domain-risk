#!/usr/bin/env bash
set -euo pipefail

# 构建前端并同步静态产物到云服务器。
# 用法：
#   bash deploy/cloud/scripts/publish_frontend.sh root@8.140.205.206
#   bash deploy/cloud/scripts/publish_frontend.sh root@8.140.205.206 /var/www/domain-risk/frontend/dist
#
# 需要本机已安装 node/npm/rsync，并且能通过 SSH 登录云服务器。

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
REMOTE_HOST="${1:?用法: publish_frontend.sh <user@cloud-host> [remote_dist_dir]}"
REMOTE_DIR="${2:-/var/www/domain-risk/frontend/dist}"

cd "${ROOT_DIR}/frontend"
npm ci
npm run build

if [[ ! -f "${ROOT_DIR}/frontend/dist/index.html" ]]; then
  echo "frontend/dist/index.html 不存在，构建失败" >&2
  exit 1
fi

ssh "${REMOTE_HOST}" "mkdir -p '${REMOTE_DIR}'"
rsync -az --delete "${ROOT_DIR}/frontend/dist/" "${REMOTE_HOST}:${REMOTE_DIR}/"
echo "已发布前端到 ${REMOTE_HOST}:${REMOTE_DIR}"
