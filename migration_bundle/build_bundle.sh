#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUNDLE_ROOT="${ROOT_DIR}/release_bundle"
PACKAGE_NAME="${1:-drf_admin_migration_bundle}"
PACKAGE_DIR="${BUNDLE_ROOT}/${PACKAGE_NAME}"
ARCHIVE_PATH="${ROOT_DIR}/${PACKAGE_NAME}.tar.gz"
EXCLUDES="${ROOT_DIR}/migration_bundle/source_manifest/rsync_excludes.txt"

mkdir -p "${BUNDLE_ROOT}"
rm -rf "${PACKAGE_DIR}" "${ARCHIVE_PATH}"
mkdir -p "${PACKAGE_DIR}"

rsync -a \
  --delete \
  --exclude-from="${EXCLUDES}" \
  "${ROOT_DIR}/" "${PACKAGE_DIR}/"

mkdir -p "${PACKAGE_DIR}/migration_bundle/artifacts/db"

tar -C "${BUNDLE_ROOT}" -czf "${ARCHIVE_PATH}" "${PACKAGE_NAME}"

echo "bundle_dir=${PACKAGE_DIR}"
echo "archive=${ARCHIVE_PATH}"
ls -lh "${ARCHIVE_PATH}"
