#!/bin/sh
set -eu

if [ -z "${PASSIVE_ALERTS_DB_NAME:-}" ] || [ -z "${PASSIVE_ALERTS_DB_USER:-}" ] || [ -z "${PASSIVE_ALERTS_DB_PASSWORD:-}" ]; then
  echo "skip passive_alerts database initialization (PASSIVE_ALERTS_DB_* not configured)"
  exit 0
fi

case "${PASSIVE_ALERTS_DB_NAME}" in
  *[!A-Za-z0-9_]*)
    echo "invalid PASSIVE_ALERTS_DB_NAME: ${PASSIVE_ALERTS_DB_NAME}" >&2
    exit 1
    ;;
esac

escape_sql() {
  printf "%s" "$1" | sed "s/'/''/g"
}

DB_USER_SQL="$(escape_sql "${PASSIVE_ALERTS_DB_USER}")"
DB_PASSWORD_SQL="$(escape_sql "${PASSIVE_ALERTS_DB_PASSWORD}")"

MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-}" mysql --protocol=socket -uroot <<EOSQL
CREATE DATABASE IF NOT EXISTS \`${PASSIVE_ALERTS_DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
CREATE USER IF NOT EXISTS '${DB_USER_SQL}'@'%' IDENTIFIED BY '${DB_PASSWORD_SQL}';
GRANT ALL PRIVILEGES ON \`${PASSIVE_ALERTS_DB_NAME}\`.* TO '${DB_USER_SQL}'@'%';
FLUSH PRIVILEGES;
EOSQL
