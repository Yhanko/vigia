#!/bin/sh
# Writes the PgBouncer configuration to a tmpfs and starts it. The password
# comes from a secret file: never from the environment or the command line.
set -eu
umask 077

: "${PGBOUNCER_DB_HOST:=db}"
: "${PGBOUNCER_DB_PORT:=5432}"
: "${PGBOUNCER_DB_NAME:=vigia}"
: "${PGBOUNCER_POOL_SIZE:=15}"
: "${PGBOUNCER_MAX_CLIENT_CONN:=200}"
: "${PGBOUNCER_STATEMENT_TIMEOUT_MS:=10000}"
: "${PGBOUNCER_PASSWORD_FILE:=/run/secrets/postgres_app_password}"

for n in "$PGBOUNCER_DB_PORT" "$PGBOUNCER_POOL_SIZE" "$PGBOUNCER_MAX_CLIENT_CONN" "$PGBOUNCER_STATEMENT_TIMEOUT_MS"; do
  case "$n" in
    ''|*[!0-9]*) echo "pgbouncer: expected a number, got '$n'" >&2; exit 1 ;;
  esac
done

password="$(cat "$PGBOUNCER_PASSWORD_FILE")"
[ -n "$password" ] || { echo "pgbouncer: empty password file" >&2; exit 1; }

dir=/run/pgbouncer
# In userlist.txt a double quote is escaped by doubling it.
printf '"vigia_app" "%s"\n' "$(printf '%s' "$password" | sed 's/"/""/g')" > "$dir/userlist.txt"

# The API sends statement_timeout as a startup parameter, which PgBouncer
# cannot track: it is ignored there and set on every server connection instead,
# so the protection is not lost.
cat > "$dir/pgbouncer.ini" <<INI
[databases]
${PGBOUNCER_DB_NAME} = host=${PGBOUNCER_DB_HOST} port=${PGBOUNCER_DB_PORT} dbname=${PGBOUNCER_DB_NAME} connect_query='SET statement_timeout = ${PGBOUNCER_STATEMENT_TIMEOUT_MS}'

[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6432
unix_socket_dir =
auth_type = scram-sha-256
auth_file = ${dir}/userlist.txt
pool_mode = transaction
default_pool_size = ${PGBOUNCER_POOL_SIZE}
max_client_conn = ${PGBOUNCER_MAX_CLIENT_CONN}
max_prepared_statements = 200
ignore_startup_parameters = statement_timeout
query_wait_timeout = 15
server_idle_timeout = 300
log_connections = 0
log_disconnections = 0
INI

exec pgbouncer "$dir/pgbouncer.ini"
