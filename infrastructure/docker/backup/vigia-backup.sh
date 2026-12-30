#!/bin/sh
# vigia-backup.sh — automatic encrypted backups of the Vigia database.
#
#   vigia-backup.sh run    loop: back up now (after BACKUP_INITIAL_DELAY), then every BACKUP_INTERVAL
#   vigia-backup.sh once   one backup + retention, then exit (manual runs, tests)
#   vigia-backup.sh check  healthcheck: fail if the last success is older than BACKUP_MAX_AGE
#
# Rules from docs/runbooks/postgres-backup-restore.md:
#   - never --no-owner / --no-acl (the restore needs vigia_app GRANTs and the
#     SECURITY DEFINER owners);
#   - the dump is encrypted in streaming with the age PUBLIC key: no clear
#     dump ever touches the disk, and this container cannot decrypt;
#   - a failed dump never replaces a good one (write *.partial, rename on success).
set -eu
set -o pipefail

BACKUP_DIR="${BACKUP_DIR:-/backups}"
PGHOST="${PGHOST:-db}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-vigia}"
PGDATABASE="${PGDATABASE:-vigia}"
PGPASSWORD_FILE="${PGPASSWORD_FILE:-/run/secrets/postgres_password}"
AGE_RECIPIENT_FILE="${AGE_RECIPIENT_FILE:-/run/secrets/backup_age_recipient}"
BACKUP_INTERVAL="${BACKUP_INTERVAL:-86400}"        # seconds between backups (24 h)
BACKUP_INITIAL_DELAY="${BACKUP_INITIAL_DELAY:-60}" # let the database come up first
BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
BACKUP_MAX_AGE="${BACKUP_MAX_AGE:-93600}"          # 26 h: one missed run is an alarm

log() {
	# JSON lines, like the Go services, so the same log pipeline reads them.
	printf '{"time":"%s","level":"%s","service":"vigia-backup","msg":"%s"}\n' \
		"$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2"
}

# Tells the platform when the last backup succeeded (vigia_heartbeat_age_seconds).
# The backup itself is already safe on disk, so a failure here is only logged.
record_heartbeat() {
	PGPASSWORD="$(cat "$PGPASSWORD_FILE")" psql --no-psqlrc --quiet --no-password \
		--host="$PGHOST" --port="$PGPORT" --username="$PGUSER" --dbname="$PGDATABASE" \
		--command="INSERT INTO platform_heartbeats (name, last_success_at) VALUES ('backup', now())
			ON CONFLICT (name) DO UPDATE SET last_success_at = EXCLUDED.last_success_at" >/dev/null 2>&1 ||
		log warn "could not record the backup heartbeat in the database"
}

is_uint() { case "$1" in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }

for v in BACKUP_INTERVAL BACKUP_INITIAL_DELAY BACKUP_RETENTION_DAYS BACKUP_MAX_AGE; do
	eval "val=\$$v"
	if ! is_uint "$val"; then
		log error "$v must be a non-negative integer"
		exit 2
	fi
done

backup_once() {
	recipient="$(tr -d ' \r\n' <"$AGE_RECIPIENT_FILE")"
	case "$recipient" in
	age1*) ;;
	*)
		log error "AGE_RECIPIENT_FILE does not hold an age public key (age1...)"
		return 1
		;;
	esac

	umask 077
	ts="$(date -u +%Y%m%dT%H%M%SZ)"
	final="$BACKUP_DIR/vigia_${ts}.dump.age"
	partial="$final.partial"
	start="$(date +%s)"

	if ! PGPASSWORD="$(cat "$PGPASSWORD_FILE")" pg_dump \
		--host="$PGHOST" --port="$PGPORT" --username="$PGUSER" --dbname="$PGDATABASE" \
		--format=custom --no-password |
		age --encrypt --recipient "$recipient" --output "$partial"; then
		rm -f "$partial"
		log error "backup failed; the previous backups are untouched"
		return 1
	fi
	if [ ! -s "$partial" ]; then
		rm -f "$partial"
		log error "backup produced an empty file"
		return 1
	fi
	mv "$partial" "$final"

	size="$(wc -c <"$final" | tr -d ' ')"
	date +%s >"$BACKUP_DIR/.last_success"
	record_heartbeat
	log info "backup ok file=$(basename "$final") bytes=$size seconds=$(($(date +%s) - start))"

	# Retention: only our own completed files, never anything else in the volume.
	find "$BACKUP_DIR" -maxdepth 1 -type f -name 'vigia_*.dump.age' -mtime +"$BACKUP_RETENTION_DAYS" \
		-print -exec rm -f {} \; | while read -r old; do
		log info "retention removed $(basename "$old")"
	done
	# Leftovers of a crash mid-dump.
	find "$BACKUP_DIR" -maxdepth 1 -type f -name 'vigia_*.dump.age.partial' -mmin +60 -exec rm -f {} \;
}

check() {
	if [ ! -f "$BACKUP_DIR/.last_success" ]; then
		echo "no successful backup yet"
		exit 1
	fi
	age_s=$(($(date +%s) - $(cat "$BACKUP_DIR/.last_success")))
	if [ "$age_s" -gt "$BACKUP_MAX_AGE" ]; then
		echo "last successful backup is ${age_s}s old (max ${BACKUP_MAX_AGE}s)"
		exit 1
	fi
	echo "last successful backup ${age_s}s ago"
}

case "${1:-run}" in
once)
	backup_once
	;;
check)
	check
	;;
run)
	log info "scheduler started interval=${BACKUP_INTERVAL}s retention=${BACKUP_RETENTION_DAYS}d"
	trap 'log info "stopping"; exit 0' TERM INT
	sleep "$BACKUP_INITIAL_DELAY" &
	wait $!
	while :; do
		# A failed run is logged and retried at the next interval; the
		# healthcheck turns the container unhealthy after BACKUP_MAX_AGE.
		backup_once || true
		sleep "$BACKUP_INTERVAL" &
		wait $!
	done
	;;
*)
	echo "usage: vigia-backup.sh [run|once|check]" >&2
	exit 2
	;;
esac
