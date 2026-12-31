#!/usr/bin/env bash
set -euo pipefail

# Minimal example exporter pushing host, application, DB, and infra metrics
# (README §7.4) to Vigia POST /api/v1/ingest/metrics with gzip compression.

: "${VIGIA_URL:?Set VIGIA_URL (e.g. http://127.0.0.1:8080)}"
: "${VIGIA_INGEST_KEY:?Set VIGIA_INGEST_KEY (vg_ing_...)}"

HOST_LABEL="${VIGIA_HOST:-$(hostname -s)}"
SERVICE_LABEL="${VIGIA_SERVICE:-billing-api}"
NOW_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
EPOCH_MIN="$(date -u +"%Y%m%d%H%M")"

# Host metrics (Linux /proc fallback to safe example numbers if unavailable).
CPU_LOAD="$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo '0.42')"
MEM_USED_PCT="$(awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{if(t>0) printf "%.2f", (1-(a/t))*100; else print "45.00"}' /proc/meminfo 2>/dev/null || echo '45.00')"
DISK_USED_PCT="$(df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print $5}' || echo '38')"

# Infra examples (override via env or plug in psql/redis-cli/docker stats).
PG_ACTIVE_CONNS="${PG_ACTIVE_CONNS:-12}"
REDIS_MEM_MB="${REDIS_MEM_MB:-64.5}"
DOCKER_RUNNING="${DOCKER_RUNNING:-6}"

PAYLOAD="$(cat <<EOF
{
  "schema_version": 1,
  "source": "push",
  "metrics": [
    {"event_id":"host-cpu-${HOST_LABEL}-${EPOCH_MIN}","name":"host.cpu.load1","type":"gauge","value":${CPU_LOAD},"unit":"load","occurred_at":"${NOW_UTC}","labels":{"host":"${HOST_LABEL}"}},
    {"event_id":"host-mem-${HOST_LABEL}-${EPOCH_MIN}","name":"host.memory.used_percent","type":"gauge","value":${MEM_USED_PCT},"unit":"percent","occurred_at":"${NOW_UTC}","labels":{"host":"${HOST_LABEL}"}},
    {"event_id":"host-disk-${HOST_LABEL}-${EPOCH_MIN}","name":"host.disk.used_percent","type":"gauge","value":${DISK_USED_PCT},"unit":"percent","occurred_at":"${NOW_UTC}","labels":{"host":"${HOST_LABEL}","mount":"/"}},
    {"event_id":"app-req-${SERVICE_LABEL}-${EPOCH_MIN}","name":"app.http.requests","type":"counter","value":120,"unit":"count","occurred_at":"${NOW_UTC}","labels":{"service":"${SERVICE_LABEL}","status_class":"2xx"}},
    {"event_id":"app-err-${SERVICE_LABEL}-${EPOCH_MIN}","name":"app.http.errors","type":"counter","value":1,"unit":"count","occurred_at":"${NOW_UTC}","labels":{"service":"${SERVICE_LABEL}","status_class":"5xx"}},
    {"event_id":"app-lat-${SERVICE_LABEL}-${EPOCH_MIN}","name":"app.http.latency_ms","type":"gauge","value":42.3,"unit":"ms","occurred_at":"${NOW_UTC}","labels":{"service":"${SERVICE_LABEL}"}},
    {"event_id":"pg-conns-${HOST_LABEL}-${EPOCH_MIN}","name":"postgres.connections.active","type":"gauge","value":${PG_ACTIVE_CONNS},"unit":"connections","occurred_at":"${NOW_UTC}","labels":{"host":"${HOST_LABEL}","db":"vigia"}},
    {"event_id":"redis-mem-${HOST_LABEL}-${EPOCH_MIN}","name":"redis.memory.used_mb","type":"gauge","value":${REDIS_MEM_MB},"unit":"MiB","occurred_at":"${NOW_UTC}","labels":{"host":"${HOST_LABEL}"}},
    {"event_id":"docker-run-${HOST_LABEL}-${EPOCH_MIN}","name":"docker.containers.running","type":"gauge","value":${DOCKER_RUNNING},"unit":"containers","occurred_at":"${NOW_UTC}","labels":{"host":"${HOST_LABEL}"}}
  ]
}
EOF
)"

printf '%s' "${PAYLOAD}" | gzip -c | curl -fsS -X POST \
  "${VIGIA_URL%/}/api/v1/ingest/metrics" \
  -H "Authorization: Bearer ${VIGIA_INGEST_KEY}" \
  -H "Content-Type: application/json" \
  -H "Content-Encoding: gzip" \
  -H "Idempotency-Key: exporter-${HOST_LABEL}-${EPOCH_MIN}" \
  --data-binary @-
echo
