#!/usr/bin/env bash
# Canal de alerta externo independente do Vigia (README §14.3, ADR-010, TASKS 2.9).
#
# Corre FORA do VPS do Vigia (ex.: GitHub Actions ou outro servidor).
# Verifica:
#   1. GET ${VIGIA_PUBLIC_URL}/api/v1/status responde HTTP 200 em <= 10 s (2 tentativas).
#   2. GET ${VIGIA_PUBLIC_URL}/metrics NÃO responde HTTP 200 (evita fuga de métricas internas).
#   3. Certificado TLS válido por pelo menos ${TLS_MIN_DAYS:-14} dias (quando https://).
#
# Em caso de falha, envia alerta sanitizado por um canal independente (Discord ou outro webhook).
set -euo pipefail

PUBLIC_URL="${VIGIA_PUBLIC_URL:?definir VIGIA_PUBLIC_URL (ex.: https://vigia.ao)}"
PUBLIC_URL="${PUBLIC_URL%/}"
TLS_MIN_DAYS="${TLS_MIN_DAYS:-14}"

notify_external() {
  local summary="$1"
  local sent=0

  # Escapa aspas/barras para JSON seguro sem depender de jq.
  local safe_summary
  safe_summary="$(printf '%s' "$summary" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')"

  # O webhook do canal da equipa, separado do bot dos clientes (ADR-045 §3.7).
  if [ -n "${ALERT_DISCORD_WEBHOOK_URL:-}" ]; then
    curl -sS --max-time 10 -X POST "${ALERT_DISCORD_WEBHOOK_URL}" \
      -H "Content-Type: application/json" \
      -d "{\"content\":\"[VIGIA ALERTA EXTERNO] ${safe_summary}\",\"allowed_mentions\":{\"parse\":[]}}" >/dev/null || true
    sent=1
  fi

  if [ -n "${ALERT_WEBHOOK_URL:-}" ]; then
    curl -sS --max-time 10 -X POST "${ALERT_WEBHOOK_URL}" \
      -H "Content-Type: application/json" \
      -d "{\"source\":\"vigia-external-watchdog\",\"status\":\"alert\",\"message\":\"${safe_summary}\"}" >/dev/null || true
    sent=1
  fi

  if [ "$sent" -eq 0 ]; then
    echo "AVISO: nenhum canal de alerta externo configurado (ALERT_DISCORD_WEBHOOK_URL ou ALERT_WEBHOOK_URL)" >&2
  fi
}

failures=()

# 1. Status público (2 tentativas com 5 s de intervalo para evitar falsos positivos de rede)
status_ok=0
last_code="000"
for attempt in 1 2; do
  body_file="$(mktemp)"
  last_code="$(curl -sS --max-time 10 -o "$body_file" -w '%{http_code}' "${PUBLIC_URL}/api/v1/status" || echo "000")"
  if [ "$last_code" = "200" ] && grep -q '"service"' "$body_file"; then
    rm -f "$body_file"
    status_ok=1
    break
  fi
  rm -f "$body_file"
  [ "$attempt" -eq 1 ] && sleep 5
done
if [ "$status_ok" -ne 1 ]; then
  failures+=("/api/v1/status falhou (HTTP ${last_code})")
fi

# 2. Garantir que /metrics continua bloqueado na borda pública
metrics_code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "${PUBLIC_URL}/metrics" || echo "000")"
if [ "$metrics_code" = "200" ]; then
  failures+=("SEGURANÇA: /metrics respondeu HTTP 200 na borda pública")
fi

# 3. Validade do certificado TLS (em HTTPS)
if [[ "$PUBLIC_URL" == https://* ]]; then
  host_port="${PUBLIC_URL#https://}"
  host_port="${host_port%%/*}"
  host="${host_port%%:*}"
  port="${host_port#*:}"
  [ "$port" = "$host" ] && port="443"

  min_seconds=$((TLS_MIN_DAYS * 86400))
  if ! echo | openssl s_client -servername "$host" -connect "${host}:${port}" 2>/dev/null \
    | openssl x509 -noout -checkend "$min_seconds" >/dev/null 2>&1; then
    failures+=("certificado TLS de ${host} expira em menos de ${TLS_MIN_DAYS} dias ou falhou verificação")
  fi
fi

if [ "${#failures[@]}" -gt 0 ]; then
  msg="${PUBLIC_URL}: $(IFS='; '; echo "${failures[*]}")"
  echo "WATCHDOG ALERT: ${msg}" >&2
  notify_external "$msg"
  exit 1
fi

echo "WATCHDOG OK: ${PUBLIC_URL} (status=200, metrics=${metrics_code}, TLS>=${TLS_MIN_DAYS}d)"
