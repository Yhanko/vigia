#!/usr/bin/env bash
# Smoke test pós-deploy do Vigia (ADR-010, TASKS 2.9, README §16.2).
#
# Valida:
#   1. Endpoint público GET /api/v1/status devolve 200 e JSON esperado.
#   2. Cabeçalhos de segurança (HSTS em HTTPS, X-Content-Type-Options: nosniff).
#   3. Endpoints internos (/metrics e /health/ready) NÃO são acessíveis pela borda pública.
#   4. Opcional (CHECK_DOCKER=1): readiness interna de api, worker e dispatcher.
#   5. Opcional (SMOKE_SENTRY_DSN): ingestão de 1 envelope sintético devolve 200.
#
# Uso:
#   BASE_URL="https://staging.vigia.ao" CHECK_DOCKER=1 bash scripts/smoke-test.sh
set -euo pipefail

BASE_URL="${BASE_URL:?definir BASE_URL (ex.: https://staging.vigia.ao)}"
BASE_URL="${BASE_URL%/}"
CHECK_DOCKER="${CHECK_DOCKER:-0}"
DEPLOY_DIR="$(cd "${VIGIA_DEPLOY_DIR:-$PWD}" && pwd)"
COMPOSE_ARGS=(--project-directory "$DEPLOY_DIR" -f "${DEPLOY_DIR}/compose.yaml" -f "${DEPLOY_DIR}/compose.prod.yaml")

fail() {
  echo "SMOKE FAIL: $*" >&2
  exit 1
}

echo "[1/5] Verificar GET ${BASE_URL}/api/v1/status"
headers_file="$(mktemp)"
body_file="$(mktemp)"
trap 'rm -f "$headers_file" "$body_file"' EXIT

status_code="$(curl -sS --max-time 10 -D "$headers_file" -o "$body_file" -w '%{http_code}' "${BASE_URL}/api/v1/status")"
[ "$status_code" = "200" ] || fail "/api/v1/status devolveu HTTP ${status_code}"
grep -q '"service"' "$body_file" || fail "/api/v1/status não devolveu JSON esperado"

echo "[2/5] Verificar cabeçalhos de segurança na borda"
grep -iq '^x-content-type-options:[[:space:]]*nosniff' "$headers_file" || fail "falta header X-Content-Type-Options: nosniff"
if [[ "$BASE_URL" == https://* ]]; then
  grep -iq '^strict-transport-security:' "$headers_file" || fail "falta header Strict-Transport-Security em HTTPS"
fi

echo "[3/5] Garantir que /metrics e /health/ready não estão expostos publicamente"
for internal_path in /metrics /health/ready /health/live; do
  code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "${BASE_URL}${internal_path}")"
  if [ "$code" != "404" ] && [ "$code" != "403" ]; then
    fail "${internal_path} devolveu HTTP ${code} na borda pública (esperado 404 ou 403)"
  fi
done

if [ "$CHECK_DOCKER" = "1" ]; then
  echo "[4/5] Verificar readiness interna dos processos Docker"
  docker compose "${COMPOSE_ARGS[@]}" exec -T api /vigia healthcheck || fail "healthcheck interno da api falhou"
  docker compose "${COMPOSE_ARGS[@]}" exec -T worker /vigia healthcheck || fail "healthcheck interno do worker falhou"
  docker compose "${COMPOSE_ARGS[@]}" exec -T dispatcher /vigia healthcheck || fail "healthcheck interno do dispatcher falhou"
  docker compose "${COMPOSE_ARGS[@]}" exec -T fetcher /vigia healthcheck || fail "healthcheck interno do fetcher falhou"
else
  echo "[4/5] Readiness interna Docker ignorada (CHECK_DOCKER=0)"
fi

if [ -n "${SMOKE_SENTRY_DSN:-}" ]; then
  echo "[5/5] Verificar ingestão Sentry sintética"
  # Extrai public_key, host e project_id sem nunca imprimir o DSN nos logs.
  dsn_no_scheme="${SMOKE_SENTRY_DSN#*://}"
  pub_key="${dsn_no_scheme%%@*}"
  host_and_id="${dsn_no_scheme#*@}"
  scheme="${SMOKE_SENTRY_DSN%%://*}"
  host_part="${host_and_id%%/*}"
  project_id="${host_and_id#*/}"
  event_id="$(openssl rand -hex 16)"
  payload="{\"event_id\":\"${event_id}\",\"platform\":\"other\",\"level\":\"info\",\"environment\":\"smoke\",\"message\":\"vigia-smoke-test\"}"
  envelope="$(printf '{"event_id":"%s"}\n{"type":"event","length":%d}\n%s\n' "$event_id" "${#payload}" "$payload")"
  ingest_code="$(printf '%s' "$envelope" | curl -sS --max-time 10 -o /dev/null -w '%{http_code}' \
    -X POST "${scheme}://${host_part}/api/${project_id}/envelope/" \
    -H "Content-Type: application/x-sentry-envelope" \
    -H "X-Sentry-Auth: Sentry sentry_version=7, sentry_key=${pub_key}, sentry_client=vigia-smoke/1.0" \
    --data-binary @-)"
  [ "$ingest_code" = "200" ] || fail "ingestão sintética devolveu HTTP ${ingest_code}"
else
  echo "[5/5] Ingestão sintética ignorada (SMOKE_SENTRY_DSN não definido)"
fi

echo "SMOKE OK: ${BASE_URL}"
