#!/usr/bin/env bash
# Aguarda até o workflow `ci.yml` concluir com sucesso para o TARGET_SHA pedido (CTO #81, #91).
#
# Espera por defeito até 35 minutos (2100 s), cobrindo o timeout de 30 min do job `integration`.
# Sai com erro imediato se o CI falhar ou não existir após a janela de graça inicial.
set -euo pipefail

REPO="${REPO:?definir REPO (ex.: Yhanko/vigia)}"
TARGET_SHA="${TARGET_SHA:?definir TARGET_SHA}"
GH_TOKEN="${GH_TOKEN:?definir GH_TOKEN}"
GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"
CI_WAIT_MAX_SECONDS="${CI_WAIT_MAX_SECONDS:-2100}"
CI_WAIT_INTERVAL="${CI_WAIT_INTERVAL:-15}"
CI_MISSING_GRACE_ATTEMPTS="${CI_MISSING_GRACE_ATTEMPTS:-3}"

if ! printf '%s' "$TARGET_SHA" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "erro: TARGET_SHA inválido: ${TARGET_SHA}" >&2
  exit 1
fi

extract_first_run_field() {
  local json="$1"
  local field="$2"
  local fallback="$3"
  if command -v jq >/dev/null 2>&1; then
    printf '%s' "$json" | jq -r ".workflow_runs[0].${field} // \"${fallback}\""
    return 0
  fi
  # Fallback sem jq (ambientes mínimos): extrai o primeiro par "field": "value".
  local val
  val="$(printf '%s' "$json" | sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1)"
  if [ -z "$val" ]; then
    printf '%s' "$fallback"
  else
    printf '%s' "$val"
  fi
}

start_ts="$(date +%s)"
attempt=0

while true; do
  attempt=$((attempt + 1))
  resp="$(curl -fsSL \
    -H "Accept: application/vnd.github+json" \
    -H "Authorization: Bearer ${GH_TOKEN}" \
    "${GITHUB_API_URL}/repos/${REPO}/actions/workflows/ci.yml/runs?head_sha=${TARGET_SHA}&per_page=10")"

  status="$(extract_first_run_field "$resp" "status" "missing")"
  conclusion="$(extract_first_run_field "$resp" "conclusion" "")"

  if [ "$status" = "completed" ] && [ "$conclusion" = "success" ]; then
    echo "CI verde confirmado para ${TARGET_SHA}."
    exit 0
  fi

  if [ "$status" = "completed" ]; then
    echo "erro: CI para ${TARGET_SHA} terminou com conclusion=${conclusion}; deploy recusado." >&2
    exit 1
  fi

  if [ "$status" = "missing" ] && [ "$attempt" -ge "$CI_MISSING_GRACE_ATTEMPTS" ]; then
    echo "erro: nenhuma execução do workflow ci.yml encontrada para ${TARGET_SHA}; deploy recusado." >&2
    exit 1
  fi

  now_ts="$(date +%s)"
  elapsed=$((now_ts - start_ts))
  # Quando CI_WAIT_INTERVAL=0 (testes), limita também pelo número de tentativas = CI_WAIT_MAX_SECONDS.
  if [ "$elapsed" -ge "$CI_WAIT_MAX_SECONDS" ] || { [ "$CI_WAIT_INTERVAL" = "0" ] && [ "$attempt" -ge "$CI_WAIT_MAX_SECONDS" ]; }; then
    echo "erro: timeout (${CI_WAIT_MAX_SECONDS}s) à espera do CI verde para ${TARGET_SHA} (último estado: ${status})." >&2
    exit 1
  fi

  echo "CI ainda em curso (${status}) para ${TARGET_SHA}; tentativa ${attempt} (${elapsed}s/${CI_WAIT_MAX_SECONDS}s)..."
  if [ "$CI_WAIT_INTERVAL" != "0" ]; then
    sleep "$CI_WAIT_INTERVAL"
  fi
done
