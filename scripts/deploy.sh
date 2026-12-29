#!/usr/bin/env bash
# Deploy e rollback imutável por SHA completo do Vigia (ADR-010, TASKS 2.9, README §16.2, CTO #80).
#
# Regras:
#   - Nunca aceita `:latest`; exige um commit SHA completo de 40 caracteres hexadecimais.
#   - Se o `pull` ou `vigia migrate up` falharem, os serviços actuais e os ficheiros
#     de estado permanecem intactos.
#   - A partir do momento em que os serviços começam a mudar (`up -d`), qualquer falha
#     (`up -d`, healthcheck ou `smoke-test.sh`) dispara rollback automático para o SHA
#     anterior sem reverter migrations (expand/contract, README §16.3).
#   - `previous_sha` e `current_sha` só são actualizados após deploy bem-sucedido.
#
# Uso:
#   VIGIA_DOMAIN=staging.vigia.ao bash scripts/deploy.sh deploy <40-hex-sha>
#   VIGIA_DOMAIN=staging.vigia.ao bash scripts/deploy.sh rollback [40-hex-sha]
set -euo pipefail

ACTION="${1:-}"
TARGET_SHA="${2:-}"
STATE_DIR="${VIGIA_STATE_DIR:-/var/lib/vigia}"
HEALTH_ATTEMPTS="${VIGIA_HEALTH_ATTEMPTS:-30}"
HEALTH_INTERVAL="${VIGIA_HEALTH_INTERVAL:-2}"
COMPOSE_ARGS=(-f compose.yaml -f compose.prod.yaml)

validate_sha() {
  local sha="$1"
  if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
    echo "erro: SHA inválido (esperados exactamente 40 dígitos hexadecimais): '${sha}'" >&2
    exit 1
  fi
}

write_state_file() {
  local path="$1"
  local value="$2"
  local tmp="${path}.tmp.$$"
  printf '%s\n' "$value" > "$tmp"
  mv "$tmp" "$path"
}

pull_release() {
  local sha="$1"
  export VIGIA_IMAGE_TAG="$sha"
  echo "==> A descarregar imagens fixadas em ${sha}"
  docker compose "${COMPOSE_ARGS[@]}" pull migrate api worker dispatcher web backup caddy
}

migrate_release() {
  local sha="$1"
  export VIGIA_IMAGE_TAG="$sha"
  echo "==> A aplicar migrations (expand/contract)"
  docker compose "${COMPOSE_ARGS[@]}" run --rm migrate
}

up_release() {
  local sha="$1"
  export VIGIA_IMAGE_TAG="$sha"
  echo "==> A actualizar serviços para ${sha}"
  docker compose "${COMPOSE_ARGS[@]}" up -d --no-build --remove-orphans db redis api worker dispatcher web caddy backup
}

wait_healthy() {
  local i
  for i in $(seq 1 "$HEALTH_ATTEMPTS"); do
    if docker compose "${COMPOSE_ARGS[@]}" exec -T api /vigia healthcheck >/dev/null 2>&1; then
      return 0
    fi
    if [ "$HEALTH_INTERVAL" != "0" ]; then
      sleep "$HEALTH_INTERVAL"
    fi
  done
  echo "erro: a API não ficou saudável após ${HEALTH_ATTEMPTS} tentativas" >&2
  return 1
}

run_smoke() {
  local domain="${VIGIA_DOMAIN:?definir VIGIA_DOMAIN}"
  BASE_URL="https://${domain}" CHECK_DOCKER=1 bash scripts/smoke-test.sh
}

rollback_services() {
  local target="$1"
  echo "==> A reverter serviços para ${target} (sem reverter migrations)" >&2
  # Imagens do SHA anterior costumam estar em cache local; tenta pull sem abortar se offline.
  pull_release "$target" || true
  if ! up_release "$target"; then
    echo "erro crítico: rollback 'up -d' falhou para ${target}" >&2
    return 1
  fi
  wait_healthy || return 1
  run_smoke || return 1
}

mkdir -p "$STATE_DIR"

case "$ACTION" in
  deploy)
    [ -n "$TARGET_SHA" ] || { echo "uso: $0 deploy <40-hex-sha>" >&2; exit 1; }
    validate_sha "$TARGET_SHA"

    prev_sha=""
    if [ -f "${STATE_DIR}/current_sha" ]; then
      prev_sha="$(tr -d '[:space:]' < "${STATE_DIR}/current_sha")"
    fi

    # Fase 1 (antes de tocar nos serviços em execução): pull e migrations.
    # Qualquer erro aqui sai imediatamente sem mexer nos containers activos nem nos ficheiros de estado.
    if ! pull_release "$TARGET_SHA"; then
      echo "DEPLOY ABORTADO: falha ao descarregar imagens de ${TARGET_SHA}; serviços actuais intactos." >&2
      exit 1
    fi
    if ! migrate_release "$TARGET_SHA"; then
      echo "DEPLOY ABORTADO: falha nas migrations de ${TARGET_SHA}; serviços actuais intactos." >&2
      exit 1
    fi

    # Fase 2 (serviços começam a mudar): qualquer falha dispara rollback automático.
    if up_release "$TARGET_SHA" && wait_healthy && run_smoke; then
      if [ -n "$prev_sha" ] && [[ "$prev_sha" =~ ^[0-9a-f]{40}$ ]] && [ "$prev_sha" != "$TARGET_SHA" ]; then
        write_state_file "${STATE_DIR}/previous_sha" "$prev_sha"
      fi
      write_state_file "${STATE_DIR}/current_sha" "$TARGET_SHA"
      echo "DEPLOY OK: ${TARGET_SHA}"
      exit 0
    fi

    echo "DEPLOY FALHOU para ${TARGET_SHA}!" >&2
    if [ -n "$prev_sha" ] && [[ "$prev_sha" =~ ^[0-9a-f]{40}$ ]] && [ "$prev_sha" != "$TARGET_SHA" ]; then
      if rollback_services "$prev_sha"; then
        echo "ROLLBACK AUTOMÁTICO OK: reposto ${prev_sha}" >&2
      else
        echo "ROLLBACK AUTOMÁTICO FALHOU para ${prev_sha} — intervenção manual necessária!" >&2
      fi
    fi
    exit 1
    ;;

  rollback)
    if [ -z "$TARGET_SHA" ]; then
      [ -f "${STATE_DIR}/previous_sha" ] || { echo "erro: sem previous_sha registado em ${STATE_DIR}" >&2; exit 1; }
      TARGET_SHA="$(tr -d '[:space:]' < "${STATE_DIR}/previous_sha")"
    fi
    validate_sha "$TARGET_SHA"
    echo "==> Rollback manual para ${TARGET_SHA} (sem reverter migrations)"
    rollback_services "$TARGET_SHA"
    write_state_file "${STATE_DIR}/current_sha" "$TARGET_SHA"
    echo "ROLLBACK OK: ${TARGET_SHA}"
    ;;

  *)
    echo "uso: $0 <deploy <40-hex-sha> | rollback [40-hex-sha]>" >&2
    exit 1
    ;;
esac
