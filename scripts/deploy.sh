#!/usr/bin/env bash
# Deploy e rollback imutável por SHA completo do Vigia (ADR-010, TASKS 2.9, README §16.2).
#
# Regras:
#   - Nunca aceita `:latest`; exige um commit SHA completo de 40 caracteres hexadecimais.
#   - Aplica `vigia migrate up` antes de recriar api/worker/dispatcher/web/caddy.
#   - Executa `scripts/smoke-test.sh` após o arranque; se falhar, reverte automaticamente
#     para o SHA anterior (nunca reverte migrations destrutivas — README §16.3).
#
# Uso:
#   VIGIA_DOMAIN=staging.vigia.ao bash scripts/deploy.sh deploy <40-hex-sha>
#   VIGIA_DOMAIN=staging.vigia.ao bash scripts/deploy.sh rollback [40-hex-sha]
set -euo pipefail

ACTION="${1:-}"
TARGET_SHA="${2:-}"
STATE_DIR="${VIGIA_STATE_DIR:-/var/lib/vigia}"
COMPOSE_ARGS=(-f compose.yaml -f compose.prod.yaml)

validate_sha() {
  local sha="$1"
  if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
    echo "erro: SHA inválido (esperados exactamente 40 dígitos hexadecimais): '${sha}'" >&2
    exit 1
  fi
}

apply_release() {
  local sha="$1"
  local run_migrations="$2"
  export VIGIA_IMAGE_TAG="$sha"

  echo "==> A descarregar imagens fixadas em ${sha}"
  docker compose "${COMPOSE_ARGS[@]}" pull migrate api worker dispatcher web backup caddy

  if [ "$run_migrations" = "1" ]; then
    echo "==> A aplicar migrations (expand/contract)"
    docker compose "${COMPOSE_ARGS[@]}" run --rm migrate
  fi

  echo "==> A actualizar serviços para ${sha}"
  docker compose "${COMPOSE_ARGS[@]}" up -d --no-build --remove-orphans db redis api worker dispatcher web caddy backup
}

wait_healthy() {
  local attempts=30
  for i in $(seq 1 "$attempts"); do
    if docker compose "${COMPOSE_ARGS[@]}" exec -T api /vigia healthcheck >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "erro: a API não ficou saudável após $((attempts * 2)) s" >&2
  return 1
}

run_smoke() {
  local domain="${VIGIA_DOMAIN:?definir VIGIA_DOMAIN}"
  BASE_URL="https://${domain}" CHECK_DOCKER=1 bash scripts/smoke-test.sh
}

mkdir -p "$STATE_DIR"

case "$ACTION" in
  deploy)
    [ -n "$TARGET_SHA" ] || { echo "uso: $0 deploy <40-hex-sha>" >&2; exit 1; }
    validate_sha "$TARGET_SHA"

    prev_sha=""
    if [ -f "${STATE_DIR}/current_sha" ]; then
      prev_sha="$(cat "${STATE_DIR}/current_sha")"
      if [ -n "$prev_sha" ] && [ "$prev_sha" != "$TARGET_SHA" ]; then
        printf '%s\n' "$prev_sha" > "${STATE_DIR}/previous_sha"
      fi
    fi

    apply_release "$TARGET_SHA" 1

    if wait_healthy && run_smoke; then
      printf '%s\n' "$TARGET_SHA" > "${STATE_DIR}/current_sha"
      echo "DEPLOY OK: ${TARGET_SHA}"
      exit 0
    fi

    echo "DEPLOY FALHOU para ${TARGET_SHA}!" >&2
    if [ -n "$prev_sha" ] && [[ "$prev_sha" =~ ^[0-9a-f]{40}$ ]] && [ "$prev_sha" != "$TARGET_SHA" ]; then
      echo "==> A executar rollback automático para ${prev_sha} (sem reverter migrations)" >&2
      apply_release "$prev_sha" 0
      wait_healthy || true
      run_smoke || true
    fi
    exit 1
    ;;

  rollback)
    if [ -z "$TARGET_SHA" ]; then
      [ -f "${STATE_DIR}/previous_sha" ] || { echo "erro: sem previous_sha registado em ${STATE_DIR}" >&2; exit 1; }
      TARGET_SHA="$(cat "${STATE_DIR}/previous_sha")"
    fi
    validate_sha "$TARGET_SHA"
    echo "==> Rollback manual para ${TARGET_SHA} (sem reverter migrations)"
    apply_release "$TARGET_SHA" 0
    wait_healthy
    run_smoke
    printf '%s\n' "$TARGET_SHA" > "${STATE_DIR}/current_sha"
    echo "ROLLBACK OK: ${TARGET_SHA}"
    ;;

  *)
    echo "uso: $0 <deploy <40-hex-sha> | rollback [40-hex-sha]>" >&2
    exit 1
    ;;
esac
