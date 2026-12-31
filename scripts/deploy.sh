#!/usr/bin/env bash
# Deploy e rollback imutável por SHA completo do Vigia (ADR-010, TASKS 2.9, README §16.2, CTO #80, #90, #92).
#
# Regras:
#   - Nunca aceita `:latest`; exige um commit SHA completo de 40 caracteres hexadecimais.
#   - Guarda todos os ficheiros de configuração montados pelo compose (compose.yaml,
#     compose.prod.yaml, Caddyfile, redis.conf — lista única em scripts/ci/release-files.sh)
#     versionados por SHA em `${STATE_DIR}/releases/<sha>/` (CTO #90, #92). Segredos nunca.
#   - Passa `--project-directory "${DEPLOY_DIR}"` em TODOS os comandos `docker compose`
#     para resolver `.env`, `./secrets/` e volumes relativos sempre na pasta de deploy (CTO #92).
#   - Se o `pull` ou `vigia migrate up` falharem, os serviços actuais, os ficheiros activos
#     e os ficheiros de estado permanecem intactos.
#   - A partir do momento em que os serviços começam a mudar (`up -d`), qualquer falha
#     (`up -d`, healthcheck ou `smoke-test.sh`) dispara rollback automático para o SHA
#     anterior — repondo também os ficheiros de configuração desse SHA e recriando Caddy/Redis
#     se a sua configuração tiver mudado — sem reverter migrations (expand/contract, README §16.3).
#   - `previous_sha` e `current_sha` só são actualizados após deploy bem-sucedido.
#
# Uso:
#   VIGIA_DOMAIN=staging.vigia.ao bash scripts/deploy.sh deploy <40-hex-sha>
#   VIGIA_DOMAIN=staging.vigia.ao bash scripts/deploy.sh rollback [40-hex-sha]
set -euo pipefail

ACTION="${1:-}"
TARGET_SHA="${2:-}"
DEPLOY_DIR="$(cd "${VIGIA_DEPLOY_DIR:-$PWD}" && pwd)"
STATE_DIR="${VIGIA_STATE_DIR:-/var/lib/vigia}"
RELEASES_DIR="${STATE_DIR}/releases"
HEALTH_ATTEMPTS="${VIGIA_HEALTH_ATTEMPTS:-30}"
HEALTH_INTERVAL="${VIGIA_HEALTH_INTERVAL:-2}"
RUN_MIGRATIONS="${VIGIA_RUN_MIGRATIONS:-1}"
CHECK_DOCKER="${VIGIA_CHECK_DOCKER:-1}"
COMPOSE_ARGS=(--project-directory "$DEPLOY_DIR" -f "${DEPLOY_DIR}/compose.yaml" -f "${DEPLOY_DIR}/compose.prod.yaml")

read -r -a PULL_SERVICES <<< "${VIGIA_PULL_SERVICES:-migrate api worker dispatcher fetcher evaluator web backup caddy}"
read -r -a DEPLOY_SERVICES <<< "${VIGIA_DEPLOY_SERVICES:-db redis api worker dispatcher fetcher evaluator web caddy backup}"

CADDYFILE_REL="infrastructure/docker/caddy/Caddyfile"
REDISCONF_REL="infrastructure/docker/redis/redis.conf"
CADDYFILE_CHANGED=0
REDISCONF_CHANGED=0

# Lista única de ficheiros de configuração versionados por SHA (partilhada com deploy.yml).
RELEASE_FILES_SCRIPT="${DEPLOY_DIR}/scripts/ci/release-files.sh"
CONFIG_FILES=()
if [ -f "$RELEASE_FILES_SCRIPT" ]; then
  while IFS= read -r line; do
    [ -n "$line" ] && CONFIG_FILES+=("$line")
  done < <(bash "$RELEASE_FILES_SCRIPT" config)
else
  CONFIG_FILES=(
    "compose.yaml"
    "compose.prod.yaml"
    "$CADDYFILE_REL"
    "$REDISCONF_REL"
  )
fi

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

file_sha256() {
  local path="$1"
  if [ ! -f "$path" ]; then
    printf ''
    return 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print $1}'
  else
    cksum "$path" | awk '{print $1}'
  fi
}

copy_file_atomic() {
  local src="$1"
  local dst="$2"
  mkdir -p "$(dirname "$dst")"
  local tmp="${dst}.tmp.$$"
  cp "$src" "$tmp"
  mv "$tmp" "$dst"
}

# snapshot_active_config_for_sha guarda uma cópia imutável dos ficheiros activos
# actuais em ${RELEASES_DIR}/${sha}/ se ainda não existir snapshot para esse SHA.
snapshot_active_config_for_sha() {
  local sha="$1"
  [ -n "$sha" ] || return 0
  local rel_dir="${RELEASES_DIR}/${sha}"
  mkdir -p "$rel_dir"
  local rel
  for rel in "${CONFIG_FILES[@]}"; do
    if [ -f "${DEPLOY_DIR}/${rel}" ] && [ ! -f "${rel_dir}/${rel}" ]; then
      copy_file_atomic "${DEPLOY_DIR}/${rel}" "${rel_dir}/${rel}"
    fi
  done
}

# compose_args_for_sha devolve os argumentos --project-directory e -f para ler os
# compose files da release ${sha} sem mexer nos ficheiros activos do servidor (pull/migrate),
# mantendo .env e ./secrets/ resolvidos a partir de ${DEPLOY_DIR} (CTO #92).
compose_args_for_sha() {
  local sha="$1"
  local rel_dir="${RELEASES_DIR}/${sha}"
  if [ -f "${rel_dir}/compose.yaml" ] && [ -f "${rel_dir}/compose.prod.yaml" ]; then
    printf '%s\n' "--project-directory" "$DEPLOY_DIR" "-f" "${rel_dir}/compose.yaml" "-f" "${rel_dir}/compose.prod.yaml"
  else
    printf '%s\n' "${COMPOSE_ARGS[@]}"
  fi
}

# activate_config_for_sha activa os ficheiros de configuração de ${sha} no
# directório de deploy, actualiza VIGIA_CADDYFILE_SHA256 / VIGIA_REDISCONF_SHA256
# e assinala CADDYFILE_CHANGED=1 / REDISCONF_CHANGED=1 quando mudarem (CTO #90, #92).
activate_config_for_sha() {
  local sha="$1"
  local rel_dir="${RELEASES_DIR}/${sha}"
  local before_caddy after_caddy before_redis after_redis rel
  before_caddy="$(file_sha256 "${DEPLOY_DIR}/${CADDYFILE_REL}")"
  before_redis="$(file_sha256 "${DEPLOY_DIR}/${REDISCONF_REL}")"
  CADDYFILE_CHANGED=0
  REDISCONF_CHANGED=0

  if [ -d "$rel_dir" ]; then
    for rel in "${CONFIG_FILES[@]}"; do
      if [ -f "${rel_dir}/${rel}" ]; then
        copy_file_atomic "${rel_dir}/${rel}" "${DEPLOY_DIR}/${rel}"
      fi
    done
  else
    snapshot_active_config_for_sha "$sha"
  fi

  after_caddy="$(file_sha256 "${DEPLOY_DIR}/${CADDYFILE_REL}")"
  if [ -n "$after_caddy" ]; then
    export VIGIA_CADDYFILE_SHA256="$after_caddy"
  else
    export VIGIA_CADDYFILE_SHA256="none"
  fi
  if [ -n "$before_caddy" ] && [ -n "$after_caddy" ] && [ "$before_caddy" != "$after_caddy" ]; then
    CADDYFILE_CHANGED=1
  fi

  after_redis="$(file_sha256 "${DEPLOY_DIR}/${REDISCONF_REL}")"
  if [ -n "$after_redis" ]; then
    export VIGIA_REDISCONF_SHA256="$after_redis"
  else
    export VIGIA_REDISCONF_SHA256="none"
  fi
  if [ -n "$before_redis" ] && [ -n "$after_redis" ] && [ "$before_redis" != "$after_redis" ]; then
    REDISCONF_CHANGED=1
  fi
}

pull_release() {
  local sha="$1"
  local args=()
  while IFS= read -r line; do
    args+=("$line")
  done < <(compose_args_for_sha "$sha")
  export VIGIA_IMAGE_TAG="$sha"
  echo "==> A descarregar imagens fixadas em ${sha}"
  docker compose "${args[@]}" pull "${PULL_SERVICES[@]}"
}

migrate_release() {
  local sha="$1"
  if [ "$RUN_MIGRATIONS" != "1" ]; then
    return 0
  fi
  local args=()
  while IFS= read -r line; do
    args+=("$line")
  done < <(compose_args_for_sha "$sha")
  export VIGIA_IMAGE_TAG="$sha"
  echo "==> A aplicar migrations (expand/contract)"
  docker compose "${args[@]}" run --rm migrate
}

up_release() {
  local sha="$1"
  export VIGIA_IMAGE_TAG="$sha"
  activate_config_for_sha "$sha" || return 1
  echo "==> A actualizar serviços para ${sha}"
  docker compose "${COMPOSE_ARGS[@]}" up -d --no-build --remove-orphans "${DEPLOY_SERVICES[@]}" || return 1

  if [ "$REDISCONF_CHANGED" = "1" ]; then
    echo "==> redis.conf alterado (${VIGIA_REDISCONF_SHA256}); a recriar contentor redis"
    docker compose "${COMPOSE_ARGS[@]}" up -d --no-build --force-recreate redis || return 1
  fi

  if [ "$CADDYFILE_CHANGED" = "1" ]; then
    echo "==> Caddyfile alterado (${VIGIA_CADDYFILE_SHA256}); a recriar contentor caddy"
    docker compose "${COMPOSE_ARGS[@]}" up -d --no-build --force-recreate caddy || return 1
  fi
}

# wait_healthy espera por todos os processos do Vigia, não só pela API: o smoke test
# verifica-os uma única vez e falhava se um deles ainda estivesse a arrancar.
wait_healthy() {
  if [ -n "${VIGIA_WAIT_HEALTH_CMD:-}" ]; then
    bash -c "$VIGIA_WAIT_HEALTH_CMD"
    return $?
  fi
  local i svc pending=()
  for svc in "${DEPLOY_SERVICES[@]}"; do
    case "$svc" in
      api|worker|dispatcher|fetcher|evaluator) pending+=("$svc") ;;
    esac
  done
  for i in $(seq 1 "$HEALTH_ATTEMPTS"); do
    while [ "${#pending[@]}" -gt 0 ]; do
      docker compose "${COMPOSE_ARGS[@]}" exec -T "${pending[0]}" /vigia healthcheck >/dev/null 2>&1 || break
      pending=("${pending[@]:1}")
    done
    if [ "${#pending[@]}" -eq 0 ]; then
      return 0
    fi
    if [ "$HEALTH_INTERVAL" != "0" ]; then
      sleep "$HEALTH_INTERVAL"
    fi
  done
  echo "erro: ${pending[0]} não ficou saudável após ${HEALTH_ATTEMPTS} tentativas" >&2
  return 1
}

smoke_base_url() {
  if [ -n "${VIGIA_SMOKE_BASE_URL:-}" ]; then
    printf '%s' "${VIGIA_SMOKE_BASE_URL%/}"
  else
    printf 'https://%s' "${VIGIA_DOMAIN:?definir VIGIA_DOMAIN}"
  fi
}

# wait_edge espera que o Caddy responda pelo endereço público. No primeiro deploy
# ainda não tem certificado e recusa as ligações TLS até o obter.
wait_edge() {
  local base_url i code=""
  base_url="$(smoke_base_url)" || return 1
  for i in $(seq 1 "$HEALTH_ATTEMPTS"); do
    code="$(curl -s --retry 0 --max-time 5 -o /dev/null -w '%{http_code}' "${base_url}/api/v1/status")" || true
    if [ "$code" = "200" ]; then
      return 0
    fi
    if [ "$HEALTH_INTERVAL" != "0" ]; then
      sleep "$HEALTH_INTERVAL"
    fi
  done
  echo "erro: ${base_url} não respondeu 200 após ${HEALTH_ATTEMPTS} tentativas (último código: ${code:-nenhum})" >&2
  return 1
}

run_smoke() {
  local base_url
  base_url="$(smoke_base_url)" || return 1
  BASE_URL="$base_url" CHECK_DOCKER="$CHECK_DOCKER" VIGIA_DEPLOY_DIR="$DEPLOY_DIR" bash "${DEPLOY_DIR}/scripts/smoke-test.sh"
}

rollback_services() {
  local target="$1"
  echo "==> A reverter serviços e configuração para ${target} (sem reverter migrations)" >&2
  pull_release "$target" || true
  if ! up_release "$target"; then
    echo "erro crítico: rollback 'up -d' falhou para ${target}" >&2
    return 1
  fi
  wait_healthy || return 1
  wait_edge || return 1
  run_smoke || return 1
}

mkdir -p "$STATE_DIR" "$RELEASES_DIR"

case "$ACTION" in
  deploy)
    [ -n "$TARGET_SHA" ] || { echo "uso: $0 deploy <40-hex-sha>" >&2; exit 1; }
    validate_sha "$TARGET_SHA"

    prev_sha=""
    if [ -f "${STATE_DIR}/current_sha" ]; then
      prev_sha="$(tr -d '[:space:]' < "${STATE_DIR}/current_sha")"
      if [ -n "$prev_sha" ] && [[ "$prev_sha" =~ ^[0-9a-f]{40}$ ]]; then
        snapshot_active_config_for_sha "$prev_sha"
      fi
    fi

    # Fase 1 (antes de tocar nos serviços ou ficheiros activos): pull e migrations.
    if ! pull_release "$TARGET_SHA"; then
      echo "DEPLOY ABORTADO: falha ao descarregar imagens de ${TARGET_SHA}; serviços e configuração actuais intactos." >&2
      exit 1
    fi
    if ! migrate_release "$TARGET_SHA"; then
      echo "DEPLOY ABORTADO: falha nas migrations de ${TARGET_SHA}; serviços e configuração actuais intactos." >&2
      exit 1
    fi

    # Fase 2 (serviços e configuração começam a mudar): qualquer falha dispara rollback automático.
    if up_release "$TARGET_SHA" && wait_healthy && wait_edge && run_smoke; then
      if [ -n "$prev_sha" ] && [[ "$prev_sha" =~ ^[0-9a-f]{40}$ ]] && [ "$prev_sha" != "$TARGET_SHA" ]; then
        write_state_file "${STATE_DIR}/previous_sha" "$prev_sha"
      fi
      write_state_file "${STATE_DIR}/current_sha" "$TARGET_SHA"
      echo "DEPLOY OK: ${TARGET_SHA}"
      exit 0
    fi

    # Só o estado dos contentores: os logs podem levar dados e a saída do deploy é pública.
    docker compose "${COMPOSE_ARGS[@]}" ps -a --format '{{.Service}}: {{.Status}}' >&2 || true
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
