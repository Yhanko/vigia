#!/usr/bin/env bash
# Fonte única de verdade para os ficheiros enviados pelo deploy.yml e usados pelo
# ensaio de deploy real (CTO #92). Garante que deploy.yml, deploy.sh e o ensaio
# nunca divergem e que secrets/ e .env nunca são empacotados.
set -euo pipefail

# Ficheiros de configuração versionados por SHA no servidor (${STATE_DIR}/releases/<sha>/).
# Deve incluir TODOS os ficheiros montados por compose.yaml e compose.prod.yaml,
# nunca segredos (secrets/) nem .env.
CONFIG_FILES=(
  "compose.yaml"
  "compose.prod.yaml"
  "infrastructure/docker/caddy/Caddyfile"
  "infrastructure/docker/redis/redis.conf"
)

# Scripts operacionais enviados para ${DEPLOY_DIR}/scripts/.
SCRIPT_FILES=(
  "scripts/deploy.sh"
  "scripts/smoke-test.sh"
  "scripts/ci/release-files.sh"
)

assert_no_secrets() {
  local f
  for f in "$@"; do
    case "$f" in
      secrets/*|*/secrets/*|.env|.env.*|*/.env|*/.env.*)
        echo "erro: ficheiro proibido na lista de release (segredos nunca são enviados): ${f}" >&2
        exit 1
        ;;
    esac
  done
}

cmd="${1:-}"
case "$cmd" in
  config)
    assert_no_secrets "${CONFIG_FILES[@]}"
    printf '%s\n' "${CONFIG_FILES[@]}"
    ;;
  scripts)
    assert_no_secrets "${SCRIPT_FILES[@]}"
    printf '%s\n' "${SCRIPT_FILES[@]}"
    ;;
  pack-config)
    assert_no_secrets "${CONFIG_FILES[@]}"
    tar -czf - "${CONFIG_FILES[@]}"
    ;;
  pack-scripts)
    assert_no_secrets "${SCRIPT_FILES[@]}"
    tar -czf - "${SCRIPT_FILES[@]}"
    ;;
  *)
    echo "uso: $0 <config|scripts|pack-config|pack-scripts>" >&2
    exit 1
    ;;
esac
