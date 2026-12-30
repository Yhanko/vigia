#!/usr/bin/env bash
# Constrói e publica imagens imutáveis por SHA em staging, reutilizando qualquer
# tag já publicada sem nunca a substituir (CTO #81, #91, #94).
# Só constrói quando o registry responde explicitamente que a tag não existe;
# em qualquer erro de rede, autenticação ou servidor, pára imediatamente.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/ci/registry-lib.sh
source "${SCRIPT_DIR}/registry-lib.sh"

REGISTRY="${REGISTRY:?definir REGISTRY (ex.: ghcr.io/yhanko)}"
TARGET_SHA="${TARGET_SHA:?definir TARGET_SHA}"

if ! printf '%s' "$TARGET_SHA" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "erro: TARGET_SHA inválido: ${TARGET_SHA}" >&2
  exit 1
fi

build_if_missing() {
  local name="$1"
  local dockerfile="$2"
  local pass_version_args="$3"
  local ref="${REGISTRY}/${name}:${TARGET_SHA}"

  inspect_tag_digest "$ref"
  case "$INSPECT_STATUS" in
    found)
      echo "Tag imutável ${ref} (${INSPECT_DIGEST}) já existe no registry; a reutilizar sem reconstruir nem substituir."
      return 0
      ;;
    not_found)
      ;;
    *)
      echo "erro: falha ao consultar ${ref} no registry (não foi 'not found'; abortado para nunca substituir uma tag existente): ${INSPECT_ERROR}" >&2
      exit 1
      ;;
  esac

  echo "A construir e publicar ${ref}..."
  if [ "$pass_version_args" = "1" ]; then
    docker buildx build --push --target runtime \
      -f "$dockerfile" \
      --build-arg VERSION="${TARGET_SHA}" \
      --build-arg COMMIT="${TARGET_SHA}" \
      -t "$ref" .
  else
    docker buildx build --push --target runtime \
      -f "$dockerfile" \
      -t "$ref" .
  fi
}

build_if_missing "vigia" "Dockerfile" "1"
build_if_missing "vigia-web" "web/Dockerfile" "0"
build_if_missing "vigia-backup" "infrastructure/docker/backup/Dockerfile" "0"
