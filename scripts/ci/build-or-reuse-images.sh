#!/usr/bin/env bash
# Constrói e publica imagens imutáveis por SHA em staging, reutilizando qualquer
# tag já publicada sem nunca a substituir (CTO #81, #91).
set -euo pipefail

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

  if docker buildx imagetools inspect "$ref" >/dev/null 2>&1; then
    echo "Tag imutável ${ref} já existe no registry; a reutilizar sem reconstruir nem substituir."
    return 0
  fi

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
