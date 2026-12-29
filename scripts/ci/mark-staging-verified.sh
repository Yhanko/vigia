#!/usr/bin/env bash
# Marca um SHA como validado em staging (tag imutável `staging-ok-<sha>` por digest)
# APENAS após um deploy real em staging com smoke test verde (CTO #91).
# Nunca substitui uma marca existente com digest diferente.
set -euo pipefail

REGISTRY="${REGISTRY:?definir REGISTRY (ex.: ghcr.io/yhanko)}"
TARGET_SHA="${TARGET_SHA:?definir TARGET_SHA}"

if ! printf '%s' "$TARGET_SHA" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "erro: TARGET_SHA inválido: ${TARGET_SHA}" >&2
  exit 1
fi

inspect_digest() {
  local ref="$1"
  docker buildx imagetools inspect "$ref" --format '{{json .Manifest.Digest}}' 2>/dev/null | tr -d '"' | tr -d '[:space:]'
}

for name in vigia vigia-web vigia-backup; do
  src_ref="${REGISTRY}/${name}:${TARGET_SHA}"
  mark_ref="${REGISTRY}/${name}:staging-ok-${TARGET_SHA}"

  digest="$(inspect_digest "$src_ref")"
  if ! printf '%s' "$digest" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
    echo "erro: imagem ${src_ref} não encontrada ou digest inválido ao marcar staging-ok." >&2
    exit 1
  fi

  if existing="$(inspect_digest "$mark_ref")" && [ -n "$existing" ]; then
    if [ "$existing" = "$digest" ]; then
      echo "Marca ${mark_ref} já existe com o mesmo digest (${digest}); reutilizada."
      continue
    fi
    echo "erro: marca ${mark_ref} já existe com digest diferente (${existing} != ${digest}); recusa substituir." >&2
    exit 1
  fi

  echo "A marcar ${name}@${digest} como validado em staging (${mark_ref})..."
  docker buildx imagetools create -t "$mark_ref" "${REGISTRY}/${name}@${digest}"
done
