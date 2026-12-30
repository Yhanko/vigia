#!/usr/bin/env bash
# Marca um SHA como validado em staging (tag imutável `staging-ok-<sha>` por digest)
# APENAS após um deploy real em staging com smoke test verde (CTO #91, #94).
# Nunca substitui uma marca existente com digest diferente e pára em qualquer
# erro de rede ou autenticação do registry.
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

for name in vigia vigia-web vigia-backup; do
  src_ref="${REGISTRY}/${name}:${TARGET_SHA}"
  mark_ref="${REGISTRY}/${name}:staging-ok-${TARGET_SHA}"

  inspect_tag_digest "$src_ref"
  case "$INSPECT_STATUS" in
    found)
      digest="$INSPECT_DIGEST"
      ;;
    not_found)
      echo "erro: imagem ${src_ref} não encontrada no registry ao marcar staging-ok." >&2
      exit 1
      ;;
    *)
      echo "erro: falha ao consultar ${src_ref} no registry ao marcar staging-ok: ${INSPECT_ERROR}" >&2
      exit 1
      ;;
  esac

  inspect_tag_digest "$mark_ref"
  case "$INSPECT_STATUS" in
    found)
      if [ "$INSPECT_DIGEST" = "$digest" ]; then
        echo "Marca ${mark_ref} já existe com o mesmo digest (${digest}); reutilizada."
        continue
      fi
      echo "erro: marca ${mark_ref} já existe com digest diferente (${INSPECT_DIGEST} != ${digest}); recusa substituir." >&2
      exit 1
      ;;
    not_found)
      ;;
    *)
      echo "erro: falha ao consultar ${mark_ref} no registry (abortado para nunca substituir uma marca existente): ${INSPECT_ERROR}" >&2
      exit 1
      ;;
  esac

  echo "A marcar ${name}@${digest} como validado em staging (${mark_ref})..."
  docker buildx imagetools create -t "$mark_ref" "${REGISTRY}/${name}@${digest}"
done
