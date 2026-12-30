#!/usr/bin/env bash
# Promove para produção as imagens exactas já validadas em staging, por digest
# (@sha256:...) e sem rebuild (CTO #81, #91, #94).
#
# Garantias:
#   - Exige a marca `staging-ok-<sha>` criada após deploy real com sucesso em staging.
#   - Verifica que `<sha>` e `staging-ok-<sha>` apontam para o mesmo digest SHA-256.
#   - Reutiliza `prod-<sha>` se já existir com o mesmo digest (retry idempotente).
#   - Recusa substituir `prod-<sha>` se existir com um digest diferente.
#   - Em qualquer erro de rede, autenticação ou servidor do registry, pára imediatamente.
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
  promo_ref="${REGISTRY}/${name}:prod-${TARGET_SHA}"

  inspect_tag_digest "$mark_ref"
  case "$INSPECT_STATUS" in
    found)
      staged_digest="$INSPECT_DIGEST"
      ;;
    not_found)
      echo "erro: SHA ${TARGET_SHA} não tem marca de deploy validado em staging (${mark_ref}); promoção para produção recusada." >&2
      exit 1
      ;;
    *)
      echo "erro: falha ao consultar ${mark_ref} no registry: ${INSPECT_ERROR}" >&2
      exit 1
      ;;
  esac

  inspect_tag_digest "$src_ref"
  case "$INSPECT_STATUS" in
    found)
      src_digest="$INSPECT_DIGEST"
      ;;
    not_found)
      echo "erro: imagem ${src_ref} não encontrada no registry; promoção recusada." >&2
      exit 1
      ;;
    *)
      echo "erro: falha ao consultar ${src_ref} no registry: ${INSPECT_ERROR}" >&2
      exit 1
      ;;
  esac

  if [ "$src_digest" != "$staged_digest" ]; then
    echo "erro: digest de ${src_ref} (${src_digest}) difere do validado em staging (${staged_digest}); promoção recusada." >&2
    exit 1
  fi

  inspect_tag_digest "$promo_ref"
  case "$INSPECT_STATUS" in
    found)
      if [ "$INSPECT_DIGEST" = "$staged_digest" ]; then
        echo "Tag de promoção ${promo_ref} já existe com o mesmo digest (${staged_digest}); reutilizada sem substituir."
        continue
      fi
      echo "erro: tag de promoção ${promo_ref} já existe com digest diferente (${INSPECT_DIGEST} != ${staged_digest}); recusa substituir." >&2
      exit 1
      ;;
    not_found)
      ;;
    *)
      echo "erro: falha ao consultar ${promo_ref} no registry (abortado para nunca substituir uma tag existente): ${INSPECT_ERROR}" >&2
      exit 1
      ;;
  esac

  echo "A promover ${name}@${staged_digest} -> ${promo_ref} (sem rebuild)..."
  docker buildx imagetools create -t "$promo_ref" "${REGISTRY}/${name}@${staged_digest}"
done
