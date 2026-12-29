#!/usr/bin/env bash
# Promove para produção as imagens exactas já validadas em staging, por digest
# (@sha256:...) e sem rebuild (CTO #81, #91).
#
# Garantias:
#   - Exige a marca `staging-ok-<sha>` criada após deploy real com sucesso em staging.
#   - Verifica que `<sha>` e `staging-ok-<sha>` apontam para o mesmo digest SHA-256.
#   - Reutiliza `prod-<sha>` se já existir com o mesmo digest (retry idempotente).
#   - Recusa substituir `prod-<sha>` se existir com um digest diferente.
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
  promo_ref="${REGISTRY}/${name}:prod-${TARGET_SHA}"

  staged_digest="$(inspect_digest "$mark_ref")"
  if ! printf '%s' "$staged_digest" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
    echo "erro: SHA ${TARGET_SHA} não tem marca de deploy validado em staging (${mark_ref}); promoção para produção recusada." >&2
    exit 1
  fi

  src_digest="$(inspect_digest "$src_ref")"
  if [ "$src_digest" != "$staged_digest" ]; then
    echo "erro: digest de ${src_ref} (${src_digest}) difere do validado em staging (${staged_digest}); promoção recusada." >&2
    exit 1
  fi

  if existing="$(inspect_digest "$promo_ref")" && [ -n "$existing" ]; then
    if [ "$existing" = "$staged_digest" ]; then
      echo "Tag de promoção ${promo_ref} já existe com o mesmo digest (${staged_digest}); reutilizada sem substituir."
      continue
    fi
    echo "erro: tag de promoção ${promo_ref} já existe com digest diferente (${existing} != ${staged_digest}); recusa substituir." >&2
    exit 1
  fi

  echo "A promover ${name}@${staged_digest} -> ${promo_ref} (sem rebuild)..."
  docker buildx imagetools create -t "$promo_ref" "${REGISTRY}/${name}@${staged_digest}"
done
