#!/usr/bin/env bash
# Biblioteca partilhada pelos scripts de registry do CI (CTO #94).
# Distingue estritamente entre:
#   - "found":     a tag existe e devolve um digest sha256 válido;
#   - "not_found": o registry respondeu explicitamente que a tag não existe;
#   - "error":     qualquer outra falha (rede, DNS, timeout, 401/403, 5xx ou erro desconhecido).
#
# Fail-closed: qualquer erro desconhecido devolve "error" para nunca arriscar
# reconstruir ou substituir uma tag imutável existente.

# shellcheck disable=SC2034
INSPECT_STATUS=""
# shellcheck disable=SC2034
INSPECT_DIGEST=""
# shellcheck disable=SC2034
INSPECT_ERROR=""

inspect_tag_digest() {
  local ref="$1"
  INSPECT_STATUS="error"
  INSPECT_DIGEST=""
  INSPECT_ERROR=""

  local out rc
  set +e
  out="$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest.Digest}}' 2>&1)"
  rc=$?
  set -e

  if [ "$rc" -eq 0 ]; then
    local digest
    digest="$(printf '%s' "$out" | tr -d '"' | tr -d '[:space:]')"
    if printf '%s' "$digest" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
      INSPECT_STATUS="found"
      INSPECT_DIGEST="$digest"
      return 0
    fi
    INSPECT_STATUS="error"
    INSPECT_ERROR="digest inválido devolvido pelo registry para ${ref}: '${out}'"
    return 0
  fi

  local lower ref_lower tag_lower cleaned
  lower="$(printf '%s' "$out" | tr '[:upper:]' '[:lower:]')"
  ref_lower="$(printf '%s' "$ref" | tr '[:upper:]' '[:lower:]')"
  cleaned="${lower//"$ref_lower"/}"
  if [[ "$ref_lower" == *:* ]]; then
    tag_lower="${ref_lower##*:}"
    if [ -n "$tag_lower" ]; then
      cleaned="${cleaned//"$tag_lower"/}"
    fi
  fi

  # Rejeitar primeiro qualquer indicador de erro de autenticação, rede ou servidor
  # (CTO #94, #96: avaliado após remover a referência/tag da mensagem para que
  # dígitos num SHA como 500/401/403 nunca sejam confundidos com códigos HTTP).
  if printf '%s' "$cleaned" | grep -Eq '(unauthorized|denied|authentication required|dial tcp|no such host|i/o timeout|connection refused|tls|context deadline exceeded|(^|[^0-9a-f])(401|403|500|502|503|504)([^0-9a-f]|$))'; then
    INSPECT_STATUS="error"
    INSPECT_ERROR="$out"
    return 0
  fi

  # Apenas considerar ausente quando o registry responder explicitamente que não existe.
  if printf '%s' "$cleaned" | grep -Eq '(not found|manifest unknown|name unknown|(^|[^0-9a-f])404([^0-9a-f]|$))'; then
    INSPECT_STATUS="not_found"
    INSPECT_ERROR="$out"
    return 0
  fi

  INSPECT_STATUS="error"
  INSPECT_ERROR="$out"
  return 0
}
