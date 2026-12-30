#!/usr/bin/env bash
# Defesa em profundidade na firewall do host (DOCKER-USER, ADR-012 §3.1).
# Bloqueia, a partir da sub-rede da rede Docker `egress` (usada por dispatcher e
# fetcher), qualquer tráfego de saída destinado a endereços privados, loopback,
# CGNAT ou metadata (169.254.0.0/16). Complementa (não substitui) o pacote
# internal/platform/ssrf.
#
# Uso (como root no VPS, depois de a rede egress existir no Docker):
#   EGRESS_NETWORK=vigia_egress bash infrastructure/host/firewall-docker-egress.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "erro: executar como root" >&2
  exit 1
fi

EGRESS_NETWORK="${EGRESS_NETWORK:-vigia_egress}"
if ! command -v docker >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1; then
  echo "erro: docker e iptables são obrigatórios" >&2
  exit 1
fi

SUBNET="$(docker network inspect "$EGRESS_NETWORK" --format '{{(index .IPAM.Config 0).Subnet}}')"
if [ -z "$SUBNET" ]; then
  echo "erro: não foi possível obter a sub-rede de ${EGRESS_NETWORK}" >&2
  exit 1
fi

# Permitir ligações estabelecidas/relacionadas primeiro (idempotente).
iptables -C DOCKER-USER -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null \
  || iptables -I DOCKER-USER 1 -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

# Bloquear intervalos privados, CGNAT, loopback e link-local/metadata (ADR-012 §3.1).
BLOCKED_CIDRS=(
  "10.0.0.0/8"
  "100.64.0.0/10"
  "127.0.0.0/8"
  "169.254.0.0/16"
  "172.16.0.0/12"
  "192.168.0.0/16"
)

for dst in "${BLOCKED_CIDRS[@]}"; do
  iptables -C DOCKER-USER -s "$SUBNET" -d "$dst" -j DROP 2>/dev/null \
    || iptables -I DOCKER-USER 2 -s "$SUBNET" -d "$dst" -j DROP
done

echo "DOCKER-USER aplicado para ${EGRESS_NETWORK} (${SUBNET}): intervalos privados e metadata bloqueados."
