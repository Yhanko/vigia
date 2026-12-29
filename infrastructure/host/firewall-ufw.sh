#!/usr/bin/env bash
# Baseline de firewall (UFW) para o VPS de produção/staging do Vigia (ADR-010, TASKS 2.9).
#
# Abre apenas SSH (com rate limit), HTTP (80, para desafio ACME e redirect) e HTTPS (443).
# PostgreSQL, Redis e :9090 nunca publicam portas no host em compose.prod.yaml.
#
# Uso (como root no VPS Ubuntu/Debian):
#   SSH_PORT=22 bash infrastructure/host/firewall-ufw.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "erro: executar como root" >&2
  exit 1
fi

SSH_PORT="${SSH_PORT:-22}"
if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || [ "$SSH_PORT" -lt 1 ] || [ "$SSH_PORT" -gt 65535 ]; then
  echo "erro: SSH_PORT inválido: $SSH_PORT" >&2
  exit 1
fi

if ! command -v ufw >/dev/null 2>&1; then
  echo "erro: ufw não está instalado (instalar com: apt-get update && apt-get install -y ufw)" >&2
  exit 1
fi

ufw default deny incoming
ufw default allow outgoing

# SSH limitado contra brute force (usar apenas autenticação por chave pública no sshd_config).
ufw limit "${SSH_PORT}/tcp" comment "SSH rate-limited"

# Caddy (único ponto de entrada público).
ufw allow 80/tcp comment "Vigia HTTP ACME/redirect"
ufw allow 443/tcp comment "Vigia HTTPS"
ufw allow 443/udp comment "Vigia HTTP/3 QUIC"

ufw --force enable
ufw status verbose
