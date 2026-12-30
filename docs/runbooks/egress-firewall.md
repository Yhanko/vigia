# Runbook — Firewall de Egress (`DOCKER-USER`) para `dispatcher` e `fetcher`

> Referências: ADR-012 §3.1, README §11.2, `infrastructure/host/firewall-docker-egress.sh`.

## 1. Objectivo

Em produção (`compose.prod.yaml`), o processo `worker` vive apenas na rede interna `backend` (`internal: true`, sem saída para a internet). Apenas `dispatcher` e `fetcher` ligam-se à rede `egress`.

Embora todos os pedidos a destinos de clientes passem obrigatoriamente por `internal/platform/ssrf`, a camada `DOCKER-USER` no host Linux impede ao nível do kernel que qualquer contentor na rede `egress` alcance:
- `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918);
- `100.64.0.0/10` (CGNAT);
- `127.0.0.0/8` (loopback);
- `169.254.0.0/16` (link-local e metadata de cloud `169.254.169.254`).

## 2. Aplicação no VPS

Executar como `root` após o primeiro `docker compose up -d` (que cria a rede `egress`):

```bash
EGRESS_NETWORK=vigia_egress bash infrastructure/host/firewall-docker-egress.sh
```

Para persistir entre reinícios do servidor, gravar com `netfilter-persistent save` (ou invocar via unidade `systemd` após `docker.service`).

## 3. Verificação

```bash
iptables -L DOCKER-USER -n -v --line-numbers
```

Confirmar que as regras `DROP` para `169.254.0.0/16` e os blocos RFC 1918 aparecem antes da regra final `RETURN` de `DOCKER-USER`.
