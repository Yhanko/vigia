# Runbook: API em baixo

**Sintomas:** `/health/ready` da `api` falha; o proxy devolve `502`/`503`;
a interface não carrega; os SDKs dos clientes recebem erros ou timeouts na
ingestão (os SDKs Sentry descartam eventos depois de poucas tentativas, por
isso **cada minuto em baixo são erros dos clientes perdidos**).

## Primeiros 5 minutos

1. Confirmar de fora (ver [alerta-externo.md](alerta-externo.md)) e de dentro:
   ```bash
   docker compose -f compose.yaml -f compose.prod.yaml ps
   docker compose -f compose.yaml -f compose.prod.yaml exec api /vigia healthcheck; echo "exit=$?"
   ```
2. Se houve um deploy na última hora: **rollback para a imagem anterior**
   antes de investigar (ADR-010):
   ```bash
   VIGIA_DOMAIN=<domínio> bash scripts/deploy.sh rollback
   ```
3. Se o container está em restart loop, ver o motivo:
   ```bash
   docker compose logs --since 15m api | tail -200
   docker inspect --format '{{.State.OOMKilled}} {{.State.ExitCode}}' $(docker compose ps -q api)
   ```

## Diagnóstico por causa

| O que se vê | Causa provável | Acção |
|---|---|---|
| `OOMKilled=true` | memória acima do limite do container | ver `GOMEMLIMIT` (≈80 % do limite), picos de ingestão; aumentar o limite só com a causa entendida |
| `readiness check failed` com a BD | PostgreSQL indisponível ou pool esgotado | [bd-em-baixo.md](bd-em-baixo.md); `vigia_db_pool_acquire_wait_total` a subir = pool esgotado |
| `readiness check failed` com o Redis | Redis em baixo | `docker compose logs redis`; o Redis tem `noeviction` com 256 MB: cheio → escrita recusada |
| arranque recusado com erro de configuração | segredo ou variável em falta/errada | a mensagem diz qual; corrigir o ficheiro em `secrets/` e `docker compose up -d api` |
| a API responde mas a ingestão devolve `429` | backpressure da fila | [backlog-da-fila.md](backlog-da-fila.md) |
| `5xx` só numa rota | erro de aplicação | `vigia_http_requests_total{code=~"5.."}` por `route`; rollback se veio de um deploy |

## Métricas úteis (porta 9090, rede interna)

- `vigia_http_requests_total`, `vigia_http_request_duration_seconds` por rota;
- `vigia_ingest_events_total{outcome}`, `vigia_ingest_rate_limited_total{reason}`;
- `vigia_db_pool_connections{state}`, `vigia_db_pool_acquire_wait_total`;
- `vigia_build_info` (que versão está a correr).

## Reposição

- Depois de corrigir: `/health/ready` verde, um evento de teste de um SDK
  chega a um issue (projecto interno de dogfooding), e o login funciona.
- O shutdown é gracioso: a `api` deixa de estar pronta, espera
  `SHUTDOWN_DRAIN_DELAY` e drena pedidos até `API_SHUTDOWN_TIMEOUT`.
  `docker compose restart api` é seguro e não corta pedidos a meio.

## Depois

Post-mortem se o impacto for maior que 5 minutos: duração, eventos perdidos
estimados (pela queda de `vigia_ingest_events_total`), causa e o que evita
a repetição.
