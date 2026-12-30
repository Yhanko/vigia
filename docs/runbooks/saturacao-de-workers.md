# Runbook: saturação de workers

**Sintomas:** alertas `IngestProcessingSlow` ou `NotificationDispatchSlow`; a
espera na fila (`vigia_job_queue_wait_seconds`) sobe com o `worker` e o
`dispatcher` vivos; CPU do contentor no limite.

Difere do [backlog-da-fila.md](backlog-da-fila.md): aqui os consumidores
trabalham, mas não chegam para o que entra.

## Primeiros 5 minutos

1. Que fila espera e que tipo de job gasta o tempo:
   ```promql
   vigia:queue_wait_seconds:p95_5m
   topk(5, sum by (kind) (rate(vigia_job_duration_seconds_sum[5m])))
   ```
   O segundo valor é o número médio de jobs desse tipo em simultâneo.
2. Recursos: `docker stats --no-stream`.

## Diagnóstico

| O que se vê | Causa | Acção |
|---|---|---|
| CPU do `worker` no limite | processamento de eventos | mais réplicas (abaixo) |
| CPU baixa e `vigia_db_pool_acquire_wait_total` a subir | pool esgotado | rever `DATABASE_MAX_CONNS` com a tabela de [pool-de-ligacoes.md](pool-de-ligacoes.md) |
| CPU baixa, jobs longos num só `kind` | consulta lenta ou fornecedor lento | `vigia_db_query_duration_seconds`, [falha-de-fornecedor.md](falha-de-fornecedor.md) |
| `vigia_job_redeliveries_total` a subir | jobs que falham e repetem | corrigir a causa primeiro: mais réplicas só multiplicam os erros |

## Aumentar a capacidade

Os workers não guardam estado e o River distribui os jobs:

```bash
docker compose -f compose.yaml -f compose.prod.yaml up -d --no-recreate --scale worker=2 worker
```

Antes, confirmar que as ligações novas cabem em `max_connections` e que o VPS
tem memória. Confirmar depois que a espera desce em 5 minutos.

## O que não fazer

- Não aumentar a concorrência das filas no código em plena avaria: a base de
  dados pode ser o gargalo e fica pior.
- Não reiniciar o `worker` repetidamente: cada reinício volta a pôr na fila os
  jobs em curso.
