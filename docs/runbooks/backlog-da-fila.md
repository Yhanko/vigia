# Runbook: backlog da fila

**Sintomas:** `vigia_queue_jobs{state="available"}` a crescer; a ingestão
devolve `429` com `X-Sentry-Rate-Limits` e
`vigia_ingest_rate_limited_total{reason="backpressure"}` a subir; issues
novos e notificações aparecem com minutos de atraso.

A fila é o River no PostgreSQL (ADR-004). As filas são `ingest`, `alerts`,
`notifications` e `maintenance`. A ingestão recusa eventos novos (`429`) quando a
fila `ingest` tem mais de **50 000** jobs disponíveis ou o mais antigo tem
mais de **5 minutos** (ADR-004 §3.5). É uma protecção, não uma avaria: os
SDKs respeitam o `429` e voltam a tentar depois.

## Primeiros 5 minutos

1. Que fila está atrasada e há quanto tempo:
   ```sql
   SELECT queue, state, count(*), max(now() - scheduled_at) AS mais_antigo
   FROM river_job
   WHERE state IN ('available','running','retryable')
   GROUP BY 1,2 ORDER BY 1,2;
   ```
   Métrica equivalente: `vigia_queue_oldest_available_seconds{queue}`.
2. Os consumidores estão vivos?
   ```bash
   docker compose ps worker dispatcher
   docker compose logs --since 10m worker dispatcher | tail -200
   ```
   `vigia_jobs_total{role,outcome}` parado = consumidor parado ou preso.

## Diagnóstico por causa

| Situação | Acção |
|---|---|
| `worker` ou `dispatcher` em baixo ou em restart loop | ver os logs; rollback se veio de um deploy; `docker compose up -d worker dispatcher` |
| jobs `running` há muito tempo | um job preso num fornecedor ou numa consulta lenta; ver [falha-de-fornecedor.md](falha-de-fornecedor.md) ou [bd-em-baixo.md](bd-em-baixo.md) |
| muitos `retryable` em `notifications` | um fornecedor de notificação a falhar: [falha-de-fornecedor.md](falha-de-fornecedor.md) |
| `ingest` a crescer com os consumidores saudáveis | volume acima da capacidade: ver se é um só projecto ([abuso-de-ingestao.md](abuso-de-ingestao.md)) |
| `discarded` a crescer (DLQ) | jobs que esgotaram as tentativas; investigar o erro em `errors` da `river_job` antes de qualquer reenvio |

## O que não fazer

- **Não apagar jobs da `river_job`** para "limpar" o backlog: são eventos de
  clientes e notificações por enviar. Se for mesmo necessário descartar
  (por exemplo, um projecto abusivo), descartar só os jobs desse projecto,
  com o CTO, e registar quantos.
- Não desligar o backpressure: sem ele, a BD enche e o problema passa a ser
  [bd-em-baixo.md](bd-em-baixo.md).

## Depois

- Confirmar que `vigia_ingest_rate_limited_total{reason="backpressure"}`
  pára de subir e que `vigia_queue_oldest_available_seconds` volta a segundos.
- Se o volume normal se aproxima do limite, é uma questão de capacidade
  (mais réplicas do `worker`, VPS maior), a decidir com dados.
