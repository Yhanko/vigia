# Runbook: ligações à base de dados

**Sintomas:** alerta de ligações acima de 80 %; erros `too many clients already`
ou `remaining connection slots are reserved`; `vigia_db_pool_acquire_wait_total`
a subir com a CPU baixa.

## Como está dimensionado

O PostgreSQL aceita `max_connections=80`, definido no `compose.yaml`. O valor é
explícito porque o `timescaledb-tune` o escolhe pela memória do contentor: com o
limite de 1 GB escolhe 25, menos do que os processos podem abrir.

| Processo | `DATABASE_MAX_CONNS` | Razão |
|---|---|---|
| `api` | 15 | pedidos curtos |
| `worker` | 20 | até 22 jobs em simultâneo, que não usam todos a BD ao mesmo tempo |
| `dispatcher` | 10 | até 8 envios em simultâneo |
| reserva | 10 | `migrate`, `backup`, superuser e um operador |

Um processo novo sem `DATABASE_MAX_CONNS` conta como 20, o valor por omissão. O
teste `TestDatabasePoolsFitMaxConnections` falha se a soma não couber.

## Primeiros 5 minutos

Quem ocupa as ligações, e a fazer o quê:

```bash
docker compose exec db psql -U vigia -d vigia -c "SELECT usename, client_addr, state, count(*), max(now() - state_change) AS idade FROM pg_stat_activity WHERE backend_type = 'client backend' GROUP BY 1, 2, 3 ORDER BY 4 DESC"
```

| O que se vê | Acção |
|---|---|
| muitas `idle in transaction` com minutos | uma transacção ficou aberta: reiniciar o processo desse `client_addr` e abrir um issue |
| muitas `active` | consultas lentas: ver `vigia_db_query_duration_seconds` antes de aumentar pools |
| pool do processo cheio, BD com folga | subir o `DATABASE_MAX_CONNS` desse processo, dentro da soma acima |
| soma no limite | subir `max_connections` (reinicia a BD) e contar 5 a 10 MB de memória por ligação |

Escalar com `--scale` multiplica o pool do processo: refazer a soma antes.

## Quando usar o PgBouncer

Com uma réplica de cada processo não é preciso: os pools do `pgxpool` cabem. Passa
a compensar com várias réplicas da `api`, ou quando a soma dos pools obrigar a
subir `max_connections` acima do que a memória aguenta.

```bash
docker compose -f compose.yaml -f compose.pgbouncer.yaml up -d --build
```

- Só a `api` passa por ele. O `worker` e o `dispatcher` usam `LISTEN/NOTIFY` do
  River, que não funciona em modo transacção, e ligam-se directamente.
- O tenant é definido com `set_config(..., true)`, local à transacção, por isso não
  passa para o cliente seguinte. `TestPgBouncerKeepsTenantsApart` prova-o com 20
  clientes de dois tenants sobre duas ligações.
- O `statement_timeout` passa a ser o do PgBouncer
  (`PGBOUNCER_STATEMENT_TIMEOUT_MS`, 10 s). O `DATABASE_STATEMENT_TIMEOUT` da `api`
  deixa de ter efeito: mudar os dois em conjunto.
- **Ainda não está no deploy de produção.** Antes de o usar lá é preciso publicar e
  analisar a imagem no CI e incluir o overlay no `scripts/deploy.sh`.

Voltar atrás: `docker compose -f compose.yaml up -d --remove-orphans`.
