# Runbook: TimescaleDB degradado

**Sintomas:** alerta `RetentionNotRunning`; inserções de eventos lentas
(`vigia_db_query_duration_seconds{operation="insert"}`); a lista de eventos de um
issue demora; erros com `chunk` ou `hypertable` nos logs.

Se o PostgreSQL inteiro não responde, o runbook é [bd-em-baixo.md](bd-em-baixo.md).

## Primeiros 5 minutos

1. A extensão está carregada e na versão esperada (`2.32.1`)?
   ```sql
   SELECT extversion FROM pg_extension WHERE extname = 'timescaledb';
   ```
2. Quantos chunks há e qual é o mais antigo:
   ```sql
   SELECT hypertable_name, count(*), min(range_start), max(range_end)
   FROM timescaledb_information.chunks GROUP BY 1;
   ```
3. Há bloqueios?
   ```sql
   SELECT pid, wait_event_type, wait_event, now() - query_start AS dur, left(query, 100)
   FROM pg_stat_activity WHERE wait_event_type = 'Lock' ORDER BY dur DESC;
   ```

## Diagnóstico

| O que se vê | Acção |
|---|---|
| chunks de `issue_events` com mais de 32 dias | o job `issues.retention_sweep` falha ou não corre: ver `vigia_job_attempts_total{outcome="error"}` por `kind` e os erros em `river_job`. Corrigir a causa; o job seguinte recupera sozinho |
| `drop_chunks` espera por um lock | uma transacção longa segura a hypertable: `SELECT pg_cancel_backend(<pid>);` |
| inserções lentas com poucos chunks | I/O do disco saturado, ou autovacuum numa tabela grande: `SELECT * FROM pg_stat_progress_vacuum;` |
| erro depois de actualizar a imagem | a extensão e a biblioteca têm versões diferentes. Voltar à imagem anterior por SHA. `ALTER EXTENSION timescaledb UPDATE` só com backup feito e como primeira instrução de uma ligação nova |

## Segurança dos chunks (depois de qualquer `ALTER EXTENSION`)

O RLS de uma hypertable não protege os chunks. Tem de dar `false`:

```sql
SELECT has_schema_privilege('vigia_app', 'vigia_event_chunks', 'USAGE');
```

Se der `true`, é uma exposição potencial entre clientes: `REVOKE ALL ON SCHEMA
vigia_event_chunks FROM PUBLIC, vigia_app;` e abrir
[exposicao-de-dados-de-tenant.md](exposicao-de-dados-de-tenant.md).

## O que não fazer

- Não activar columnstore nem continuous aggregates: são incompatíveis com o RLS (ADR-003 §7).
- Não revogar `USAGE` em `_timescaledb_internal`: impede ligações novas (ADR-003 §7.4).
- Não apagar chunks com `DROP TABLE`; usar só `drop_chunks`.
