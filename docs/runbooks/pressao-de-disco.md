# Runbook: pressão de disco

**Sintomas:** alerta `DatabaseGrowsTooFast`; `df -h` acima de 70 %; erros
`No space left on device` ou `could not extend file`.

Com o disco cheio, o PostgreSQL pára de aceitar escritas e **a ingestão, a
fila e os alertas param todos**. Agir a 70 %, não a 95 %.

## Primeiros 5 minutos

1. O que ocupa o disco:
   ```bash
   df -h && docker system df -v | head -60
   ```
2. Libertar o que é seguro, por esta ordem:
   ```bash
   docker image prune -f
   ```
   Depois, os backups locais já copiados para fora do servidor.
3. **Nunca** apagar ficheiros dentro de `pgdata` (WAL incluído) nem correr
   `docker volume prune`: apaga dados.

## Diagnóstico

O que cresce dentro da base de dados:

```sql
SELECT hypertable_name, pg_size_pretty(hypertable_size(format('%I.%I', hypertable_schema, hypertable_name)::regclass)) AS tamanho
FROM timescaledb_information.hypertables;

SELECT relname, pg_size_pretty(pg_total_relation_size(oid)) AS tamanho
FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace
ORDER BY pg_total_relation_size(oid) DESC LIMIT 15;
```

| Causa | Acção |
|---|---|
| `logs` ou `spans` com chunks além de 8 dias | o job `telemetry.retention` não corre: ver o `worker` e [timescale-degradado.md](timescale-degradado.md) |
| `issue_events` com chunks além de 30 dias | a retenção não corre: [timescale-degradado.md](timescale-degradado.md) |
| uma organização domina o volume | [abuso-de-ingestao.md](abuso-de-ingestao.md) |
| `river_job` enorme | [backlog-da-fila.md](backlog-da-fila.md) |
| `pg_wal` a crescer | uma réplica ou um `replication slot` parado: `SELECT slot_name, active, pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) FROM pg_replication_slots;` |
| volume normal, disco pequeno | aumentar o disco do VPS. É a saída certa, não encurtar a retenção sem decisão do CEO |

## Se o disco já encheu

1. Libertar espaço fora de `pgdata` (acima). Bastam algumas centenas de MB.
2. `docker compose restart db`, `pg_isready`, e confirmar que a fila drena.
3. Se não houver nada para libertar, aumentar o volume antes de reiniciar.

## Depois

- `DELETE` não devolve espaço ao sistema operativo; o `drop_chunks` devolve.
- Registar a taxa de crescimento (`vigia_db_size_bytes`) e rever a previsão de
  [slos-capacity.md](../architecture/slos-capacity.md).
