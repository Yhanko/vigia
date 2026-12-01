# Runbook: base de dados em baixo

**Sintomas:** `/health/ready` falha em `api`, `worker` e `dispatcher` ao
mesmo tempo; logs com `connection refused`, `too many connections` ou
`could not extend file`; consultas lentas e timeouts.

A fila (River) vive no PostgreSQL: **com a BD em baixo, nada é processado
nem notificado**. Os jobs não se perdem: ficam na BD e retomam quando ela volta.

## Primeiros 5 minutos

```bash
docker compose ps db
docker compose logs --since 15m db | tail -200
docker compose exec db pg_isready -U vigia -d vigia
df -h                       # disco do host
docker system df            # volumes e imagens
```

- **Disco cheio** é a causa mais provável num VPS. Libertar espaço **sem
  tocar no volume `pgdata`**: imagens antigas (`docker image prune`), logs
  e backups antigos já copiados para fora do servidor.
- **Nunca** apagar ficheiros dentro de `pgdata` (WAL incluído) para ganhar
  espaço. Isso corrompe a base de dados.

## Diagnóstico por causa

| O que se vê | Acção |
|---|---|
| `No space left on device` | libertar disco (acima); depois `docker compose restart db` e verificar `pg_isready` |
| `too many connections` | contar ligações por aplicação: `SELECT usename, application_name, state, count(*) FROM pg_stat_activity GROUP BY 1,2,3 ORDER BY 4 DESC;` Um processo com fuga → reiniciar esse serviço |
| consultas lentas | `SELECT pid, now()-query_start AS dur, state, left(query,120) FROM pg_stat_activity WHERE state <> 'idle' ORDER BY dur DESC LIMIT 20;` Cancelar uma consulta presa com `SELECT pg_cancel_backend(<pid>);` (nunca `pg_terminate_backend` em massa) |
| tabela `river_job` enorme | ver [backlog-da-fila.md](backlog-da-fila.md); a limpeza do River apaga os jobs concluídos ao fim de 1 h e os descartados ao fim de 7 dias |
| o container não arranca e os logs falam de corrupção | **parar**. Não correr `pg_resetwal`. Ir para o restore (abaixo) |

## Restore (último recurso)

Se a BD não recupera: restore do último backup encriptado numa instância
limpa, pela ordem de [postgres-backup-restore.md](postgres-backup-restore.md)
(`vigia db ensure-roles` → `pg_restore` com owners e ACLs →
`scripts/verify-restore.sh`).

- **Dados perdidos:** tudo o que chegou depois do último backup. O
  serviço `backup` faz um backup por dia (`BACKUP_INTERVAL`), e o healthcheck
  fica `unhealthy` se o último tiver mais de 26 h.
- Registar a hora do backup usado: é a janela de perda a comunicar.

## Depois

- Confirmar que a fila drena (`vigia_queue_jobs{state="available"}` a descer).
- Confirmar que o `backup` volta a `healthy` no ciclo seguinte.
- Post-mortem com a causa e a janela de indisponibilidade.
