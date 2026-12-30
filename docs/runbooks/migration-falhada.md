# Runbook: migration falhada

**Sintomas:** `scripts/deploy.sh` termina com `DEPLOY ABORTADO: falha nas
migrations`; o contentor `migrate` sai com código diferente de 0.

O script aplica as migrations **antes** de mudar os serviços: a versão
anterior continua a servir clientes. Não há urgência que justifique
improvisar na base de dados.

## Primeiros 5 minutos

1. Confirmar que os serviços continuam de pé: `docker compose ps`.
2. Ler o erro e a versão em que ficou:
   ```bash
   docker compose run --rm migrate migrate status
   ```
   Cada migration corre numa transacção: uma que falha não deixa nada a meio,
   e as anteriores a ela ficam aplicadas. A excepção são as que têm
   `-- +goose NO TRANSACTION`.

## Diagnóstico

| Erro | Acção |
|---|---|
| `canceling statement due to lock timeout`, ou fica parada | outra transacção segura a tabela: procurá-la em `pg_stat_activity`, esperar ou cancelar, e repetir o deploy |
| `already exists` | alguém alterou o schema à mão. Comparar com a migration antes de tocar em nada; escalar ao CTO |
| violação de `CHECK`, `NOT NULL` ou `UNIQUE` | há dados que a migration não previu. Corrigir a migration com um commit novo; não apagar dados de clientes para a fazer passar |
| `permission denied` | o `migrate` tem de usar o role `vigia`, não o `vigia_app` |
| `No space left on device` | [pressao-de-disco.md](pressao-de-disco.md) |

Num índice criado com `CONCURRENTLY` que falhou, fica um índice inválido:

```sql
SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid;
```

Apagar esse índice com `DROP INDEX CONCURRENTLY` antes de repetir.

## O que não fazer

- **Não correr `vigia migrate down` em produção.** O rollback é da aplicação;
  as migrations são compatíveis com a versão anterior (expand/contract,
  README §16.3).
- Não editar `goose_db_version` à mão.
- Não alterar uma migration já aplicada noutro ambiente: criar outra.

## Depois

Reproduzir com uma cópia restaurada do backup em `staging`, corrigir, e só
então repetir o deploy.
