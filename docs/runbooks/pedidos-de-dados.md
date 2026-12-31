# Runbook: pedidos de exportação e eliminação de dados

Direitos do titular (README §17.2, Lei n.º 22/11). O cliente faz quase tudo pela
API; a equipa só intervém nos casos do fim desta página. Todos os passos ficam em
`audit_logs`, sem o valor pesquisado.

| Pedido | Como | Quem |
|---|---|---|
| exportar os dados da organização | `POST /organizations/{id}/data-exports`, depois `GET …/data-exports/{pedido}/download` | `owner`, com autenticação recente |
| apagar os dados de uma pessoa | `POST /organizations/{id}/projects/{projecto}/data-erasures` com `user.id` ou `user.email` | `owner` ou `admin`, com autenticação recente |
| ver o estado | `GET /organizations/{id}/data-requests` | `owner` ou `admin` |
| apagar um projecto ou a organização | os endpoints de eliminação; purga definitiva 14 dias depois | ver critical-flows.md §4 |

- A exportação é um `.ndjson.gz`: um objecto JSON por linha, com `type` e `data`.
  Fica cifrada no disco e expira em 7 dias. Não leva hashes, tokens, chaves DSN
  nem moradas de destinos.
- A eliminação por pessoa apaga os eventos dela no projecto e os issues que ficam
  sem eventos. Não altera contadores já somados e não encontra a pessoa se o
  cliente a identificou noutro campo, como uma tag.
- Os backups guardam os dados até ao fim da retenção deles (14 dias). Dizer isto na
  resposta ao titular. Depois de um restore, repetir as eliminações feitas desde a
  data do backup: o `audit_logs` diz em que projectos, o valor vem do pedido original.

## Verificar

A limpeza corre de hora a hora (job `privacy.cleanup`). Um pedido `failed` ou
parado há mais de duas horas:

```bash
docker compose exec db psql -U vigia -d vigia -c "SELECT id, state, attempt, errors[array_upper(errors, 1)]->>'error' AS erro FROM river_job WHERE kind LIKE 'privacy.%' ORDER BY id DESC LIMIT 10"
```

Um pedido `failed` não se repete sozinho: o cliente faz outro.

## Eliminação imediata por ordem legal

Só para uma organização já em `pending_deletion`, com a ordem registada. **Não tem
volta atrás:** confirmar o identificador com uma segunda pessoa.

```sql
UPDATE organizations SET purge_after = now() WHERE id = '<uuid>' AND status = 'pending_deletion';
```

A limpeza seguinte apaga tudo menos o `audit_logs`, que segue a sua retenção de 400
dias. Os ficheiros com menos de 24 horas saem na limpeza do dia seguinte.
