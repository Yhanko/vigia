# ADR-022: Modelo de armazenamento e pesquisa de logs e traces

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** Dev B
- **Revisão CTO:** Aceite em 2026-12-30 (comunicado pelo CEO)
- **Fase bloqueada:** Antes da Fase 9
- **Referências:** README §7.9, §8.3, §8.5, §13, §17.1; TASKS Fase 9; ADR-003 (§7), ADR-006, ADR-007, ADR-008, ADR-009

---

## 1. Contexto

O ADR-006 decide como logs e spans entram. Este decide como ficam guardados, por quanto tempo, e que perguntas se podem fazer sem deixar que uma pesquisa de um cliente pare a base de dados de todos.

Restrições que já existem:

- RLS e columnstore não funcionam juntos no TimescaleDB, e os continuous aggregates também não servem (ADR-003 §7). O isolamento não cede para poupar disco.
- Um só VPS e uma só base de dados. Estes dados são os que mais crescem e os que menos valor têm ao fim de uma semana.

## 2. Alternativas consideradas

### Opção A — Duas hypertables com RLS no PostgreSQL actual (escolhida)
- **Prós:** o mesmo padrão de `issue_events`, já testado; um só backup, um só modelo de permissões.
- **Contras:** sem compressão por colunas; pesquisa de texto limitada.

### Opção B — Uma tabela única de "registos"
- **Contras:** logs e spans têm chaves e índices diferentes; metade das colunas ficava vazia e cada índice servia só metade das linhas. **Rejeitada.**

### Opção C — ClickHouse, Loki ou Tempo
- **Prós:** muito mais baratos em disco para grandes volumes.
- **Contras:** mais um sistema para operar, proteger e copiar, sem RLS equivalente, para um volume que ainda não existe. **Rejeitada agora**; o §6 diz quando se reabre.

## 3. Decisão

### 3.1 Tabelas

```sql
CREATE TABLE logs (
  time               timestamptz NOT NULL,
  id                 uuid        NOT NULL,          -- criado na api (ADR-006 §3.5)
  organization_id    uuid        NOT NULL,
  project_id         uuid        NOT NULL,
  environment_id     uuid,
  received_at        timestamptz NOT NULL DEFAULT now(),
  severity           smallint    NOT NULL,          -- 1 a 24, escala OTLP
  service            text        NOT NULL,
  body               text        NOT NULL,
  trace_id           bytea,
  span_id            bytea,
  attributes         jsonb       NOT NULL DEFAULT '{}',
  resource           jsonb       NOT NULL DEFAULT '{}',
  dropped_attributes integer     NOT NULL DEFAULT 0,
  PRIMARY KEY (organization_id, project_id, time, id)
);
CREATE INDEX ON logs (organization_id, trace_id, time) WHERE trace_id IS NOT NULL;

CREATE TABLE spans (
  time               timestamptz NOT NULL,          -- início do span
  organization_id    uuid        NOT NULL,
  project_id         uuid        NOT NULL,
  environment_id     uuid,
  received_at        timestamptz NOT NULL DEFAULT now(),
  trace_id           bytea       NOT NULL,
  span_id            bytea       NOT NULL,
  parent_span_id     bytea,
  service            text        NOT NULL,
  name               text        NOT NULL,
  kind               smallint    NOT NULL,
  status             smallint    NOT NULL,          -- 0 unset, 1 ok, 2 error
  duration_us        bigint      NOT NULL CHECK (duration_us >= 0),
  attributes         jsonb       NOT NULL DEFAULT '{}',
  resource           jsonb       NOT NULL DEFAULT '{}',
  events             jsonb       NOT NULL DEFAULT '[]',
  dropped_attributes integer     NOT NULL DEFAULT 0,
  PRIMARY KEY (organization_id, trace_id, span_id, time)
);
CREATE INDEX ON spans (organization_id, project_id, time DESC);
```

- Hypertables por `time`, chunks de **1 dia**, em schema próprio (`vigia_log_chunks`, `vigia_span_chunks`) **sem `USAGE` para `PUBLIC`**, com o teste-guarda do ADR-003 §7.4.
- RLS `ENABLE` + `FORCE`, política por `organization_id`. **Sem columnstore e sem continuous aggregate.** `attributes`, `resource`, `events` e `body` com `lz4`.
- `vigia_app` recebe `SELECT` e `INSERT`. Apagar é da função de purga e do job de eliminação por pessoa, como em `issue_events`.
- Sem índice GIN em `attributes` nem em `body`: cada um custa mais do que a própria escrita da linha. Só entram com medição a favor (§6).

### 3.2 Retenção
- **7 dias** para logs e para spans, por `drop_chunks` diário. O tempo do cliente vai até 24 h atrás, por isso um registo pode viver até 8 dias.
- Tudo o que pertence a uma organização ou projecto eliminado sai na purga da Fase 8 (`purge_tenant_batch`), e as duas tabelas entram na exportação de dados e na eliminação por `user.id` / `user.email` (atributos `user.id`, `enduser.id` e `user.email`). O texto livre do corpo não é pesquisado nessa eliminação; os 7 dias cobrem-no.

### 3.3 Disco
Estimativa: 1 KB por registo com índices *(medido: 845 bytes por log e 710 por span, §6)*. Com as quotas do ADR-006 (100 000 registos por dia), uma organização no máximo ocupa cerca de **0,7 GB**; 20 organizações no máximo, 14 GB.

### 3.4 Leitura

| Rota | Função |
|---|---|
| `GET /projects/{id}/logs` | pesquisa, por ordem de tempo |
| `GET /projects/{id}/traces` | lista de spans de raiz, com filtros |
| `GET /organizations/{id}/traces/{traceId}` | árvore de um trace |
| `GET /projects/{id}/service-map` | serviços e ligações |

- Permissão nova `telemetry:read`, para todos os papéis que hoje lêem issues. Um trace pode atravessar projectos: a resposta só traz spans de projectos que o utilizador pode ver.
- **Pesquisa de logs:** `from` e `to` obrigatórios; até **7 dias** com filtro por serviço, severidade mínima ou `trace_id`; até **24 horas** quando há procura de texto ou por atributo, que são leituras sequenciais. Procura de texto é "contém", sem expressões regulares, de 3 a 200 caracteres.
- Até 100 linhas por página, com cursor por `(time, id)`. Sem contagem total.
- Um trace devolve até **2 000 spans**, com indicação de que foi cortado.
- `statement_timeout` de **3 s** e no máximo **3 pesquisas em simultâneo por organização**. Passado o tempo, a resposta é `422 QUERY_TOO_EXPENSIVE` com o conselho de reduzir o intervalo.
- Não há `tail` ao vivo nesta fase.

### 3.5 Service map
Calculado na leitura, até **1 hora** de dados: junta cada span ao pai do mesmo trace e agrega por par de serviços (chamadas, erros, p95). Resultado em cache por 60 s. Lê no máximo 50 000 spans e diz quando cortou. Sem tabela própria até a medição o justificar.

### 3.6 Correlação
- **Logs e traces:** por `trace_id`, com o índice acima.
- **Erros e traces:** os SDKs Sentry já mandam `contexts.trace.trace_id` no evento. Acrescenta-se `trace_id bytea` a `issue_events`, com índice parcial. Só vale para eventos novos.
- **Métricas:** por serviço, ambiente e intervalo de tempo. O ADR-007 proíbe `trace_id` como label, e assim fica.

### 3.7 Exportação
A exportação de logs a pedido do utilizador usa o mecanismo da Fase 8 (job, ficheiro cifrado, prazo de 7 dias, autenticação recente, `audit_logs`). Não há exportação directa do resultado de uma pesquisa.

## 4. Consequências

### Positivas
- O isolamento é o mesmo das outras tabelas e é testado da mesma maneira.
- Os limites de leitura tornam previsível o pior caso de uma pesquisa.

### Negativas / Trade-offs aceites
- Procurar texto num intervalo maior do que 24 h não é possível.
- 7 dias podem ser pouco para investigar problemas antigos.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Disco cheio | Média / Alto | quotas, 7 dias, alerta a 70 % já existente, runbook `pressao-de-disco.md` |
| Pesquisa de texto lenta | Alta / Médio | limite de 24 h, 3 s, 3 em simultâneo |
| Leitura directa de um chunk contorna o RLS | Baixa / Alto | schema privado e teste-guarda |
| Conteúdo malicioso num log mostrado na UI | Alta / Alto | mostrar sempre como texto, nunca como HTML ou Markdown |

## 6. Validação / Protótipo / Benchmark

Antes de fechar a Fase 9, com **5 milhões** de linhas em cada tabela e 50 organizações:
1. Bytes por linha com índices, para confirmar o §3.3.
2. p95 abaixo de 500 ms na pesquisa por serviço, severidade e `trace_id`; abaixo de 3 s na procura de texto em 24 h de uma organização no limite da quota.
3. p95 da ingestão de erros com e sem carga de logs: diferença inferior a 20 %.
4. Testes cross-tenant pela hypertable e directamente no chunk; `Down` testado.

Se a procura de texto falhar o critério, mede-se um índice `pg_trgm` só em `body` antes de o adoptar.

### Resultado (2026-12-31)

`TestFiveMillionRows` (`internal/modules/telemetry/scale_benchmark_test.go`, tag `benchmark`): 5 milhões de logs e 5 milhões de spans em 7 dias, 50 organizações, a maior com 100 000 registos por dia. PostgreSQL com os limites de produção (2 CPU, 1 GiB) e pesquisas pelo serviço da aplicação, com RLS.

| | Logs | Spans |
|---|---|---|
| Espaço das 5 milhões de linhas | 3,94 GiB | 3,31 GiB |
| Bytes por linha, com índices | **845** (215 em índices) | **710** (227 em índices) |

| Pesquisa (30 vezes) | p50 | p95 | Limite |
|---|---|---|---|
| Logs por serviço, 7 dias | 2 ms | 3 ms | 500 ms |
| Logs por severidade, 7 dias | 3 ms | 4 ms | 500 ms |
| Logs de um serviço que não existe, 7 dias | 32 ms | 37 ms | 500 ms |
| Logs por `trace_id`, 7 dias | 4 ms | 8 ms | 500 ms |
| Um trace completo | 4 ms | 7 ms | 500 ms |
| Traces com erro e lentos, 7 dias | 76 ms | 103 ms | 500 ms |
| Service map, 1 hora | 88 ms | 266 ms | 3 s |
| Texto raro, 24 h no limite da quota | 218 ms | 277 ms | 3 s |
| Texto que não existe, 24 h no limite da quota | 218 ms | 289 ms | 3 s |
| Atributo, 24 h no limite da quota | 65 ms | 78 ms | 3 s |

- O 1 KB por registo do §3.3 fica confirmado por excesso.
- A procura de texto cumpre o critério: **o índice `pg_trgm` não é preciso**.
- **Com a cache fria**, logo depois de carregar os dados e reiniciar a base, o disco desta máquina (SATA) fez passar dois limites: serviço que não existe, p95 de 957 ms e uma pesquisa em 30 parada aos 3 s; `trace_id`, p95 de 611 ms, que nesse ensaio incluía a escolha do trace a procurar. O texto raro ficou em 2,46 s. Repete-se no servidor.
- Ponto 3 (ingestão de erros com e sem logs): ver `docs/architecture/slos-capacity.md` §2.2.

**Sinais para rever (reabrir a opção C):** mais de 50 GB nas duas tabelas, mais de 20 % das pesquisas a terminar por tempo, ou clientes a pedir mais de 30 dias.
