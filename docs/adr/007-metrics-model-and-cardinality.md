# ADR-007: Modelo de Métricas, Cardinalidade e Protecção de Queries (Fase 3)

- **Estado:** Aceite
- **Data:** 2026-12-29
- **Responsável:** Decisões técnicas do CTO (CTO #86); redacção pelo Desenvolvedor (Gemini)
- **Revisão CTO:** Aprovado (2026-12-29), com duas precisões do CTO na §3.1: chave única e tabela de deduplicação
- **Fase bloqueada:** Antes da Fase 3 (Métricas e Ingestão de Telemetria)
- **Referências:** README §7.1, §7.4, §8.3, §8.5, §9.2, §11.3, §17.1; TASKS 0.2, Fase 3; ADR-003 (incl. emenda §7 sobre RLS + TimescaleDB), ADR-004, ADR-008, ADR-009, ADR-014

---

## 1. Contexto

A Fase 3 introduz a ingestão de métricas por push (`POST /api/v1/ingest/metrics`) autenticada por `vg_ing_` key e a API de leitura (`/api/v1/metrics/query`, `/metrics/history`, `/metrics/names`).

Métricas têm três restrições críticas num SaaS multi-tenant num único VPS (4 vCPU, 8–16 GB RAM, 160–250 GB NVMe):

1. **Restrições reais do TimescaleDB 2.32.1 com RLS:**
   - Como provado na emenda do ADR-003 §7, **columnstore (`timescaledb.compress`) é incompatível com RLS**, e os chunks têm de viver num schema fechado sem `USAGE` para `vigia_app`.
   - Adicionalmente, no TimescaleDB 2.32.1, **continuous aggregates também são incompatíveis com RLS** (`ERROR: cannot create continuous aggregate on hypertable with row security`). Contornar o erro criando a view antes do RLS é frágil e deixa o agregado sem RLS.
2. **Explosão de cardinalidade:** labels não controlados (`user_id`, `request_id`, `email`, UUIDs aleatórios) fazem explodir o número de séries e degradam índices, RAM e disco para todos os tenants (*noisy neighbor*).
3. **Abuso de leitura (DoS de queries):** pedidos `/metrics/query` com intervalos longos ou `step` demasiado fino podem saturar o PostgreSQL partilhado com a metadata e a ingestão.

---

## 2. Alternativas consideradas

### Opção A — Hypertables `metrics` e `metrics_1m` com RLS, roll-up transaccional no worker e interface `TelemetryStore` (escolhida)
- **Prós:**
  - Compatível a 100 % com TimescaleDB 2.32.1 e com o modelo de isolamento multi-tenant (`WithTenantTx` + RLS `ENABLE`/`FORCE` + schema privado de chunks `vigia_metric_chunks` sem `USAGE` para `vigia_app`).
  - `metrics_1m` é uma **hypertable normal com RLS**, actualizada pelo `worker` via `INSERT ... ON CONFLICT DO UPDATE` na **mesma transacção** e sob a **mesma deduplicação** dos pontos brutos:
    - elimina a necessidade de continuous aggregates (incompatíveis com RLS);
    - mantém pontos atrasados até **24 h** 100 % exactos no agregado (o que um continuous aggregate com `start_offset` de 2 h não garantia);
    - permite leituras directas como `vigia_app` sob RLS nativo sem contornos frágeis.
  - Mantém um único motor de BD na V1 (backups `age` existentes) e isola o acesso atrás de `TelemetryStore` para futura migração para ClickHouse quando o volume o justificar (ADR-003 §3.7, README §8.5).
- **Contras:**
  - Sem columnstore enquanto RLS estiver activo (ADR-003 §7), compensado por retenção controlada (30 dias em raw, 90 dias em `metrics_1m`), TOAST `lz4` em `labels`, escrita em lote e limites estritos de cardinalidade.

### Opção B — Continuous aggregate do TimescaleDB com `SECURITY DEFINER`
- **Contras:** recusado pelo TimescaleDB 2.32.1 em hypertables com RLS (`ERROR: cannot create continuous aggregate on hypertable with row security`); contornar activando RLS depois é frágil e deixa o agregado sem RLS. **Rejeitada (CTO #86).**

### Opção C — ClickHouse / Prometheus / VictoriaMetrics já na Fase 3
- **Contras:** duplica operação, backups e consumo de RAM no VPS do beta antes de existir volume real; sem RLS nativo equivalente. **Rejeitada para a V1** (ADR-002/003).

---

## 3. Decisão

### 3.1 Modelo físico (`metrics` e `metrics_1m`)
- **Coluna de partição:** **`time`** (`timestamptz NOT NULL`), validada estritamente na fronteira da ingestão dentro da janela `[now - 24h, now + 5m]`. `received_at` (`timestamptz NOT NULL DEFAULT now()`) é mantida apenas como metadado de auditoria e medição de atraso (nunca como partição).
- **Tipos suportados na V1:** **apenas `gauge` e `counter` (delta)** (`CHECK (type IN ('gauge', 'counter'))`). `histogram` e `summary` ficam fora da V1 porque não cabem num único escalar `value`.
- **Hypertable `metrics` (pontos brutos):**
  - Colunas:
    - `time timestamptz NOT NULL` (coluna de partição)
    - `received_at timestamptz NOT NULL DEFAULT now()`
    - `organization_id uuid NOT NULL`
    - `project_id uuid NOT NULL`
    - `environment_id uuid`
    - `name text NOT NULL`
    - `value double precision NOT NULL`
    - `type text NOT NULL CHECK (type IN ('gauge', 'counter'))`
    - `unit text`
    - `labels jsonb NOT NULL DEFAULT '{}'` (`SET COMPRESSION lz4`)
    - `series_hash bytea NOT NULL` (SHA-256 canónico de `name + type + labels` ordenados)
  - Chunks de **1 dia** no schema privado **`vigia_metric_chunks`** (`CREATE SCHEMA vigia_metric_chunks; REVOKE ALL ON SCHEMA vigia_metric_chunks FROM PUBLIC`), igual ao padrão aprovado no CTO #43 para `vigia_event_chunks`.
  - **RLS fail-closed:** `ENABLE` + `FORCE` + política por `organization_id` (sem columnstore, ADR-003 §7).
  - Índices a começar pelo tenant:
    - `(organization_id, project_id, environment_id, name, time DESC)`
    - `(organization_id, project_id, series_hash, time DESC)`
- **Hypertable `metrics_1m` (agregado de 1 minuto — hypertable normal com RLS):**
  - Colunas:
    - `bucket timestamptz NOT NULL` (`date_trunc('minute', time)`, coluna de partição)
    - `organization_id uuid NOT NULL`
    - `project_id uuid NOT NULL`
    - `environment_id uuid`
    - `name text NOT NULL`
    - `type text NOT NULL CHECK (type IN ('gauge', 'counter'))`
    - `labels jsonb NOT NULL DEFAULT '{}'` (`SET COMPRESSION lz4`)
    - `series_hash bytea NOT NULL`
    - `sum double precision NOT NULL`
    - `count bigint NOT NULL`
    - `min double precision NOT NULL`
    - `max double precision NOT NULL`
  - **Chave única (CTO):** `UNIQUE NULLS NOT DISTINCT (organization_id, project_id, environment_id, series_hash, bucket)`. Sem `COALESCE` nem coluna extra; um `environment_id` nulo conta como um só valor. Índice e upsert testados no TimescaleDB do `compose.yaml`.
  - **A média (`avg`) é sempre calculada na leitura (`sum / count`)**, garantindo aditividade exacta em re-agregações (`10m`, `1h`) e em atualizações incrementais.
  - Chunks de **7 dias** no mesmo schema privado **`vigia_metric_chunks`** (sem `USAGE` para `vigia_app`).
  - **RLS fail-closed:** `ENABLE` + `FORCE` + política por `organization_id` (igual a `metrics`).
  - **Actualização transaccional no `worker`:** na **mesma transacção** `WithTenantTx` em que persiste o lote de pontos deduplicados em `metrics` (e regista os `event_id` na tabela `metric_event_ids`, com RLS, chave primária `(organization_id, project_id, event_id)` e retenção de 7 dias, igual a `issue_event_ids`, para evitar dupla contagem em retries), o worker agrega o lote em memória por `(bucket, series_hash)` e executa:
    ```sql
    INSERT INTO metrics_1m (bucket, organization_id, project_id, environment_id, name, type, labels, series_hash, sum, count, min, max)
    VALUES (...)
    ON CONFLICT (organization_id, project_id, environment_id, series_hash, bucket)
    DO UPDATE SET
      sum   = metrics_1m.sum + EXCLUDED.sum,
      count = metrics_1m.count + EXCLUDED.count,
      min   = LEAST(metrics_1m.min, EXCLUDED.min),
      max   = GREATEST(metrics_1m.max, EXCLUDED.max);
    ```
  - **Garantia de exactidão com pontos atrasados:** qualquer ponto aceite dentro da janela `[now - 24h, now + 5m]` actualiza directamente o seu `bucket` em `metrics_1m`, mantendo o agregado certo mesmo para atrasos até 24 h.

### 3.2 Validação na fronteira da ingestão (`POST /api/v1/ingest/metrics`)
- Autenticação obrigatória por **`vg_ing_` key** (`organization_id`, `project_id`, `environment_id` derivados exclusivamente da credencial).
- **Envelope e limites (README §7.1):**
  - Payload comprimido ≤ `1 MiB` (`INGEST_MAX_PAYLOAD_BYTES`), descomprimido ≤ `10 MiB` (anti zip-bomb);
  - Profundidade JSON ≤ `16`;
  - Máximo `500` itens por batch (`INGEST_MAX_BATCH_ITEMS`);
  - `type`: apenas `"gauge"` ou `"counter"` (delta); qualquer outro valor → `400 VALIDATION_FAILED`;
  - `value`: rejeitar `NaN`, `+Inf`, `-Inf` (e em `counter` delta, rejeitar valores negativos `< 0`);
  - `name`: regex estrito `^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$` (≤ 128 chars);
  - `time` (`occurredAt`): rejeitar se `> now + 5 min` (futuro) ou `< now - 24 h` (passado fora da janela).
- **Deduplicação:** `eventId` por item (e `Idempotency-Key` por batch) validada na fronteira: a chave de um batch só conta como usada depois de o job estar gravado, porque a unicidade é do próprio job no River; o Redis (`EX 86400`) é só um atalho para as repetições e garantida de forma durável no worker na mesma transacção de escrita de `metrics` + `metrics_1m`, impedindo que retries dupliquem `sum`/`count`.
- **Redacção:** `internal/platform/redaction` aplicada aos valores de `labels` antes de enfileirar.
- **Escrita no worker:** em lote (`pgx.CopyFrom` / `SendBatch`) na fila `ingest` do River, com backpressure `429`/`503` + `Retry-After`.

### 3.3 Política anti-explosão de cardinalidade
- **Limites por ponto:**
  - Máximo **10 labels** por métrica;
  - Chave de label: `^[a-z_][a-z0-9_]{0,63}$` (≤ 64 chars);
  - Valor de label: ≤ `128` chars (UTF-8 válido, sem caracteres de controlo).
- **Rejeição estrita de labels proibidos (CTO #86):**
  - **Um ponto com qualquer label proibido é rejeitado com um erro claro** (`400 VALIDATION_FAILED` indicando o nome do label proibido), e contabilizado na métrica `vigia_metrics_point_rejected_total{reason="forbidden_label"}`. **Nunca** se descarta silenciosamente o label (descartar um label fundiria séries distintas e corromperia os valores agregados).
  - Chaves proibidas por defeito: `user_id`, `userid`, `email`, `e_mail`, `request_id`, `req_id`, `trace_id`, `span_id`, `session_id`, `ip`, `client_ip`, `remote_addr`, `authorization`, `token`, `password`, `secret`, `cookie`.
  - Valores com aspecto de UUID (`[0-9a-f]{8}-[0-9a-f]{4}-...`), email (`@`) ou hex ≥ 32 chars também **rejeitam o ponto** salvo se a chave estiver numa **allowlist explícita do projecto**.
- **Quota de séries activas por organização (extensão ao ADR-009):**
  - Plano `beta`: **5 000 séries activas** por organização (janela deslizante de 24 h, rastreada por `series_hash` em Redis com cap rígido; excedido → `429 QUOTA_EXCEEDED` com `Retry-After`, sem derrubar os restantes tenants).
  - Rate limit de ingestão de métricas: **10 000 pontos/min** por organização e **5 000 pontos/min** por key (`429` + `Retry-After`).

### 3.4 Retenção e protecção das queries de leitura (`/metrics/query`)
- **Retenção (plano beta):**
  - `metrics` (raw): **30 dias** (`drop_chunks` diário pelo job de manutenção, ADR-003 §3.5);
  - `metrics_1m` (agregado 1 min): **90 dias** (`drop_chunks` diário pelo mesmo job).
- **Limites anti-DoS na leitura (`/metrics/query`, `/metrics/history`, `/metrics/names`):**
  - `from` e `to` obrigatórios; `to - from ≤ QUERY_MAX_RANGE_DAYS` (**31 dias**);
  - Máximo **50 séries** devolvidas e **1 500 pontos** por série por pedido (qualquer pedido cujo `ceil((to - from) / step) > 1 500` é rejeitado com `400 VALIDATION_FAILED`);
  - **Tabela de `step` mínimo obrigatório por intervalo (todos estritamente ≤ 1 500 pontos, CTO #86):**

| Intervalo (`to - from`) | `step` mínimo | Máximo de pontos por série | Cumpre ≤ 1 500? |
|---|---|---|---|
| `≤ 24 horas` (1 440 min) | `1m` | `1 440` | Sim (`1 440 ≤ 1 500`) |
| `> 24 horas` e `≤ 7 dias` (10 080 min) | `10m` | `1 008` | Sim (`1 008 ≤ 1 500`) |
| `> 7 dias` e `≤ 31 dias` (744 h) | `1h` | `744` | Sim (`744 ≤ 1 500`) |

  - `statement_timeout` de **3 s** na transacção de leitura;
  - Cache Redis por tenant (`metrics:q:<org_id>:<hash>`, TTL `15 s`–`30 s`);
  - Concorrência limitada por tenant (semáforo Redis: máximo 5 queries simultâneas por organização).

### 3.5 Abstracção (`TelemetryStore`)
O módulo `metrics` e o `evaluator` (Fase 4) acedem a séries temporais exclusivamente através de uma interface pequena definida no lado do consumidor (`MetricsWriter`, `MetricsReader` / `TelemetryStore`), nunca com SQL espalhado nos handlers ou serviços.

---

## 4. Consequências

### Positivas
- Totalmente compatível com TimescaleDB 2.32.1 + RLS nativo tanto em `metrics` como em `metrics_1m`, sem views sem RLS nem workarounds frágeis.
- Pontos atrasados até 24 h mantêm `metrics_1m` exacto e sem dupla contagem em retries.
- Rejeição explícita de labels proibidos evita mistura silenciosa de séries.
- Todos os intervalos possíveis respeitam matematicamente o limite de 1 500 pontos por série.
- Caminho limpo para migrar só o `TelemetryStore` para ClickHouse quando o volume o exigir.

### Negativas / Trade-offs aceites
- A escrita em lote no worker faz dois passos na mesma transacção (`metrics` + upsert agregado em `metrics_1m`), o que acrescenta uma pequena sobrecarga por lote — mitigada pela pré-agregação em memória por `(bucket, series_hash)` antes do `ON CONFLICT DO UPDATE`.
- Sem columnstore enquanto RLS estiver activo; mitigado por retenção de 30 dias em raw, 90 dias em `metrics_1m` e quota de 5 000 séries activas/org.

---

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Dupla contagem em `metrics_1m` após retry do worker | Média / Alto | Deduplicação durável executada na mesma transacção `WithTenantTx` que grava `metrics` e actualiza `metrics_1m` |
| Contenção de lock no `ON CONFLICT DO UPDATE` de `metrics_1m` em séries quentes | Média / Médio | Pré-agregação por `(bucket, series_hash)` em memória por lote + ordenação determinística das chaves antes do upsert (sem deadlocks) |
| Explosão de cardinalidade contornando denylist de nomes | Média / Alto | Rejeição explícita de pontos com labels proibidos ou padrões UUID/email/hex + limite rígido de 5 000 séries activas/org |
| Saturação de CPU/I/O por leitura de séries longas | Média / Alto | Tabela de `step` mínimo (≤ 1 500 pontos em todas as faixas), `statement_timeout` 3 s, semáforo de concorrência e cache Redis por tenant |

---

## 6. Validação / Benchmark obrigatório na Fase 3

1. Teste de integração RLS (ligações novas como `vigia_app`): `metrics`, `metrics_1m` e `vigia_metric_chunks` (`42501` em leitura directa de chunk; zero linhas de outra organização em ambas as hypertables).
2. Testes de exactidão de `metrics_1m`: pontos atrasados (ex.: `now - 12h`), retries idempotentes (sem duplicar `sum`/`count`), cálculo de `avg = sum / count` em janelas de `1m`, `10m` e `1h`.
3. Testes negativos de segurança: zip-bomb, `NaN`/`Inf`, tipos fora de `gauge`/`counter`, `counter` negativo, timestamp fora de `[now - 24h, now + 5m]`, ponto com label proibido (`user_id`, UUID) **rejeitado**, excesso de 5 000 séries activas (`429`), queries acima de 31 dias ou acima de 1 500 pontos / `step` abaixo do mínimo.
4. Load test base da Fase 3 (README §15.4, §20.1): throughput de ingestão em lote (`metrics` + `metrics_1m`), comportamento sob sobrecarga (`429`/`503`) e latência P95 de `/metrics/query` < 300 ms.
