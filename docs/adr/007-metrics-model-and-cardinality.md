# ADR-007: Modelo de Métricas, Cardinalidade e Protecção de Queries (Fase 3)

- **Estado:** Proposto (aguarda revisão do CTO)
- **Data:** 2026-12-29
- **Responsável:** Desenvolvedor (Gemini)
- **Revisão CTO:** Pendente
- **Fase bloqueada:** Antes da Fase 3 (Métricas e Ingestão de Telemetria)
- **Referências:** README §7.1, §7.4, §8.3, §8.5, §9.2, §11.3, §17.1; TASKS 0.2, Fase 3; ADR-003 (incl. emenda §7 sobre RLS + TimescaleDB), ADR-004, ADR-008, ADR-009, ADR-014

---

## 1. Contexto

A Fase 3 introduz a ingestão de métricas por push (`POST /api/v1/ingest/metrics`) autenticada por `vg_ing_` key e a API de leitura (`/api/v1/metrics/query`, `/metrics/history`, `/metrics/names`).

Métricas têm dois riscos operacionais críticos num SaaS multi-tenant num único VPS (4 vCPU, 8–16 GB RAM, 160–250 GB NVMe):

1. **Explosão de cardinalidade:** se um cliente enviar labels sem limites (ex.: `user_id`, `request_id`, `email`, UUIDs aleatórios), o número de séries cresce exponencialmente, degrada os índices GIN/B-tree, explode o agregado contínuo `metrics_1m` e esgota RAM/disco para todos os tenants (*noisy neighbor*).
2. **Abuso de leitura (DoS de queries):** pedidos `/metrics/query` com intervalos longos, `step` de 1 segundo ou dezenas de milhares de séries podem saturar o PostgreSQL partilhado com a metadata e a ingestão.

Além disso, a emenda do ADR-003 §7 provou que no TimescaleDB 2.32.1 **o columnstore (`timescaledb.compress`) é incompatível com RLS**, e que os chunks têm de viver num schema fechado sem `USAGE` para `vigia_app`. O desenho de `metrics` tem de respeitar esta restrição desde o primeiro dia.

---

## 2. Alternativas consideradas

### Opção A — Hypertable `metrics` no PostgreSQL/TimescaleDB existente + `metrics_1m` + política rígida de cardinalidade + interface `TelemetryStore` (escolhida)
- **Prós:**
  - Mantém um único motor de base de dados na V1 (backups `age` e operação existentes);
  - Mesmo modelo de isolamento multi-tenant (`WithTenantTx` + RLS fail-closed + schema de chunks privado `vigia_metric_chunks`);
  - `metrics_1m` actualizado por `add_continuous_aggregate_policy` acelera gráficos e dashboards longos;
  - Interface `TelemetryStore` no domínio de `metrics` permite trocar para ClickHouse no futuro sem mexer nas regras nem na API (ADR-003 §3.7, README §8.5).
- **Contras:**
  - Sem columnstore enquanto RLS estiver activo na hypertable (ADR-003 §7), compensado por chunks de 1 dia, retenção curta (30 dias no beta), TOAST `lz4` em `labels` e escrita em lote (`COPY` / `SendBatch`).

### Opção B — ClickHouse dedicado já na Fase 3
- **Contras:** duplica a operação e o consumo de memória no VPS do beta antes de existir volume real que o justifique; sem RLS nativo equivalente. **Rejeitada para a V1** (alinhado com ADR-003).

### Opção C — Prometheus / VictoriaMetrics como backend de métricas
- **Contras:** exige gestão de multi-tenancy extra (não nativo no Prometheus), segundo sistema de backup/monitorização e divergência de stack (ADR-002/003). **Rejeitada.**

---

## 3. Decisão

### 3.1 Modelo físico (`metrics` + `metrics_1m`)
- **Hypertable `metrics`** com coluna de partição **`received_at`** (hora do servidor, de confiança; `occurred_at` do cliente é guardada e validada, mas nunca dirige partição nem retenção):
  - `time timestamptz NOT NULL` (`occurred_at` validado — usado em consultas de série temporal), `received_at timestamptz NOT NULL` (partição) **ou** `time` validado dentro da janela estrita (`[now - 24h, now + 5m]`) como coluna de partição (recomendado usar `time` já validado para `time_bucket` nativo no `metrics_1m`, mantendo `received_at` para auditoria/atraso).
  - Colunas: `time`, `received_at`, `organization_id uuid NOT NULL`, `project_id uuid NOT NULL`, `environment_id uuid`, `name text NOT NULL`, `value double precision NOT NULL`, `type text NOT NULL CHECK (type IN ('gauge','counter','histogram','summary'))`, `unit text`, `labels jsonb NOT NULL DEFAULT '{}'` (TOAST `lz4`), `series_hash bytea NOT NULL` (SHA-256 canónico de `name + labels` ordenados).
  - Chunks de **1 dia** no schema privado **`vigia_metric_chunks`** (`REVOKE ALL ON SCHEMA vigia_metric_chunks FROM PUBLIC`), igual ao padrão aprovado no CTO #43 para `vigia_event_chunks`.
  - **RLS fail-closed:** `ENABLE` + `FORCE` + política por `organization_id` (sem columnstore, ADR-003 §7).
  - Índices a começar pelo tenant:
    - `(organization_id, project_id, environment_id, name, time DESC)`
    - `(organization_id, project_id, series_hash, time DESC)`
    - `GIN (labels jsonb_path_ops)` apenas se validado em benchmark (evitar bloat desnecessário).
- **Continuous aggregate `metrics_1m`:**
  - `time_bucket('1 minute', time)` agrupado por `(bucket, organization_id, project_id, environment_id, name, labels)` com `avg`, `min`, `max`, `sum`, `count`.
  - **Política obrigatória (corrige lacuna do README §8.3):** `add_continuous_aggregate_policy('metrics_1m', start_offset => INTERVAL '2 hours', end_offset => INTERVAL '1 minute', schedule_interval => INTERVAL '1 minute')`.
  - **Isolamento multi-tenant em `metrics_1m`:** views materializadas do TimescaleDB não suportam RLS directamente da mesma forma que tabelas; por isso `vigia_app` **não** recebe `SELECT` directo em `metrics_1m` — as leituras passam por uma função `SECURITY DEFINER` (`query_metrics_1m(...)`, dona `vigia_definer`, `search_path` fixo) que exige `current_setting('app.organization_id', true)::uuid` dentro de `WithTenantTx` e filtra sempre `organization_id = v_org_id`, **ou** por uma view com `security_barrier = true` + `WHERE organization_id = current_setting('app.organization_id', true)::uuid`. Validar em teste de integração com ligações novas como `vigia_app` (mesma exigência do CTO #43).

### 3.2 Validação na fronteira da ingestão (`POST /api/v1/ingest/metrics`)
- Autenticação obrigatória por **`vg_ing_` key** (`organization_id`, `project_id`, `environment_id` derivados apenas da credencial).
- **Envelope e limites (README §7.1):**
  - Payload comprimido ≤ `1 MiB` (`INGEST_MAX_PAYLOAD_BYTES`), descomprimido ≤ `10 MiB` (anti zip-bomb);
  - Profundidade JSON ≤ `16`;
  - Máximo `500` itens por batch (`INGEST_MAX_BATCH_ITEMS`);
  - `value`: rejeitar `NaN`, `+Inf`, `-Inf`;
  - `name`: regex estrito `^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$` (≤ 128 chars);
  - `occurredAt` (`timestamp`): rejeitar se `> now + 5 min` (futuro) ou `< now - 24 h` (passado fora da janela).
- **Deduplicação:** `eventId` opcional por item ou `Idempotency-Key` por batch em Redis (`SET NX EX 86400`, prefixo `org:<id>:proj:<id>`).
- **Redacção:** `internal/platform/redaction` aplicada aos valores de `labels` antes de enfileirar.
- **Escrita no worker:** em lote (`pgx.CopyFrom` / `SendBatch`) na fila `ingest` do River, com backpressure `429`/`503` + `Retry-After`.

### 3.3 Política anti-explosão de cardinalidade
- **Limites por ponto:**
  - Máximo **10 labels** por métrica;
  - Chave de label: `^[a-z_][a-z0-9_]{0,63}$` (≤ 64 chars);
  - Valor de label: ≤ `128` chars (UTF-8 válido, sem caracteres de controlo).
- **Denylist automática (rejeita ou descarta o label com aviso/métrica `vigia_metrics_label_dropped_total`):**
  - Chaves proibidas por defeito: `user_id`, `userid`, `email`, `e_mail`, `request_id`, `req_id`, `trace_id`, `span_id`, `session_id`, `ip`, `client_ip`, `remote_addr`, `authorization`, `token`, `password`, `secret`, `cookie`.
  - Valores com aspecto de UUID (`[0-9a-f]{8}-[0-9a-f]{4}-...`), email (`@`) ou hex ≥ 32 chars são rejeitados salvo se a chave estiver numa **allowlist explícita do projecto**.
- **Quota de séries activas por organização (extensão ao ADR-009):**
  - Plano `beta`: **5 000 séries activas** por organização (janela deslizante de 24 h, rastreada por `series_hash` em Redis com cap rígido; excedido → `429 QUOTA_EXCEEDED` com `Retry-After`, sem derrubar os restantes tenants).
  - Rate limit de ingestão de métricas: **10 000 pontos/min** por organização e **5 000 pontos/min** por key (`429` + `Retry-After`).

### 3.4 Retenção e protecção das queries de leitura (`/metrics/query`)
- **Retenção (plano beta):**
  - `metrics` (raw): **30 dias** (`drop_chunks` diário pelo job de manutenção, igual ao ADR-003 §3.5);
  - `metrics_1m` (agregado 1 min): **90 dias** (`drop_chunks`).
- **Limites anti-DoS na leitura (`/metrics/query`, `/metrics/history`, `/metrics/names`):**
  - `from` e `to` obrigatórios; `to - from ≤ QUERY_MAX_RANGE_DAYS` (31 dias);
  - `step` mínimo: `1m` (para intervalos > 24 h, mínimo automático `5m`; > 7 d, `1h`);
  - Máximo **50 séries** devolvidas e **1 500 pontos** por série por pedido;
  - `statement_timeout` de **3 s** na transacção de leitura;
  - Cache Redis por tenant (`metrics:q:<org_id>:<hash>`, TTL `15 s`–`30 s`);
  - Concorrência limitada por tenant (semáforo Redis: máximo 5 queries simultâneas por organização).

### 3.5 Abstracção (`TelemetryStore`)
O módulo `metrics` e o `evaluator` (Fase 4) acedem a séries temporais exclusivamente através de uma interface pequena definida no lado do consumidor (`MetricsWriter`, `MetricsReader` / `TelemetryStore`), nunca com SQL espalhado nos handlers ou serviços.

---

## 4. Consequências

### Positivas
- Protege a BD partilhada e todos os tenants contra explosão de cardinalidade e queries abusivas desde o primeiro commit da Fase 3.
- Mantém 100 % da arquitectura de segurança da Fase 1/2 (RLS, `WithTenantTx`, chunks fechados, fail-closed).
- Caminho limpo para migrar só o `TelemetryStore` para ClickHouse quando o volume o exigir.

### Negativas / Trade-offs aceites
- Rejeitar labels de alta cardinalidade por defeito exige que clientes com necessidades específicas configurem allowlist por projecto.
- Sem columnstore na hypertable `metrics`, o consumo de disco por ponto é maior; mitigado por retenção de 30 dias em raw e quotas de séries activas.

---

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Fuga cross-tenant via continuous aggregate `metrics_1m` | Média / Crítico | Sem `SELECT` directo a `vigia_app` em `metrics_1m`; acesso só via barreira/função `SECURITY DEFINER` com `app.organization_id` obrigatório + teste negativo cross-tenant |
| Explosão de cardinalidade contornando denylist de nomes | Média / Alto | Limite rígido de 5 000 séries activas/org + detecção de padrões UUID/email/hex nos valores |
| Saturação de CPU/I/O pela ingestão de métricas a degradar o login/erros | Média / Alto | Escrita em lote (`COPY`), semáforo de concorrência por tenant, `statement_timeout`, backpressure `429`/`503` |

---

## 6. Validação / Benchmark obrigatório na Fase 3

1. Teste de integração RLS (ligações novas como `vigia_app`): `metrics`, `vigia_metric_chunks` (`42501` em leitura directa) e `metrics_1m` (zero linhas de outra organização).
2. Testes negativos de segurança: zip-bomb, `NaN`/`Inf`, timestamp futuro > 5 min, labels proibidos (`user_id`, UUID), excesso de 5 000 séries activas (`429`), queries acima de 31 dias ou `step < 1m`.
3. Load test base da Fase 3 (README §15.4, §20.1): throughput de ingestão em lote, comportamento sob sobrecarga (`429`/`503`) e latência P95 de `/metrics/query` < 300 ms.
