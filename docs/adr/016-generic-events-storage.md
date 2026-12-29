# ADR-016: Armazenamento de Eventos Genéricos (`/api/v1/ingest/events`)

- **Estado:** Proposto (aguarda revisão do CTO)
- **Data:** 2026-12-29
- **Responsável:** Desenvolvedor (Gemini)
- **Revisão CTO:** Pendente
- **Fase bloqueada:** Antes da Fase 3 (Métricas e Ingestão de Telemetria)
- **Referências:** README §7.1, §7.2, §7.10, §8.2, §8.4, §17.2, §17.3; TASKS 0.2, Fase 3, Fase 6; ADR-003 (incl. emenda §7), ADR-004, ADR-008, ADR-009, ADR-014

---

## 1. Contexto

O Vigia distingue **três classes diferentes de eventos** que não devem ser misturadas na mesma tabela:

1. **`audit_logs` (Fase 1):** auditoria de segurança da **própria plataforma** (quem fez login, mudou roles, revogou keys). Append-only, retenção de 400 dias (ADR-009).
2. **`issue_events` (Fase 2):** eventos de **erro** enviados pelos SDKs Sentry / SDK Go, agrupados em `issues` com stack trace e source maps.
3. **Eventos genéricos (`/api/v1/ingest/events`, Fase 3 e Fase 6):** eventos operacionais ou de negócio enviados por push (`vg_ing_` key) ou importados por pull collectors (`http_get_json` / `db_readonly`), tais como marcadores de deploy/release, alterações de configuração, execução de cron jobs, ou eventos de auditoria dos sistemas dos clientes (README §7.10).

Sem definir explicitamente o schema, o isolamento, a deduplicação e a retenção destes eventos genéricos, a Fase 3 não pode implementar `POST /api/v1/ingest/events`.

---

## 2. Alternativas consideradas

### Opção A — Hypertable TimescaleDB dedicada `telemetry_events` com RLS e chunks privados (escolhida)
- **Prós:**
  - Separação limpa de responsabilidades (SRP): não contamina `audit_logs` da plataforma nem acopla eventos operacionais ao ciclo de vida/fingerprint de `issues`;
  - Retenção automática barata por `drop_chunks` (30 dias no beta), sem `DELETE` em massa;
  - Mesmo modelo de isolamento multi-tenant de `issue_events` (ADR-003 §7.4): RLS fail-closed + chunks em `vigia_telemetry_event_chunks` sem `USAGE` para `vigia_app`;
  - JSONB `attributes` com TOAST `lz4` permite evoluir schemas de eventos (`schema_version`) sem migrations constantes;
  - Abstraída atrás da interface `TelemetryStore` (junto com `metrics`) para eventual migração futura para ClickHouse.
- **Contras:**
  - Exige mais uma hypertable e mais uma política de retenção no job `maintenance`.

### Opção B — Guardar na tabela `audit_logs` da plataforma
- **Contras:** viola frontalmente o README §7.10 (*"Distinguir audit logs da plataforma de dados de auditoria dos clientes"*), mistura retenções (400 dias vs 30 dias) e permite que volume de telemetria de um cliente degrade ou encha a auditoria de segurança do Vigia. **Rejeitada.**

### Opção C — Reutilizar `issue_events` com `issue_id NULL`
- **Contras:** acopla modelos de domínio distintos, obriga a tornar `issue_id` anulável e complica índices, quotas e queries de error tracking. **Rejeitada.**

---

## 3. Decisão

### 3.1 Tabela `telemetry_events` (hypertable TimescaleDB)
- **Coluna de partição:** `received_at timestamptz NOT NULL` (hora do servidor, de confiança), chunks diários (`INTERVAL '1 day'`) no schema privado **`vigia_telemetry_event_chunks`** (`REVOKE ALL ON SCHEMA vigia_telemetry_event_chunks FROM PUBLIC`).
- **Colunas:**
  - `id uuid NOT NULL`
  - `organization_id uuid NOT NULL`
  - `project_id uuid NOT NULL`
  - `environment_id uuid`
  - `event_id text NOT NULL` (idempotência do envelope comum §8.4, 1–128 chars)
  - `schema_version smallint NOT NULL DEFAULT 1`
  - `source text NOT NULL CHECK (source IN ('push','pull','check','otel'))`
  - `event_type text NOT NULL` (ex.: `deploy`, `config_change`, `job_run`, `client_audit`, `custom`; regex estrito `^[a-z0-9_.-]{1,64}$`)
  - `severity text NOT NULL DEFAULT 'info' CHECK (severity IN ('debug','info','warning','error','critical'))`
  - `title text NOT NULL` (≤ 256 chars)
  - `service_name text` (≤ 128 chars)
  - `host_name text` (≤ 128 chars)
  - `trace_id text`, `span_id text` (correlação futura, ≤ 64 chars)
  - `occurred_at timestamptz NOT NULL` (validado: rejeita futuro > 5 min ou passado > 7 dias)
  - `received_at timestamptz NOT NULL`
  - `attributes jsonb NOT NULL DEFAULT '{}'` (TOAST `lz4`, ≤ 32 KiB após normalização e redacção)
- **Chave primária:** `(id, received_at)`.
- **Índices a começar pelo tenant:**
  - `(organization_id, project_id, environment_id, received_at DESC)`
  - `(organization_id, project_id, event_type, received_at DESC)`
- **RLS fail-closed:** `ENABLE` + `FORCE` + política por `organization_id` (sem columnstore, ADR-003 §7).

### 3.2 Deduplicação, redacção e validação na fronteira
- **Autenticação:** `vg_ing_` key (push) ou contexto validado do collector (Fase 6); tenant/projecto/ambiente derivados exclusivamente da credencial/collector.
- **Limites:** payload comprimido ≤ `1 MiB`, descomprimido ≤ `10 MiB`, máximo `200` eventos por batch, profundidade JSON ≤ `16`, cada `attributes` ≤ `32 KiB`, `DisallowUnknownFields` no envelope v1.
- **Redacção obrigatória antes de enfileirar:** `internal/platform/redaction` aplicada a `title` e recursivamente a `attributes` (política de dados proibidos da §17.3).
- **Deduplicação em duas linhas (igual ao ADR-003 §3.4):**
  1. Redis `SET NX EX 86400` em `dedup:tevt:<project_id>:<event_id>`;
  2. Tabela auxiliar `telemetry_event_ids (organization_id, project_id, event_id, received_at, PRIMARY KEY (project_id, event_id))` com RLS e limpeza a 7 dias no `purge_retention_batch`.
- **Resposta:** `202 Accepted` após enfileirar no River (fila `ingest`); sobrecarga → `429`/`503` + `Retry-After`.

### 3.3 Quotas e retenção (plano beta)
- **Quota:** **100 000 eventos genéricos/mês** e **20 000/dia** por organização (mesmo mecanismo Lua atómico em Redis + `usage_aggregates` do ADR-009, recurso `telemetry_events`, fail-closed `503` sem Redis).
- **Rate limit:** `1 000 eventos/min` por organização e `600/min` por key.
- **Retenção:** **30 dias** (`drop_chunks('telemetry_events', older_than => now() - INTERVAL '30 days')` no job diário `maintenance`).

### 3.4 Interface de acesso (`TelemetryStore`)
Leitura e escrita em `telemetry_events` passam apenas pela interface de storage do módulo (`EventTelemetryStore` / `TelemetryStore`), com paginação por cursor e intervalo temporal obrigatório (≤ `QUERY_MAX_RANGE_DAYS`, `statement_timeout` de 3 s).

---

## 4. Consequências

### Positivas
- Separação estrita entre auditoria da plataforma (`audit_logs`), erros (`issue_events`) e eventos operacionais/de clientes (`telemetry_events`).
- Reutiliza 100 % da infraestrutura da Fase 2 (River, `redaction`, `quotas`, `WithTenantTx`, chunks fechados, backup `age`).
- Já serve tanto o push da Fase 3 como os pull collectors da Fase 6 sem refazer o modelo.

### Negativas / Trade-offs aceites
- Pesquisa textual livre sobre `attributes` fica fora do escopo da Fase 3 (pesquisa por `event_type`, `severity`, `service_name` e intervalo temporal); pesquisa de logs completos fica na Fase 9.

---

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Clientes enviarem dados pessoais/segredos em `attributes` | Alta / Alto | Redacção obrigatória antes de enfileirar (`internal/platform/redaction`), limite de 32 KiB por evento e retenção de 30 dias |
| Contorno de RLS via chunks directos | Baixa / Crítico | Schema fechado `vigia_telemetry_event_chunks` sem `USAGE` para `PUBLIC`/`vigia_app` + teste-guarda no catálogo (CTO #43) |
| Duplicação por retries de push ou pull collectors | Média / Médio | Dedup em Redis (24 h) + `telemetry_event_ids` na mesma transacção (7 dias) |

---

## 6. Validação obrigatória na Fase 3

1. Teste de integração RLS (ligações novas como `vigia_app`) em `telemetry_events`, `telemetry_event_ids` e `vigia_telemetry_event_chunks` (`42501` em leitura directa de chunk).
2. Testes negativos: campos desconhecidos rejeitados, profundidade JSON > 16, zip-bomb, `occurred_at` futuro > 5 min, fuga de segredos/PII sintéticos em `attributes`, e duplicação por `event_id`.
3. Teste de retenção com `drop_chunks` e purga de `telemetry_event_ids` (> 7 dias).
