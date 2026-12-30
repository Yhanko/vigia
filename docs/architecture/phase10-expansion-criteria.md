# Fase 10 — Critérios de Decisão para Expansão Condicional

> Conforme o [TASKS.md](../../TASKS.md) (Fase 10) e [docs/plans/fases-3-a-10.md](../plans/fases-3-a-10.md) (§4.6), os quatro itens abaixo **não devem ser implementados especulativamente**. Este documento fixa os **gatilhos mensuráveis** que justificam abrir cada iniciativa e os **requisitos de segurança invioláveis** quando algum gatilho disparar.

---

## 1. Evolução para ClickHouse (Telemetria Analítica)

**Estado actual:** TimescaleDB (PostgreSQL 18) com hypertables + RLS + chunks em schema privado (ADR-003 §7, ADR-007, ADR-016) e interface `TelemetryStore` já abstraída em `internal/modules/metrics/store.go`.

### Gatilhos obrigatórios para migrar (qualquer um sustentado por ≥ 14 dias)
1. **Taxa de escrita:** ingestão sustentada > **50 000 pontos/segundo** ou escrita em `metrics`/`metrics_1m`/`logs` consumindo > 70 % de CPU do PostgreSQL primário mesmo com réplica de leitura e tuning de chunks.
2. **Latência de consulta:** P95 de `GET /api/v1/metrics/query` > **500 ms** em janelas de 7–31 dias apesar de `metrics_1m` e cache Redis.
3. **Volume de disco:** armazenamento de telemetria > **1 TB** activo com compressão TOAST `lz4`, onde compressão colunar ClickHouse reduz o custo de storage em ≥ 5×.

### Requisitos obrigatórios de segurança e isolamento multi-tenant no ClickHouse
Ao contrário do PostgreSQL, o ClickHouse não usa `SET LOCAL app.organization_id` transaccional por defeito; portanto **nenhuma tabela de telemetria entra em produção no ClickHouse sem**:
1. **Coluna obrigatória `organization_id UUID` em `ORDER BY (organization_id, project_id, ...)`** em todas as tabelas `MergeTree` / `ReplacingMergeTree`, garantindo tanto prunning físico por tenant como isolamento de performance.
2. **Row Policy obrigatória + utilizadores/roles dedicados:** aplicar `CREATE ROW POLICY ... ON vigia.metrics FOR SELECT USING organization_id = toUUID(getSetting('SQL_vigia_org_id'))` (via custom settings `SQL_*` em modo readonly, **nunca** interpolação de strings SQL), combinada com validação explícita de `database.TenantID` na camada `ClickHouseTelemetryStore`.
3. **Credenciais segregadas:** utilizador `vigia_ch_ingest` (só `INSERT`), `vigia_ch_query` (só `SELECT` com `max_execution_time = 3`, `max_memory_usage`, `max_result_rows = 75000`), e `vigia_ch_admin` apenas para DDL/migrations.
4. **Testes cross-tenant obrigatórios:** suite de integração provando que uma query com `SQL_vigia_org_id = OrgB` devolve **0 linhas** mesmo se a cláusula `WHERE` tentar filtrar `OrgA` ou omitir o filtro.
5. **Dual-write com paridade comprovada:** antes de desligar o TimescaleDB para métricas, correr dual-write + shadow reads durante ≥ 7 dias com taxa de divergência < 0,01 %.

---

## 2. SDK Node Próprio (`@yhanko/vigia-node`)

**Estado actual:** os clientes Node/TypeScript/Browser usam os SDKs oficiais Sentry (`@sentry/node`, `@sentry/browser`, licença MIT) apontados ao DSN do Vigia com 100 % de compatibilidade verificada pela matriz de contrato (`tests/contract/sentry/`).

### Gatilhos para construir um SDK Node próprio
- ≥ 3 clientes pagantes ou estratégicos exigirem funcionalidade específica do Vigia que os SDKs Sentry não suportam (ex.: envio unificado de métricas `vg_ing_` + eventos genéricos + erros no mesmo pacote sem duas bibliotecas), **ou** mudança de licença/quebra incompatível nos SDKs oficiais Sentry.

### Requisitos obrigatórios se for construído
- Módulo isolado `sdks/node/` em TypeScript estrito, zero dependências pesadas;
- **Redacção local** alinhada com a tabela partilhada do servidor e do SDK Go (`internal/platform/redaction` / `sdks/go/redact.go`);
- Fila limitada em memória, batching, retry com backoff exponencial + jitter, respeito por `429` + `X-Sentry-Rate-Limits` / `Retry-After`, estritamente **non-blocking** (nunca derruba nem bloqueia o event loop do cliente);
- Testes de contrato contra a ingestão real + testes de resiliência (plataforma em baixo, lenta, 429);
- Publicação no npm obrigatoriamente via GitHub Actions OIDC com **`npm publish --provenance`** (SLSA provenance) e 2FA/Trusted Publishers.

---

## 3. Session Replay, Profiling e Performance (Compatível com SDKs Sentry)

**Estado actual:** a ingestão Sentry da Fase 2 aceita erros/mensagens/attachments e rejeita/descarta `replay_recording` e `profile` de forma controlada para proteger storage e privacidade.

### Gatilhos para implementar
- Procura explícita de clientes activos após estabilização de métricas, alertas e traces (Fase 9), com estimativa de custo de object storage e retenção aprovada pelo CEO.

### Requisitos obrigatórios se for implementado
- **Privacidade por omissão (Lei n.º 22/11 — APD):** `maskAllText: true`, `blockAllMedia: true` e `maskAllInputs: true` documentados como padrão obrigatório; nunca guardar passwords, cartões ou campos sensíveis em DOM snapshots.
- Retenção curta (≤ 7 dias no plano base), quotas dedicadas de replays/dia e storage por organização, e armazenagem encriptada em object storage com expiração automática.

---

## 4. Push Mobile Nativo (FCM / APNs)

**Estado actual:** a Fase 5 entrega notificações push imediatas em desktop e mobile web via **Web Push (VAPID + Service Worker `web/public/vigia-sw.js`)**, que cobre navegadores modernos (incluindo Android Chrome e iOS Safari PWA) sem custos de contas Apple Developer/Google Play nem manutenção de apps nativas.

### Gatilhos para implementar
- Decisão formal do CEO de lançar apps nativas (Android/iOS) do Vigia com equipa dedicada de manutenção e contas oficiais Apple Developer / Firebase.

### Requisitos obrigatórios se for implementado
- Adaptadores dedicados `providers/fcm` e `providers/apns` sob o contrato `port.Sender` do ADR-020;
- Credenciais de serviço (chave privada `.p8` APNs / conta de serviço FCM) exclusivamente em Docker secrets;
- Device tokens cifrados em repouso (ADR-015), payloads push **sem PII nem stack trace** (apenas resumo seguro + deep link autenticado), e remoção automática de tokens expirados (`UNREGISTERED` / `BadDeviceToken`).
