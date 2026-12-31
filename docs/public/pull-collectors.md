# Collectors Pull (`http_get_json` e `db_readonly`)

Os Pull Collectors permitem ao Vigia recolher métricas ou eventos a partir de endpoints HTTP JSON (`http_get_json`) ou de bases de dados externas em modo estritamente só de leitura (`db_readonly`), executados no processo isolado **`vigia fetcher`** (ADR-012).

## 1. Motores suportados em `db_readonly` na V1

- **Apenas PostgreSQL 13+** (`"engine": "postgres"`).
- MySQL, MariaDB, SQL Server e Oracle **não** são suportados na V1. Para bases de dados em redes privadas ou noutros motores, usa o envio por push (`POST /api/v1/ingest/metrics` ou `/events`).

### Segurança obrigatória do `db_readonly` (ADR-012 §3.4)
- **Zero SQL escrito pelo cliente:** o administrador regista apenas `schema`, `view` (ou tabela), `columns`, `cursor_column` e `tiebreaker_column`. O Vigia gera a única query possível, com identificadores validados/citados e parâmetros bind (`WHERE (cursor, tiebreaker) > ($1, $2) ORDER BY cursor ASC, tiebreaker ASC LIMIT $3`).
- **TLS `verify-full` obrigatório** (com suporte opcional a CA própria em `custom_ca_pem`).
- **Portas permitidas:** `1024–65535`; todos os endereços são validados contra SSRF via `internal/platform/ssrf` (loopback, RFC1918, CGNAT, link-local e metadata bloqueados).
- **Transacção `READ ONLY`**, `statement_timeout` (10 s por defeito, máx. 30 s), `lock_timeout` (2 s), `LIMIT ≤ 1 000` e tecto de 10 MiB lidos na ligação.

### Exemplo recomendado de view e role dedicada (PostgreSQL)

```sql
-- 1. View dedicada expondo apenas colunas não sensíveis
CREATE VIEW telemetry.audit_summary_v AS
SELECT id, event_type, service_name, updated_at
FROM app.audit_records;

-- 2. Role dedicada sem SUPERUSER, sem BYPASSRLS e apenas com SELECT na view
CREATE ROLE vigia_reader LOGIN PASSWORD 'strong-random-password' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
REVOKE ALL ON SCHEMA telemetry FROM PUBLIC;
GRANT USAGE ON SCHEMA telemetry TO vigia_reader;
GRANT SELECT ON telemetry.audit_summary_v TO vigia_reader;
```

> O endpoint `/test` recusa automaticamente roles com `SUPERUSER`, `BYPASSRLS` ou qualquer privilégio de escrita (`INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`) na view configurada.

## 2. `http_get_json` (ADR-012 §3.3)

- Método `GET` exclusivamente; **HTTPS obrigatório** e **redirects proibidos** quando existem credenciais.
- Resposta ≤ 5 MiB, profundidade JSON ≤ 16, timeout ≤ 30 s.
- **Headers permitidos:** `Accept` e cabeçalhos próprios `X-*`. Um segredo (`Authorization`, `X-API-Key`, …) vai sempre em **Credenciais**, que ficam cifradas; na configuração, que todos os membros podem ler, ou no endereço é recusado. Rejeitados: `Host`, `Cookie`, hop-by-hop, `X-Forwarded-*`, `Metadata*`, `X-aws-*`, `X-Google-*`.
- **Subconjunto seguro de JSONPath:** apenas `$.a.b`, `[n]` e `[*]`, até 32 campos mapeados (sem filtros `[?...]`, scripts nem `..`).

## 3. Quotas, cursor e falhas

- Plano Beta: máximo **10 collectors por organização**, intervalo mínimo **60 s**, máximo **2 execuções simultâneas por organização** e **10 no total**.
- Deduplicação por `event_id = sha256(collector_id | cursor | tiebreaker)`, com overlap de 60 s em cursores temporais e avanço atómico do cursor na mesma transacção que enfileira para `ingest`.
- Backoff exponencial até 1 h em falhas; após **20 falhas consecutivas**, o collector é desactivado automaticamente e abre incidente interno para os owners.
- Mudar o host ou a porta de um collector com credenciais obriga a reenviar as credenciais (protecção contra exfiltração).
