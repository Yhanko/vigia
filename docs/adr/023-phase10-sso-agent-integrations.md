# ADR-023 — Fase 10: SSO Enterprise (OIDC e SAML 2.0), Integrações Nativas Slack/Teams, Host Agent Go (mTLS) e Critérios Condicionais

- **Estado:** Substituído pelos ADR-040 (SSO), ADR-041 (Slack e Teams), ADR-042 (agente) e ADR-043 (itens condicionais) em 2026-12-31. O SSO aqui descrito foi retirado antes de qualquer publicação: aceitava emails de domínios que a organização não tinha provado (CTO #100)
- **Data:** 2026-12-30
- **Decisores:** CEO (âmbito e transferência da Fase 10), CTO (revisão arquitectural e de segurança)
- **Relacionados:** [ADR-005](./005-auth-sessions-api-keys.md), [ADR-012](./012-outbound-ssrf-and-pull-collectors.md), [ADR-015](./015-envelope-encryption.md), [ADR-020](./020-notification-providers.md), [TASKS.md](../../TASKS.md) (Fase 10), [docs/plans/fases-3-a-10.md](../plans/fases-3-a-10.md) (§4.6)

---

## 1. Contexto

A Fase 10 (Expansão Pós-V1) reúne capacidades empresariais e de ecossistema:
1. **SSO Enterprise (OIDC e SAML 2.0)** por organização, para clientes que exigem autenticação federada (Google Workspace, Microsoft Entra ID, Okta, Keycloak).
2. **Integrações nativas Slack e Microsoft Teams** como canais de notificação dedicados pelo modelo de adaptadores do ADR-020 (para além do webhook genérico da Fase 5).
3. **Host Agent em Go** para recolha de métricas de sistema (CPU, memória, load, disco, rede) via `POST /api/v1/ingest/metrics` com suporte a **mTLS opcional**.
4. **Capacidades condicionais** (ClickHouse, SDK Node próprio, session replay/profiling e push mobile nativo FCM/APNs), que o `TASKS.md` e o plano `fases-3-a-10.md` §4.6 determinam **não implementar sem sinais reais** (medições, procura ou apps nativas existentes), ficando o critério de decisão e segurança documentado.

---

## 2. Decisões Arquitecturais e de Segurança

### 2.1 SSO Enterprise — OIDC e SAML 2.0 (`internal/modules/sso`)

**Princípio inviolável:** **nunca** implementar validação criptográfica de JWT/JWKS ou assinaturas XML-DSig/C14N à mão.

- **OIDC:** `github.com/coreos/go-oidc/v3/oidc` + `golang.org/x/oauth2`.
  - Todo o tráfego de saída para descoberta (`.well-known/openid-configuration`), JWKS e troca de código (`token_endpoint`) passa obrigatoriamente pelo cliente `internal/platform/ssrf` (HTTPS obrigatório fora de testes, zero RFC1918/loopback/metadata, sem redirects não validados).
  - Cada início de autenticação gera `state` (32 bytes CSPRNG), `nonce` (32 bytes CSPRNG) e **PKCE S256** (`code_verifier` 32 bytes CSPRNG), guardados em Redis com TTL de 5 minutos e consumo único (`GETDEL`, anti-CSRF e anti-replay).
  - Validação obrigatória de assinatura criptográfica (via JWKS do `issuer`), `iss`, `aud` (= `client_id`), `exp`, `nonce` em tempo constante e `email_verified == true` antes de associar ou aprovisionar qualquer conta (previne account takeover por email não verificado no IdP).
- **SAML 2.0:** `github.com/crewjam/saml` (assente em `github.com/russellhaering/goxmldsig` para verificação XML-DSig + canonicalização exclusiva C14N).
  - Rejeita antes do parse qualquer payload contendo `<!DOCTYPE` ou `<!ENTITY` (defesa em profundidade contra XXE / Billion Laughs).
  - Valida assinatura XML obrigatoriamente contra o **certificado X.509 do IdP configurado na organização** (um IdP de outra organização nunca pode assinar assertions para este tenant).
  - Valida `InResponseTo` contra o `AuthnRequest.ID` pendente em Redis (consumo único, TTL 5 min), `AudienceRestriction` (= SP EntityID), `Destination` / `Recipient` (= URL exacta do ACS), `NotBefore` e `NotOnOrAfter` (tolerância máxima 2 min).
  - **Anti-replay de assertions:** `Assertion.ID` é registado em Redis (`SET NX EX`) até `NotOnOrAfter` (+ margem de 5 min); qualquer repetição da mesma assertion é rejeitada imediatamente.
- **Persistência, Encriptação e Isolamento:**
  - Tabelas `sso_providers` e `sso_identities` (`migrations/00026_phase10_sso_and_integrations.sql`), ambas com `organization_id`, `ENABLE` + `FORCE ROW LEVEL SECURITY` e testes cross-tenant com `vigia_app`.
  - `oidc_client_secret_encrypted` e `saml_sp_private_key_encrypted` cifrados por envelope AES-256-GCM (ADR-015) com `Scope{OwnerType: "org", OwnerID: orgID, Table: "sso_providers", Column: ..., RecordID: providerID}`. A API **nunca** devolve segredos nem chaves privadas (apenas `has_client_secret` / `sp_certificate_pem`).
  - Gestão de fornecedores SSO requer `owner`/`admin` + reautenticação recente (`ReauthWindow`); todas as operações e logins SSO são registados em `audit_logs` sem segredos.
  - Descoberta pré-login usa duas funções `SECURITY DEFINER` com `search_path` fixo (`lookup_sso_provider_by_domain`, `lookup_sso_provider_by_id`) que expõem apenas metadados públicos mínimos (nunca segredos cifrados), mantendo a tabela `sso_providers` fechada por RLS.
  - A sessão emitida após callback OIDC/SAML reutiliza o mesmo `session.Codec` e a tabela `sessions` da Fase 1 (cookies `__Host-vigia_session` `HttpOnly`, `Secure`, `SameSite=Lax` para suportar o redirect do IdP), marcando `mfa_pending = false` quando autenticado via IdP empresarial.

### 2.2 Integrações Nativas Slack e Microsoft Teams (`notifications/providers/{slack,teams}`)

Seguem integralmente o contrato `port.Sender` do ADR-020 (zero alterações na máquina de entregas do dispatcher):
- **Slack (`channel = 'slack'`):**
  - Allowlist estrita de host: `hooks.slack.com` e `hooks.slack-gov.com`, HTTPS porta 443, via `ssrf.Client` sem redirects.
  - Formato nativo **Block Kit** (cabeçalho, metadados de severidade/projecto/ambiente/título truncado, acção `button` com link autenticado). Escape obrigatório de `&`, `<`, `>` para neutralizar injecção de menções (`<!channel>`, `<!here>`, `<@U...>`). Sem PII nem stack trace completo.
  - `404`/`410`/`invalid_token`/`channel_not_found`/`no_service` → `ErrClassInvalidDestination` (desactiva automaticamente o destino).
- **Microsoft Teams (`channel = 'teams'`):**
  - Allowlist estrita de sufixos oficiais Microsoft Workflows / Power Automate / Webhooks: `.logic.azure.com`, `.webhook.office.com`, `.api.powerplatform.com`, HTTPS porta 443, via `ssrf.Client` sem redirects.
  - Formato nativo **Adaptive Card v1.4** (`FactSet` + `Action.OpenUrl` + cor de alerta por severidade), caracteres de controlo removidos e Markdown neutralizado. Sem PII nem stack trace completo.
  - `404`/`410` → `ErrClassInvalidDestination`; `429` respeita `Retry-After`.
- **Segredo de destino:** o URL de webhook do Slack e do Teams contém um token bearer embutido no caminho/query; é guardado **encriptado em repouso** (`config_encrypted` via ADR-015) e **nunca** devolvido em plaintext nem escrito em logs.

### 2.3 Host Agent em Go (`cmd/vigia-agent` + `internal/agent`)

- Binário estático único em Go puro (zero dependências externas além da biblioteca padrão), instalável em servidores Linux com unidade `systemd` minimalista e restrita (`DynamicUser=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryMax=64M`).
- Recolhe métricas reais do kernel (`/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/net/dev`, `syscall.Statfs`) com nomes compatíveis com a §7.4 (`host.cpu.utilization`, `host.memory.utilization`, `host.load.1m`, `host.disk.utilization`, `host.network.rx_bytes`, `host.network.tx_bytes`).
- Envia lotes comprimidos (`gzip`) para `POST /api/v1/ingest/metrics` com `Authorization: Bearer vg_ing_...`, `event_id` determinístico, redacção local de labels, fila limitada em memória (descarte dos mais antigos em caso de desconexão prolongada — nunca cresce sem limite), backoff exponencial com jitter e respeito rigoroso por `429`/`503` + `Retry-After`.
- **Transporte seguro e mTLS opcional:** exige TLS 1.2+ (`verify-full`) por defeito; suporta CA customizada (`--ca-file`) e **mTLS opcional** (`--client-cert` + `--client-key`) para autenticar o host no proxy de borda (Caddy `client_auth`).

### 2.4 Itens Condicionais (Documentados, Não Implementados)

ClickHouse, SDK Node próprio, session replay/profiling e push mobile nativo (FCM/APNs) ficam documentados em [docs/architecture/phase10-expansion-criteria.md](../architecture/phase10-expansion-criteria.md) com limiares objectivos de disparo e requisitos obrigatórios de segurança (incluindo isolamento multi-tenant no ClickHouse e `npm provenance`).

---

## 3. Consequências

- **Positivas:** o Vigia ganha autenticação federada empresarial (OIDC + SAML 2.0) com validação criptográfica auditável, notificações nativas ricas em Slack e Teams sem quebrar o isolamento de adaptadores, e um agente de host leve pronto para mTLS — tudo sem inflacionar complexidade operacional com ClickHouse ou apps nativas prematuras.
- **Riscos e mitigações:**
  - *Novas dependências Go (`coreos/go-oidc/v3`, `golang.org/x/oauth2`, `crewjam/saml`):* verificadas com `govulncheck` (0 vulnerabilidades) e Trivy (0 HIGH/CRITICAL).
  - *Configuração errada de SAML/OIDC por um tenant:* os métodos de login tradicionais mantêm-se acessíveis excepto se `enforce_sso = true` (e mesmo assim admins de emergência podem desactivar via recuperação/owner), e erros de validação criptográfica nunca revelam detalhes internos.
