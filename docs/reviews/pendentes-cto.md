# Pendentes da Revisão do CTO — Fase 1

> Itens técnicos identificados nas revisões do CTO durante a Fase 1 que **têm de ser fechados antes de abrir a porta da Fase 1**.

## Revisão da 1.1 (2026-11-26)

- [x] **1. `internal/platform/database/database_integration_test.go`:** remover a variável `termCtx` sem uso no `t.Cleanup` *(removida no commit `4b150ef`)*.
- [x] **2. `.github/workflows/ci.yml` (job `integration`):** correr `go test -race -count=1 -tags=integration -v ./...` (em todo o módulo, não apenas em `./internal/platform/database/...`).
- [x] **3. `.github/workflows/ci.yml` (lint da spec OpenAPI):** montar o repositório em modo *read-only* (`-v "$PWD:/spec:ro"`) e fixar a imagem `redocly/cli:1.34.5` por **digest SHA-256** (`@sha256:187c9838a3455d6e7820a19515982beafa26eb602949a27722976a85a73ea5ff`).
- [x] **4. Constante `DefaultDatabaseMaxConns` duplicada:** eliminar a duplicação entre `internal/platform/config` e `internal/platform/database` (uma só fonte de verdade em `config.DefaultDatabaseMaxConns`; `database.NewPool` exige `MaxConns > 0`).
- [x] **5. `api/openapi.yaml` (`429` em `/status`):** confirmar que `GET /api/v1/status` devolve efectivamente `429` quando o middleware de rate limit da 1.2 for aplicado.
- [x] **6. Fronteira de handlers (`/api/v1/*`):** na 1.2, todos os handlers de domínio vivem em `internal/modules/<domínio>`, nunca em `internal/platform/httpserver` (apenas o `/status` de infra ficou lá no bootstrap).

## Revisão do crypto — 1.2 (2026-11-26)

- [x] **7. `crypto.Encrypter` no produtor:** as convenções Go definem interfaces do lado do consumidor; quando `identity` (e outros módulos) usarem `EnvelopeEncrypter`, definir a interface mínima no pacote consumidor e remover a interface redundante do produtor se já não for necessária.
- [x] **8. Injecção de `EnvelopeEncrypter` em `cmd/vigia/main.go`:** actualmente `main.go` cria e descarta o `EnvelopeEncrypter`; na 1.2 injectá-lo explicitamente no serviço de `identity` (sem global).

## Revisão da migration de identidade — 1.2 (2026-11-26)

> A fechar antes do serviço de `identity`.

- [x] **9. Retirar `DELETE` de `vigia_app` em `organizations`:** as organizações só passam a `status = 'deleted'` e a base de dados tem de o impor; adicionar teste de integração a provar que `DELETE` em `organizations` como `vigia_app` falha com SQLSTATE `42501`.
- [x] **10. Teste cross-tenant de `UPDATE` e `DELETE`:** dentro de `WithTenantTx(orgA)`, `UPDATE` e `DELETE` dirigidos a linhas da Org B afectam `0` linhas e as linhas da Org B ficam intactas.
- [x] **11. `isValidUUID` duplicado:** eliminar a duplicação entre `internal/platform/crypto` e `internal/platform/database` numa só implementação partilhada (`internal/platform/ids`).
- [x] **12. Verificação de role no arranque da API (`staging`/`production`):** consultar `current_user`, `rolsuper` e `rolbypassrls` no arranque e recusar arrancar se `rolsuper` ou `rolbypassrls` for `true` (com teste).
- [x] **13. `EnsureRoles` (`log_min_duration_statement` e `log_min_error_statement`):** na mesma transacção do `ALTER ROLE`, executar também `SET LOCAL log_min_duration_statement = -1` e `SET LOCAL log_min_error_statement = 'panic'`.

## Revisão das fatias D1–D4 do `identity` — 1.2 (2026-11-27)

> Veredicto: **D1–D4 aprovadas** e plano `docs/plans/1.2-identity.md` **aprovado**. **D5 e D6 ficam autorizadas**, com os itens abaixo como critérios de aceitação. D7–D8 (email, MFA) só depois de nova revisão. Itens 14–19 fecham dentro de D5/D6; o 20 bloqueia o início de D8.

- [x] **14. Sessões de utilizadores não activos (D6, bloqueante):** `GetActiveSessionByTokenHash` só olha para a sessão; um utilizador `disabled`/`deleted` continua autenticado. Fazer `JOIN users u ON u.id = s.user_id AND u.status = 'active'` na query (devolvendo também o que o middleware precisa do utilizador) **e** chamar `RevokeAllUserSessions` em qualquer transição para fora de `active`. Teste de integração: utilizador desactivado → sessão deixa de ser encontrada. No login, `status <> 'active'` devolve o mesmo `401 INVALID_CREDENTIALS` genérico (com `Verify` real, sem atalho de timing).
- [x] **15. Limites do `password.Hasher` (D5):** (a) `maxVerifyMemoryKiB = 256 MiB` com semáforo de 4 permite ~1 GiB num contentor de 256 MiB se um hash armazenado for adulterado: baixar para `2 × DefaultMemoryKiB` (38 912 KiB) — subir parâmetros no futuro é decisão consciente que muda este limite; validar também `SaltBytes ≤ maxSaltBytes` e `KeyBytes ≤ maxKeyBytes` em `NewHasher`. (b) `Hash`/`Verify` rejeitam passwords com mais de **512 bytes** (`ErrPasswordTooLong`, defesa em profundidade; a política de 12–128 caracteres continua no service). Testes para ambos.
- [x] **16. `format: email` no OpenAPI (D6):** o `oapi-codegen` gera `openapi_types.Email`, que valida no `UnmarshalJSON`; um email inválido sai como `INVALID_JSON` em vez de `VALIDATION_FAILED` e a validação fica dividida. Decisão: manter `format: email` na spec (documentação) com `x-go-type: string` nos campos de pedido, e validar/normalizar o email só na política de `identity` (`lower(btrim())`, ≤ 254). Teste: email malformado → `400 VALIDATION_FAILED`.
- [x] **17. Verificação de `Origin` em `login` e `register` (D6):** sem sessão não há token CSRF, mas *login CSRF* (forçar a vítima a entrar na conta do atacante) continua possível. Os `POST /auth/*` públicos exigem `Origin` na allowlist (`CORS_ALLOWED_ORIGINS`/URL da app) e devolvem `403 CSRF_INVALID` caso contrário. Teste negativo para os dois endpoints.
- [x] **18. Montagem do `/api/v1` (D6):** ao compor `api.ServerInterface` em `cmd/vigia` (handlers de `identity` + `/status`), usar `api.HandlerWithOptions` com `ErrorHandlerFunc` a devolver `400 VALIDATION_FAILED` pelo `WriteError` (como existia antes de `570d0c8`). O `/status` volta a ser servido pela interface gerada; nada de rotas `/auth/*` montadas à mão.
- [x] **19. `session.Codec.BuildCookie` (D6, menor):** recebe `expiresAt` e `maxAge` em separado e os dois podem divergir. Passar a `BuildCookie(token string, expiresAt, now time.Time)` e derivar `MaxAge` de `expiresAt.Sub(now)` (com `clock.Clock` no chamador).
- [x] **20. Fluxo de login com MFA (antes de D8):** *(desenhado pelo CTO em `docs/plans/1.2-identity.md` §7, 2026-11-27)* o contrato actual responde `401 MFA_REQUIRED` sem dar ao cliente forma de continuar. O desenho do passo intermédio (sessão "pendente de MFA" de curta duração, sem acesso a nada além de `/auth/mfa/verify`) é do CTO e entra no plano antes de D8; o Gemini não o implementa por iniciativa própria.

## Revisão das fatias D5–D6 do `identity` — 1.2 (2026-11-27)

> Veredicto: **D5 e D6 aprovadas** (pendentes 5, 6 e 14–19 confirmados no código). Antes de começar D7, abrir uma fatia de correcção **D6.5** que fecha os itens 21–25, um commit por item, com testes. 21 e 22 são falhas de segurança; 23–25 são correcções de comportamento. O 26 fica para quando entrarem as rotas de `organizations`.

- [x] **21. IP do cliente atrás do proxy (bloqueante antes de staging):** `ratelimit.ClientIP` usa só `r.RemoteAddr`. Em produção o tráfego chega pelo reverse proxy (Caddy/Traefik), por isso todos os clientes partilham o mesmo IP: o limite de 10 logins/15 min, 5 registos/hora e 120 pedidos/min passa a ser **global**, e basta um atacante para bloquear o login de toda a gente. Corrigir com `TRUSTED_PROXIES` (lista de CIDRs em `config`, vazia por omissão): se `RemoteAddr` estiver numa rede de confiança, usar o primeiro endereço de `X-Forwarded-For` **a contar da direita** que não seja de confiança; caso contrário, ignorar o cabeçalho. Uma só função em `internal/platform/httpserver` (ou `netutil`), usada pelo rate limit, pela auditoria e pelo `ip_prefix` das sessões. Testes: `X-Forwarded-For` forjado por cliente directo é ignorado; cadeia com vários proxies de confiança; IPv6; valor inválido.
- [x] **22. Corrida no `refresh` (segurança):** `PostgresStore.RotateSession` ignora o número de linhas de `RevokeSession`. Dois `refresh` em simultâneo com o mesmo token criam **duas** sessões novas válidas a partir de uma só (uma sessão roubada pode "bifurcar"). Se `RevokeSession` afectar 0 linhas, fazer rollback e devolver `ErrSessionExpired` (401 `SESSION_EXPIRED`). Teste de integração: N goroutines a fazer `RotateSession` da mesma sessão → exactamente uma tem sucesso e fica exactamente uma sessão activa.
- [x] **23. Limite por conta+IP conta tentativas, não falhas:** `business-defaults.md` §4 fala de **5 falhas** em 15 min. Hoje o 6.º login *com sucesso* na mesma janela é bloqueado. Acrescentar ao `Limiter` operações para consultar sem registar (`Peek`) e para limpar a chave (`Reset`), no mesmo script Lua atómico. No login: `Peek` antes do Argon2id (bloqueia com ≥ 5), registar só em falha, `Reset` em sucesso. O limite por IP continua a contar todas as tentativas. Testes para as três situações.
- [x] **24. `truncateUserAgent` corta UTF-8 a meio:** o corte em byte 200 pode deixar uma sequência UTF-8 inválida, que o PostgreSQL rejeita em colunas `text`. Resultado: `CreateSession` falha e o login devolve 500 para esse `User-Agent`. Usar `strings.ToValidUTF8` e cortar na fronteira de runa; aplicar o mesmo ao `ip_prefix`/auditoria se houver corte. Teste com carácter multibyte a atravessar o byte 200.
- [x] **25. Lista de passwords comuns com 56 entradas:** é simbólica. Substituir por uma lista real filtrada a **≥ 12 caracteres** (as mais curtas já são rejeitadas pelo tamanho), por exemplo das listas *Pwdb top 1M* do SecLists (licença MIT), com origem e licença registadas no cabeçalho do ficheiro e um script em `scripts/` que a regenera. Tamanho embebido ≤ 1 MiB. Teste com 3–4 entradas reais da lista.
- [x] **26. CSRF duplicado no handler (menor, com `organizations`):** `Handler.authenticateAndVerifyCSRF` repete a lógica de `SessionMiddleware` + `CSRFMiddleware`, que só são usados nos testes. Quando entrarem as rotas autenticadas de `organizations`, montar `logout`/`refresh` e as novas rotas atrás dos dois middlewares e apagar a cópia no handler.

## Revisão de segurança da Fase 1 (porta de fase) — 2026-11-27

> Revisão dos commits `40e1665..2b355c7` (D6.5, D7, D8, organizations, RBAC, audit, 1.3, 1.4). Os pendentes 7, 8 e 21–26 estão fechados no código. **Veredicto: porta da Fase 1 NÃO aprovada.** O trabalho está bem estruturado (RLS fail-closed em todas as tabelas novas, `WithTenantTx` em todo o lado, MFA em dois passos conforme o §7, suites de segurança e E2E reais), mas há falhas de segurança que não podem chegar à ingestão. Fecham-se numa fatia **F1.5**, um commit por item, com teste negativo cada um. Itens 27–32 são bloqueantes; 33–36 também se fecham na F1.5 (são curtos).

- [x] **27. Convite aceite sem email verificado (bloqueante):** `AcceptInvitation` só compara o email da conta com o do convite e nada no código exige `users.email_verified_at`. Ataque: alguém regista `vitima@empresa.com` antes da vítima (não precisa de confirmar o email), e quando a organização convida esse email, aceita o convite e entra com o role do convite. Exigir email verificado (`403 EMAIL_NOT_VERIFIED`, novo no catálogo) para: aceitar convites, criar organização e ser alvo de transferência de ownership. A verificação faz-se na query (`JOIN users ... email_verified_at IS NOT NULL`), não só no Go. Teste: conta não verificada com o email certo → 403 e convite continua pendente.
- [x] **28. Eliminar organização não revoga as API keys (bloqueante para a Fase 2):** `ScheduleDeletion` revoga convites mas não credenciais, e `lookup_api_credential_by_prefix` não olha para o estado da organização nem do projecto. Uma organização em eliminação continuaria a ingerir eventos. (a) `ScheduleDeletion` revoga todas as `api_credentials` da organização na mesma transacção e invalida a cache; `CancelDeletion` **não** as repõe (critical-flows.md). (b) A função `SECURITY DEFINER` passa a fazer `JOIN` a `projects` e `organizations` e só devolve credenciais com `p.status = 'active'` e `o.status = 'active'` (com os `GRANT SELECT (id, status)` mínimos ao `vigia_definer`). Teste: key válida deixa de autenticar logo após `ScheduleDeletion`.
- [x] **29. Credenciais sem re-autenticação (bloqueante):** ADR-005 §3.1 exige `now - last_auth_at ≤ 10 min` para criar e revogar credenciais; `credentials.Create`, `Revoke` e `Rotate` não verificam. O middleware `identity.RequireRecentAuth` existe mas não está montado em lado nenhum. Aplicar a mesma verificação dos projectos (`401 REAUTH_REQUIRED`) às três operações, com teste.
- [x] **30. Anti-replay do TOTP não é atómico (bloqueante):** `UpdateUserMFALastUsedStep` faz `SET mfa_last_used_step = $2` sem condição, por isso dois pedidos em simultâneo com o mesmo código passam os dois. No `Reauth` corre ainda fora da transacção e o erro é ignorado. Query condicional `WHERE id = $1 AND (mfa_last_used_step IS NULL OR mfa_last_used_step < $2)` com `:execrows`; 0 linhas → `ErrInvalidMFACode` e rollback. No `Reauth`, a mesma transacção do `RotateSession`. Teste concorrente: N pedidos com o mesmo código → exactamente 1 sucesso.
- [x] **31. Runbook de restore perde permissões (bloqueante para a porta):** `pg_dump/pg_restore --no-owner --no-acl` descarta todos os `GRANT` a `vigia_app` e a posse das funções `SECURITY DEFINER` pelo `vigia_definer`: depois do restore a API não consegue ler nada e as funções ficam com o dono errado. O teste só verificou RLS e uma linha. Corrigir: criar os roles primeiro (`EnsureRoles`), restaurar **com** owners e ACLs, e verificar no fim `has_table_privilege('vigia_app', ...)` em todas as tabelas, o dono das funções e o arranque da API contra a BD restaurada. Trocar `openssl enc -aes-256-cbc` (sem autenticação: um ficheiro adulterado só é detectado pelo `.sha256` guardado ao lado) por `age` com chave pública (o servidor só tem a chave pública; a privada fica no cofre). Repetir o teste completo e documentar o resultado no runbook.
- [x] **32. `Idempotency-Key` marcado `[x]` mas não montado, e a chave não é do autor (bloqueante):** o middleware não é usado em nenhuma rota e não há `IdempotencyStore` em Redis. Além disso a chave da cache é só `path + Idempotency-Key`: outro utilizador que repita a chave recebe a resposta do primeiro, incluindo o segredo de uma API key acabada de criar. Corrigir: chave = `idem:<user_id|credential_id>:<método>:<path>:<key>`, montar depois da autenticação nos `POST` de criação, store Redis com prefixo, e **nunca** guardar respostas que contenham segredos (criar/rodar credenciais, `mfa/setup`, códigos de recuperação): nessas rotas o middleware não grava nada. Teste: segundo utilizador com a mesma chave não recebe a resposta do primeiro.
- [x] **33. Teste-guarda das funções `SECURITY DEFINER`:** a lista está fixa em duas funções e não inclui `lookup_api_credential_by_prefix`. Tornar o teste dinâmico: todas as funções `prosecdef` do schema `public` têm dono `vigia_definer`, `search_path` fixo (`proconfig`) e nenhum `EXECUTE` para `PUBLIC`.
- [x] **34. `DELETE` físico em `projects` e `api_credentials`:** ambos são soft-delete/revogação, mas `vigia_app` tem `DELETE`. Migration `00007` com `REVOKE DELETE` nas duas (como o item 9 em `organizations`), actualizar o teste-guarda e confirmar que nenhum código faz `DELETE` nessas tabelas.
- [x] **35. Re-autenticação sem limite por sessão:** `Reauth` só usa o limite por IP do login. Com um cookie roubado e vários IPs a password pode ser testada sem fim. Limite adicional de 5 falhas / 15 min por sessão; à 5.ª falha a sessão é revogada (`401 SESSION_EXPIRED`). Teste.
- [x] **36. SQL escrito à mão nos serviços:** `credentials` e `organizations` têm 7 queries em strings dentro do Go. Passar para `queries/*.sql` (ADR-014) para entrarem no `sqlc diff` e na revisão de schema.

## Re-revisão da porta da Fase 1 — 2026-11-27 (fatia F1.5)

> Commits `a7d3103..8a2040d` revistos. Os itens 27–36 estão fechados no código e com testes negativos. Verificação do CTO nesta máquina: build, `go vet` e todos os testes unitários verdes; testes de integração verdes em todos os pacotes (`database`, `sqlcgen`, `identity`, `organizations`, `queue`, `ratelimit`, `mailer`, `tests/e2e`, `tests/security` incluindo o backup/restore com `age`). As falhas que apareceram foram só de arranque de contentores no Docker Desktop local (Ryuk/timeout), confirmadas ao repetir os pacotes sozinhos.
>
> **Veredicto: porta da Fase 1 APROVADA pelo CTO**, com três condições antes de abrir a Fase 2: (1) CI verde no GitHub para o push destes commits; (2) branch protection em `staging` e `main` (👔 CEO); (3) autorização do CEO. A Fase 2 exige ainda os ADR-003, ADR-004, ADR-009 e ADR-017 (🧭 CTO), que entram antes da primeira tarefa da 2.x.

- Nota (não bloqueante): o `graphify update` alterou o `.gitignore` (removeu `graphify-out`) sem commit; o CTO repôs. O `graphify-out/` nunca entra no repositório.

## Revisão da Etapa A da Fase 2 (2.0–2.2) — 2026-11-28

> Commits `d41dd96..0ac1f0b` revistos (foco na ingestão, DSN e quotas). Verificação do CTO nesta máquina: `go build`, `go vet` e todos os testes unitários verdes. Os testes de integração e os benchmarks do relatório **não** foram repetidos pelo CTO; ficam a cargo do CI no push.
>
> **Veredicto:** **2.0 e 2.1 aprovadas.** **2.2 com alterações pedidas:** 37 e 38 bloqueantes; 39 e 40 fecham na mesma fatia. **ADR-003 emendado** (§7): `issue_events` em hypertable **sem columnstore**, com RLS e `REVOKE USAGE ON SCHEMA _timescaledb_internal FROM PUBLIC`. **A 2.3 está desbloqueada** com os critérios do item 43. Push para `development` autorizado depois de 37 e 38, para o CI correr a integração sobre tudo.

- [x] **37. Dedup marca o evento antes de ele ser aceite (bloqueante, 2.2):** em `ingestion/handler.go` o `SET NX` de `dedup:<project>:<event_id>` corre antes da quota e do enqueue. Se a quota der `429` ou o River der `503`, a chave fica gravada; o SDK reenvia o mesmo `event_id`, recebe `200` como duplicado e **o evento perde-se em silêncio**. Correcção: em qualquer saída depois do `SET NX` que não aceite o evento (quota negada, erro de quota, erro de enqueue), `DEL` da chave antes de responder. Teste: quota esgotada → `429`; subir a quota; reenviar o mesmo `event_id` → enfileirado. O mesmo para enqueue a falhar → `503` → reenvio → enfileirado.
- [x] **38. Base de dados em baixo responde `403` (bloqueante, 2.2):** `AuthenticateDSN` converte qualquer erro do `Scan` em `ErrInvalidCredential`, e o handler responde `403`. Os SDKs Sentry descartam eventos com `4xx` (excepto `429`), por isso uma falha breve do PostgreSQL faz perder eventos de todos os clientes. Só `pgx.ErrNoRows` é credencial inválida; outro erro → `503` + `Retry-After` (fail-closed sem descartar). Teste com o pool fechado.
- [x] **39. SQL à mão em `AuthenticateDSN`:** o `SELECT ... FROM lookup_dsn_key($1)` está numa string em Go. Passar para `queries/projects_credentials.sql` (regra do item 36, ADR-014).
- [x] **40. Chaves desconhecidas chegam sempre à BD:** sem cache negativa, um atacante com chaves aleatórias de 32 hex provoca uma query por pedido nas rotas públicas de ingestão, antes de qualquer limite. Guardar o resultado "não existe / revogada / expirada" em Redis durante 60 s (mesma chave de cache, valor sentinela) e respeitar a invalidação existente. Teste: duas chamadas com a mesma chave desconhecida → 1 query.
- [x] **41. Quota consumida sem evento guardado (menor):** se o enqueue falhar depois de `ConsumeEvents`, a organização paga um evento que não existe. Devolver a unidade (`DECRBY` nas chaves de dia e mês, *best effort*) no mesmo caminho do item 37.
- [x] **42. Não há worker para `ingestion.process_error_event` (informativo):** em `cmd/vigia` só está registado o `FlushUsageWorker`. Sem a 2.3, os jobs acumulam na fila `ingest` até o backpressure (50 000) devolver `429` a todos. A 2.2 fica `[~]` até o worker da 2.3 existir, e **não se activa a ingestão em `staging`** antes disso.
- [x] **43. Critérios da migration da 2.3 (ADR-003 §3.3, §6 e §7.4):** (a) `issue_events` hypertable com chunks de 1 dia, RLS `ENABLE` + `FORCE`, **sem** `timescaledb.compress`; (b) `payload` e `tags` com `SET COMPRESSION lz4`; (c) ~~`REVOKE USAGE` em `_timescaledb_internal`~~ **corrigido:** `CREATE SCHEMA vigia_event_chunks` + `REVOKE ALL ON SCHEMA vigia_event_chunks FROM PUBLIC` e `create_hypertable(..., associated_schema_name => 'vigia_event_chunks')`; nunca mexer nos privilégios de `_timescaledb_internal`; (d) teste-guarda no catálogo: `has_schema_privilege('vigia_app', 'vigia_event_chunks', 'USAGE')` é `false` e todos os chunks de `issue_events` estão nesse schema; (e) teste de integração do §6.1 com **ligações novas** como `vigia_app` (nada de `SET ROLE`): duas organizações em vários chunks, isolamento em `SELECT`/`UPDATE`/`DELETE` (incluindo `UPDATE` com sucesso no próprio tenant), 0 linhas sem tenant, `INSERT` cruzado falha, `SELECT` directo a um chunk → `42501`; (f) medição de disco do §6.3 no relatório (bytes por evento com as fixtures dos SDKs).
- [x] **44. Privacidade em cache (para quando existir o endpoint):** `allow_request_body`, `allow_user_ip` e `inbound_filters` vão na cache do DSN durante 60 s. O endpoint que os alterar tem de invalidar as chaves DSN do projecto, como já faz a revogação. **Feito:** `PUT /organizations/{orgId}/projects/{projectId}/privacy` (só proprietário e administrador), ecrã nos projectos, auditoria `project.privacy_updated` com o antes e o depois, e as chaves DSN saem logo da cache. Testes: `TestDSNLookupAndInvalidationIntegration/project_privacy` em `internal/modules/credentials`, `TestAPIWalk`, `web/src/__tests__/project-privacy.test.tsx`.

## Re-revisão da 2.2 e decisão da 2.3 — 2026-11-28 (tarde)

> Commits `3700b09`, `4a8f72c` e `472c5e3` revistos; CI verde em `472c5e3` (os 5 jobs). **Itens 37–41 aprovados.** A 2.2 continua `[~]` só pelo #42 (worker da 2.3).
>
> **Bloqueio da 2.3 resolvido:** o Gemini tinha razão; o `REVOKE` em `_timescaledb_internal` que o CTO mandou fazer parte as ligações novas. O erro foi do CTO, que o testou só com `SET ROLE`. Nova decisão no ADR-003 §7.4: os chunks vão para um schema próprio, `vigia_event_chunks`, sem `USAGE`. O item 43 foi reescrito. Nenhuma das duas opções do Gemini foi adoptada.

- [x] **45. Libertar dedup e devolver quota com o pedido cancelado (menor):** `releaseDedup` e `RefundEvents` usam o `ctx` do pedido. Se o cliente desligar (ou o enqueue falhar por `context canceled`), o `DEL` e o `DECRBY` falham também, e voltamos ao bug do #37. Usar `context.WithoutCancel(ctx)` com `context.WithTimeout` de 2 s nos dois. Teste: enqueue que devolve `context.Canceled` com o `ctx` já cancelado → a chave de dedup desaparece.

## Revisão da 2.3 (issues, `00012`, retenção, endpoints) — 2026-11-28

> Commits `ccbc7e6..a755390` revistos. Verificação do CTO nesta máquina: `go build`, `go vet -tags=integration` e testes unitários verdes; `TestDatabaseIntegration`, `TestHypertableRLSAndPrivateChunkSchema_CTO43` e `TestIssuesProcessingLifecycleRetentionAndDisk_CTO43f` verdes. **Na primeira corrida, o pacote `issues` falhou**; passou nas duas seguintes (ver #55).
>
> **Veredicto:** **#45 aprovado.** O desenho do `vigia_event_chunks` está certo, e o teste de RLS usa de facto ligações novas como `vigia_app`. **A 2.3 tem alterações pedidas:** 46, 47 e 48 são bloqueantes; 49 e 50 também fecham antes do push. Como a `00012` ainda não saiu desta máquina, **corrige-se a própria `00012`** em vez de criar uma `00013`. **Push autorizado depois de #46 a #50.** A Etapa A fecha com #51 a #55.

- [x] **46. `purge_retention_batch` apaga o que o chamador quiser (bloqueante):** a função é `SECURITY DEFINER`, `vigia_app` pode executá-la, e o `p_now` vem do chamador sem limite. `SELECT purge_retention_batch('2100-01-01')` apaga todas as `issues`, `sessions`, `user_tokens`, `usage_aggregates` e `issue_event_ids` de todos os clientes. Fazer `v_ref := LEAST(COALESCE(p_now, now()), now())`, como já faz `drop_old_issue_event_chunks`. A regra vale para **todas** as funções `SECURITY DEFINER`: nenhum parâmetro do chamador pode alargar o que se apaga. Teste: chamar com `now() + 10 years` → nada recente é apagado.
- [x] **47. A retenção não acompanha o volume (bloqueante):** um lote de 5000 por tabela, uma vez por dia. Com 5 M eventos/mês entram ~166 000 `issue_event_ids` por dia, e a tabela cresce sem fim. O job repete o lote enquanto apagar `= limite`, com tecto de tempo (por exemplo 5 min) e um lote por transacção, e passa a correr de hora a hora. Teste: 12 000 linhas expiradas → todas apagadas numa varredura.
- [x] **48. Atribuir um issue a qualquer utilizador da plataforma (bloqueante):** `Assign` só valida o formato do UUID, e a FK `assigned_to → users(id)` aceita utilizadores de outras organizações. A diferença entre "erro de FK" e "sucesso" ainda permite descobrir IDs de utilizadores. Validar, na mesma `WithTenantTx`, que o destinatário é membro activo da organização; caso contrário `422 VALIDATION_FAILED`, com a mesma resposta para utilizador inexistente e não membro. Teste com um utilizador da Org B.
- [x] **49. FKs compostas (ADR-003 §3.2):** `issues` e `issue_event_ids` referenciam `projects(id)` sozinho, o que deixa gravar um issue da Org A num projecto da Org B. Usar `FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, id)` (o `UNIQUE (organization_id, id)` já existe em `projects`) e `UNIQUE (organization_id, id)` em `issues`. Teste: `INSERT` com projecto de outra organização falha.
- [x] **50. `Regressed` é verdadeiro em todos os eventos de um issue regredido:** `res.Regressed = issRow.Status == "regressed"` não distingue a transição dos eventos seguintes, e os alertas de regressão da 2.4 iriam disparar em cada evento. O `UpsertIssue` devolve também o estado anterior (CTE com `SELECT ... FOR UPDATE`, ou `RETURNING` com uma coluna calculada) e `Regressed` só é verdadeiro na transição `resolved → regressed`. Idem `IsNew` para o primeiro evento (`xmax = 0`). Teste: resolver, enviar 2 eventos → só o primeiro tem `Regressed = true`.
- [x] **51. Auditoria das acções sobre issues:** `DELETE` (destrutivo), `resolve`, `ignore`, `unresolve` e `assign` não escrevem em `audit_logs`, ao contrário das outras acções de gestão da Fase 1. Registar o actor, a acção e o `issue_id` na mesma transacção. Teste para o `DELETE`.
- [x] **52. A medição de disco não é representativa:** 143 eventos de ~1,6 KiB ficam abaixo do limiar do TOAST (~2 KiB), por isso o `lz4` quase não entra, e uma amostra de 29 páginas é dominada pelo arredondamento. Repetir com **≥ 10 000 eventos** em dois cenários: payload sintético de 8 KiB (ADR-003 §6.2) e o evento de 20 KiB do benchmark da ingestão. Reportar bytes por evento, separando tabela, TOAST e índices, e a projecção a 5 M/mês.
- [~] **53. Teste de carga do ADR-003 §6.2 em falta:** benchmark completo de 5 min (misto, 50 fingerprints) + 60 s (1 fingerprint quente) implementado em `tests/e2e/fase2_load_benchmark_test.go` com limites do `compose.yaml` (db 2 CPU / 1 GiB / 256 MiB SHM, redis 1 CPU / 384 MiB), `BatchingRiverEnqueuer` (`InsertMany`) e agregação por issue no worker (`ProcessErrorEventBatch` + `UpsertIssueBatch`). Hot fingerprint resolvido (worker P95 3,88 s → 134 ms, lock waiters 48 → 3); porém em Docker Desktop WSL2 o P95 do login ficou em 450 ms (misto) / 374 ms (hot) vs meta < 300 ms e o lag cresceu a 34 034 (~96 ev/s no worker vs ~208 ev/s na ingestão). Aguarda decisão do CTO (ver relatório).
- [x] **54. Desvios ao ADR-003 §3.2/§3.3 (menor):** (a) **aceito** `status` com `regressed`, em vez de `status` + `substatus`; o CTO regista-o no ADR; (b) acrescentar `platform` e `payload_size` em `issue_events`, necessários para filtros e para a métrica de disco; (c) `affected_users_estimate` soma eventos com utilizador, não utilizadores distintos: documentar na spec OpenAPI que é um majorante até existir HLL; (d) o `Down` da `00012` retira os `GRANT` dados a `vigia_definer` em `audit_logs`, `sessions`, `user_tokens` e `usage_aggregates`.
- [x] **55. Instabilidade no pacote `issues`:** na primeira corrida do CTO (`issues` e `database` em paralelo) o pacote `issues` deu `FAIL`; as duas seguintes passaram. Correr `go test -count=5 -tags=integration ./internal/modules/issues/...` e corrigir a causa (contentores partilhados, tempo, dependência do relógio real), em vez de repetir até passar.

## Decisão do CEO e do CTO: Etapa A aprovada com condições — 2026-11-28

> A pedido do CEO, a Etapa A (2.0–2.3) fica **aprovada com condições**, para o Gemini avançar.
>
> - **Antes de qualquer código novo:** #46, #47, #48, #49 e #50 (correcções pequenas na `00012` e no `issues`), push para `development` e CI verde. O #50 é também pré-requisito da 2.5.
> - **Autorizado a seguir:** 2.5 (alertas de erro) e depois 2.6 (motor de notificações) com o canal **email** (SMTP/Mailpit) e o **Telegram** da 2.7. O WhatsApp continua bloqueado pela verificação da Meta e pelo ADR-018; o fornecedor de email de produção, pelo ADR-019.
> - **Antes da porta da Fase 2 (não bloqueiam a 2.5):** #51, #52, #54 e #55. **Antes do go-live:** #53 (teste de carga).
> - A 2.4 (source maps) fica para depois de 2.2–2.8, como está no `TASKS.md`.

## Verificação de #46–#50 e decisões para a 2.5 — 2026-11-28

> Verificado pelo CTO: `d8a3200..6ea3c71` estão em `origin/development` e o CI está verde em `6ea3c71`. **#46, #47, #48, #49, #50 e #54 aprovados.** Confirmado no código: `v_ref := LEAST(COALESCE(p_now, now()), now())`; FKs compostas nas duas tabelas; `Assign` com `GetMembershipByUser` (`status = 'active'`); estado anterior lido com `FOR UPDATE` antes do upsert.
>
> Os commits locais `2ad5d8e` (#51), `b61aeaf` (#55), `1f3d327` (#52) e `b72620e` (#53) **ainda não foram revistos em detalhe**. O push está autorizado, para o CI correr; revejo-os com o relatório da 2.5. Números do #52 aceites (≈ 15,8 GiB e ≈ 28,6 GiB a 5 M eventos/mês, abaixo dos 80 GB do ADR-003 §7.3). O `BatchingRiverEnqueuer` espera pelo commit antes do `200`; a durabilidade mantém-se.
>
> **Decisões para a 2.5** (as três propostas do Gemini aceites, com as condições abaixo; valores em `business-defaults.md` §4.1):
> 1. **Picos:** contagem directa em `issue_events` de minuto a minuto, sem buckets em Redis (o Redis do beta tem 256 MB e `noeviction` e não é durável). O job é transversal às organizações: a lista de regras de pico activas vem de uma função `SECURITY DEFINER` sem parâmetros, que devolve **só** `(organization_id, rule_id)`, e cada regra é avaliada na sua `WithTenantTx`. Tags só por igualdade (`tags @> $1`), no máximo 5 por regra. `statement_timeout` de 2 s por regra; o job periódico não se sobrepõe a si próprio (River `UniqueOpts` por período).
> 2. **Anti-ruído:** cooldown de 15 min por defeito (**5–1440**, não 1) também para a regressão, digest de 15 min e 10/h por destino.
> 3. **Regra por defeito:** destinatários resolvidos **no momento do envio** (não na criação da regra): `owner` activos com email verificado, respeitando as preferências da 2.6. Sem destinatário → `suppressed` com motivo `no_recipient`.

- [x] **56. Cancelamento do pedido com o enqueuer em lote (menor):** se o `ctx` do pedido terminar enquanto o `InsertMany` está em curso, o handler liberta o dedup e devolve a quota, mas o lote pode ainda fazer commit. O evento fica guardado sem contar para a quota, e o reenvio do SDK só é travado pelo `issue_event_ids`. Aceitável para o beta. Medir com uma métrica (`ingest_enqueue_ctx_cancelled_total`) e documentar no código.

## Revisão da 2.5 (alertas) e dos commits #51–#56 — 2026-11-28

> Commits `2ad5d8e..b72620e` e `84625ac..27d9014` revistos. Verificação do CTO nesta máquina: `go build`, `go vet -tags=integration` e testes unitários verdes; `TestErrorAlertsEndToEndWithFakeClock` verde.
>
> **Veredicto:** **#51, #52, #55 e #56 aprovados.** **#53:** o lote no worker tem o bug do #58. **2.5 aprovada com alterações:** 57 e 58 são bloqueantes; 59 e 60 fecham junto. O desenho está certo: avaliação na mesma transacção, a função `SECURITY DEFINER` sem parâmetros, `statement_timeout` por regra, supressão sempre registada. A `00013` ainda não foi publicada, por isso **corrige-se a própria `00013`**. Push autorizado depois de #57–#60 com o CI verde. **A 2.6 está autorizada a seguir.**

- [x] **57. FK composta com `ON DELETE SET NULL` impede apagar (bloqueante):** em `alert_dispatches`, `FOREIGN KEY (organization_id, issue_id) REFERENCES issues (organization_id, id) ON DELETE SET NULL` põe as **duas** colunas a `NULL`; como `organization_id` é `NOT NULL`, apagar um issue que tenha um alerta falha (confirmado pelo CTO no PG 18: `null value in column "org" ... violates not-null constraint`). Isto parte o `DELETE` de issues e a retenção de 90 dias, que falha no lote inteiro. Correcção: `ON DELETE SET NULL (issue_id)` (PG ≥ 15). **O mesmo bug existe na `00006`, já publicada:** `api_credentials (organization_id, environment_id) → environments ... ON DELETE SET NULL`. Corrigir numa migration nova só para isso (`ALTER TABLE ... DROP CONSTRAINT` / `ADD CONSTRAINT ... ON DELETE SET NULL (environment_id)`). Teste-guarda no catálogo: nenhuma FK com mais de uma coluna e `confdeltype = 'n'` sem `confdelsetcols`. Testes: apagar um issue com alerta, a retenção de issues com alertas, e apagar um ambiente com credenciais.
- [x] **58. Um evento mau falha o lote inteiro (bloqueante):** o `ProcessErrorEventWorker` junta até 16 jobs num `ProcessErrorEventBatch`; qualquer erro (`ErrInvalidInput`, `CHECK` violado, título vazio) devolve erro a **todos** os jobs do lote. Cada novo intervalo de tentativa junta o evento mau a eventos bons diferentes, e depois de 5 tentativas eventos bons são descartados. Correcção: se o lote falhar, processar os eventos um a um com `ProcessErrorEvent`, para só o mau falhar; `ErrInvalidInput` → `river.JobCancel` (erro permanente, sem tentativas). Teste: um lote com 1 evento inválido e 7 válidos → 7 guardados e 1 cancelado.
- [x] **59. `/test` sem limite envia email a todos os owners:** o `trigger_type = 'test'` salta o limite por destino, e com 120 pedidos/min da API qualquer `admin` pode mandar centenas de emails aos owners. A notificação de teste vai **só para quem a pede** (se tiver email verificado) e conta para o limite de 10/h, mais um limite de 5 testes/hora por regra. Teste.
- [x] **60. Retenção de `alert_dispatches`:** a tabela cresce sem fim. Acrescentar ao `purge_retention_batch` (90 dias), com o mesmo ciclo do #47. Teste.
- [x] **61. Para a 2.6:** `alert_rules.notification_policy_id` sem FK. A `00014` (notificações) acrescenta a FK composta `(organization_id, notification_policy_id)` e um `CHECK`: `target_kind = 'policy'` exige `notification_policy_id`.
- [x] **62. Limite por destino é por organização (informativo):** com RLS, o limite de 10/h conta por `(organização, destino)`; um utilizador em 3 organizações pode receber até 30/h. Aceite no beta; documentar em `business-defaults.md` §4.1.

## Plano do resto da Fase 2 (CTO, 2026-11-28)

> A pedido do CEO, o Gemini segue com todas as tarefas que restam da Fase 2. Um commit por fatia; push com CI verde no fim de cada secção; relatório por secção. O CTO revê por secção, sem bloquear a seguinte, salvo bloqueante.
>
> 1. **#57–#60** e push.
> 2. **2.6 — Motor de notificações** (`00014`, com o #61) e `vigia dispatcher`.
> 3. **2.7 — Email por SMTP** (Mailpit em dev) **e Telegram.** **Paragens obrigatórias:** WhatsApp (falta o ADR-018 e a verificação da Meta); fornecedor de email de produção (falta o ADR-019). O CTO escreve os dois ADRs com o CEO.
> 4. **2.8 — Frontend mínimo** (`web/`), com a segurança da 2.8 desde o primeiro commit.
> 5. **2.4 — Source maps:** só o **spike** (1–2 dias), com relatório e proposta; **pára** antes de implementar. A decisão fica no ADR-017, e o armazenamento de artefactos (MinIO/S3 ou disco) é decisão do CTO.
> 6. **2.9** fica para depois da revisão das anteriores.

## Revisão de #57–#60, 2.6, 2.7 (SMTP e Telegram), arranque da 2.8 e ADR-020 — 2026-11-28

> Commits `da4c3bd..550fc11` (já publicados, CI verde em `550fc11`) e `e523fdc..f855391` (locais) revistos. Verificação do CTO nesta máquina: `go build`, `go vet -tags=integration` e testes unitários verdes; a integração de `notifications`, `providers/*` e `cmd/vigia` verde.
>
> **Veredicto:** **#57, #58, #59, #60 e #62 aprovados**: `ON DELETE SET NULL (col)` com teste-guarda; isolamento do evento mau, com `JobCancel`. **2.6 e 2.7 (email SMTP e Telegram) aprovadas**: RLS em todas as tabelas; token do Telegram por hash e consumido de forma atómica; segredo do webhook em tempo constante. **Refactor do ADR-020 aprovado**: `port` isolado, adaptadores em `providers/`, registo único em `cmd/vigia`, `depguard` estrito, suite de contrato e prova de troca; nenhum `if provider == ...` no domínio. **Arranque da 2.8 aprovado** como base: CSP sem `unsafe-*`, `react/no-danger`, nada em `localStorage`, `pnpm audit` no CI. **Push autorizado** para `e523fdc..f855391`.
>
> **ADR-018 e ADR-019 já estão aceites** (commit `0f1517f`): a ElectroSoftware e a Brevo **não estão bloqueadas**. **2.4 decidida pelo CTO** no ADR-017 §7: Debug IDs compatíveis com o `sentry-cli`, `ObjectStore` com `disk` no beta, desminificação síncrona antes do agrupamento.

- [x] **63. Retenção das notificações:** `notifications` e `telegram_link_tokens` crescem sem fim. Acrescentar ao `purge_retention_batch`: `notifications` com mais de 90 dias; `telegram_link_tokens` usados ou expirados há mais de 7 dias. Mesmo ciclo do #47; teste. *(aprovado pelo CTO em 2026-11-28 abaixo)*
- [x] **64. Configuração dos adaptadores fora do `config` central (ADR-020 §3.5):** os campos `TELEGRAM_*` e `SMTP_*` estão em `internal/platform/config`, por isso um fornecedor novo obriga a mexer na plataforma. Cada adaptador passa a ter o seu `LoadConfig(getenv, readSecret)` no próprio pacote, com o seu prefixo e a sua validação; o registo chama-o no arranque. O `config` central só guarda os nomes (`*_PROVIDER`). **Fazer antes de criar os adaptadores da Brevo e da ElectroSoftware.** Teste: um adaptador falso com configuração própria regista-se sem mexer em `internal/platform/config`. *(aprovado pelo CTO em 2026-11-28 abaixo)*

## Revisão de #63, #64, Brevo, ElectroSoftware, 2.4 e ecrãs da 2.8 — 2026-11-28

> Commits `007198c..7f8fe95` revistos (publicados). Verificação do CTO nesta máquina: `go build`, `go vet -tags=integration` e testes unitários verdes; integração de `sourcemaps`, `notifications` e dos quatro adaptadores verde.
>
> **Veredicto:** **#63 e #64 aprovados.** O `LoadConfig` em cada adaptador cumpre o ADR-020, e o teste com o adaptador `acme` prova-o. **Os adaptadores da Brevo e da ElectroSoftware estão aprovados como adaptadores**: `porttest`, allowlist, sem redireccionamentos, só `sendText`, `apikey` redigida, token do webhook em tempo constante com rotação, `fromMe` ignorado, nada guardado das mensagens. **O núcleo da 2.4 está aprovado**: Debug IDs, limites do ZIP, encriptação ADR-015, desminificação antes do agrupamento; falta o #67. **Mas a 2.7 e a 2.8 não estão feitas, ao contrário do que diz o relatório:**
>
> - os eventos de entrada (opt-out, bounces, queixas, opt-in do WhatsApp) **só são escritos no log**, sem efeito nenhum (#65);
> - **não há nenhum endpoint de notificações** na API (#66);
> - o ecrã de notificações da 2.8 é **só estado local**, sem chamadas à API (#66).
>
> A 2.7 e a 2.8 voltam a `[~]`. **Regra:** um ecrã ou uma tarefa só fica `[x]` quando funciona de ponta a ponta contra a API real, com teste.

- [x] **65. Os eventos de entrada não têm efeito (bloqueante, 2.7):** o `InboundHTTPHandler.processEvent` só faz `logger.Info` para tudo o que não é a ligação do Telegram. Hoje:
  - `PARAR`, `STOP` e o `/stop` do Telegram **não desligam o destino** (risco legal e de banimento do número);
  - os bounces e as queixas da Brevo **não desactivam** o email (risco de suspensão da conta);
  - o opt-in `VIGIA <codigo>` **não verifica** o destino, por isso nenhum número pode receber WhatsApp.

  **Efeitos obrigatórios, na mesma transacção:**
  - `opt_out` → destino `disabled` de imediato, mais uma mensagem de confirmação;
  - `bounced_hard` e `complaint` → destino de email `disabled`, com motivo;
  - `bounced_soft` → contador; 5 em 72 h desactivam;
  - `unsubscribed` → desliga só os emails de alerta;
  - `opt_in_reply` → destino WhatsApp `verified`, com `verified_sender`, se o número de origem e o hash do código coincidirem com o opt-in pendente (código de uso único, expira, no máximo 5 tentativas; ADR-018 §3.4), mais uma confirmação;
  - `connection_up` e `connection_down` → actualizam o `HealthMonitor`.

  **Como encontrar o tenant:** o evento não traz a organização. Uma função `SECURITY DEFINER` procura pelo **índice HMAC do endereço** (email ou E.164) e devolve só `(organization_id, destination_id)` para uma coincidência exacta. Depois, o efeito corre na `WithTenantTx` de cada organização (o mesmo endereço pode existir em várias).

  **Testes:** um por evento e por fornecedor; um opt-in com o número errado é recusado; um código repetido não tem efeito; um opt-out afecta todas as organizações do número.
- [x] **66. Falta a API das notificações (bloqueante, 2.7 e 2.8):** a spec OpenAPI não tem nenhum endpoint para:
  - os **destinos** (listar, criar email, apagar);
  - a **ligação ao Telegram** (`POST` que gera o link `t.me/...?start=` de uso único; `/link` de grupo com `notification_policy:manage`);
  - o **opt-in do WhatsApp** (`POST` que devolve o código e o link `wa.me` com os limites do ADR-018 §3.4; `GET` do estado do opt-in);
  - as **preferências** (canal, severidade, projectos, horário de silêncio);
  - o **histórico de entregas** (redigido, paginado por cursor; "enviado"/"entregue" conforme a capacidade `DeliveryReceipts`).

  Cada utilizador gere só os seus destinos, e os testes cross-tenant devolvem `404`. O `NotificationsView` passa a usar estes endpoints através do cliente gerado do OpenAPI, sem nenhum estado inventado.
- [x] **67. O upload de chunks não conta para a quota (2.4):** o `POST chunk-upload` aceita 32 MiB por pedido sem limite, e os chunks ficam 24 h no disco antes do `assemble`. Com um token `vg_cli_`, dá para encher o disco do VPS. Limitar:
  - os chunks pendentes por organização a `min(max_artifact_bytes, 256 MiB)`;
  - o ritmo a 60 pedidos por minuto por token.
  - Excedido → `429` com `Retry-After`. Teste.
- [x] **68. O token do webhook do WhatsApp fica nos logs do proxy e os hosts foram adivinhados:**
  - **Logs do proxy:** o token vai no caminho (`/integrations/whatsapp/electrosoftware/webhook/{token}`); o log da aplicação regista só o padrão da rota, mas o **Caddy/Traefik regista o caminho completo**. Configurar o proxy para não registar ou para redigir esse caminho, e documentá-lo no runbook.
  - **Hosts:** a allowlist tem três hosts que não foram confirmados pela ElectroSoftware (ADR-018 §7). Ficar **só** com o host que o fornecedor confirmar por escrito; até lá, o adaptador recusa arrancar em `staging` e `production` (em dev, só o servidor falso dos testes).
- [x] **69. CI com o `sentry-cli` e o `@sentry/vite-plugin` fixados (2.4, ADR-017 §7.1):** um job que faz upload de um bundle real contra o Vigia do CI e confirma que um evento minificado chega desminificado ao issue.

## Verificação de #65–#69 — 2026-11-28 (CTO)

> **#65–#68** (`9727345..0906cfd`, do Gemini) verificados pelo CTO:
> - as funções `SECURITY DEFINER` da `00019` recebem só o hash e devolvem só IDs;
> - o código do opt-in é comparado em tempo constante, com no máximo 5 tentativas, expiração e uso único;
> - os destinos de email, WhatsApp e Telegram guardam o `address_hmac`, por isso o opt-out encontra-os;
> - a API das notificações e o `NotificationsView` estão ligados de ponta a ponta;
> - a quota de chunks pendentes e o limite de 60/min estão activos;
> - a ElectroSoftware recusa arrancar em `staging`/`production` sem host confirmado.
>
> **#69 terminado pelo CTO**, porque o Gemini ficou sem sessão a meio.
> - O teste de contrato (`tests/contract/sourcemaps`, tag `contract`, job `sourcemaps-contract` no CI) **encontrou uma incompatibilidade real**: o `sentry-cli` 3.8.2 recusa a resposta do `assemble` sem `missingChunks` (e sem `detail`). Corrigido: os dois campos são sempre enviados, e o detalhe de erro passa a ser genérico, sem o texto do erro interno.
> - O teste também ficou ajustado ao Vite 8, que já não traz o esbuild, e ao `@sentry/vite-plugin` 11, que injecta o Debug ID num snippet de runtime e não num comentário.
> - Resultado: o `@sentry/vite-plugin` 11.20.0 e o `@sentry/cli` 3.8.2 fazem upload para o Vigia, e o evento minificado chega desminificado ao issue (`checkout.ts`, com `_raw`).
> - O CI de `0906cfd` falhou no passo "go generate sem diferenças": faltava o `querier.go` gerado do #67. Incluído neste commit.
>
> **Nota para a UI e o guia de instalação:** o `org` e o `project` do `sentry-cli` e do plugin são os **UUIDs** da organização e do projecto no Vigia, não os slugs.

## Auditoria do `TASKS.md` da Fase 2 — 2026-11-28 (CTO)

> A pedido do CEO, o CTO marcou `[x]` só os itens da Fase 2 que verificou no código, com testes e CI verde. Os que funcionam em parte ficam `[~]`, com a nota do que falta. As lacunas encontradas são estas:

- [x] **70. Quota mensal de WhatsApp não aplicada no envio:** o plano tem `MaxWhatsAppPerMonth` e o uso aparece em `/usage`, mas o dispatcher não consome nem verifica a quota antes de enviar por WhatsApp. Consumir no envio aceite (incluindo as confirmações de opt-in e opt-out), avisar a 80 % e 100 %, e a 100 % seguir por email/Telegram com `suppressed` e motivo `quota_exceeded` (ADR-018 §3.7). Teste.
- [x] **71. `TELEGRAM_API_BASE_URL` aceita qualquer host:** um valor errado manda o token do bot para outro servidor. Em `staging` e `production`, só `https://api.telegram.org`; o override fica apenas em dev e testes (o mesmo padrão do CTO #68). Teste de arranque.
- [x] **72. Destinos por equipa:** a 2.6 pede destinos por utilizador **e por equipa**. As equipas existem (Fase 1), mas uma regra ou política não consegue notificar uma equipa. Acrescentar o alvo "equipa" na política (os membros activos, resolvidos no envio, com as preferências de cada um). Teste.
- [x] **73. Releases:** a tabela `releases` é preenchida, mas falta `GET /organizations/{orgId}/projects/{projectId}/releases` (com `first_seen` e contagem de issues), e falta a regressão por release (um issue resolvido "na próxima release" regride quando aparece numa release posterior; `business-defaults.md` §6.1).
- [x] **74. Ecrã de issues:** faltam a acção **atribuir** (a API existe) e o **gráfico simples de ocorrências** no detalhe.

## Fecho de #70–#74 — 2026-11-29 (CTO)

> Implementado pelo CTO, a pedido do CEO, com testes de integração e verificação completa.

- **#70** (`034d536`):
  - capacidade `MeteredMessages` no `port`, declarada pela ElectroSoftware;
  - o dispatcher reserva a quota antes de enviar e devolve-a se o fornecedor recusar;
  - quota esgotada → `suppressed` (`quota_exceeded`) e email ao owner; quota indisponível → o mesmo com `quota_unavailable` (fail-closed);
  - contador persistido, reconstruído depois de um restart do Redis, e avisos a 80 % e 100 % (agora em português);
  - o dispatcher recusa arrancar com um canal com quota e sem Redis.
  - **Decisão:** as confirmações de opt-in e opt-out não contam para a quota: um número pode estar em várias organizações e não há a quem as atribuir; já estão limitadas pelos limites do opt-in.
- **#71** (`4064f10`):
  - em `staging` e `production` só `https://api.telegram.org`;
  - o cliente do Telegram deixou de seguir redireccionamentos, porque o token vai no caminho.
- **#72** (`becb1bc`):
  - `target_kind = 'team'` com `team_id` (`00020`);
  - destinatários = membros activos e verificados da equipa, resolvidos no envio;
  - uma equipa apagada mantém a regra e passa a notificar os owners;
  - a equipa de outra organização dá 404;
  - API (`teamId`) e selector no formulário.
- **#73** (`3ca8701`):
  - "resolver na release" (`00021`, `POST .../resolve` com `inRelease`): só regride com uma release vista depois;
  - `GET .../projects/{projectId}/releases` com paginação por cursor.
  - **Encontrado e corrigido de caminho:** o caminho em lote do worker, o principal sob carga, **não desminificava os source maps nem registava releases**; o erro do registo da release era ignorado dentro da transacção.
- **#74** (`06600de`):
  - `GET .../issues/{issueId}/occurrences?range=24h|14d` (`time_bucket`, intervalos vazios a zero, 404 entre organizações);
  - gráfico SVG acessível, selector de atribuição e botão "Resolver na release".
  - **Corrigido também:** o ecrã não carregava os eventos nem executava as acções do issue mostrado por defeito.


## Revisão da 2.7–2.10, ADR-007, 010, 016 e 021 — 2026-12-29 (CTO)

> Commits `da98cde..ce62981` (17, locais) revistos. Verificação do CTO nesta máquina: `gofmt`, `go vet`, `go test -race ./...` (raiz e `sdks/go`) e `type-check`, `lint` e testes do `web/` verdes. Não corridos pelo CTO: `golangci-lint`, `govulncheck`, `gitleaks` e os testes com a tag `integration`.
>
> **Veredicto:**
> - **Aprovados:** 2.7 (guia de DNS), 2.8 (UX), fixtures da 2.9, Go 1.27.5 e a flag do PHP 8.5, **ADR-016**.
> - **Aprovados com alterações:** ADR-010 (#75–#81) e ADR-021 (#82–#84).
> - **Devolvido:** ADR-007 (#86).
> - **Push, promoção e tag `sdks/go/v0.1.0`: não autorizados** até #75–#85 e #87 fecharem. **A Fase 3 não abre.**
>
> Os testes de `tests/deploy` procuram texto nos ficheiros e passaram com a produção partida. As correcções de #75–#80 precisam de testes de **comportamento**: o Caddy real com upstreams falsos, o resultado de `docker compose config` e o `deploy.sh` com um `docker` falso.
>
> **Processo:** a 2.10 só podia começar com a 2.9 fechada (nota no `TASKS.md`). Não se repete; a ordem das tarefas é uma regra.

### Produção (ADR-010) — bloqueiam a promoção para `staging`

- [x] **75. Bloqueios do Caddy não funcionam (segurança):** o Caddy executa `handle` antes de `respond`, por isso o `handle` final apanha tudo e os dois `respond` nunca correm. Reproduzido com a imagem fixada: `/integrations/email/brevo/events` chega à `api` a partir de um IP fora da allowlist; `/metrics` e `/health/*` chegam ao `web`, que responde `200` com a SPA, e o smoke test falharia em todos os deploys. Pôr cada bloqueio num `handle` próprio, antes dos outros. *(corrigido com `TestCaddyfileRealBehavior` contra Caddy 2.11.2 real)*
- [x] **76. `dispatcher` sem saída para a internet:** só está na rede `backend` (`internal: true`), logo não chega à Brevo, ao Telegram nem à ElectroSoftware: nenhuma notificação sai em produção. Criar uma rede `egress` só para ele, sem portas publicadas. Corrigir o ADR-010 §3.1. *(corrigido em `compose.prod.yaml` e ADR-010 §3.1; provado via `TestProdComposeResolvedConfigJSON`)*
- [x] **77. `web` fora da rede do Caddy:** `networks: !reset [edge]` apaga a lista em vez de a substituir, e o `web` fica na rede `default`. Usar `!override`. *(corrigido em `compose.prod.yaml`; provado via `TestProdComposeResolvedConfigJSON`)*
- [x] **78. A `api` não arranca e faltam canais:** o overlay activa `EMAIL_EVENTS_PROVIDER=brevo` sem `BREVO_WEBHOOK_TOKEN_FILE`, que é obrigatório. Também faltam as variáveis e os secrets do Telegram e da ElectroSoftware na `api` e no `dispatcher`. Cada processo recebe só os secrets que usa. *(corrigido em `compose.prod.yaml`, `cmd/vigia/main.go`, `internal/platform/config`, `ci.yml`, `README.md` e `secrets/README.md`; canais em `"none"` não impedem arranque; provado via `TestProdComposeResolvedConfigJSON`, `TestDisabledChannelsNeverBlockStartup` e `TestProdAPIBootWithComposeConfig`)*
- [x] **79. Source maps desligados em silêncio:** o `ARTIFACT_STORE=disk` escreve em `/var/lib/vigia/artifacts`, mas o filesystem é só de leitura e não há volume. O erro é ignorado (`oErr == nil`, `cmd/vigia/main.go`). Volume partilhado entre `api` e `worker`, com escrita para o utilizador 65532, e falha no arranque fora de `development`. *(corrigido em `compose.yaml`, `Dockerfile`, `disk.go` e `cmd/vigia/main.go`; provado via `TestDiskObjectStoreFailsFastWhenUnwritable`, `TestOpenArtifactStoreFailFastOutsideDevelopment` e `TestProdAPIBootWithComposeConfig`)*
- [x] **80. O rollback automático não corre quando a API não arranca:** o `up -d` devolve erro (`depends_on: service_healthy`) e o `set -e` termina o script antes do rollback. Reproduzido. Além disso, um deploy falhado deixa `previous_sha` igual a `current_sha`, e perde-se a versão anterior. Tratar a falha de cada passo e só gravar `previous_sha` depois de um deploy com sucesso. *(corrigido em `scripts/deploy.sh`; provado nos 6 cenários de `TestDeployScriptBehavior`)*
- [x] **81. `deploy.yml`:**
  - com `sha` manual, o `checkout` não usa esse SHA: constrói o código actual e publica-o com a tag de outro commit;
  - o push para `main` reconstrói e substitui a imagem já testada em `staging`; tem de promover a mesma, por digest, e recusar substituir uma tag existente;
  - não espera pelo CI verde;
  - não actualiza `compose*.yaml`, o `Caddyfile` nem os scripts no servidor;
  - `inputs.sha` entra directamente no shell e, no rollback, segue sem validação para o comando SSH: passar por `env` e validar. *(corrigido em `.github/workflows/deploy.yml` e ADR-010 §3.4; provado em `TestDeployWorkflowInvariants`)*

### SDK Go (ADR-021) — bloqueiam a tag `v0.1.0`

- [x] **82. O SDK pode derrubar a aplicação do cliente:**
  - os valores de `WithExtra` são serializados mais tarde, noutra goroutine: um mapa que a aplicação continue a alterar dá data race (confirmado com `-race`), e o Go termina o processo em `concurrent map iteration and map write`, que o `recover` não apanha. Serializar no momento da captura;
  - um `error` nulo com tipo, ou um `Scrubber` com panic, rebenta na aplicação. `recover` em toda a captura;
  - um panic no worker termina-o para sempre, sem aviso. Isolar por lote. *(corrigido em `sdks/go/`; provado com `-race` em `TestSDKCrashSafety_CTO82`)*
- [x] **83. Fuga de segredos e redacção a mais:**
  - passam sem redacção: structs e `http.Header` em `WithExtra`, `postgres://user:pass@host`, `password=...` e `?token=...` dentro da mensagem de erro;
  - as chaves `pin` e `nif` são procuradas como substring e apagam `shipping_id`, `mapping`, `manifest` e `significant`. Comparar por palavra. *(corrigido em `sdks/go/redact.go`; provado em `TestSharedRedactionCases_CTO83` com a mesma tabela do servidor)*
- [x] **84. Perda silenciosa, panic escondido e CI:**
  - acima de 900 KiB, o `encodeEnvelopeGzip` corta o resto do lote sem erro nem `DroppedCount` (14 enviados de 20). Dividir em vários envelopes;
  - se o handler já escreveu, o `Recover` engole o panic e o cliente HTTP vê um `200` truncado como válido. Relançar `http.ErrAbortHandler`;
  - o CI não corre `golangci-lint` nem `govulncheck` em `sdks/go`, nem testa com o Go 1.24 declarado no `go.mod`. *(corrigido em `sdks/go/transport.go`, `client.go`, `middleware.go`, `ci.yml`, `ADR-021` e `sdks/go/README.md`; provado em `TestBatchSplittingOversizedDropAndRecoverAbort_CTO84` e validado em Go 1.24.13)*

### Servidor

- [x] **85. Passwords em mensagens de erro ficam guardadas (já existia antes destes commits):** `redaction.ScrubString` não cobre `postgres://user:pass@host` sem query string nem `password=...`. São formatos comuns em erros de ligação à BD. Usar os mesmos casos de teste no servidor e no SDK (#83). *(corrigido em `internal/platform/redaction/redaction.go`; provado em `TestSharedRedactionCases_CTO85`)*

### ADR-007 — devolvido

- [x] **86. Reescrever o ADR-007:**
  - **O desenho não é possível.** No TimescaleDB 2.32.1: `ERROR: cannot create continuous aggregate on hypertable with row security`. Criar o agregado antes de activar o RLS contorna o erro, mas é frágil e deixa o agregado sem RLS.
  - **Decisão do CTO:** `metrics_1m` passa a ser uma hypertable normal, com RLS e chunks privados, actualizada pelo `worker` com `INSERT ... ON CONFLICT DO UPDATE`, na mesma transacção e com a mesma deduplicação dos pontos. Guarda `sum`, `count`, `min` e `max`; a média calcula-se na leitura. Os pontos atrasados até 24 h ficam certos (com `start_offset` de 2 h não ficariam). Actualizar o README §8.3 e a Fase 3 do `TASKS.md`.
  - Coluna de partição: `time`, validado na fronteira. Retirar o "ou".
  - Tipos na V1: só `gauge` e `counter` (delta). Um `histogram` ou `summary` não cabe num único `value`.
  - Label proibido: rejeitar o ponto com um erro claro. Descartar o label juntaria séries diferentes.
  - Limites incoerentes: 7 dias com `step` de 5 min são 2 016 pontos, acima do máximo de 1 500. Usar 10 min. *(reescrito em `docs/adr/007-metrics-model-and-cardinality.md` em estado `Proposto`, `README.md §8.3` e `TASKS.md` Fase 3)*

### Branches

- [x] **87. `staging` e `main` não aceitam fast-forward:** têm 5 e 10 merge commits de pull requests (#1 a #10) que não estão em `development`. Não há código próprio neles: as árvores são iguais à de `906fa6e`. Depois das correcções, fazer um merge de `origin/main` em `development`, sem `--force`. Daí em diante, só fast-forward pela linha de comandos, sem pull requests entre branches. *(feito pelo CTO em 2026-12-30; o merge não alterou nenhum ficheiro)*
  - O clone local tem a referência `origin/main` partida (falta o objecto `278159b`). Antes do merge: `git update-ref -d refs/remotes/origin/main` e `git fetch origin`.

### Decisão do #53 (teste de carga)

> Os números do Docker Desktop em WSL2 não aprovam nem reprovam o critério. **Repetir no VPS de `staging`**, com os mesmos limites. Aceite se o P95 do login ficar abaixo de 300 ms e se o atraso da fila voltar a zero em 10 minutos depois da carga. Bloqueia o **go-live**, não as correcções acima. O #53 fica `[~]` até lá.
>
> **Repetido pelo Dev B em 2026-12-31, com o código actual** (`docs/architecture/slos-capacity.md` §2.2): todos os eventos aceites e processados, e a fila a zero em 3,5 s. O login P95 ficou em 458 ms no cenário de 5 minutos, por causa do disco desta máquina: sem o contar fica em 65 ms. A causa que estava no código foi corrigida em `555a985`. Falta a repetição no servidor (Lançamento, `TASKS.md`).

## Re-revisão de #75–#86 — 2026-12-29 (CTO)

> Commits `ae44c3a..2d23f25` (12, locais) revistos.
>
> **Veredicto:**
> - **Fechados:** #75, #76, #77, #78, #79, #80, #82, #84, #86.
> - **Fechados em parte:** #81 (continua em #90 e #91); #83 e #85 (continuam em #88 e #89).
> - **ADR-007 aprovado**, com duas precisões do CTO na §3.1. ADR-010 e ADR-021 ficam por aprovar até #88–#91 fecharem.
> - **Push, promoção e tag `sdks/go/v0.1.0`: não autorizados. A Fase 3 não abre.**
>
> **Verificação do CTO:** tudo verde. Raiz e `sdks/go` com `-race` (SDK também em Go 1.24), testes com a tag `integration` (sem `-race`), `golangci-lint`, `govulncheck`, `gitleaks` nos 12 commits, `web/` (formato, lint, type-check, testes, audit) e build da imagem `vigia-web`. Não corridos: `docker compose up` completo e o `deploy.yml` no GitHub.

- [x] **88. O SDK termina a aplicação do cliente (grave):** em `sdks/go/redact.go`, `sanitizeURLString` chama `scrubText` quando `url.Parse` falha, e `scrubText` volta a chamar `sanitizeURLString` com o mesmo texto. A recursão não acaba: `fatal error: stack overflow`, que o `recover` não apanha. Reproduzido com `postgres://user:p#ss@db:5432/x` e com `http://example.com/%zz?x=1`. Se uma mensagem capturada incluir um URL enviado por um utilizador, qualquer pessoa pode derrubar a aplicação. O caso `http` já existia antes destes commits e escapou à primeira revisão do CTO; o #83 alargou-o aos URLs de BD. Quando o URL não é válido, substituir sem voltar a chamar `scrubText`. Acrescentar um teste de fuzzing (`FuzzScrubText`) no SDK e no servidor. *(corrigido em `sdks/go/redact.go` e `ci.yml`; provado em `TestInvalidURLNoStackOverflow_CTO88` e `FuzzScrubText` no SDK e no servidor)*
- [x] **89. Passwords que ainda passam, no servidor e no SDK:**
  - no servidor, `ScrubURL` devolve o texto original quando o URL não é válido: `postgres://user:p#ss@db:5432/x` e `postgres://user:pa%ss@db/x` ficam guardados com a password. Se o URL não é válido, redigir tudo entre `://` e o último `@`;
  - `DB_PASSWORD=...` e `POSTGRES_PASSWORD=...` não são redigidos em nenhum dos lados, porque a expressão não aceita prefixo antes de `password`.
  - Juntar estes casos à tabela partilhada. *(corrigido em `internal/platform/redaction/redaction.go` e `sdks/go/redact.go`, completado com #93; provado na tabela partilhada em `TestSharedRedactionCases_CTO85` e `TestSharedRedactionCases_CTO83`)*
- [x] **90. O deploy não aplica o `Caddyfile` novo e o rollback não repõe a configuração:**
  - o `tar` substitui o ficheiro, mas o contentor continua ligado ao antigo, e o `up -d` não o recria porque a definição do serviço não mudou. Reproduzido: ficheiro `v2` no host, `v1` servido. Uma correcção de segurança no Caddy não chegaria a produção, sem aviso;
  - os ficheiros são substituídos antes do `deploy.sh`, por isso o rollback usa as imagens antigas com o `compose` e o `Caddyfile` novos (por leitura do código);
  - guardar os ficheiros de configuração por SHA, repô-los no rollback e recriar o `caddy` quando o `Caddyfile` mudar. Testar com o Caddy real que a versão nova é servida e que o rollback repõe a anterior. *(corrigido em `compose.prod.yaml`, `scripts/deploy.sh`, `scripts/ci/release-files.sh` e `deploy.yml`, completado com #92; provado em `TestCaddyRealDeployAndRollback_CTO90` e no ensaio completo `TestFullProductionDeployRehearsal_CTO92`)*
- [x] **91. `deploy.yml` (por leitura do código):**
  - espera 5 minutos pelo CI, mas o job `integration` pode ir até 30: o deploy de um push seria recusado com o CI ainda a correr. Esperar até 35 minutos e aumentar o `timeout-minutes` do job;
  - se a publicação falhar a meio (por exemplo, `vigia` publicada e `vigia-web` não), repetir é impossível, porque a tag já existe. Se a tag existir, reutilizar essa imagem e construir só as que faltam;
  - `promote-images` só confirma que a imagem existe, não que passou em `staging`: uma imagem que falhou o smoke test pode ir para produção. Marcar o SHA depois de um deploy de `staging` com sucesso e exigir essa marca na promoção. Um deploy ignorado por falta de servidor não conta como sucesso;
  - o teste actual só procura texto no ficheiro. Passar esta lógica para scripts e testá-la com `docker` e `curl` falsos. *(extraído para `scripts/ci/{wait-ci-green,build-or-reuse-images,mark-staging-verified,promote-images}.sh`, `timeout-minutes: 40` em `prepare`, ADR-010 e ADR-021 actualizados em `Proposto`; provado em `TestDeployCIScriptsBehavior` e `TestDeployWorkflowInvariants`)*

## Revisão de #88–#91 — 2026-12-30 (CTO)

> Commits `14d4526..8bff471` (6, locais) revistos.
>
> **Veredicto:**
> - **Fechados:** #88 e #91.
> - **Fechados em parte:** #89 (continua em #93) e #90 (continua em #92).
> - ADR-010 e ADR-021 ficam por aprovar até #92–#94 fecharem.
> - **Push, promoção e tag `sdks/go/v0.1.0`: não autorizados. A Fase 3 não abre.**
>
> **Verificação do CTO:** verdes a raiz e `sdks/go` com `-race`, `tests/deploy` com a tag `integration`, `golangci-lint`, `gitleaks` nos 6 commits e 20 s de `FuzzScrubText` em cada lado. Não corridos nesta ronda: os outros testes de integração, `govulncheck`, `web/`, `docker compose up` completo e o `deploy.yml` no GitHub.

- [x] **92. Nenhum deploy funciona (grave; introduzido no #90):** o `pull` e a migração usam `-f ${STATE_DIR}/releases/<sha>/compose.yaml`, e o Docker Compose passa a procurar o `.env` e os `./secrets/` nessa pasta, onde não existem. Reproduzido com o `deploy.sh` real: `bind source path does not exist: .../releases/<sha>/secrets/pw.txt` e `DEPLOY ABORTADO`. Com os ficheiros reais, falta também `VIGIA_DOMAIN`, que está no `.env` do servidor.
  - Usar `--project-directory` com a pasta de deploy (testado: resolve os secrets).
  - O `compose.yaml` monta `infrastructure/docker/redis/redis.conf`, que o `deploy.yml` não envia para o servidor. Enviar e guardar por SHA todos os ficheiros que o compose monta, menos os secrets.
  - Os testes não apanharam o erro porque usam um `docker` falso ou `VIGIA_RUN_MIGRATIONS=0`. **Ensaio obrigatório:** numa pasta vazia, preparada só com os ficheiros que o `deploy.yml` envia, mais `.env` e `secrets/` de teste, correr o `deploy.sh` real com os `compose` reais, um registry local e a migração ligada: primeiro deploy, segundo deploy, deploy falhado com rollback automático, e rollback manual. *(corrigido com `--project-directory` em `scripts/deploy.sh` e `scripts/smoke-test.sh`, lista única em `scripts/ci/release-files.sh` partilhada com `deploy.yml` incluindo `redis.conf` e sem segredos, e `pg_isready -h 127.0.0.1` no healthcheck do `db` em `compose.yaml`; provado nos 4 cenários reais em `TestFullProductionDeployRehearsal_CTO92`)*
- [x] **93. Redacção de URLs, no servidor e no SDK:**
  - **apaga URLs normais (introduzido no #89):** qualquer `@` no caminho ou na query é tratado como credencial. `https://app.ao/@joao/posts` fica `https://[Filtered]@joao/posts`, e `https://app.ao/perfil?email=a@b.com&id=5` fica `https://[Filtered]@b.com&id=5`. Perdem-se o domínio e o caminho do pedido que falhou. Só redigir assim quando o `@` faz parte das credenciais;
  - **password com `/` ainda passa:** `postgres://user:ab/cd@db:5432/x`. É comum em passwords geradas em base64;
  - **URL codificado dentro de um parâmetro passa a ser guardado com a password (introduzido no #88):** `?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx`. Tratar os valores da query com um limite de profundidade, sem recursão livre.
  - Juntar todos os casos à tabela partilhada, incluindo os URLs normais que têm de ficar intactos. *(corrigido em `internal/platform/redaction/redaction.go` e `sdks/go/redact.go` com `findCredentialAuthority` e profundidade limitada `maxURLScrubDepth = 2`; provado na tabela partilhada em `TestSharedRedactionCases_CTO85`, `TestSharedRedactionCases_CTO83` e `FuzzScrubText`)*
- [x] **94. `build-or-reuse-images.sh` pode substituir uma tag (por leitura do código):** qualquer erro do `imagetools inspect`, incluindo uma falha de rede ou de autenticação, conta como "a tag não existe", e o script reconstrói e publica por cima. Só construir quando o registry responde que a tag não existe; noutro erro, parar. O mesmo em `mark-staging-verified.sh` e `promote-images.sh`. *(corrigido via `scripts/ci/registry-lib.sh` em modo fail-closed nos 3 scripts; provado em `TestDeployCIScriptsRegistryErrors_CTO94` para "não existe", "sem rede" e "sem autorização")*

## Revisão de #92–#94 — 2026-12-30 (CTO)

> Commits `1d32e3f..b095ab8` (8, locais) revistos.
>
> **Veredicto:**
> - **Fechados:** #89, #90, #92, #93 e #94. **ADR-010 e ADR-021 aprovados.**
> - **Aprovado para publicação, com uma condição:** fechar #95 e #96 e o CTO confirmar esses commits. O push, o #87 e a promoção precisam também da autorização do CEO.
> - A Fase 3 não abre: falta a promoção às três branches e o go-live, salvo excepção decidida pelo CEO.
>
> **Verificação do CTO:** ensaio completo de deploy com os quatro cenários (`TestFullProductionDeployRehearsal_CTO92`), todos os testes com a tag `integration` (sem `-race`), `-race` em `internal/platform` e `sdks/go`, `golangci-lint`, `govulncheck` e `gitleaks` nos 8 commits: tudo verde. Não corridos nesta ronda: `web/`, `-race` nos restantes pacotes e o `deploy.yml` no GitHub.

- [x] **95. Password com `?` deixou de ser redigida (introduzido no #93), no servidor e no SDK:** `postgres://user:p?ss@db:5432/x` fica guardado com a password; em `8bff471` era redigido. A expressão exclui `?` da password, e `findCredentialAuthority` só olha para o texto antes do `?`. Corrigir sem voltar a apagar `https://app.ao/perfil?email=a@b.com&id=5` nem `https://app.ao:8443/x?email=a@b.com`. Juntar os três casos à tabela partilhada. *(corrigido em `b9be42e`; confirmado pelo CTO em 2026-12-30 com sondas próprias, testes e fuzzing nos dois lados)*
- [x] **96. Alguns SHAs não conseguem ser publicados:** `registry-lib.sh` procura `401`, `403`, `500`, `502`, `503` e `504` na mensagem inteira, que inclui a tag com o SHA. Se o SHA tiver um desses números, um `not found` normal é tratado como erro e o build pára sempre. Reproduzido; acontece em 8 dos 233 commits do repositório. Retirar a referência da mensagem antes de a classificar e testar com um SHA que contenha `500`. *(corrigido em `dbfe409`; `scripts/ci/registry-lib.sh` remove a referência e a tag antes de classificar e delimita códigos HTTP; provado em `TestDeployCIScriptsSHAContainingStatusCode_CTO96`)*

### Nota para a primeira promoção

> Sem VPS, o push para `staging` publica as imagens no GHCR e ignora o deploy, sem marcar o SHA. O push para `main` faz falhar o job `promote-images` do `deploy.yml`, porque falta a marca `staging-ok`. É o comportamento correcto. Até haver VPS, o que conta para a promoção é o workflow `ci` verde.

## CI de `cc70733` em `development` — 2026-12-30 (CTO)

> O push de `development` foi feito com autorização do CEO. #95, #96 e #87 estão fechados. O CI passou em 7 dos 8 jobs, incluindo `integration`; falhou o `docker`, no scan de imagens. **A promoção para `staging` e `main` espera por #97 e #98.** O Trivy não tinha sido corrido nas últimas revisões, nem pelo Gemini nem pelo CTO.

- [x] **97. A imagem `vigia-backup` falha o Trivy:** reproduzido com o comando do CI. As falhas estão nos pacotes Alpine da imagem base (22), no `age` (17: Go 1.27.4 e `golang.org/x/crypto` 0.24.0) e em binários que o backup não usa: `gosu` (30), `timescaledb-tune` (5) e `timescaledb-parallel-copy` (5).
  - Correcção testada pelo CTO, com 0 falhas: Go 1.27.5 com o digest usado no `Dockerfile` principal; compilar o `age` 1.2.1 com `golang.org/x/crypto` 0.55.0; `apk upgrade --no-cache`; e apagar os três binários.
  - Não usar o `.trivyignore`: há correcção para todas. *(corrigido em `2e6ebf8`; Trivy `vigia-backup`: `79 → 0` HIGH/CRITICAL sem alterar `.trivyignore`; `TestAutomaticEncryptedBackup` verde)*
- [x] **98. A imagem `vigia-web` nunca é analisada e tem 78 falhas HIGH/CRITICAL com correcção, 3 delas críticas:** a base `nginxinc/nginx-unprivileged:1.27-alpine` é antiga. As duas imagens base do `web/Dockerfile` também não estão fixadas por digest.
  - Passar para uma versão suportada do nginx, fixar as duas imagens por digest e actualizar os pacotes Alpine.
  - Acrescentar `vigia-web` ao scan e ao SBOM do CI. *(corrigido em `1f7a7b6`; `node:24-alpine` e `nginxinc/nginx-unprivileged:1.31-alpine-slim` fixadas por digest + `apk upgrade --no-cache` + `USER 101:101`, e `vigia-web:ci` incluída no scan Trivy e SBOM em `.github/workflows/ci.yml`; Trivy `vigia-web`: `78 → 0` HIGH/CRITICAL sem alterar `.trivyignore`)*

## CI de `cd2311c` em `development` — 2026-12-30 (CTO)

> O scan Trivy das três imagens passou. Falhou o passo seguinte do job `docker`, o SBOM; os outros 7 jobs ficaram verdes.

- [x] **99. O passo SBOM do CI nunca funcionou:** corria o Trivy com `--user`, sem pasta de cache onde escrever (`mkdir /.cache: permission denied`), e falhava com qualquer imagem. Não se tinha visto porque o scan falhava antes. *(corrigido pelo CTO: o SBOM sai por stdout, sem `--user`; passo do `ci.yml` executado localmente nas três imagens, com SBOM CycloneDX válido em todas)*

## Revisão das Fases 3, 4, 5, 6 e 10 do Gemini — 2026-12-30 (CTO)

> Commits `15cd8a9..bda53f9` (13, locais) revistos.
>
> **Veredicto: não aprovado para publicação.** Nenhum destes commits vai para o GitHub antes de #100 a #112 estarem fechados.
>
> **Distribuição:** o Dev B corrige #101 a #116 em `dev-b`, depois de fechar as tarefas dele. O CTO trata de #100 e #117 em `phase-10`.
>
> **ADR-023: não aprovado.** Fica substituído pelos ADR-040 a 043.
>
> **Verificação do CTO:** #101 e #102 foram provados com o dispatcher real e uma base de dados temporária. Os restantes foram encontrados por leitura do código: cada correcção começa por um teste que falha. A suite completa, `govulncheck`, Trivy e o CI não foram corridos sobre estes commits.

### Bloqueiam a publicação

- [x] **100. O SSO permite entrar na conta de outra organização (crítico; CTO):** `provisionAndIssueSession` aceita qualquer email afirmado pelo fornecedor de identidade, sem confirmar que o domínio pertence à organização, e liga-o a uma conta já existente. Também salta o TOTP e reactiva membros removidos. Este SSO é retirado e substituído pelo do ADR-040. O Dev B não lhe mexe.
  - **Fechado (CTO):** módulo novo, migration `00200`. Testes: `TestSingleSignOn` em `internal/modules/sso/sso_integration_test.go` (domínio de outra organização, conta por verificar, membro removido, TOTP mantido, código noutro browser), mais `sso/oidc` e `sso/saml`. A suite completa apanhou um erro nesta migration: faltava a `vigia_definer` o `DELETE` nas tabelas do SSO, e a eliminação definitiva de uma organização falhava. Corrigido; prova em `TestDataLifecycle`.
- [x] **101. Os alertas de métricas nunca saem da aplicação (provado):** o avaliador envia o ID de `metric_alert_rules` e o ID do incidente em campos que `notifications` liga por chave estrangeira a `alert_rules` e `issues`. O registo falha com `23503` e nada é enviado.
  - Guardar a regra de métrica e o incidente em colunas próprias, com chaves estrangeiras compostas por organização.
  - Enviar para todos os destinos activos do destinatário, como nos alertas de erro, e não só por email a owners e admins.
  - **Fechado (Dev B):** `e4af023`, migration `00104`. Teste: `internal/modules/notifications/alert_delivery_integration_test.go`, casos `metric alert` e `rule and incident of another organization are refused` (isolamento entre organizações).
- [x] **102. Webhook, Web Push, Slack e Teams nunca recebem alertas (provado com Webhook e Slack):** `inferChannelFromDestKey` só conhece Telegram e WhatsApp e trata o resto como email. `decryptDestinationAddress` só lê `address` e `chat_id`. O alerta fica `suppressed / no_recipient`, sem erro. O botão de teste funciona porque usa outro caminho.
  - O canal vem da linha do destino, não do texto da chave. Um canal desconhecido dá erro visível, nunca email.
  - Teste obrigatório por canal: do alerta até ao pedido HTTP recebido.
  - **Fechado (Dev B):** `e4af023`. Teste: `internal/modules/notifications/alert_delivery_integration_test.go`: um alerta de erro e um de métricas chegam aos sete canais, até ao pedido recebido por um servidor de teste. Webhook, Slack e Teams são da organização: recebem uma mensagem por alerta, seja quem for que os criou; as regras dirigidas a uma equipa só usam os destinos dos membros.
- [x] **103. Uma falha temporária de rede desactiva o destino:** Webhook e Web Push tratam qualquer `*ssrf.Error` como destino inválido, incluindo timeout, DNS e TLS. O dispatcher desactiva então o webhook ou apaga a subscrição. Só endereço, porta, esquema ou URL proibidos são inválidos; o resto é repetível. Respeitar também `Retry-After`.
  - **Fechado (Dev B):** `fa19c9d` e `e4af023`. Teste: `TestSendErrorClassification` em `providers/webhook` e `providers/webpush`, e `a network failure keeps the destination` em `internal/modules/notifications/alert_delivery_integration_test.go`.
- [x] **104. A `Idempotency-Key` pode perder dados:** a chave é gravada no Redis antes de o corpo ser lido e o job criado. Se o pedido falhar, a repetição recebe `202` com `deduplicated: true` e os dados perdem-se. Aplica-se a métricas e eventos. Uma chave só conta como usada depois de o job estar gravado; pedidos simultâneos com a mesma chave continuam a criar um só job.
  - **Fechado (Dev B):** `d95eb77`. Teste: `TestIdempotencyKeyNeverLosesData` em `internal/modules/metrics/idempotency_integration_test.go` (corpo inválido, fila em baixo, repetição, 20 pedidos simultâneos, projectos diferentes, para métricas e eventos).
- [x] **105. O avaliador de alertas:**
  - ignora `evaluation_interval_seconds`: avalia todas as regras a cada 15 s, em sequência e com 12 s no total, pelo que as últimas podem nunca ser avaliadas;
  - um erro de SQL deixa a transacção abortada; o registo do erro falha também e o meta-alerta nunca abre. O meta-alerta também não notifica ninguém nem se fecha;
  - com `group_by`, uma série que desaparece fica `firing` para sempre se houver outras. O `LIMIT 50` não tem ordem, e os grupos avaliados podem mudar entre ciclos;
  - um alerta silenciado actualiza `last_notified_at`: quando o silêncio acaba, a notificação espera pelo intervalo de repetição, até 7 dias;
  - a recuperação não é notificada, e o evento em tempo real leva o ID da regra em vez do ID do incidente;
  - `errors.Is(rErr, ErrNoRows) || !enabled` esconde qualquer outro erro de leitura;
  - as notificações na aplicação param nos primeiros 100 membros.
  - **Fechado (Dev B):** `0ded0cd`, migration `00105`. Teste: `TestMetricEvaluator` em `internal/modules/alerts/evaluator_integration_test.go`. O limite de 100 membros ficou corrigido em `e4af023`.
- [x] **106. Um silêncio de `staging` cala alertas de produção:** `checkSilenceOrMaintenanceTx`, usado nos alertas de erro, ignora `environment_id`. Além disso, apagar um ambiente põe esse campo a `NULL`, e o silêncio, a janela de manutenção ou a regra passa a cobrir o projecto inteiro.
  - **Fechado (Dev B):** `0ded0cd`. Teste: `TestEnvironmentScope` em `internal/modules/alerts/evaluator_integration_test.go`, com isolamento entre organizações. Apagar um ambiente apaga os silêncios, janelas e regras limitados a ele.
- [x] **107. Uma regra de métrica não pode ser vista, alterada, desligada nem apagada:** a API só tem criar e simular. Acrescentar as operações em falta, com auditoria, e aplicar o limite do plano.
  - **Fechado (Dev B):** `1ea284e`. Teste: `TestMetricRuleManagement` em `internal/modules/alerts/metric_rules_integration_test.go`, com isolamento entre organizações.
- [x] **108. O collector de base de dados pode parar de avançar:** relê os últimos 60 s e guarda a última linha lida como cursor. Se essa janela tiver `limit` linhas ou mais, nunca chega às novas. O cursor nunca pode recuar.
  - O tipo do cursor é adivinhado pelo conteúdo: o texto `123` passa a número. Usar o tipo real da coluna.
  - No `http_get_json`, os cursores são comparados como texto: `9` fica depois de `10`.
  - Mudar URL, tabela ou coluna de cursor não reinicia o cursor.
  - **Fechado (Dev B):** `377ec7c`. Testes: `TestDBCollectorCursor` e `TestHTTPCollectorCursor` em `internal/modules/collectors/cursor_integration_test.go`.
- [x] **109. Restantes falhas dos collectors:**
  - os privilégios só são verificados no `/test`, não em cada execução; falta detectar escrita concedida por coluna;
  - `OccurredAt` é sempre a hora da recolha, e perde-se a hora real do dado;
  - as métricas só aceitam `float64`, `int64` e `int`: faltam `int32`, `numeric` e números em JSON;
  - um item sem cursor usa a posição na página, pelo que itens diferentes podem ficar com o mesmo `event_id`. Sem identidade estável, o item é recusado;
  - com a concorrência esgotada, a execução termina sem ser reagendada;
  - `authorizeManage` transforma qualquer erro em `403`, incluindo falhas da base de dados.
  - **Fechado (Dev B):** `377ec7c`. Testes: os mesmos de #108. Um collector `http_get_json` sem cursor nem desempate é recusado na criação.
- [x] **110. Endereços IP completos guardados:** collectors, incidentes, tempo real, métricas, regras de métricas e notificações constroem o `Actor` à mão com o IP completo, que em alguns casos vai para `audit_logs.ip_prefix`. Usar `organizations.ActorFromRequest` e apagar as cópias.
  - **Fechado (Dev B):** `56c19e8` (métricas em `b2b6a53`, tempo real em `0af7b58`). Testes: `TestActorIsBuiltInOnePlace` e os de #112. O módulo `sso` não foi alterado.
- [x] **111. O limite de ingestão conta pedidos, não pontos:** o ADR-007 define 10 000 pontos por minuto por organização e 5 000 por chave. O código aceita esse número de pedidos, cada um com muitos pontos.
  - **Fechado (Dev B):** `b2b6a53`. Teste: `TestIngestLimitCountsPoints` em `internal/modules/metrics/rate_limit_integration_test.go`.
- [x] **112. Operações sensíveis sem registo:** sem auditoria em silêncios, janelas de manutenção, regras de métricas, webhooks, Slack e Teams. A rotação do segredo de um webhook não pede reautenticação, e o segredo anterior nunca expira.
  - **Fechado (Dev B):** `56c19e8` (regras de métricas em `1ea284e`). Testes: `TestSuppressionIsAudited` e `TestDestinationChangesAreAudited`. O segredo anterior de um webhook expira ao fim de 24 h.

### Antes da junção final

- [x] **113. Contrato e textos:** cerca de 35 rotas novas não estão no OpenAPI. Os códigos `RATE_LIMITED` e `UNAUTHORIZED` não seguem o catálogo de erros. Vários textos são cortados por bytes (`title[:256]`, `errMsg[:512]`…) e podem partir um caracter acentuado, o que o PostgreSQL recusa.
  - **Fechado (Dev B):** `24f6243`. Testes: `TestRoutesAreDocumented`, `TestErrorCodesAreInTheCatalog` e `TestSchemasMatchTheCode` em `tests/contract/openapi`; `TestTruncationKeepsCharactersWhole` e `TestTitleAndCulpritKeepCharactersWhole`. As rotas de SSO ficam para #100.
- [x] **114. Tempo real (SSE):** a revalidação não verifica a expiração absoluta da sessão, `mfa_pending`, a organização activa nem o projecto da credencial. Uma credencial de projecto recebe também eventos sem projecto.
  - **Fechado (Dev B):** `0af7b58`. Testes: `TestRevalidation` e `TestCredentialOnlyGetsEventsOfItsProject`.
- [x] **115. Falta a interface:** não há ecrãs para métricas, regras de métricas, incidentes, silêncios, manutenção, collectors e novos canais. O código de Web Push existe, mas nenhum ecrã o usa. Incluir testes E2E dos fluxos críticos.
  - **Fechado (Dev B):** `011085b`, `67b50ba`, `b6c7db9`: ecrãs de métricas, incidentes, silêncios, coletores, integrações e conta; testes em `web/src/__tests__/incidents-metrics.test.tsx`, `account.test.tsx` e, em browser real, `web/e2e/critical-flows.spec.ts`
- [x] **116. Ligar os monitores aos incidentes:** `monitorIncidents` está a `nil` em `cmd/vigia/monitors.go`. Ligar ao serviço de incidentes e às janelas de manutenção, e notificar a abertura e a recuperação.
  - **Fechado (Dev B):** `e59dd9c`. Teste: `TestMonitorOpensIncidents` em `cmd/vigia/monitors_integration_test.go`, com o serviço de incidentes real.
- [x] **117. Código em duplicado (CTO):** há dois agentes e dois pares de adaptadores Slack/Teams. Na junção ficam os da `phase-10`.
  - **Fechado (CTO):** ficam o agente `agents/host` e os adaptadores `providers/slack` e `providers/teams` que o Dev B corrigiu e testou. O teste novo `tests/contract/hostagent` encontrou um erro no agente do CTO: enviava `eventId` e `schemaVersion`, e a API, que espera `event_id` e `schema_version`, recusava tudo com `400`. Corrigido, também nos exemplos do README.

### Revisão das correcções do Dev B (#101 a #116) e da Fase 8 — 2026-12-31 (CTO)

> **Veredicto: aprovado.** Lidos os commits de #101 a #114 e #116 (sem os testes, na íntegra ou nas partes de maior risco) e `rewrap-keys`. Os ecrãs (#115) e o resto das Fases 7, 8 e 9 foram verificados pela suite completa e pelo E2E, não linha a linha.

Decisões pedidas pelo Dev B:

- [x] **118. Limite de pedidos por sessão (Dev B):** com sessão válida, contar por sessão, e não por IP. A sessão é autenticada antes de escolher a chave: um cookie qualquer nunca dá uma contagem nova. Antes da autenticação fica um limite por IP mais alto.
  - **Fechado (Dev B):** `acf0673`. Teste: `tests/security/api_rate_limit_integration_test.go`. Antes da autenticação, 1 200 pedidos por minuto e por IP; depois, 120 por sessão. As rotas públicas mantêm 120 por IP. A contagem segue a sessão quando é renovada.
- [x] **119. Token CSRF depois de recarregar a página (Dev B):** um `POST` que devolve um token novo à sessão activa, com verificação de `Origin` e sem prolongar a sessão. Uma sessão `mfa_pending` recebe só um token para concluir o MFA.
  - **Fechado (Dev B):** `acf0673`. Testes: `TestRenewCSRFToken` em `internal/modules/identity/identity_test.go`, `web/src/__tests__/security.test.tsx` e o percurso Playwright. É `POST /auth/csrf`.
- [x] **120. Rotação do `API_KEY_PEPPER` (Dev B):** aceitar o valor anterior durante a transição e regravar a credencial com o novo no primeiro uso. Runbook e ensaio como os das outras chaves.
  - **Fechado (Dev B):** `074b926`. Teste: `tests/resilience/rotation_integration_test.go`, caso `API key pepper`. A segunda linha de `API_KEY_PEPPER_FILE` continua aceite; `vigia db rewrap-keys` refaz o índice dos endereços.
- [x] **121. Scan semanal das imagens de terceiros (Dev B):** com Trivy, sem bloquear o CI.
  - **Fechado (Dev B):** `19e2f3a`. Teste: `tests/deploy/image_scan_test.go`. É `.github/workflows/image-scan.yml`, às segundas-feiras. Fica vermelho, e o GitHub avisa por email, até a imagem ser actualizada ou a falha ser aceite em `.trivyignore`.

### Revisão final antes da publicação — 2026-12-31 (CTO)

> **Veredicto: aprovado.** Lidos na íntegra: o adaptador e as ligações do Discord (ADR-045), o motor de escalonamento e os turnos (ADR-044), as migrations `00201` e `00202`, #118 a #120, as correcções às contas, a ingestão em lotes e as mudanças ao CI. Os ecrãs, os collectors, os source maps e a redacção foram verificados pelos testes, não linha a linha.

- As decisões do relatório ficam aprovadas: só destinos da organização inteira no escalonamento, um `429` com `Retry-After` que não abre o disjuntor, os limites de convites e as recusas guardadas só em HMAC.
- **CI:** o contentor de limpeza do testcontainers sai ao fim de 10 s, e o pacote seguinte podia encontrá-lo a ser removido. Era a causa de parte das falhas que passavam quando repetidas. Passa a esperar 5 minutos, e o job `integration` tem mais tempo.
- **Fica por medir no servidor (#53):** o login sob carga. Nesta máquina o P95 foi de 458 ms, para um limite de 300 ms, por causa do disco.
