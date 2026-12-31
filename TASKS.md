# Vigia — Plano de Tarefas, Segurança e Progresso

> **Versionado no Git** (o histórico mostra quem marcou cada tarefa e quando). Espelho operacional do [README.md](./README.md): cada tarefa aponta para a secção (`§`) que a origina. Serve para acompanhar o progresso e a **blindagem de segurança obrigatória** em cada fase até cobrir toda a plataforma.
>
> **Regra de manutenção:** quando o README mudar, este ficheiro muda no mesmo commit de trabalho; quando uma tarefa revelar uma decisão nova, ela vai para um ADR (§24) e o README é actualizado.

**Equipa:** CEO (decisões de produto, negócio, custos e legais) · CTO/Tech Lead: Claude (arquitectura, prioridades, revisão) · Desenvolvedor: Gemini (execução das tarefas).

**Como o desenvolvedor trabalha com este ficheiro:**
1. Pegar **sempre a primeira tarefa `[ ]` da fase activa** (ver "Próximos passos"), nunca saltar fases.
2. Todas as tarefas são feitas na branch **`development`**, em commits pequenos e com testes; só se publica no GitHub depois da aprovação do CTO, e o código segue `development → staging → main` (fluxo no [GEMINI.md](./GEMINI.md) §6). Marcar `[~]` ao começar e `[x]` só quando o **Security Gate** e a **DoD** estiverem cumpridos e o CI verde.
3. Tarefas marcadas **🧭 CTO** precisam de revisão do CTO antes do merge (segurança, contratos públicos, dinheiro). Tarefas marcadas **👔 CEO** são decisões ou acções do CEO, não de código.
4. Se uma tarefa estiver ambígua ou em conflito com o README, **parar e perguntar** em vez de adivinhar.
5. Antes de cada tarefa, reler a secção **"👨‍💻 Padrão de engenharia exigido"** abaixo; antes de cada PR, cumprir a **checklist pré-PR**.
6. As regras permanentes do desenvolvedor (leitura obrigatória, relatório diário) estão no [GEMINI.md](./GEMINI.md).

---

## 🚦 Fase activa e porta de fase

> **FASES ACTIVAS (só em `development`, desde 2026-12-30): 3, 4, 5 e 6 — Gemini, por esta ordem · 7, 8 e 9 — Dev B (outro Claude) · 10 — CTO, em paralelo.** Ordem, divisão e regras em [docs/plans/fases-3-a-10.md](./docs/plans/fases-3-a-10.md).
> A Fase 2 continua por fechar: **go-live e acesso de clientes bloqueados** até fecharem as tarefas abertas da 2.9.
> *(só o CTO, com autorização do CEO, muda esta linha)*

**Excepção em vigor (CEO, 2026-12-30):** as regras 1, 2 e 3 abaixo ficam suspensas para as Fases 3 a 10, nos termos do plano acima. Não há paragem entre fases; a revisão é feita no fim, pelo CTO e pelo Dev B.

**Regras:**
1. O desenvolvedor só trabalha em tarefas da **fase activa**. Tarefas de fases seguintes não se começam, mesmo que pareçam fáceis.
2. A fase seguinte só começa quando a **porta de fase** abre:
   - todas as tarefas `[ ]`/`[~]` da fase estão `[x]`, incluindo as de segurança 🔒;
   - o critério de saída da fase (tabela "📊 Estado por fase") foi demonstrado, com comandos e resultados no relatório;
   - todos os commits da fase foram aprovados pelo CTO e estão em `development`, `staging` e `main`, com o CI verde nas três;
   - o CTO reviu e o CEO autorizou.
3. **ADRs:** um ADR com *"antes da Fase N"* conta para a porta da fase **N−1** (ex.: ADR-003 *antes da Fase 2* tem de estar aprovado para fechar a Fase 1). Os restantes ADRs não bloqueiam a fase actual.
4. **Tarefas 👔 do CEO dentro da fase:** o desenvolvedor prepara o documento com as perguntas e opções; a porta só abre quando o CEO responder.
5. **Ritmo:** uma sessão de trabalho por dia na fase activa. Não há prazo de "uma fase por dia": as fases têm tamanhos muito diferentes (a Fase 2 é o produto inteiro). Se a fase não terminar, continua no dia seguinte. Qualidade e segurança antes de velocidade.
6. **Trabalho já feito fora de ordem:** as tarefas 1.0 e 1.1 marcadas `[x]` foram feitas pelo CTO antes desta regra existir; mantêm-se, e o que falta delas é feito agora, na Fase 1.

**Porta da Fase 0 — o que tem de estar `[x]` para abrir a Fase 1:**
- 0.2: template, ADR-001, ADR-002, ADR-005, ADR-008, ADR-013, ADR-014, ADR-015 (os que dizem *antes da Fase 1* ou *antes da 1.2*);
- 0.3: todas as tarefas (a das perguntas da §24.2 depende de respostas do CEO 👔).

---

## 👨‍💻 Padrão de engenharia exigido — aplica-se a TODAS as tarefas de TODAS as fases

**Em cada fase e em cada tarefa, o desenvolvedor actua como Desenvolvedor de Software Sénior com mais de 30 anos de experiência.** Espera-se profissionalismo, rigor, eficiência e código limpo, fácil de entender e de manter, com os princípios **SOLID** aplicados sempre. Isto não é um estilo opcional: é o critério com que cada PR é revisto pelo CTO, e um PR que não o cumpra é devolvido.

### Princípios obrigatórios

**Profissionalismo e rigor**
- Ler a tarefa, a secção do README referida (`§`) e o código existente **antes** de escrever código. Perceber o porquê, não só o quê.
- **Honestidade no estado das tarefas:** `[x]` só quando está feito, testado e verificado. Nunca marcar como concluído o que está parcial, nunca declarar "testado" o que não correu. Na dúvida, `[~]` com nota do que falta.
- Verificar o próprio trabalho a correr o código (testes, `go vet`, `golangci-lint`, e quando aplicável `docker compose up`) — não assumir que funciona.
- Tratar todos os erros; nada de `_ = err` sem justificação escrita; erros embrulhados com contexto (`fmt.Errorf("...: %w", err)`).
- Pensar nos casos-limite e nos casos maliciosos antes do caso feliz: input vazio, gigante, concorrente, repetido, de outro tenant.

**Código limpo**
- Nomes que dizem a intenção; funções curtas que fazem uma coisa; sem números mágicos (constantes com nome e comentário do porquê).
- Comentários explicam **porquê**, não o quê; toda a API exportada tem doc comment.
- Sem código morto, sem duplicação (extrair quando há a segunda repetição real, não antes), sem abstrações especulativas ("vai ser útil um dia").
- Seguir as convenções do Go (Effective Go, `gofmt`, `goimports`) e o estilo já existente no repositório; consistência vale mais do que preferência pessoal.
- Preferir a stdlib; cada dependência nova precisa de justificação no PR (§11.6).

**SOLID aplicado ao Go deste projecto**
- **S — Responsabilidade única:** cada pacote, tipo e função tem uma razão para mudar. Handlers HTTP só fazem fronteira (decode, validar, chamar o serviço, responder); regras de negócio vivem em serviços; SQL vive em repositórios/`sqlc`.
- **O — Aberto/fechado:** novos comportamentos por extensão, não por `switch` crescente espalhado. Ex.: um canal de notificação novo (Telegram, WhatsApp) é um novo adaptador que implementa a interface de canal, sem mexer no dispatcher.
- **L — Substituição de Liskov:** qualquer implementação de uma interface tem de respeitar o mesmo contrato (erros, timeouts, idempotência). Um adaptador falso nos testes comporta-se como o real.
- **I — Segregação de interfaces:** interfaces pequenas, definidas **do lado de quem as consome** (regra Go e §4.5). Nada de interfaces "Repository" com 20 métodos.
- **D — Inversão de dependências:** dependências entram por construtor (injecção explícita, sem globals nem `init()` com efeitos); relógio (`clock.Clock`), BD, fila e fornecedores externos são injectados para poderem ser testados.

**Eficiência**
- Correcto primeiro, depois rápido — mas sem desperdício óbvio: sem queries N+1, sem goroutines sem limite, sem ler bodies inteiros sem limite, sem alocações desnecessárias no hot path da ingestão.
- Optimizar só com medição (`pprof`, benchmarks) (§13).
- PRs pequenos e focados: uma tarefa por PR, fácil de rever.

### Erros já cometidos que não se podem repetir
| Erro | Regra que o evita |
|---|---|
| Tarefas marcadas `[x]` sem estarem concluídas (config "completa" que aceitava produção sem segredos; `sqlc` "configurado" sem queries) | Honestidade no estado das tarefas; `[x]` só com verificação |
| Ordem de middlewares errada (panics em CORS/limite de body não eram apanhados) | Pensar no fluxo completo de um pedido e testar no router real, não só a função isolada |
| Limite de body da ingestão aplicado a toda a API | Cada limite e regra no âmbito certo (grupo de rotas), nunca global por conveniência |
| Dependências entre fases ignoradas (webhooks precisavam do cliente SSRF de uma fase posterior) | Ler as dependências da tarefa antes de começar; se faltar algo, avisar o CTO |
| README desactualizado face ao código | Documentação actualizada no mesmo PR que muda o comportamento |
| Comando que nunca correu documentado como funcional | Só documentar o que foi executado e verificado |

### ✅ Checklist pré-PR (obrigatória, copiar para a descrição do PR)
- Li a tarefa, a secção do README e o código afectado; a solução cumpre os critérios de aceitação
- SOLID respeitado; handler fino, lógica em serviço, dependências injectadas, interfaces pequenas do lado do consumidor
- Código limpo: nomes claros, funções curtas, sem duplicação, sem código morto, comentários do porquê
- Erros todos tratados e com contexto; nenhum segredo ou detalhe interno em respostas ou logs
- Testes: caso feliz, casos-limite, casos maliciosos/negativos e cross-tenant quando aplicável
- `gofmt`, `go vet`, `golangci-lint run ./...`, `go test -race ./...` e `govulncheck ./...` verdes **localmente**
- Security Gate e Definition of Done cumpridos
- README/OpenAPI/ADR/runbooks actualizados se o comportamento mudou
- Estado no TASKS.md actualizado com honestidade (`[x]` ou `[~]` com o que falta)

**Legenda:** `[x]` Concluído (cumpre o Security Gate **e** a DoD) · `[~]` Em curso / parcial · `[ ]` Pendente · `⚠` dependência ou risco · 🧭 CTO revê · 👔 decisão/acção do CEO

**Última revisão:** 2026-11-26 — roadmap reordenado por decisão do CEO: o primeiro produto é **error tracking compatível com SDKs Sentry + alertas + notificações (email, Telegram, WhatsApp)**.

---

## 🧭 Registo de decisões do CTO

| Data | Decisão | Motivo |
|---|---|---|
| 2026-11-26 | **MVP (Fase 2) = error tracking + alertas de erro + notificações email/Telegram/WhatsApp.** Métricas, incidentes completos, SSE, webhooks, Web Push, collectors e uptime passam para depois | Pedido do CEO: é onde dói mais e há menos oferta acessível localmente |
| 2026-11-26 | **Ingestão compatível com o protocolo dos SDKs Sentry** (envelope + store, `X-Sentry-Auth`, DSN). O cliente migra mudando só o DSN | Remove a maior barreira de adopção (modelo GlitchTip) |
| 2026-11-26 | **SDK Node próprio cancelado no MVP** (adiado para a Fase 10, só se houver necessidade). Os clientes usam os SDKs oficiais Sentry (MIT), em qualquer linguagem | Poupa semanas e dá logo suporte a JS, Python, PHP/Laravel, Java, .NET, Go, mobile |
| 2026-11-26 | **SDK Go próprio logo a seguir ao go-live do MVP** (tarefa 2.10), por decisão do CEO (pergunta 12). O MVP lança com os SDKs Sentry, incluindo `sentry-go`, sem atraso | Decisão de produto do CEO; não atrasa o lançamento |
| 2026-11-26 | **Respostas do CEO às 12 perguntas da §24.2** registadas em `docs/decisions/perguntas-ceo.md`: startups/PMEs, SaaS primeiro, plano único no beta, VPS, região única fora de Angola com parecer jurídico da APD, SLOs aprovados | Fecha a última tarefa 👔 da porta da Fase 0 |
| 2026-11-26 | **Nunca copiar código do servidor Sentry** (licença FSL) nem usar a marca no branding. Implementamos o protocolo a partir da documentação pública; "compatível com SDKs Sentry" é uso nominativo aceitável | Risco legal |
| 2026-11-26 | **WhatsApp só por API oficial** (WhatsApp Business Platform/Cloud API da Meta ou BSP). Proibido usar bibliotecas não oficiais (Baileys, whatsapp-web.js…) | Violação dos termos da Meta → banimento do número e risco de dados |
| 2026-11-26 | **No MVP o "acknowledge" é o estado do issue** (`resolved`/`ignored`), sem entidade Incident; os incidentes completos chegam com os alertas de métricas (Fase 4) | Reduz o MVP sem perder o essencial |
| 2026-11-26 | **O MVP inclui um go-live mínimo** (2.9): não se dá acesso a clientes sem TLS, backups com restore testado, monitorização externa e runbooks essenciais | Os dados de erros dos clientes são sensíveis desde o primeiro dia |
| 2026-11-27 | **Fase 1 fecha sem branch protection em `staging`/`main`**, por decisão do CEO (risco aceite). Até ser activada: só o CTO promove para `staging`/`main`, sempre por fast-forward de um commit com os 5 jobs verdes em `development`, nunca com force-push; o Gemini nunca faz push para esses branches. **Prazo: activar antes do go-live (2.9)**, que passa a ser condição do go-live | Decisão do CEO; o risco (push acidental ou reescrita de histórico em `main`) é mitigado pelo processo enquanto não há clientes em produção |
| 2026-11-27 | **ADRs da Fase 2 aceites:** ADR-003 (TimescaleDB no PostgreSQL existente; `issue_events` em hypertable com RLS; ClickHouse só pelos sinais de revisão), ADR-004 (**River** em vez de Asynq: fila em PostgreSQL com jobs na mesma transacção, que substituem a `notification_outbox` e o `vigia scheduler`), ADR-009 (limites do plano único do beta, contagem e retenções) e ADR-017 (subconjunto do protocolo Sentry, limites, agrupamento `v1` e matriz de SDKs) | Redis com 256 MB e `noeviction` não serve de fila durável; atomicidade entre issue e notificação; um só sistema durável para backup e restore |
| 2026-12-30 | **O CEO autorizou a publicação e a abertura antecipada da Fase 3.** (1) Depois de o CTO confirmar #95 e #96: push de `development`, #87 e promoção para `staging` e `main` com o workflow `ci` verde; a promoção continua a ser feita só pelo CTO. (2) Depois dessa promoção, a Fase 3 abre **só em `development`**, com a Fase 2 ainda por fechar. **O go-live e o acesso de clientes continuam bloqueados** até fecharem as tarefas abertas da 2.9, incluindo o VPS, o #53 e o parecer jurídico | Excepção à regra da porta de fase, decidida pelo CEO: o go-live depende de terceiros e o desenvolvimento ficaria parado |
| 2026-12-30 | **Fases 3 a 10 em paralelo, por ordem do CEO:** Gemini nas Fases 3, 4, 5 e 6; outro Claude (Dev B) nas 7, 8 e 9; CTO na 10 (alterado pelo CEO no mesmo dia); revisão e correcção no fim, pelo CTO e pelo Dev B. O CTO fixou a divisão no plano `docs/plans/fases-3-a-10.md`: worktree e branch local próprios, `ssrf` e `vigia fetcher` antes de tudo, e itens condicionais da Fase 10 (ClickHouse, SDK Node, replay, FCM/APNs) só com critério documentado | Acelerar o desenvolvimento enquanto o go-live depende de terceiros |
| 2026-12-30 | **ADR-011 e ADR-012 aceites:** SSE com ticket de uso único e retoma por Redis Streams; pedidos a destinos de clientes só pelo `ssrf`, num processo próprio (`vigia fetcher`), porque o `worker` não tem saída para a internet em produção; `db_readonly` sem SQL escrito pelo cliente | Desbloquear as Fases 4 a 7 sem abrir o `worker` à internet |

---

## 📊 Estado por fase

| Fase | Tema | Estado | Critério de saída |
|---|---|---|---|
| 0 | Discovery, arquitectura e contratos | `[x]` (porta aprovada em 2026-11-26) | Scope aprovado, ADRs da fase seguinte escritos, riscos listados |
| 1 | Fundação do backend (auth, orgs, projectos, credenciais, CI) | `[x]` (porta aprovada pelo CTO e autorizada pelo CEO em 2026-11-27; branch protection adiada para o go-live) | Auth + isolamento de tenant em E2E; pipeline verde; backup/restore testado |
| **2** | **MVP: Error tracking compatível Sentry + alertas + email/Telegram/WhatsApp + UI mínima + go-live** | `[~]` código feito; falta o Lançamento | SDKs Sentry de ≥ 5 plataformas enviam erros só com troca de DSN; alerta → notificação nos 3 canais com falhas simuladas; go-live mínimo aprovado |
| 3 | Métricas e ingestão de telemetria | `[~]` código feito; falta a verificação final do CTO | Load test base aprovado; sobrecarga documentada; retenção validada |
| 4 | Alertas de métricas, incidentes e tempo real (SSE) | `[~]` código feito; falta a verificação final do CTO | E2E ingest → alerta → incidente → notificação |
| 5 | Canais adicionais: webhooks e Web Push | `[~]` código feito; falta a verificação final do CTO | Suite SSRF base aprovada; assinatura HMAC verificável |
| 6 | Pull collectors | `[~]` código feito; falta a verificação final do CTO | Suite SSRF completa; revisão de segurança dedicada |
| 7 | Uptime e dashboards | `[~]` código feito; falta a verificação final do CTO | Falha/recuperação provadas; SSRF coberto |
| 8 | Hardening e escala | `[~]` código feito; falta a verificação final do CTO | Checklist de produção (§22) aprovado; riscos residuais aceites por escrito |
| 9 | Logs e traces (pós-V1) | `[~]` código feito; falta a verificação final do CTO | Só se houver necessidade real |
| 10 | Expansão (pós-V1) | `[~]` código feito; falta a verificação final do CTO | Orientada por uso |

**A V1 = fases 0–8 (§3).** As fases executam-se pela ordem da tabela; não implementar módulos em paralelo (§20.1), salvo a excepção do CEO de 2026-12-30 para as Fases 3 a 10.

---

## 🎯 Próximos passos

O código das Fases 0 a 10 está feito. O que falta está em duas secções, no fim deste ficheiro:

- **[Lançamento](#-lançamento):** o que só se faz no servidor ou fora do código.
- **[Futuro](#-futuro-só-com-procura):** o que só se faz se houver procura.

---

## 🔒 Regra de Ouro — Security Gate obrigatório por funcionalidade

**Nenhuma funcionalidade é `[x]` sem cumprir, no momento da entrega:**

1. **Isolamento multi-tenant (zero BOLA/IDOR):** toda a query/repositório exige `organization_id` vindo da sessão/credencial validada (nunca do body/query do cliente); não existe "find by id" sem tenant; teste negativo cross-tenant (§11.1).
2. **Validação estrita na fronteira:** schema rigoroso, tipos, limites de tamanho/profundidade/body, rejeição de campos inesperados (`DisallowUnknownFields`) — **excepto** na ingestão compatível Sentry, onde campos desconhecidos são ignorados por contrato com os SDKs (TASKS 2.2) —, queries 100% parametrizadas (zero SQLi) (§11.5).
3. **Zero fuga de segredos ou internals:** segredos sempre via `*_FILE` + tipo `Secret`, zero stack traces/erros internos em respostas HTTP, redacção de PII/credenciais em logs (§11.4, §14.2).
4. **Controlo de acesso e anti-abuso:** RBAC verificado no backend em cada endpoint, rate limit e quotas aplicados, timeouts explícitos, protecção contra DoS (§10.5, §11.3).
5. **Testes de regressão de segurança:** testes negativos (acesso não autorizado, cross-tenant, payloads maliciosos, XSS/SSRF/injecção conforme aplicável) + `go vet` / `gosec` / `govulncheck` verdes no CI (§15.1).
6. **Auditoria:** acções administrativas e de segurança do módulo geram registo em `audit_logs` sem segredos (§7.10).

## ✅ Definition of Done (§21) — aplica-se a cada funcionalidade

- Endpoint/schema descrito em `api/openapi.yaml` e código gerado sem diferenças (`oapi-codegen`, `sqlc`)
- Testes unit + integração (`//go:build integration`, `testcontainers-go`) + E2E se for fluxo crítico (§15.2)
- Logging estruturado, métricas e tracing do módulo (§14.1)
- Erros mapeados para códigos do catálogo de erros; rate limits e quotas considerados
- Migrations seguras (expand/contract, §16.3) e com `Down` revisto
- UI com estados de loading/erro/vazio (a partir da Fase 2)
- Documentação e runbooks actualizados; feature flag/rollback considerados
- Deploy em staging + smoke test (a partir do go-live da Fase 2; antes disso, ambiente Compose)

---

## Fase 0 — Discovery, Arquitectura e Contratos

### 0.1 Feito
> **Provas:** README §§1–6 e §26, `TestLoadFromDefaultsAndSecretFile`, `TestProdComposeHardening`.

- [x] Visão, objectivos, princípios de engenharia e escopo V1 (§§1–3)
- [x] Estrutura de pastas do monorepo (§6)
- [x] Esqueleto inicial do backend Go (`cmd/vigia`, `config`, `httpserver`) (§26.1)
- [x] Ambiente Docker endurecido (`Dockerfile` distroless, `compose.yaml`, `compose.dev.yaml`, `redis.conf`, `secrets/`) (§26.1–26.3)
- [x] Roadmap reordenado: MVP de error tracking + notificações (registo de decisões acima; README §3 e §20 actualizados)

### 0.2 ADRs obrigatórios em `docs/adr/` (§24.1)
> Formato: contexto, alternativas, decisão, consequências, riscos, data, responsável; protótipo/benchmark quando técnico. O texto em *itálico* diz que fase fica bloqueada sem o ADR. Todos os ADRs são 🧭.

- [x] Template `docs/adr/000-template.md` — *aprovado pelo CTO (2026-11-26) e fundido na `main`*
- [x] ADR-001: Monorepo e monólito modular — *antes da Fase 1; aceite (2026-11-26) e fundido na `main`*
- [x] ADR-002: PostgreSQL para metadata — *antes da Fase 1; aceite (2026-11-26) e fundido na `main`*
- [x] ADR-003: TimescaleDB vs ClickHouse para telemetria (**incl. revisão da Timescale License**, §5.3) e onde vivem os `issue_events` — *antes da Fase 2; aceite (2026-11-27): TimescaleDB no PostgreSQL existente, `issue_events` em hypertable com RLS*
- [x] ADR-004: Asynq vs River vs RabbitMQ/NATS; semântica de entrega (at-least-once + dedup) — *antes da Fase 2; aceite (2026-11-27): River (PostgreSQL), jobs na mesma transacção como outbox*
- [x] ADR-005: Autenticação (sessões, cookies, CSRF) e formato/hash das API keys, **incluindo o tipo "DSN key" pública** (2.1) — *antes da 1.2; aceite (2026-11-26) e fundido na `main`*
- [x] ADR-006: Ingestão OpenTelemetry — *antes da Fase 9; aceite, `docs/adr/006-opentelemetry-ingestion.md`*
- [x] ADR-007: Modelo de métricas e cardinalidade — *antes da Fase 3; reescrito (CTO #86) e aprovado pelo CTO em 2026-12-29, `docs/adr/007-metrics-model-and-cardinality.md`*
- [x] ADR-008: Isolamento de tenant (aplicação + RLS) — *antes da 1.2; aceite (2026-11-26) e fundido na `main`*
- [x] ADR-009: Retenção e quotas (eventos de erro/dia, mensagens WhatsApp/mês) — *antes da Fase 2; aceite (2026-11-27)*
- [x] ADR-010: Estratégia de deploy — *antes do go-live da Fase 2 (2.9); aprovado pelo CTO em 2026-12-30, `docs/adr/010-deploy-strategy.md`*
- [x] ADR-011: SSE vs WebSocket; autenticação do stream; fan-out entre réplicas — *antes da Fase 4; aceite (2026-12-30), `docs/adr/011-realtime-stream-sse.md`*
- [x] ADR-012: Segurança dos collectors pull (BD e endpoints) — *antes da Fase 6; aceite (2026-12-30), `docs/adr/012-pull-collectors-security.md`*
- [x] ADR-013: Go como linguagem do backend — *aceite (2026-11-26) e fundido na `main`*
- [x] ADR-014: Acesso a dados (`sqlc` + `pgx` vs ORM) — *aceite (2026-11-26) e fundido na `main`*
- [x] ADR-015: Gestão de chaves de encriptação (envelope encryption, KEK/DEK, rotação) — *antes da 1.2; aceite (2026-11-26) e fundido na `main`*
- [x] ADR-016: Armazenamento de "events" genéricos (`/ingest/events`) — *antes da Fase 3; aprovado pelo CTO em 2026-12-29, `docs/adr/016-generic-events-storage.md`*
- [x] **ADR-017: Compatibilidade com o protocolo de ingestão dos SDKs Sentry** — *antes da Fase 2; aceite (2026-11-27)*. Tem de fixar:
  - versão do protocolo (`sentry_version=7`), endpoints (`/api/<project_id>/envelope/` e `/store/`) e formatos de autenticação (`X-Sentry-Auth`, query `sentry_key`);
  - tipos de item suportados no MVP (`event`) e os aceites-e-descartados (`transaction`, `session(s)`, `client_report`, `attachment`, `replay_*`, `profile`, `check_in`, `span`, `log`, `statsd`), sempre com `200` para não partir os SDKs;
  - limites (envelope, evento, descomprimido, frames, breadcrumbs) e compressões aceites (`gzip`, `deflate`, `br`, `zstd`?);
  - algoritmo de agrupamento (fingerprint) e suporte ao campo `fingerprint` com `{{ default }}`;
  - matriz de SDKs suportados e versões mínimas testadas;
  - notas legais: protocolo implementado a partir da documentação pública (develop.sentry.dev), sem código do servidor Sentry; política de nome/branding.
- [x] **ADR-018: Fornecedor de WhatsApp** — *antes de 2.7*. **Aceite (decisão do CEO, 2026-11-28):** ElectroSoftware (Evolution API, ligação por QR code), com as salvaguardas obrigatórias do CTO e os riscos aceites pelo CEO (`docs/adr/018-whatsapp-provider.md`). 👔 Pendente: número dedicado e respostas da ElectroSoftware (§7 do ADR)
- [x] **ADR-019: Fornecedor de email transaccional em produção** — *antes de 2.9*. **Aceite (decisão do CEO, 2026-11-28):** Brevo por SMTP relay, com o Amazon SES como recurso (`docs/adr/019-transactional-email-provider.md`). 👔 Pendente: conta Brevo, domínio e DNS (§7 do ADR)
- [x] **ADR-020: Fornecedores externos trocáveis (portas e adaptadores, SOLID)** — *antes de fechar a 2.6; vale para todo o código novo*. Aceite (2026-11-28, pedido do CEO): trocar de fornecedor = adaptador novo + uma linha no registo + configuração, sem alterar o domínio (`docs/adr/020-pluggable-providers.md`)

### 0.3 Segurança, requisitos e convenções
- [x] Threat model formal em `docs/security/threat-model.md` (activos e ameaças da §11.7, STRIDE por fronteira de confiança) (§11.7)
- [x] Classificação de dados (público / interno / confidencial / segredo) e **lista de dados proibidos** de ingestão (§17.3, §20.1) — `docs/security/data-classification.md`
- [x] SLOs iniciais e metas de capacidade documentados (§14.4, §25.2), incl. **RPO/RTO** por classe de dado (§16.6) — `docs/architecture/slos-capacity.md`
- [x] Respostas escritas às 12 perguntas da §24.2 (público-alvo, modelo SaaS/self-hosted, volume, retenção default, alvo de deploy…) — `docs/decisions/perguntas-ceo.md` (respondido pelo CEO em 2026-11-26)
- [x] Valores concretos da §25.3: política de passwords, duração de sessão, expiração padrão das keys, valores de rate limit, definição de severidades, regras de reabertura (incidente/issue) — `docs/decisions/business-defaults.md`
- [x] **Catálogo de códigos de erro da API** + política de versionamento/depreciação (§25.3, §9.1) — `docs/api/error-catalog.md`
- [x] Personas, user journeys e lista numerada de requisitos (`RF-001…`) com critério de aceitação (§25.1) — `docs/product/requirements.md`
- [x] Fluxos completos: convite, recuperação de conta, eliminação de organização/projecto, **transferência de ownership** (§25.1) — `docs/product/critical-flows.md`
- [x] Convenções Go escritas (erros com `%w`, `context` em toda a I/O, concorrência limitada, nomes de pacotes, testes table-driven) (§23) — `docs/engineering/go-conventions.md`
- [x] Diagramas de arquitectura e fluxo actualizados em `docs/` (§20.1) — `docs/architecture/diagrams.md`

---

## Fase 1 — Fundação do Backend

### 1.0 CI mínimo (antecipado — pré-requisito do Security Gate) (§16.1)
> **Provas:** `.github/workflows/ci.yml`, `.golangci.yml`, `.github/dependabot.yml`.

> ⚠ O TASKS original punha o CI na 1.4, mas a Regra de Ouro exige `gosec`/`govulncheck` em **cada** módulo. Tem de existir antes da 1.2.

- [x] `.github/workflows/ci.yml`: `gofmt -l`, `go vet`, `go mod tidy` sem diferenças, `golangci-lint` v2.15.0, `go test -race`, `govulncheck`, `gitleaks` (histórico completo), testes no container, build da imagem, `docker compose config` — *5 jobs verdes no GitHub Actions*
- [x] `.golangci.yml`: `gosec`, `errcheck`, `bodyclose`, `noctx`, `errorlint`, `rowserrcheck`, `sqlclosecheck`, `forbidigo` (`http.Get`/`http.DefaultClient`/`fmt.Print` proibidos fora do CLI), `goimports`
- [x] Fronteiras (§4.5): `depguard` impede `internal/platform` de importar `internal/modules` e proíbe `math/rand`, `log`, `io/ioutil`, `github.com/pkg/errors`. Entre módulos, a regra é estrutural: o código privado de cada módulo vive em `internal/modules/<x>/internal/` e o compilador do Go impede outros módulos de o importar
- [x] Dependabot (`gomod`, `github-actions`, `docker`) com `cooldown` de 7 dias (§11.6)
- [x] `sqlc diff` e `oapi-codegen` sem diferenças no CI (quando houver código gerado; ver 1.1)

### 1.1 Fundação da plataforma (`platform/` + CLI)
> **Provas:** `TestLoadFromFailFastOutsideDevelopment`, `TestSecretRedaction`, `TestNewLogger`, `TestFake`, `TestDatabaseIntegration`, `TestIdentityQueriesIntegration`, `TestSecurityHardening`, `TestRouterRecoversPanicsWithHeaders`, `TestDecodeJSON`, `TestCursorRoundTripAndTamperRejection`, `TestIdempotencyMiddleware_PrincipalIsolationAndOptOut_CTO32`, `TestAdminHandlerAndReadinessChecks`, `TestCORSAllowlist`, `TestRoutesAreDocumented`.

- [x] `internal/platform/config`: validação de env + segredos via `*_FILE` (§5.1, §26.4)
  - [x] Parsing/validação de `APP_ENV`, `PORT`, `APP_URL`, `LOG_LEVEL`, `DATABASE_URL`, limites, `*_FILE`
  - [x] **Fail-fast fora de `development`:** `staging`/`production` exigem `DATABASE_URL`, `REDIS_ADDR`, `SESSION_SECRET_FILE`, `API_KEY_PEPPER_FILE`, `ENCRYPTION_KEY_FILE` (≥ 32 caracteres); `production` exige `APP_URL` e origens CORS em `https`
  - [x] `CORS_ORIGINS`: só origens exactas (`*`, caminhos, query e credenciais rejeitados); `SMTP_URL` validado (`smtp`/`smtps`); `API_MAX_BODY_BYTES` novo
  - [x] Caminho do ficheiro de segredo nas mensagens de erro: avaliado e mantido (só aparece no log de arranque, não é segredo; o valor nunca é incluído — coberto por teste)
- [x] `internal/platform/telemetry`: `log/slog` JSON + `LOG_LEVEL` (§14.2) + testes
- [x] `internal/platform/clock`: relógio injectável (`System`/`Fake`) para testes determinísticos (§15.5)
- [x] `internal/platform/database`: pool `pgx`, `WithTx` e `Ping` (§5.1)
  - [x] Pool configurável por env (`DATABASE_MAX_CONNS`) e `statement_timeout` por defeito na ligação (§13.9)
  - [x] Teste de integração com `testcontainers-go` (Timescale) para `NewPool`, `WithTx` e migrations up/down (`//go:build integration` + job no CI)
- [x] `internal/platform/queue`: cliente Redis com password via `REDIS_PASSWORD_FILE` + `Ping` (§5.1)
- [x] `migrations/` + `vigia migrate <up|down|status|version>` com `goose` embutido (§5.1, §26.5)
- [x] `internal/platform/httpserver`: `chi`, `X-Request-Id`, logging JSON, recovery, CORS, security headers, envelope de erro (§9.1), `GET /health/ready` (§9.3)
  - [x] Ordem dos middlewares: RequestID → SecurityHeaders → Recoverer → Logger → CORS → MaxBytes (panics em qualquer camada seguinte são apanhados e a resposta mantém request id e headers) + teste
  - [x] `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'…` em todas as respostas e `Strict-Transport-Security` quando `APP_ENV=production` + testes
  - [x] Limite de body da API de produto separado do de ingestão (`API_MAX_BODY_BYTES`, 256 KiB); a ingestão aplicará o seu no grupo de rotas (Fase 2)
  - [x] `DecodeJSON` estrito (Content-Type, `DisallowUnknownFields`, um único objecto, 413 em excesso, sem eco de campos) + testes
  - [x] Recoverer deixa passar `http.ErrAbortHandler` + teste
  - [x] Paginação por cursor (`?limit=&cursor=`), middleware `Idempotency-Key` (por principal em Redis 24h, opt-out em rotas com segredos), headers `RateLimit-*`/`Retry-After` (§9.1)
  - [x] `/health/ready` e futuro `/metrics` num **listener interno separado** (`ADMIN_PORT`) em vez da porta pública (§9.3)
- [x] Configuração do `sqlc` (`sqlc.yaml` + `queries/`) (§5.1)
  - [x] `queries/identity.sql` com queries reais de `users`/`sessions` + `//go:generate` + `sqlc diff` no CI
- [x] Contrato base `api/openapi.yaml` (§5.1, §9)
  - [x] Configurar `oapi-codegen` (tipos + interface de servidor `chi`) para `internal/api` com `go generate` e verificação "sem diferenças" no CI (§5.1, §16.1)
  - [x] Lint da spec (`redocly/cli:1.34.5`) no CI
- [x] `Dockerfile`, `.dockerignore` e `compose.yaml` (secrets montados na API, `migrations/` incluídas)
  - [x] Docker secrets `session_secret`, `api_key_pepper`, `encryption_key` + `secrets/README.md` (geração idempotente em bash e PowerShell)
  - [x] Serviço `migrate` one-shot; a `api` espera por `service_completed_successfully`
- [x] README §26 actualizado (rotas reais, pacotes, CI, arranque com `migrate`, variáveis)
- **🔒 Blindagem de Segurança (1.1):**
  - [x] Tipo `Secret` com redacção em `fmt` e `slog` + teste (`TestSecretRedaction`)
  - [x] Timeouts HTTP explícitos contra Slowloris
  - [x] Limite de body (`MaxBytesMiddleware`) + teste negativo `413`
  - [x] Sanitização de `X-Request-Id` contra header/log injection + teste negativo
  - [x] Recovery sem vazar stack trace + teste negativo (unitário e no router real)
  - [x] `/health/ready` sem expor erros internos + CORS estrito por allowlist + testes
  - [x] Arranque fora de `development` falha sem segredos obrigatórios ou com chaves curtas, sem expor o valor (`TestLoadFromFailFastOutsideDevelopment`)
  - [x] Healthcheck do CLI com `context` e timeout (sem `client.Get` sem contexto)

### 1.2 Identity, Organizations, RBAC e Audit
> **Provas:** `TestEncryptDecryptRoundTripAndConfidentiality`, `TestSessionLifecycleRotationCSRFExpiryAndNoSecretLeaks`, `TestEmailVerificationAndPasswordResetFlow`, `TestMFASetupVerifyTwoStepLoginRecoveryAndReauth`, `TestRegisterAndLoginAntiEnumerationAndValidation`, `TestRateLimitBeforeHashAndAccountIPLockoutIsolation`, `TestRBACPermissionMatrixAndAntiEscalation`, `TestEmailVerificationGuards_CTO27`, `TestOrgDeletionRevokesCredentials_CTO28`, `TestSMTPMailerMailpitIntegration`, `TestFase1SecuritySuite`.

- [x] `internal/platform/crypto`: envelope encryption AES-256-GCM (DEK por registo, KEK de `ENCRYPTION_KEY_FILE`, `key_id` para rotação) conforme ADR-015 *(aprovado pelo CTO em 2026-11-26; normalização de UUIDs aplicada)* 🧭
- [x] Migration: `users`, `sessions`, `organizations`, `memberships`, `invitations`, `teams`, `team_members`, `audit_logs` (§8.2) com índices a começar pelo tenant e `UNIQUE` da §8.6 *(migrations `00002`–`00004`, `EnsureRoles` SCRAM-SHA-256, RLS e teste-guarda no catálogo; aprovado pelo CTO em 2026-11-27 com os pendentes 9–13 fechados)* 🧭
- [x] Padrão de repositório tenant-scoped (tipo `TenantID` obrigatório nas assinaturas) (§11.1) *(`database.TenantID` e `database.WithTenantTx`; aprovado pelo CTO em 2026-11-27)* 🧭
- [x] `identity`: `POST /auth/register|login|logout|refresh`, sessões revogáveis, Argon2id, cookies `HttpOnly`/`Secure`/`SameSite` (§9.2, §10.3) *(pendentes 21–26 fechados)*
- [x] `identity`: `/auth/verify-email`, `/auth/password/forgot|reset`, `/auth/mfa/setup|verify` (TOTP) + códigos de recuperação (§10.3)
- [x] **MFA obrigatório para `owner`/`admin`** antes de produção (§10.3, §22) *(`MFA_REQUIRED_FOR_PRIVILEGED`, default `true` fora de `development`)*
- [x] **Re-autenticação** em operações de alto risco (criar/revogar keys, mudar roles, apagar org/projecto) (§10.3) *(`/auth/reauth` + `RequireRecentAuth`, janela de 10m)*
- [x] Envio de email transaccional mínimo (verificação/reset) via adaptador SMTP → Mailpit em dev (§7.7); o mesmo adaptador é reutilizado pelo canal de email da Fase 2
- [x] `organizations`: CRUD, memberships, convites (`/invitations/accept`), teams (§9.2)
- [x] Transferência de ownership e eliminação de organização (soft delete + período de graça) (§25.1)
- [x] RBAC (`owner`, `admin`, `member`, `viewer`) com as permissões explícitas da §10.5, verificadas no backend em cada operação
- [x] `audit`: registo append-only (login/logout, MFA, roles, convites…) + `GET /organizations/:id/audit-logs` com `audit:read` e paginação por cursor (§7.10, §9.2)
- **🔒 Blindagem de Segurança (1.2):**
  - [x] Argon2id com salt CSPRNG + parâmetros documentados; comparação em tempo constante *(D1 aprovada pelo CTO em 2026-11-27)*
  - [x] Anti-enumeração de contas em login/registo/recuperação (respostas genéricas e timing consistente)
  - [x] Rate limit + lockout progressivo em `/auth/login`, `/auth/password/*`, `/auth/mfa/*`
  - [x] CSRF para cookie-auth (`SameSite` + token CSRF e verificação de `Origin`) e rotação do ID de sessão no login/elevação de privilégio
  - [x] Tokens de convite/reset/verificação: CSPRNG ≥ 256 bits, guardados como hash, expiração curta, uso único
  - [x] Testes negativos de escalada de privilégios (`viewer`/`member` → acções de `admin`/`owner`; `admin` não remove `owner`) e cross-tenant
  - [x] `audit_logs` sem passwords, tokens, cookies nem segredos; tabela sem `UPDATE`/`DELETE` para o utilizador da aplicação

### 1.3 Projects, Environments e API Credentials
> **Provas:** `TestGenerateParseAndVerifySecretKeys`, `TestAuthMiddlewareScopeSeparation`, `TestCredentialsAndHighRiskReauth_CTO29`, `TestDSNLookupAndInvalidationIntegration`, `TestFase1SecuritySuite`, `TestTenantIsolationCatalog`.

- [x] Migration: `projects`, `environments`, `api_credentials` (§8.2) *(`00006_projects_environments_credentials.sql` com RLS fail-closed e `lookup_api_credential_by_prefix`)*
- [x] `projects`: CRUD projects e environments (`is_protected`) (§9.2)
- [x] `credentials`: CSPRNG ≥ 256 bits (`vg_ing_<prefix>_<secret>`, `vg_cli_<prefix>_<secret>`), HMAC-SHA256 com pepper, lookup por prefixo, tempo constante, scopes, expiração, rotação com overlap e revogação imediata (§10.1–10.2)
- [x] Middleware de autenticação por credencial que injecta `organization_id`/`project_id`/`environment_id` no contexto (§4.3)
- [x] Cache de credenciais validadas (Redis, TTL curto, prefixo de tenant) com invalidação na revogação
- [x] `last_used_at` (actualização assíncrona/agrupada, sem escrita por pedido) (§10.2)
- [x] Detecção de uso anómalo de keys (picos, IPs novos) → evento de auditoria (alerta real na Fase 4) (§10.2)
- **🔒 Blindagem de Segurança (1.3):**
  - [x] Segredo mostrado **uma única vez**; nunca devolvido nem gravado em plaintext
  - [x] `vg_ing_` impedida de aceder a rotas administrativas ou de leitura; `vg_cli_` só leitura (testes negativos)
  - [x] Revogação imediata com invalidação de cache + teste de rejeição imediata
  - [x] `is_protected` protege contra eliminação/alteração não autorizada
  - [x] Testes cross-tenant em todos os endpoints de projects, environments e credentials

### 1.4 Validação e saída da Fase 1
> **Provas:** `TestFase1SecuritySuite`, `TestFase1EndToEndJourney`, `TestDatabaseIntegration`, `TestEncryptedBackupRestore_CTO31`, `ci.yml`.

- [x] Suite automatizada **cross-tenant** para todos os recursos sensíveis (`tests/security/`) (§11.1, §11.9)
- [x] Testes de revogação imediata e de não-exposição de segredos em logs/respostas (§11.9)
- [x] **E2E** (`tests/e2e/`): signup/login/MFA, organização + membros, projecto + ambiente, criar/revogar key, trilha de auditoria, negativo cross-tenant (§15.2 #1–4, #12–13)
- [x] CI completo: `sqlc diff`, `oapi-codegen` sem diferenças, testes de integração, validação de migrations (up → down → up) (§16.1)
- [x] Backup e restore encriptado do PostgreSQL testado (`pg_dump`/`pg_restore` com owners/ACLs + `age` v1.2.1 por chave pública + `vigia db ensure-roles` + `scripts/verify-restore.sh`) + runbook (`docs/runbooks/postgres-backup-restore.md`) (§16.6)
- [x] Decisão e aplicação de **RLS** como defesa em profundidade (`SET LOCAL app.organization_id` dentro de `WithTenantTx`) (§8.6, §11.1)
- [x] **Revisão de segurança antes de iniciar a ingestão** (§20.2 passo 12) — a primeira ingestão é a compatível Sentry da Fase 2 🧭 *(CTO, 2026-11-27: primeira revisão não aprovada, pendentes 27–36 fechados na F1.5 e re-revistos; aprovada)*

---

## Fase 2 — MVP: Error Tracking compatível com Sentry + Alertas + Notificações

> **Objectivo de produto:** um developer em Angola troca o DSN do SDK Sentry que já usa (ou instala um SDK Sentry pela primeira vez), vê os erros agrupados no Vigia e recebe o alerta no **WhatsApp, Telegram ou email** em menos de 1 minuto.
>
> **Fora do MVP (não implementar aqui):** métricas, dashboards, SSE, incidentes com timeline, webhooks de saída, Web Push, collectors, uptime, performance/tracing, replays, profiling, SDK próprio.
>
> **Pré-requisitos:** Fase 1 concluída (auth, orgs, RBAC, projectos, credenciais, audit, CI); ADR-003, 004, 009, 015, 017 aprovados.

### 2.0 Fundações partilhadas do MVP
> **Provas:** `TestRiverThroughputBenchmark_ADR004`, `TestRiverAtomicityAndGracefulShutdown`, `TestLeaderKnowsEveryJobKind`, `TestScrubEventMapRemovesAllSensitiveFields`, `TestQuotasIntegration`, `TestGoProcessesHaveHeapLimitAndGracefulStop`.

- [x] Fila durável **River** (ADR-004): migrations do River no goose (`00009_river_jobs.sql`), filas `ingest`/`alerts`/`notifications`/`maintenance`, subcomandos `vigia worker` e `vigia dispatcher` com graceful shutdown e concorrência limitada; benchmark do ADR-004 §6 (`internal/platform/jobs/jobs_benchmark_test.go`) (§4.4, §13.6)
- [x] Jobs periódicos (agregados de uso `quotas.flush_usage` e base para retenção/alertas) como `PeriodicJobs` do River com eleição de líder dentro do `vigia worker` — **sem** subcomando `vigia scheduler` no MVP (ADR-004 §3.2)
- [x] `internal/platform/redaction`: regras partilhadas de scrubbing (lista da §2.3, Luhn, BI/SSN, Bearer/Basic, Vigia keys, URL/headers, IP /24 e /48, RE2-only com limite de 64 KiB) e testes (§11.4, §17.3)
- [x] `quotas` (mínimo do MVP): tabela `plans` (`beta`), eventos de erro/dia e /mês em Redis (Lua atómico, fail-closed `503`), avisos 80%/100% únicos, `usage_aggregates`, limites rígidos de projectos e membros, `GET /organizations/:id/usage` e `/quotas` (§17.1, §9.2, ADR-009)
- [x] Serviços `worker` e `dispatcher` no `compose.yaml`

### 2.1 Projectos e DSN compatível com Sentry
> **Provas:** `TestDSNLookupAndInvalidationIntegration`, `TestDSNRejectedOnEveryAPIV1Route`, `TestFase2SentrySDKEndToEnd`; ecrã de privacidade do projecto em `1bbcff9`.

- [x] `projects.public_id`: identificador **numérico** aleatório de 53 bits com `UNIQUE` (migração `00006`, retry ×3 em colisão)
- [x] Novo tipo de credencial `dsn` em `api_credentials` (ADR-005): chave pública de 32 hex, `SECURITY DEFINER lookup_dsn_key` (`00011`), cache Redis 60s com invalidação imediata em revogação/rotação/delete de projecto ou org
- [x] Formato do DSN: `https://<public_key>@<host>/<public_id>` usando `INGEST_PUBLIC_URL`; `GET /projects/:id/credentials` devolve o DSN pronto a copiar
- [x] Por chave DSN: `allowed_origins` (para SDKs de browser), rate limit próprio, privacidade e `inbound_filters` por projecto (`00011`)
- **🔒 Segurança:**
  - [x] Chave DSN rejeitada em todas as rotas protegidas `/api/v1/*` (teste dinâmico `TestDSNRejectedOnEveryAPIV1Route` a percorrer o router chi real)

### 2.2 Ingestão compatível com os SDKs Sentry *(aprovada pelo CTO, 2026-11-28)*
> **Provas:** `TestIngestionAuthPrecedenceAndNegativeCases`, `TestCompressionCodecsAndZipBombs`, `TestEnvelopeSecurityLimitsAndRedaction`, `TestRateLimitQuotaAndBackpressureHeaders`, `TestDedupReleasedAndQuotaRefunded_CTO37_41`, `TestAPIV1MiddlewaresDoNotBlockIngestion`, `TestRecordedSDKEnvelopes`, `BenchmarkIngestion20KiB`, `FuzzParseEnvelope`, `FuzzParseSentryAuth`.

> Implementar a partir da documentação pública do protocolo (develop.sentry.dev → SDK development). **Não copiar código do servidor Sentry.**

- [x] Rotas fora de `/api/v1`: `POST`/`OPTIONS /api/{public_id}/envelope/` e `/store/` (com e sem barra final); `CORSMiddleware` e `MaxBytesMiddleware` movidos para o grupo `/api/v1` (com teste de regressão)
- [x] Autenticação por `X-Sentry-Auth`, `Authorization: Sentry`, query `?sentry_key=` e `dsn` do header do envelope; `401`/`403` com `{"detail": "..."}`
- [x] Descompressão em streaming por `Content-Encoding` (`gzip`, `deflate` zlib/raw, `br`, `zstd` com janela limitada) com limites de 1 MiB comprimido / 10 MiB descomprimido (testes de zip-bomb por algoritmo)
- [x] Parser de envelopes em streaming (`ParseEnvelope`), tolerante a campos desconhecidos, com validação de `length` e limites ADR-017 §3.7
- [x] Itens `event` (e `/store/`) normalizados; restantes tipos (`transaction`, `session`, `replay_*`, `attachment`, …) aceites e descartados com `200` e contados em `sentry_items_dropped_total{type}`
- [x] Normalização do evento e truncagem com `_meta` (excepções, frames, breadcrumbs, tags, mensagens, `extra`, `contexts`, payload final ≤ 256 KiB)
- [x] Resposta `200 {"id":"<event_id>"}`; dedup por `event_id` (Redis `SET NX EX 86400` + `issue_event_ids` com `ON CONFLICT DO NOTHING` na mesma transacção) para retries dos SDKs
- [x] Rate limit (1000/min org, 600/min key), quotas e backpressure no formato dos SDKs: `429` + `Retry-After` + `X-Sentry-Rate-Limits`; anúncio de categorias não suportadas (`INGEST_ADVERTISE_UNSUPPORTED`) validado com `sentry-go v0.50.0`
- [x] CORS para SDKs de browser (`Access-Control-Allow-Origin`, `Access-Control-Expose-Headers: X-Sentry-Rate-Limits, Retry-After`, preflight `OPTIONS`)
- [x] Ingestão rápida: validar, filtrar, redigir, dedup, quota, enfileirar no River (`ProcessErrorEventArgs`) e responder `200` (benchmark 20 KiB: P95 = 2,0 ms vs alvo < 50 ms)
- [x] Sem request body nem cookies por defeito salvo opt-in do projecto (`allow_request_body`)
- [x] Inbound filters por projecto: extensões de browser, `localhost`, crawlers
- **🔒 Segurança (2.2):**
  - [x] Fuzzing (`go test -fuzz`, 2 min por alvo) de `FuzzParseEnvelope` e `FuzzParseSentryAuth`
  - [x] Testes negativos: zip-bomb por codec, `length` mentiroso, item gigante, JSON profundo (> 64), milhares de frames/breadcrumbs, `public_id` de outro projecto/org, chave revogada, origem não permitida, `sentry_version` inválida
  - [x] Scrubbing no servidor **antes** de enfileirar, independentemente do `send_default_pii` do SDK
  - [x] Tenant/projecto/ambiente derivados **só** da chave DSN validada

### 2.3 Processamento: issues, agrupamento e privacidade *(aprovada pelo CTO, 2026-11-28; pendentes #46–#55 fechados)*
> **Provas:** `TestComputeGroupingV1`, `TestIssuesProcessingLifecycleRetentionAndDisk_CTO43f`, `TestHypertableRLSAndPrivateChunkSchema_CTO43`, `TestIssueEventsDiskMeasurement_CTO52`, `TestFase2SentrySDKEndToEnd`.

- [x] Migrations `issues`, `issue_events` e `issue_event_ids` (`00012_issues_and_events.sql`): `issue_events` em hypertable TimescaleDB com chunks diários no schema privado `vigia_event_chunks` (`REVOKE ALL FROM PUBLIC`), RLS `ENABLE` + `FORCE`, sem columnstore, `payload`/`tags` em TOAST `lz4` (ADR-003 §7.4, CTO #43)
- [x] Fingerprint `v1` (`internal/modules/issues/grouping.go`): tipo de excepção + frames `in_app` normalizados (sem caminhos absolutos, sem hashes de build JS, sem números de linha/coluna), fallback para mensagem normalizada (UUIDs, hex, números, emails, IPs, query strings), suporte a `fingerprint` customizado com `{{ default }}` (ADR-017 §3.9)
- [x] Lifecycle `unresolved | resolved | ignored` com **regressão** (`resolved` → `regressed` se `received_at > resolved_at`; `ignored` nunca reabre) + worker River `ingestion.process_error_event` registado em `cmd/vigia` (CTO #42)
- [x] Contadores (`event_count`, `affected_users_estimate`), `first_seen`/`last_seen`, últimos releases e ambientes, e acesso a `issue_events` isolado atrás da interface `EventStore` (ADR-003 §3.7)
- [x] Scrubbing por defeito (`internal/platform/redaction`, aplicado na ingestão antes de enfileirar): chaves sensíveis, cartões (Luhn), documentos (BI/SSN), `Authorization`/`Cookie`, query strings, IP `/24` ou `/48` (§7.8, §17.3)
- [x] Endpoints OpenAPI: `GET /organizations/{orgId}/projects/{projectId}/issues` (filtros + pesquisa + paginação por cursor), `GET|DELETE /organizations/{orgId}/issues/{issueId}`, `GET /organizations/{orgId}/issues/{issueId}/events`, `POST /organizations/{orgId}/issues/{issueId}/resolve|ignore|unresolve|assign`
- [x] Eliminação imediata de issues/eventos (`DeleteIssue`) e retenção automática na fila `maintenance` (`drop_chunks` 30d, `issue_event_ids` 7d, `issues` 90d, `usage_aggregates` 13m, `sessions` 30d, `user_tokens` 7d, `purge_audit_logs` 400d)
- [x] Testes de agrupamento com fixtures de 7 SDKs (Node, Browser, Python, Go, Java, PHP, .NET), teste E2E completo (`sentry-go` → issue agrupado → evento guardado) e medição de disco (1 661,3 bytes/evento ≈ 7,74 GB para 5 M eventos/mês) *(medição representativa no CTO #52: ≈ 15,8 GiB a 8 KiB e ≈ 28,6 GiB a 20 KiB por 5 M eventos/mês)*
- **🔒 Segurança (2.3):**
  - [x] Regex só RE2 (`regexp` do Go) com limites de entrada (anti-ReDoS, `internal/platform/redaction`)
  - [x] Testes de regressão de fuga de PII/credenciais em `issue_events` (E2E com `password` redigido antes de gravar)
  - [x] Cross-tenant (404) em `GetIssue`, `ListIssueEvents` e isolamento RLS em `issue_events`/`vigia_event_chunks` (`42501` em leitura directa de chunk)

### 2.4 Source maps e releases (MVP+, logo a seguir ao núcleo) 🧭
> Sem source maps, os stack traces de JavaScript minificado são inúteis e os clientes de frontend não migram. Fazer **depois** de 2.2–2.8 estarem verdes, mas **antes** do lançamento público.

- [x] Spike (1–2 dias): compatibilidade do `sentry-cli`/plugins de bundler com um subconjunto da API de upload (`/api/0/…` releases, artifact bundles, chunk upload) vs upload próprio com instruções; decisão registada no ADR-017 *(decidido no ADR-017 §7)*
- [x] Armazenamento dos artefactos (S3-compatível/MinIO ou disco) com quota por organização *(porta `ObjectStore`, adaptador `disk`, encriptação ADR-015, quota e limite de chunks: CTO #67)*
- [x] Desminificação dos frames no `worker` (debug IDs e/ou release + nome do ficheiro) *(síncrona antes do agrupamento; provada com `@sentry/cli` 3.8.2 e `@sentry/vite-plugin` 11.20.0 no job `sourcemaps-contract`: CTO #69)*
- [x] Releases: lista por projecto, `first_seen` por release, regressão por release *(`GET .../releases`, "resolver na release": CTO #73)*

### 2.5 Alertas de erro
> **Provas:** `TestErrorAlertsEndToEndWithFakeClock`, `TestMatchesEventFilters`, `TestFase2AlertToThreeChannelsEndToEnd`.

- [x] Migrations `alert_rules` (versão simplificada para erros) e estado por regra/issue
- [x] Tipos de regra no MVP: **novo issue**, **regressão**, **pico** (N eventos em M minutos para um issue ou projecto); filtros por ambiente, nível mínimo e tags (§7.8)
- [x] "Novo issue" e "regressão" avaliados no `worker` na mesma transacção que cria/reabre o issue, com escrita na **outbox** (§4.3); "pico" avaliado pelo `scheduler` com janela deslizante
- [x] Anti-ruído obrigatório (o WhatsApp custa dinheiro): cooldown por issue e regra, máximo de notificações por destino por hora, digest para picos repetidos, issues `ignored` nunca notificam (§7.5)
- [x] CRUD `GET|POST /projects/:id/alert-rules`, `GET|PATCH|DELETE /alert-rules/:id`, `POST /alert-rules/:id/test` (envia notificação de teste)
- [x] Regras por defeito criadas com o projecto: "novo issue em produção → email ao owner"
- [x] Testes com relógio injectável (`clock.Fake`) para janelas e cooldowns

### 2.6 Motor de notificações
> **Provas:** `TestNotificationsDomainDispatcherInboundAndCTO61`, `TestCircuitBreakerAndQuietHours`, `TestRenderAlertHeaderSanitizationHTMLAndMaxBodyRunes`, `TestJobResilience`.

- [x] Migrations `notification_policies`, `notification_destinations`, `notification_subscriptions`, `notifications` (§8.2); **sem** `notification_outbox`: a outbox é o job do River inserido na mesma transacção (ADR-004 §3.3) *(verificado pelo CTO, 2026-11-28)*
- [x] Subcomando `vigia dispatcher` (cliente River só com a fila `notifications`): backoff exponencial + jitter, máximo de tentativas, DLQ, idempotency key por notificação, timeout e circuit breaker por canal; estados `pending | sent | failed | suppressed` (§7.7) *(verificado pelo CTO, 2026-11-28)*
- [x] Interface de canal (adapter) única: `Send(ctx, destination, message) (providerMessageID, error)` com classificação de erros (retentável / permanente / destino inválido) *(porta `port.Sender` do ADR-020, com `porttest`)*
- [x] Destinos por utilizador e por equipa/grupo; preferências por utilizador (canal, severidade, projectos, horário de silêncio opcional) *(regras com alvo `team`: CTO #72)*
- [x] Templates versionados por canal (texto curto: projecto, ambiente, tipo de erro, mensagem truncada, contagem, link autenticado para o issue); **sem PII nem stack trace completo** na mensagem *(verificado pelo CTO, 2026-11-28)*
- [x] Documentar que "tentativa de envio" ≠ "recebido no dispositivo": nenhum fornecedor garante entrega fim-a-fim (§7.7) *(README §7.7, `docs/architecture/slos-capacity.md`)*
- [x] Histórico de entregas visível na UI (enviado/falhado/suprimido e motivo redigido) *(API e ecrã: CTO #66)*
- [x] Testes de falha simulada (provider em baixo, 429, timeout), retries, DLQ e idempotência (nenhum duplicado após retry) *(verificado pelo CTO, 2026-11-28)*

### 2.7 Canais: Email, Telegram e WhatsApp *(efeitos dos eventos e API feitos: CTO #65, #66, #68; o WhatsApp em produção espera pelo host confirmado da ElectroSoftware, ADR-018 §7)*
> **Provas:** `TestSMTPContract`, `TestBrevoInboundContract`, `TestTelegramBotAPIContract`, `TestTelegramBotAPIInboundContract`, `TestElectroSoftwareSenderContract`, `TestElectroSoftwareInboundContract`, `TestElectroSoftwareADR018Safeguards`, `TestFase2AlertToThreeChannelsEndToEnd`.

**Email**
- [x] Adaptador SMTP (Mailpit em dev; **Brevo SMTP relay** em produção, ADR-019) + webhook de eventos da Brevo `POST /integrations/brevo/events` (token em tempo constante + IPs da Brevo, ADR-019 §3.4); bounces e queixas desactivam o destino; HTML e texto; templates acessíveis; sem *tracking* de cliques *(eventos em `/integrations/email/brevo/events`, efeitos reais: CTO #65)*
- [x] Guia de SPF/DKIM/DMARC para o domínio de envio *(`docs/runbooks/email-dns-spf-dkim-dmarc.md`)*

**Telegram** (Bot API — gratuito, sem aprovação; primeiro canal de mensagens a entregar)
- [x] Suporte ao bot do Telegram com token em Docker secret `telegram_bot_token` (`TELEGRAM_BOT_TOKEN_FILE`) *(código e Docker secret prontos)*
- [x] Ligação de conta: botão "Ligar Telegram" gera link `https://t.me/<bot>?start=<token>` (token CSPRNG, uso único, expira em 10 min, guardado como hash) → o webhook recebe `/start <token>` e associa o `chat_id` ao utilizador *(verificado pelo CTO, 2026-11-28)*
- [x] Suporte a grupos: adicionar o bot ao grupo e usar `/link <token>` para associar o grupo a um projecto (permissão `notification_policy:manage`) *(verificado pelo CTO, 2026-11-28)*
- [x] Webhook `POST /integrations/telegram/webhook` com validação do header `X-Telegram-Bot-Api-Secret-Token` (segredo próprio, comparação em tempo constante) *(rota final `/integrations/telegram/botapi/webhook`, ADR-020 §3.6)*
- [x] Erros: `403` (bot bloqueado/removido do grupo) → destino desactivado e utilizador avisado por email; `429` → respeitar `retry_after`; limites globais do Telegram (≈ 30 msg/s) no dispatcher *(verificado pelo CTO, 2026-11-28)*
- [x] Mensagens com `parse_mode=HTML` e **escape** de todo o conteúdo vindo dos eventos (`<`, `>`, `&`) — é conteúdo não confiável *(verificado pelo CTO, 2026-11-28)*
- [x] `chat_id` encriptado em repouso; `/stop` desliga o destino *(o `/stop` desliga mesmo: CTO #65)*

**WhatsApp** (ElectroSoftware / Evolution API, decisão do CEO no ADR-018; canal "beta", nunca o único canal)
- [x] Adaptador da ElectroSoftware (`POST /message/sendText/{instancia}`, só texto): host em allowlist validado no arranque, `https` obrigatório, sem redireccionamentos; `apikey` e token do webhook em Docker secrets (ADR-018 §3.2–3.3) *(👔 em `staging`/`production` só arranca depois de a ElectroSoftware confirmar o host por escrito: CTO #68)*
- [x] Texto do alerta pelo nosso template, sem PII nem stack trace, título cortado a 60 caracteres, caracteres de controlo removidos e formatação do WhatsApp neutralizada (ADR-018 §3.3) *(verificado pelo CTO, 2026-11-28)*
- [x] **Opt-in iniciado pelo utilizador:** a UI mostra um código e um link `wa.me` → o utilizador envia `VIGIA <codigo>` → o webhook confirma pelo número de origem; só números verificados recebem alertas (ADR-018 §3.4) *(CTO #65 e #66)*
- [x] Opt-out: responder "PARAR"/"STOP" ou desligar na UI → destino desactivado de imediato *(CTO #65)*
- [x] Webhook `POST /integrations/whatsapp/webhook/{token}`: token em tempo constante (`404` se errado), `instance` validada, só `messages.upsert` e `connection.update`, body de 256 KiB, nada guardado das mensagens recebidas (ADR-018 §3.5) *(rota final `/integrations/whatsapp/electrosoftware/webhook/{token}`; token redigido nos logs do proxy: CTO #68)*
- [x] Saúde da instância (`connectionState` de minuto a minuto + `connection.update`): fora de `open` durante mais de 2 min → recurso automático a email/Telegram e alerta interno (ADR-018 §3.6) *(verificado pelo CTO, 2026-11-28)*
- [x] Ritmo global de no máximo 20 mensagens/min com intervalo aleatório; quota mensal por organização (2.0) com aviso a 80 % e 100 % e recurso a Telegram/email (ADR-018 §3.7) *(quota aplicada no envio: CTO #70)*
- [x] Números de telefone encriptados em repouso e mascarados na UI (`+244 9•• ••• 123`); a UI mostra "enviado", nunca "entregue" *(verificado pelo CTO, 2026-11-28)*
- **🔒 Segurança (2.7):**
  - [x] Webhooks de entrada (Telegram, WhatsApp) com verificação de segredo/assinatura, limite de body e rate limit; testes negativos com assinatura inválida e replay *(Telegram, WhatsApp e Brevo; `porttest.RunInboundContract`)*
  - [x] Pedidos de saída só para hosts fixos dos fornecedores (`api.telegram.org`, host da ElectroSoftware do ADR-018, `smtp-relay.brevo.com`), com `http.Client` com timeouts (nunca `http.DefaultClient`, já imposto pelo lint) *(Telegram restrito: CTO #71)*
  - [x] Tokens de ligação (Telegram) e códigos de verificação (WhatsApp) com CSPRNG, uso único, expiração curta, tentativas limitadas *(verificado pelo CTO, 2026-11-28)*
  - [x] Prevenção de header injection em emails e de injecção de markup em Telegram/WhatsApp *(verificado pelo CTO, 2026-11-28)*

### 2.8 Frontend mínimo (`web/`)
> **Provas:** testes de `web/src` no CI e `web/e2e/critical-flows.spec.ts`.

- [x] Bootstrap: Vite + React + TypeScript + Tailwind + TanStack Query + React Hook Form + Zod, `pnpm` com lockfile, tipos gerados do OpenAPI (`openapi-typescript`), CI do frontend (format, lint, type-check, testes) (§5.1, §16.1) *(verificado pelo CTO, 2026-11-28)*
- [x] Serviço `web` no `compose.yaml` (§16.5) *(verificado pelo CTO, 2026-11-28)*
- [x] Autenticação (registo, login, MFA, recuperação), organization switcher, membros e convites *(verificado pelo CTO, 2026-11-28)*
- [x] Projectos: criar projecto, mostrar o DSN e **guia de instalação por plataforma** (Node, browser/React, Python/Django, PHP/Laravel, Java/Spring, .NET, Go, React Native/Flutter) com snippets dos SDKs Sentry apontados ao Vigia *(verificado pelo CTO, 2026-11-28)*
- [x] Ecrã "a aguardar o primeiro evento" que detecta o primeiro erro recebido (polling) *(verificado pelo CTO, 2026-11-28)*
- [x] Issues: lista com filtros e pesquisa; detalhe com stack trace (frames `in_app` destacados), breadcrumbs, tags, contexto, utilizador, releases, gráfico simples de ocorrências; acções resolver/ignorar/atribuir *(gráfico, atribuir e "resolver na release": CTO #74)*
- [x] Alertas: regras por projecto, teste de regra *(verificado pelo CTO, 2026-11-28)*
- [x] Notificações: ligar Telegram, verificar WhatsApp, email; preferências; histórico de entregas *(ligado à API real: CTO #66)*
- [x] Teams (criar, membros) e gestão de API Credentials (DSN keys, ingest keys, client tokens: criar, rotar, revogar, segredo mostrado uma vez) *(verificado pelo CTO, 2026-11-28)*
- [x] Uso e quotas da organização; audit log *(verificado pelo CTO, 2026-11-28)*
- [x] Padrões de UX da §18.4 (loading/erro/vazio, teclado, contraste, timezone do utilizador) e português como idioma da UI *(estados de loading/erro/vazio partilhados, foco visível global e skip-link, contraste WCAG AA, `<time>` no fuso horário local, erros padronizados sem fuga de detalhes internos e rótulos em português, cobertos por `ux-accessibility.test.tsx` e `security.test.tsx`)*
- **🔒 Segurança (2.8):**
  - [x] Stack traces, mensagens, tags e breadcrumbs são **conteúdo não confiável**: renderizar sempre como texto; proibir `dangerouslySetInnerHTML` (regra de lint) *(`react/no-danger` no lint)*
  - [x] CSP estrita (sem `unsafe-inline`/`unsafe-eval`), cookies `HttpOnly`/`Secure`/`SameSite`, nunca tokens em `localStorage` *(verificado pelo CTO, 2026-11-28)*
  - [x] Permissões impostas no backend (a UI só reflecte); `pnpm audit` no CI *(verificado pelo CTO, 2026-11-28)*

### 2.9 Compatibilidade, testes e go-live do MVP
- [x] **Matriz de compatibilidade automatizada** (`tests/contract/sentry/`): apps mínimas em containers com os SDKs oficiais (`@sentry/node`, `@sentry/browser`, `sentry-python`, `sentry/sentry-laravel`, `sentry-java`, `sentry-dotnet`, `sentry-go`) enviam erros reais para o Vigia e os testes verificam issue criado, stack trace e agrupamento; corre no CI (nightly se for lento) *(`f2e1086`; workflow `sentry-sdk-matrix`, nightly às 02:17 UTC e a pedido)*
- [x] Fixtures de envelopes reais gravados por SDK/versão para testes de regressão do parser *(2026-12-01: `@sentry/node` 8.0.0 e 11.22.0, `sentry-sdk` 2.0.0 e 3.0.2, `sentry-go` 0.27.0 e 0.50.0, gravados e anonimizados em `internal/modules/ingestion/testdata/sdk-envelopes`, com golden e `TestRecordedSDKEnvelopes`)*
- [x] Fixtures dos restantes SDKs da matriz (`@sentry/browser`, `sentry/sentry-laravel`, `sentry-java`, `sentry-dotnet`), gravadas da mesma forma (precisam do Docker) *(`browser-8.0.0`, `php-4.0.0`, `java-7.0.0` e `dotnet-4.0.0` gravados nas imagens fixadas da matriz, anonimizados e validados com `expected.json` em `TestRecordedSDKEnvelopes`)*
- [x] E2E: SDK envia erro → issue → regra "novo issue" → notificação por email, Telegram e WhatsApp (sandbox) → resolver → regressão → nova notificação *(`dda5b48`, verde no CI de `906fa6e`; encontrou e corrigiu os alertas que só iam para o email, `0aed77a`)*
- [x] Load test da ingestão Sentry (rajadas de um SDK em loop de erros) com backpressure `429` + `X-Sentry-Rate-Limits` comprovado *(`dda5b48`, verde no CI de `906fa6e`)*
- [x] Documentação pública: "Migrar do Sentry em 2 minutos" (só trocar o DSN) e limitações conhecidas (sem performance/replays/profiling no MVP) *(`docs/public/`, `d63cd3d`)*
- **Go-live mínimo** (subconjunto da Fase 8, ADR-010); o que falta está em [Lançamento](#-lançamento):
  - [x] Configuração de produção com Docker Compose, TLS 1.2+ automático (Caddy), firewall, BD e Redis sem portas públicas *(`compose.prod.yaml`, `infrastructure/docker/caddy/Caddyfile`, `infrastructure/host/firewall-ufw.sh`; ADR-010 aprovado; verificada pelo CTO em 2026-12-30)*
  - [x] Graceful shutdown e resource limits (CPU/memória/processos) em todos os processos: `api`, `worker`, `scheduler`, `dispatcher` (§22) *(`df6d833`; o `scheduler` não existe desde o ADR-004 (River); limites guardados por `tests/deploy`)*
  - [x] Pipeline de deploy com imagem por SHA, smoke test e rollback *(`.github/workflows/deploy.yml`, `scripts/deploy.sh`, `scripts/smoke-test.sh`; ensaio completo com deploy, rollback automático e manual verificado pelo CTO em 2026-12-30; #96 confirmado)*
  - [x] Backups automáticos encriptados + **restore testado** *(`f90b98c`; serviço `backup` com `age`, restore no teste de integração, verde no CI de `906fa6e`)*
  - [x] `/metrics` e `/health/*` só na rede interna; monitorização mínima da ingestão, fila, dispatcher e entregas por canal *(`df6d833`; métricas na porta de administração 9090, nunca publicada; os alertas sobre elas entram com o canal de alerta externo)*
  - [x] **Canal de alerta externo independente** para a própria plataforma (§14.3): script, workflow e runbook *(`infrastructure/monitoring/external-watchdog.sh`, `.github/workflows/external-watchdog.yml`, `docs/runbooks/alerta-externo.md`; revisto com o ADR-010)*
  - [x] Runbooks: API em baixo, BD em baixo, backlog da fila, falha de fornecedor de notificação, abuso de ingestão, compromisso de credencial, exposição de dados de tenant *(2026-12-01: `docs/runbooks/`; os comandos de rollback e do alerta externo entram com o ADR-010 e o canal de alerta externo)*
  - [x] Scan de imagem (Trivy) e SBOM *(2026-12-01: job `docker` do CI, Trivy 0.69.3 nas imagens `vigia` e `vigia-backup`, falha em HIGH/CRITICAL com correcção; SBOM CycloneDX como artefacto; aceitações em `.trivyignore`)*
  - [x] Revisão de segurança *(`docs/security/revisao-pre-lancamento.md`)*

### 2.10 SDK Go próprio (logo a seguir ao go-live, por decisão do CEO) 🧭
> Só começa depois de a 2.9 estar fechada; não bloqueia o lançamento. Os clientes Go continuam a poder usar o `sentry-go` com o DSN do Vigia.

- [x] ADR curto: âmbito do SDK Go (só erros e mensagens no início; métricas quando a Fase 3 existir), protocolo de envio (envelope compatível com a ingestão da 2.2) e o que o distingue do `sentry-go` *(aprovado pelo CTO em 2026-12-30, `docs/adr/021-go-sdk.md`)*
- [x] `sdks/go/` como módulo Go separado (`go.mod` próprio, sem depender de `internal/`): `Init(dsn)`, `CaptureException`, `CaptureMessage`, `Recover` (middleware `net/http`), `Flush`, `Close` *(zero dependências externas; implementado em `sdks/go/` com `NewClient` + API de pacote)*
- [x] Redacção local, fila limitada em memória, batching, retry com backoff e respeito por `429` + `X-Sentry-Rate-Limits`; nunca bloqueia nem derruba a aplicação do cliente *(#88, #93 e #95 fechados e confirmados pelo CTO em 2026-12-30; CTO #82–#84 corrigidos e verificados com `-race` em Go 1.27.5 e Go 1.24.13, `golangci-lint` e `govulncheck`: snapshot/serialização na captura, `recover` total e isolamento por lote, divisão de lotes > 900 KiB em múltiplos envelopes, `DroppedCount` explícito, `Recover` relançando `http.ErrAbortHandler` após início da resposta, redacção alinhada com o servidor incluindo DB URLs, `password=...`, structs e `http.Header` com comparação por palavra em `pin`/`nif`/`bi`)*
- [x] Testes de contrato contra a ingestão real (`tests/contract/`), testes de resiliência (plataforma em baixo, lenta, 429) e `-race` *(`tests/contract/gosdk/gosdk_contract_test.go` contra `ingestion.Handler` e `issues.ComputeGrouping`, `sdks/go/sdk_test.go` com `-race` e step no `ci.yml`)*
- [x] Documentação e exemplos do SDK Go *(`sdks/go/README.md` e `sdks/go/examples/http-server/main.go`)*

---

## Fase 3 — Métricas e Ingestão de Telemetria

> **Provas:** `TestPhase3MetricsAndTelemetryEvents_Integration`, `TestParseAndValidateMetricBatch_SecurityAndValidation`, `TestParseAndValidateEventBatch_SecurityAndRedaction`, `TestValidateQueryRequest_AntiDoS`, `TestIngestHandler_AuthZipBombQuotaAndBackpressure`, `TestIdempotencyKeyNeverLosesData`, `FuzzParseMetricBatch`, `FuzzParseTelemetryEventBatch`; exemplo de envio em `examples/metrics-exporter`.

> ⚠ §17: retenção, privacidade e quotas de métricas definidas **antes** de abrir esta ingestão (ADR-007, ADR-009). Reutiliza fila, worker, redaction e quotas da Fase 2.

- [x] Hypertables `metrics` (partição por `time`, tipos V1 `gauge` e `counter` delta) e `metrics_1m` (hypertable normal com RLS, chunks privados em `vigia_metric_chunks`, sem continuous aggregate nem columnstore — ADR-007, CTO #86), actualizada pelo worker via `INSERT ... ON CONFLICT DO UPDATE` (`sum`, `count`, `min`, `max`; `avg` calculada na leitura) na mesma transacção e deduplicação dos pontos brutos + retenção (`drop_chunks` 30 d / 90 d) + TOAST `lz4` (§8.3)
- [x] Armazenamento de `events` conforme ADR-016 (§7.1)
- [x] Camada de acesso à telemetria abstraída (interface `TelemetryStore`) para permitir ClickHouse no futuro (§8.5)
- [x] Quotas de métricas: séries activas, eventos/minuto, payload/batch/profundidade/descomprimido, política de cardinalidade (ponto com label proibido **rejeitado** com erro claro, CTO #86) (§7.1, §17.1)
- [x] Rate limit por key, por tenant e por IP na ingestão de telemetria (§7.1)
- [x] `ingestion`: `POST /api/v1/ingest/metrics` e `/events` com `vg_ing_` key, envelope comum (`event_id`, `schema_version`, `received_at`, `source`) (§8.4), dedup, `202 Accepted`, backpressure `429`/`503` + `Retry-After` (§7.1)
- [x] Escrita em lote (`COPY` / multi-row + upsert pré-agregado em `metrics_1m`) no worker (§13.4)
- [x] `metrics`: `GET /api/v1/metrics/query`, `/metrics/history`, `/metrics/names` com limites de intervalo (`≤ 31 d`), `step` mínimo (`1m` ≤ 24 h, `10m` ≤ 7 d, `1h` ≤ 31 d), máximo 50 séries e 1 500 pontos/série, `statement_timeout` 3 s (§9.2, ADR-007)
- [x] Cache de leitura Redis com prefixo de tenant e TTL curto (§13.7)
- [x] Métricas de host/aplicação/BD/infra da §7.4: exemplos de envio (script/exporter) (§7.4, §24.2 #7)
- [x] Comportamento sob sobrecarga e validação da retenção (§15.4, §20.1) *(`TestPhase3MetricsAndTelemetryEvents_Integration`, pontos 3 e 4; o load test a 1 000 pontos/s está em [Lançamento](#-lançamento))*
- [x] E2E: ingerir métricas (§15.2 #5)
- **🔒 Blindagem de Segurança (Fase 3):**
  - [x] Gzip-bomb, profundidade de JSON e itens por batch + testes negativos
  - [x] Anti-explosão de cardinalidade (rejeitar `user_id`, `email`, `request_id`, UUIDs arbitrários; limite de séries activas por tenant)
  - [x] Validação de `occurredAt` (futuro > 5 min ou fora da janela → rejeitar) + `received_at`
  - [x] Redacção antes de enfileirar/persistir + testes de regressão com segredos/PII sintéticos; tenant derivado só da `vg_ing_` key
  - [x] Anti-DoS nas queries de leitura (intervalo máximo, `step` mínimo, limites, `statement_timeout`, nomes validados)
  - [x] Defesa contra *queue poisoning* e fuzzing dos parsers (`go test -fuzz`)
  - [x] Isolamento de *noisy neighbors*: quotas e limites por tenant, nenhum tenant consegue degradar a ingestão dos outros (§11.3)

---

## Fase 4 — Alertas de Métricas, Incidentes e Tempo Real (SSE)

> **Provas:** `TestPhase4_AlertsIncidentsSilencesAndSSE_E2E`, `TestMetricEvaluator`, `TestMetricRuleManagement`, `TestMetricQueryDefinitionValidation_NoSQL`, `TestEvaluateTransition_StateMachineLifecycle`, `FuzzEvaluateTransition`, `TestSuppressionIsAudited`, `TestADR011_AllMandatoryValidations`, `TestRevalidation`, `TestCredentialOnlyGetsEventsOfItsProject`.

- [x] Migrations: `alert_state` completo, `incidents`, `incident_events`, `silences`, `maintenance_windows` (§8.2)
- [x] Regras de métricas: query versionada, dry-run, máquina de estados (`Normal → Pending → Firing → Resolved`), `last_evaluation_error`/`consecutive_errors`, `noDataBehavior` (§7.5)
- [x] Subcomando `vigia evaluator` com lock distribuído por `(rule_id, scope_key)` e detecção de schedules perdidos (§4.4, §7.5)
- [x] Anti-ruído completo: dedup, grouping, repeat interval, limites por destino, digest (§7.5)
- [x] Consistência eventual do motor de alertas documentada (§7.5)
- [x] Silences e maintenance windows (§9.2) — aplicáveis também aos alertas de erro da Fase 2
- [x] **Meta-alerta** sobre falhas do próprio alert engine (§7.5)
- [x] `incidents`: `open → acknowledged → resolved`, reabertura por política, timeline append-only, `acknowledge|resolve|assign|notes`; issues da Fase 2 podem ser ligados a incidentes (§7.6, §7.8)
- [x] Stream SSE (`GET /api/v1/stream`, `POST /api/v1/stream/ticket`) com heartbeat, `Last-Event-ID` e fan-out via Redis Pub/Sub `org:<id>:*` (§10.4)
- [x] Notificações in-app via SSE + `GET /notifications`, `PATCH /notifications/:id/read`, `POST /notifications/read-all` (§9.2)
- [x] Eventos "notificação enviada/falhada" na timeline do incidente (§7.6)
  - [x] ⚠ O `WriteTimeout` global de 15 s corta streams SSE: usar `http.ResponseController.SetWriteDeadline` por rota
  - [x] Clientes máquina-a-máquina via `fetch` + `Authorization: Bearer vg_cli_…`
- [x] Testes de propriedade/fuzz da máquina de estados com relógio injectável (§15.5)
- [x] E2E: ingestão → regra → `pending → firing` → incidente (dedup) → notificação → ack → resolução → SSE (§15.2 #6–11)
- **🔒 Blindagem de Segurança (Fase 4):**
  - [x] Tickets SSE ≤ 30 s, uso único, CSPRNG; nunca tokens de longa duração na URL
  - [x] Ownership/permissões em cada subscrição + teste cross-tenant de SSE; limite de ligações por utilizador/tenant
  - [x] Validação estrita de `query_definition` (zero SQL; timeout e custo limitados)
  - [x] Timeline append-only, transições auditadas

---

## Fase 5 — Canais Adicionais: Webhooks e Web Push

> **Provas:** `TestSSRFBlockedAddressesTable`, `TestPhase5_WebhooksAndWebPush_Integration`, `TestWebhookSender_SignVerifyRotateAndSSRF`, `TestWebPushSender_NoPII_SSRF_AndAutoRemove410`, guia `docs/public/webhooks-slack-discord-teams.md`.

- [x] `internal/platform/ssrf`: cliente HTTP seguro (resolução DNS + validação de IP antes de ligar, ligar ao IP validado, bloqueio de loopback/RFC1918/link-local/multicast/metadata/IPv6/ofuscados, revalidação por redirect, limites) + suite SSRF base (§11.2) *(implementado em `internal/platform/ssrf/` com dialer `pgx`, `FuzzValidateURL` e processo `vigia fetcher` + `DOCKER-USER` em PASSO 0, ADR-012 §3.1–3.2)*
- [x] Webhooks de saída: Challenge-Echo, HMAC-SHA256 (`timestamp + "." + body`), `X-Vigia-Event-Id`/`X-Vigia-Timestamp`/`X-Vigia-Signature`, segredo encriptado com rotação; Slack/Discord/Teams documentados como destinos webhook (§7.7)
- [x] Endpoints `POST /notification-destinations/:id/verify` e `/test` para webhooks (§9.2)
- [x] Web Push (VAPID via `webpush-go`) com service worker no frontend; remoção de subscriptions inválidas (§7.7)
- **🔒 Blindagem de Segurança (Fase 5):**
  - [x] Todos os webhooks pelo cliente `ssrf`; subscriptions Web Push encriptadas; previews sem PII; rate limit por destino

---

## Fase 6 — Pull Collectors (`http_get_json` e `db_readonly`)

- [x] ADR-012 aprovado antes de começar *(2026-12-30)*
- [x] Migration: `collectors` (§8.2) *(`migrations/00025_collectors.sql` com RLS `ENABLE+FORCE`, FK composta `ON DELETE SET NULL (environment_id)` e `list_due_collectors()` `SECURITY DEFINER`, validada em `TestDatabaseIntegration` Up/Down/Up)*
- [x] `collectors`: `http_get_json` (mapping JSONPath) e `db_readonly` (query gerada pelo Vigia a partir de view, colunas e cursor registados, sem SQL do cliente — ADR-012 §3.4; read-only, `LIMIT`, `statement_timeout`, cursor incremental) (§7.2) *(`internal/modules/collectors/`)*
- [x] Motores suportados em `db_readonly` na V1 (ex.: só PostgreSQL) documentados *(`docs/public/pull-collectors.md`: V1 exclusivamente PostgreSQL 13+, guia de view e role `SELECT`-only)*
- [x] Execução no processo `vigia fetcher` (ADR-012 §3.1) com concorrência e janela por tenant; mesmo pipeline de validação/redacção/dedup/quotas (§7.2) *(`cmd/vigia/fetcher.go`, fila `collectors`, semáforo Redis 2/org, enqueue atómico em `ingest`)*
- [x] Endpoints `GET|POST /projects/:id/collectors`, `GET|PATCH|DELETE /collectors/:id`, `/test`, `/run` (§9.2) *(`internal/modules/collectors/handler.go`, montado em `cmd/vigia/phase6.go` com RBAC `collector:manage` owner/admin, reauth recente e rate limit 10/min/org em `/test`+`/run`)*
- [x] Métrica e alerta interno `collector_failures` + atraso do cursor (§7.2, §14.1) *(`vigia_collector_failures_total{code}`, `vigia_collector_runs_succeeded_total`, `vigia_collector_auto_disabled_total`, `vigia_collector_cursor_lag_seconds` + auto-disable às 20 falhas consecutivas com abertura de incidente `platform`)*
- [x] E2E: collector pull com cursor incremental (§15.2 #14) *(`TestPhase6_PullCollectors_ADR012_Integration`: `db_readonly` com empates de `updated_at` em fronteira de página + crash entre leitura e commit com 0 perdas/duplicados, e `http_get_json` incremental)*
- **🔒 Blindagem de Segurança (Fase 6 — Alto Risco):**
  - [x] Suite SSRF completa: loopback, RFC1918, link-local, `169.254.169.254`, IPv4-mapped IPv6, octal/hex/decimal, DNS rebinding, redirects *(implementada em `internal/platform/ssrf/ssrf_test.go` + `FuzzValidateURL`, PASSO 0, ADR-012 §6.1)*
  - [x] `db_readonly`: nunca SQL arbitrário; transacção `READ ONLY`, views dedicadas; host da BD externa validado contra SSRF *(verificado em `TestValidatePGIdentifierAndBuildSafeReadOnlyQuery` e `TestPhase6_PullCollectors_ADR012_Integration`: rejeição de superuser/`BYPASSRLS`/write, neutralização de `PG*`, `statement_timeout`, `MaxReadBytes` e `ssrf.NewPGXDialer`)*
  - [x] Credenciais externas encriptadas, nunca devolvidas nem logadas; egress policy nos containers *(envelope AES-256-GCM vinculada a `org+collector`, `has_credentials` apenas na API, re-entry obrigatório ao alterar host/porta, `worker` sem `egress`, `fetcher` em `egress` sem portas + `infrastructure/host/firewall-docker-egress.sh`)*
  - [x] Redacção e política de dados proibidos aplicadas aos dados importados **antes** de entrarem no pipeline (§7.2, §17.3) *(validado em `TestPullHTTPGetJSON_SSRFRedactionLimitsAndOverlap` e `TestPhase6_PullCollectors_ADR012_Integration`)*
  - [x] Limites de concorrência, tamanho de resposta e timeout por tenant (§7.2) *(max 10 collectors/org, 2 concorrentes/org, 5 MiB HTTP descomprimido, 10 MiB wire PG, profundidade JSON 16, timeout 1–30s)*
  - [x] **Revisão de segurança dedicada** (critério de saída) *(`docs/security/revisao-pre-lancamento.md` §2, correcções em `a152bf9`)*

---

## Fase 7 — Uptime Checks e Dashboards

> **Provas:** `TestMonitorsIntegration`, `TestStateMachine`, `TestProbe`, `TestProductionProberIsBlockedFromInternalAddresses`, `TestDashboardsIntegration`; região única no README §7.3.

- [x] Migrations: `monitors`, `monitor_check_results` (retenção própria) (§8.2)
- [x] `monitors`: HTTP/HTTPS (`GET`/`HEAD`) via cliente `ssrf`, `expectedStatuses`/`expectedContent`, retries, N falhas / M sucessos, uptime com timezone e exclusão de manutenção (§7.3) *(as janelas de manutenção da Fase 4 já contam)*
- [x] Monitor em falha gera incidente e notificação (§7.6) *(`TestMonitorOpensIncidents`, CTO #116)*
- [x] Limitação de região única de probe documentada (§7.3)
- [x] Endpoints `/projects/:id/monitors`, `GET|PATCH|DELETE /monitors/:id`, `/test`, `/results` (§9.2)
- [x] Persistência de dashboards/widgets (tabela `dashboards` com config JSONB versionada; actualizar §8.2)
- [x] UI: overview (§18.2), vista de projecto (§18.3), os 8 dashboards da §7.4, monitors, alert rules de métricas, incidents (timeline, ack/resolve), silences *(gráficos em SVG próprio com tabela alternativa, sem `uPlot`/`ApexCharts`; também coletores, integrações, caixa de entrada e conta; CTO #115)*
- [x] E2E de UI (Playwright) para os fluxos críticos *(`web/e2e/critical-flows.spec.ts`: do registo ao incidente resolvido; job `e2e` no CI)*
- **🔒 Blindagem de Segurança (Fase 7):**
  - [x] Uptime checks obrigatoriamente pelo cliente `ssrf`
  - [x] Sanitização de Markdown de alertas (DOMPurify/allowlist) *(não há Markdown: alertas e notas são texto simples, escapado pelo React, e `react/no-danger` está proibido no lint; o E2E tenta injectar HTML)*

---

## Fase 8 — Hardening e Escala

> O go-live mínimo já aconteceu na 2.9. Esta fase leva a plataforma ao nível do Checklist de Produção completo (§22).

- [x] OpenTelemetry Go SDK + `GET /metrics` com as métricas da §14.1, e envio dos erros do Vigia para o próprio Vigia (§14.3) *(`TestMetricsOnlyOnAdminListener`, `TestHTTPMiddlewareSpan`, `TestSelfReporter`)*
- [x] Dashboard de SLOs e alertas internos (§14.4) *(`compose.monitoring.yaml`, `TestMonitoringComposeIsPrivate`, `TestAlertRunbooksExist`)*
- [x] Feature flags para mudanças de risco (§16.2) *(`FEATURES_DISABLED`, `TestGateOnlyTouchesItsRoutes`)*
- [x] PgBouncer opcional e limites de pool por processo (§13.7, §13.9) *(`TestDatabasePoolsFitMaxConnections`, `TestPgBouncerKeepsTenantsApart`)*
- [x] Separação de processos conforme medições (ingestion → worker → evaluator → dispatcher) (§4.4) *(separados, excepto `ingestion`: `docs/architecture/slos-capacity.md` §2.3 diz porquê e quando o fazer)*
- [x] Restantes runbooks da §14.5, processo de resposta a incidentes e modelo de postmortem (§14.6) *(`docs/runbooks/`)*
- [x] Exportação e eliminação de dados, retenção por plano e dos registos de auditoria (§17.2) *(`TestDataLifecycle`, `TestExportNeverSelectsSecrets`)*
- [x] Resiliência: queda e regresso de Redis, PostgreSQL e worker com tráfego, sem perdas nem duplicados (§15.3) *(`TestOutages`, `TestJobResilience`, `TestEscalationSurvivesAKilledWorker`)*
- [x] Baseline de capacidade e perfis com `pprof` (§13, §15.4) *(`docs/architecture/slos-capacity.md` §2.2, `docs/runbooks/desempenho.md`)*
- [x] Revisão integral do isolamento de tenants (§20.1) *(catálogo da BD em `tests/security/tenant_isolation_integration_test.go`; `api_walk_integration_test.go` chama cada operação do OpenAPI como outra organização, viewer, anónimo e página forjada; fora as rotas de SSO, CTO #100)*
- [x] Quotas por plano aplicadas a todos os recursos da §17.1 (monitores, regras, projectos, membros, destinos, collectors, concorrência de queries…) *(CTO #107, #111, #115)*
- [x] Requisitos legais documentados (§17.3) *(`docs/security/requisitos-legais.md`)*
- **🔒 Blindagem de Segurança (Fase 8 — Auditoria Final):**
  - [x] BOLA, BFLA e CSRF verificados em cada operação da API, e scan local com o ZAP *(`TestAPIWalk`, `TestTenantIsolationCatalog`; ZAP corrido à mão, sem falhas depois de corrigir a versão do nginx)*
  - [x] Rotação de KEK, pepper e sessão sem interromper as chaves em uso *(`TestSecretRotation`)*
  - [x] TLS 1.2+ e backups encriptados, em containers *(`TestCaddyfileRealBehavior`, `TestAutomaticEncryptedBackup`)*
  - [x] Trivy, SBOM, `govulncheck`, `gosec` e gitleaks no CI; imagens de terceiros todas as semanas, sem bloquear *(`ci.yml`, `image-scan.yml`, `TestThirdPartyImageScan`)*

---

## Fase 9 — Logs Estruturados e Traces (Pós-V1)

> **Provas:** `TestTelemetry`, `TestRecordedSDKs`, `TestRequestLimits`, `TestRedactionInEveryField`, `TestSampling`, `FuzzDecodeProtobuf`, guia `docs/public/enviar-logs-e-traces.md`.

- [x] ADR-006 e ADR-022 aprovados
- [x] Hypertable `logs` + `POST /api/v1/ingest/logs` com pesquisa limitada por tempo e resultado (§7.9, §8.3) *(`TestTelemetry`; 5 milhões de linhas medidas com `TestFiveMillionRows`, resultados no ADR-022 §6)*
- [x] Ingestão OpenTelemetry (OTLP/HTTP em `/api/v1/ingest/otel/v1/{logs,traces}`) (§7.9, §9.2)
- [x] Aceitar `transaction`/`span` dos SDKs Sentry e logs Sentry, se fizer sentido de produto *(decidido que não por agora: ADR-006)*
- [x] Traces/spans, sampling, service map e correlação logs ↔ erros ↔ métricas (§7.9)
- [x] Escalation policies e on-call (§3.2) *(ADR-044, `internal/modules/oncall`: `TestEscalation`, `TestSchedulesAndPolicy`, `TestRotationAcrossClockChanges`, `TestEscalationSurvivesAKilledWorker` e E2E; guia `docs/public/escalonamento-e-turnos.md`)*
- **🔒 Blindagem de Segurança (Fase 9):**
  - [x] Redacção obrigatória em payloads OTLP/logs + limites por query + exports auditados

---

## Fase 10 — Expansão (Pós-V1) *(implementação do Gemini revista e corrigida pelo CTO em 2026-12-31)*

- [x] SDKs próprios adicionais (Node ou outros; o de Go está na 2.10) **só se** surgir necessidade que os SDKs Sentry não cobrem; se for feito: redacção local, fila limitada, batching, retry/backoff, non-blocking, testes de resiliência e publicação no npm com provenance (§19); host agent em Go (§3.3) *(agente de host em `agents/host`, módulo sem dependências, ADR-042; contrato com a API provado em `tests/contract/hostagent`. SDK Node só com procura: ADR-043)*
- [x] SSO OIDC e SAML *(`internal/modules/sso`, ADR-040, `TestSingleSignOn`, guia `docs/public/entrar-com-sso.md`)*
- [x] Slack e Teams nativos *(`internal/modules/notifications/providers`, ADR-041, `TestAlertReachesEveryChannel`)*
- **🔒 Blindagem de Segurança (Fase 10):**
  - [x] Validação rigorosa de assinaturas/claims OIDC/SAML; mTLS opcional para agents; isolamento de tenant no ClickHouse *(ADR-040 §6: testes em `internal/modules/sso/oidc`, `internal/modules/sso/saml` e `TestSingleSignOn`, com PostgreSQL e Redis reais; mTLS em `agents/host/internal/config`; o isolamento no ClickHouse é requisito do ADR-043, sem implementação)*

---

## 🚀 Lançamento

> Só se faz no servidor ou fora do código. 👔 é do CEO, 🧭 é do CTO. Cada ponto fica `[x]` com a data e o resultado.

**Publicação**
- [ ] 🧭 Verificação final do trabalho do Dev B e promoção `development` → `staging` → `main`, com o CI verde em cada uma
- [ ] 👔 Protecção das branches `staging` e `main` no GitHub: jobs `lint`, `test`, `integration`, `security` e `docker` obrigatórios, sem force-push nem eliminação, sem "Require a pull request"
- [ ] 🧭 Publicar o SDK Go: `git tag sdks/go/v0.1.0 && git push origin sdks/go/v0.1.0`

**Servidor**
- [ ] 👔 VPS aprovisionado (mínimo em `docs/architecture/slos-capacity.md` §2) e segredos criados como em `secrets/README.md`
- [ ] Firewall: `infrastructure/host/firewall-ufw.sh` e `infrastructure/host/firewall-docker-egress.sh`, verificada como em `docs/runbooks/egress-firewall.md` §3
- [ ] Deploy em staging: `VIGIA_DOMAIN=<domínio> bash scripts/deploy.sh deploy <sha>`, seguido de `BASE_URL=https://<domínio> CHECK_DOCKER=1 bash scripts/smoke-test.sh`
- [ ] Ensaio de rollback com dados sintéticos: `VIGIA_DOMAIN=<domínio> bash scripts/deploy.sh rollback`
- [ ] TLS 1.2+ confirmado de fora: `openssl s_client -connect <domínio>:443 -tls1_1` tem de falhar e `-tls1_2` tem de ligar
- [ ] Restore de um backup do servidor: `docs/runbooks/postgres-backup-restore.md` §3 e `scripts/verify-restore.sh`

**Fornecedores**
- [ ] 👔 Conta Brevo e registos SPF, DKIM e DMARC: `docs/runbooks/email-dns-spf-dkim-dmarc.md` §§2–4 e §7
- [ ] 👔 Bot da Yhanko no `@BotFather`, com o token em `telegram_bot_token` (`secrets/README.md`)
- [ ] 👔 WhatsApp: número dedicado e host confirmado por escrito pela ElectroSoftware, `docs/runbooks/whatsapp-electrosoftware.md` §2
- [ ] Rotação dos tokens dos fornecedores ensaiada: `docs/runbooks/compromisso-de-credencial.md`

**Monitorização**
- [ ] 👔 Segredos e URL do alerta externo no GitHub, e alerta de teste recebido: `docs/runbooks/alerta-externo.md` §§2–3
- [ ] Prometheus e alertas internos ligados, com um alerta real recebido: `docs/runbooks/monitorizacao-interna.md`, "Activar"
- [ ] Projecto que recebe os erros do próprio Vigia: `docs/runbooks/monitorizacao-interna.md`, "Erros da plataforma no próprio Vigia"

**Medições e ensaios**
- [ ] Teste de carga no servidor (CTO #53): `go test -v -tags=benchmark -count=1 -timeout=20m -run TestIngestionAndIssuesLoadBenchmark_CTO53 ./tests/e2e/...`; comparar com `docs/architecture/slos-capacity.md` §2.2. Aceite com login P95 abaixo de 300 ms e a fila a zero em 10 minutos; numa máquina de desenvolvimento o disco não deixou cumprir o primeiro. No mesmo servidor, repetir também `TestFiveMillionRows` (ADR-022 §6)
- [ ] Load test de métricas a 1 000 pontos/s (`docs/architecture/slos-capacity.md` §4), com `examples/metrics-exporter`
- [ ] Repetir em staging a queda de Redis, PostgreSQL e worker, e ensaiar o failover: `docs/runbooks/bd-em-baixo.md` e `docs/runbooks/saturacao-de-workers.md`
- [ ] Ensaio de um incidente do princípio ao fim: `docs/runbooks/resposta-a-incidentes.md`
- [ ] DAST em staging: `docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://<domínio>` e a lista da `docs/security/revisao-pre-lancamento.md` §5
- [ ] Imagens de terceiros sem falhas por corrigir: último resumo do workflow `image-scan`

**Legal e aprovação**
- [ ] 👔 Termos de serviço, política de privacidade e processo de eliminação de dados publicados (`docs/security/requisitos-legais.md`)
- [ ] 👔 Parecer jurídico sobre a transferência de dados para fora de Angola (Lei n.º 22/11) e sobre os prazos de retenção; pedido à APD, se for preciso
- [ ] 👔🧭 Checklist de produção (README §22) aprovado e riscos aceites por escrito

---

## 🔭 Futuro (só com procura)

> Não são tarefas abertas. Critérios de decisão em `docs/adr/043-phase10-conditional-items.md` e `docs/architecture/phase10-expansion-criteria.md`.

- **SMS** por um fornecedor local, com quota (§12).
- **Session replay e profiling** compatíveis com os SDKs Sentry.
- **ClickHouse**, se as medições mostrarem o limite do TimescaleDB; a interface `TelemetryStore` já existe.
- **Push mobile** (FCM/APNs), quando houver apps nativas.
- **Deploy canary**, quando houver uma segunda instância.
- **Réplicas de leitura**, se a leitura passar a ser o limite.

---

## 📝 Lacunas encontradas no README (a corrigir lá)

- [x] §26 desactualizada face ao código (corrigido)
- [x] §3 e §20 reflectem o novo roadmap com o MVP de error tracking (corrigido)
- [x] §8.3 sem `add_continuous_aggregate_policy` para `metrics_1m` (sem ela o agregado não é actualizado) *(corrigido no README §8.3 com nota ADR-003 §7/ADR-007)*
- [x] §8.2 sem tabela para `events` genéricos nem para `dashboards`; sem `projects.public_id` nem `api_credentials.kind = dsn` *(corrigido no README §8.2)*
- [x] §7.8 e §9.2 sem a especificação da ingestão compatível Sentry (fica no ADR-017; resumir no README quando aprovado) *(resumido no README §7.8 e §9.2)*
- [x] §26.4 sem `ADMIN_PORT`, parâmetros de pool da BD, `TELEGRAM_BOT_TOKEN_FILE` e credenciais do WhatsApp *(alinhado no README §26.4 com ADR-020)*
- [x] §5.1 indica `caarlos0/env` mas o código usa parsing manual — decidir e alinhar *(alinhado no README §5.1: parsing manual em stdlib sem dependência externa)*
