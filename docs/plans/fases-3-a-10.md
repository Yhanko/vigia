# Plano de execução das Fases 3 a 10 em paralelo

> Decisão do CEO (2026-12-30): o Gemini faz as Fases 3, 4, 5 e 6 de seguida; outro Claude (Dev B) faz as Fases 7, 8 e 9 e o CTO faz a Fase 10, ao mesmo tempo. No fim, o CTO e o Dev B revêem tudo e corrigem o que não estiver bem feito.
> As tarefas são as do [TASKS.md](../../TASKS.md). Este ficheiro diz quem faz o quê, por que ordem e como não chocar. O go-live e o acesso de clientes continuam bloqueados.

## 1. Quem trabalha onde

| | Gemini | Dev B (outro Claude) | CTO (Claude) |
|---|---|---|---|
| Fases | 3 → 4 → 5 → 6 | 7, 8, 9 (ordem na §4) | 10 |
| Pasta | `vigia/` | `../vigia-dev-b/` (git worktree) | `../vigia-fase-10/` (git worktree) |
| Branch local | `development` | `dev-b` (criada a partir de `development`, **nunca publicada**) | `phase-10` (local) |
| Migrations | `00022` a `00099` | `00100` a `00199` | `00200` em diante |
| ADRs novos | `023` a `029` | `006`, `022` e `030` a `039` | `040` em diante |
| Portas do Compose | as normais | `API_PORT=18080 WEB_PORT=13000 MAILPIT_UI_PORT=18025` e `COMPOSE_PROJECT_NAME=vigia-dev-b` | `API_PORT=28080 WEB_PORT=23000 MAILPIT_UI_PORT=28025` e `COMPOSE_PROJECT_NAME=vigia-fase-10` |

Ninguém faz `git push`. A publicação, a junção de `dev-b` e `phase-10` em `development` e a renumeração das migrations são do CTO.

## 2. Regras para não chocar

1. **Ficheiros partilhados** (`cmd/vigia/main.go`, `internal/platform/config`, `api/openapi.yaml`, `compose*.yaml`, `web/src/App.tsx`, `README.md`, `docs/api/error-catalog.md`): alterações mínimas, sem reformatar nem reordenar o que já lá está. O código de arranque novo vai para ficheiros próprios (`cmd/vigia/fetcher.go`, `cmd/vigia/evaluator.go`, …), com uma só linha no `main.go`.
2. **Código gerado** (`sqlcgen`, `internal/api`, `web/src/api/schema.d.ts`) nunca se resolve à mão num conflito: resolve-se a origem e gera-se de novo.
3. **TASKS.md:** cada um só marca as tarefas das suas fases. O registo `docs/reviews/pendentes-cto.md` é do CTO.
4. **Módulos:** cada um só escreve nos módulos das suas fases. Se precisar de mudar um módulo do outro, pára e pede ao CTO.
5. **Máquina:** há pouca memória. Tudo o que levanta contentores (integração, `docker compose`, load tests, `govulncheck`) corre dentro do mesmo lock, um pacote de cada vez:
   `flock /tmp/vigia-heavy.lock <comando>`
6. **Nunca `git add -A` nem `git add .`:** há 14 ficheiros em `docs/` que aparecem modificados só por fins de linha. Não lhes tocar.
7. O Dev B junta `development` na sua branch (`git merge development`) sempre que o Gemini fechar uma fase.

## 3. Gemini — ordem de trabalho

**Passo 0, antes da Fase 3, porque o Dev B depende dele:**
- `internal/platform/ssrf` completo, com a suite de testes do ADR-012 §3.2 e §6.1 (tarefas SSRF das Fases 5 e 6);
- processo `vigia fetcher` com as filas `collectors` e `checks`, no `compose.yaml` e no `compose.prod.yaml` (ADR-012 §3.1);
- commit com `(PASSO 0)` na mensagem.

**Depois, Fases 3, 4, 5 e 6 pela ordem do TASKS.md.** ADRs que mandam: 007 e 016 (Fase 3), 011 (Fase 4), 012 (Fases 5 e 6). Não é preciso esperar pelo CTO entre fases: no fim de cada uma, um commit `docs(tasks): close phase N` e o relatório do GEMINI.md §5.

**Contrato que a Fase 4 tem de oferecer ao módulo `monitors`** (implementado em `internal/modules/incidents`, dentro da transacção de quem chama):
```go
// Open cria o incidente ou devolve o que já está aberto com a mesma dedup key.
Open(ctx context.Context, tx pgx.Tx, in OpenInput) (incidentID uuid.UUID, created bool, err error)
// Recover regista a recuperação, resolve o incidente aberto, se a política o permitir, e devolve-o (nulo se não havia).
Recover(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, dedupKey string, at time.Time) (incidentID uuid.UUID, err error)
// InMaintenance diz se o âmbito está numa janela de manutenção nesse instante.
InMaintenance(ctx context.Context, tx pgx.Tx, scope Scope, at time.Time) (bool, error)
```
`OpenInput`: `OrganizationID`, `ProjectID`, `EnvironmentID` (opcional), `SourceType` (`alert_rule`, `monitor`, `issue`, `platform`), `SourceID`, `DedupKey`, `Title`, `Severity`, `OccurredAt`. Se o Gemini precisar de tipos diferentes dos que o projecto já usa (por exemplo `TenantID`), mantém os nomes e a semântica.

**O que não faz:** SMS (sem decisão do CEO) e a UI das Fases 3, 4 e 6 (é da Fase 7). A UI do Web Push (service worker) é da Fase 5 e faz.

## 4. Dev B — ordem de trabalho

1. **Fase 8, parte independente:** OpenTelemetry e métricas da §14.1, runbooks da §14.5 e §14.6, export/delete e retenção, PgBouncer e limites de pool, resiliência, `pprof` e benchmarks do que já existe, quotas da §17.1 dos recursos já existentes.
2. **ADR-006 (OpenTelemetry) e ADR-022 (modelo de logs e traces):** escrever como "Proposto" cedo, para o CTO os aprovar antes do passo 4. Os logs e spans seguem o padrão do ADR-003 §7: hypertable com RLS, chunks em schema privado, sem columnstore nem continuous aggregate.
3. **Fase 7, backend**, assim que o PASSO 0 estiver em `development`: monitores só pelo `ssrf`, na fila `checks` do `fetcher`. O módulo `monitors` define do seu lado a interface do contrato da §3 e usa um duplo nos testes até a Fase 4 chegar. Dashboards: persistência com configuração versionada.
4. **Fase 9**, depois de os ADR-006 e ADR-022 estarem aceites.
5. **Fase 7, UI:** o que já tiver API primeiro. Métricas, alertas de métricas, incidentes e silences depois de juntar as Fases 3 e 4 do Gemini.
6. **Fase 8, parte final**, só com as Fases 3 a 7 juntas: revisão integral do isolamento de tenants, quotas dos recursos novos, DAST local, load test e checklist §22.

**A Fase 10 é do CTO:** SSO (ADR-040), Slack e Teams (ADR-041), agente de host (ADR-042) e critérios dos itens condicionais (ADR-043).

O que depender de VPS, de contas externas ou de parecer jurídico fica `[~]` com nota do que falta. Nunca `[x]`.

## 5. Qualidade exigida aos dois

- Security Gate e Definition of Done do TASKS.md em cada tarefa. `[x]` só com testes que falham sem a correcção ou funcionalidade.
- Cada tabela nova com dados de clientes: `organization_id`, RLS `ENABLE` + `FORCE`, política, e teste cross-tenant com ligação `vigia_app`.
- Todas as migrations com `Down` testado.
- Antes de fechar uma fase: `gofmt -l .`, `go vet ./...`, `golangci-lint run ./...`, `go test -race ./...`, integração completa, `govulncheck ./...`, `gitleaks`, testes do `web/`, geração de código sem diferenças, e o Trivy do `ci.yml` nas três imagens. O relatório diz o que correu, o resultado, e o que **não** correu.
- Sem segredos, sem dados reais de clientes: o repositório é público.
- Uma dúvida que não bloqueia fica registada no relatório com a opção escolhida. Uma que mexe em segurança, contratos públicos ou dinheiro pára essa tarefa e avança-se para a seguinte.

## 6. Fim: junção e revisão

1. Só depois de o Gemini e o Dev B terminarem, o CTO junta `dev-b` e `phase-10` em `development`, renumera as migrations para uma sequência única e corre tudo de novo.
2. **Revisão cruzada:** o Dev B revê as Fases 3 a 6 e a 10; o CTO revê as Fases 7 a 9 e faz a revisão de segurança dedicada da Fase 6. Ninguém aprova o próprio trabalho.
3. As falhas entram em `docs/reviews/pendentes-cto.md`. Cada revisor corrige as que encontrou, com teste de regressão, e o outro confirma.
4. CI verde em `development`, depois `staging` e `main`, por fast-forward e só pelo CTO.
5. **Limpeza, só com as três branches verdes:** cada um confirma que a sua pasta não tem trabalho por gravar e que a branch está contida em `development`, e só então a apaga com `git worktree remove` e `git branch -d` (nunca `-D` nem `--force`). O Dev B apaga `dev-b`, o CTO apaga `phase-10`. O Gemini trabalha directamente em `development`, que **não se apaga**.
