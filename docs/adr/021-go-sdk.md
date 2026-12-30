# ADR-021: SDK Go Próprio (`sdks/go`) — Âmbito, Protocolo e Isolamento

- **Estado:** Proposto (aguarda revisão do CTO)
- **Data:** 2026-12-29
- **Responsável:** CEO (decisão de produto, pergunta 12 em 2026-11-26); Desenvolvedor (Gemini) (desenho e implementação)
- **Revisão CTO:** Pendente
- **Fase bloqueada:** TASKS 2.10 (SDK Go próprio)
- **Referências:** README §19.0, §19.2; TASKS 2.10; ADR-013, ADR-017; `docs/decisions/perguntas-ceo.md` (pergunta 12)

---

## 1. Contexto

No MVP (Fase 2), todos os clientes — incluindo aplicações Go — podem enviar erros para o Vigia usando os SDKs oficiais Sentry (`sentry-go`, licença MIT) bastando trocar o DSN (ADR-017). Contudo, por decisão de produto do CEO (`perguntas-ceo.md` #12), o Vigia oferece também um **SDK Go próprio** em `sdks/go/` (`github.com/Yhanko/vigia/sdks/go`) logo a seguir ao núcleo do MVP.

Precisamos de fixar:
1. O âmbito inicial do SDK Go (o que entra agora vs o que entra na Fase 3);
2. O protocolo de transporte e compatibilidade com a ingestão existente (2.2);
3. O que o distingue objectivamente do `sentry-go` para justificar a sua manutenção;
4. Como é isolado, testado e publicado com versionamento semântico no monorepo.

---

## 2. Alternativas consideradas

### Opção A — Wrapper fino sobre `sentry-go`
- **Prós:** menos código inicial.
- **Contras:** herda todas as dependências transitivas e o peso do `sentry-go`, não oferece redacção local activa por defeito para os padrões do Vigia (chaves `vg_ing_`/`vg_cli_`, cartões Luhn, headers sensíveis) e acopla a evolução futura de métricas (Fase 3) ao ciclo de releases do `sentry-go`. **Rejeitada.**

### Opção B — Módulo Go próprio, zero dependências externas, protocolo envelope ADR-017 (escolhida)
- **Prós:**
  - **Zero dependências fora da stdlib do Go:** impacto mínimo no binário do cliente e superfície nula de cadeia de fornecimento.
  - **Compatível de raiz com a ingestão da 2.2 (ADR-017):** envia envelopes comprimidos em `gzip` para `POST /api/<project_id>/envelope/` com `X-Sentry-Auth`, pelo que funciona imediatamente sem novos endpoints no servidor.
  - **Privacidade por defeito no cliente:** redacção local antes de qualquer byte sair da máquina do cliente (passwords, tokens Bearer/Basic, chaves Vigia, cartões Luhn, query strings sensíveis, sem capturar body HTTP nem `Authorization`/`Cookie`).
  - **Resiliência estrita:** fila limitada em memória, não-bloqueante, batching, backoff exponencial com jitter, respeito nativo por `429` + `X-Sentry-Rate-Limits` + `Retry-After`, e recuperação de panics interna para nunca derrubar a aplicação do cliente.
  - **Preparado para a Fase 3:** a interface `Client` e o modelo de transporte extensível (SOLID) permitem adicionar `Metric(...)` quando a ingestão de métricas da Fase 3 existir, sem quebrar a API pública `v0.x`/`v1.x`.
- **Contras:** exige manutenção própria da captura de stack traces e testes de contrato contínuos contra a ingestão do Vigia.

---

## 3. Decisão

### 3.1 Módulo independente e versionamento semântico
- Vive em `sdks/go/` com o seu próprio `go.mod` (`module github.com/Yhanko/vigia/sdks/go`), **zero dependências externas** e **zero imports de `internal/`** do servidor.
- Publicado por tags Git com prefixo de sub-módulo Go: `sdks/go/vX.Y.Z` (ex.: `sdks/go/v0.1.0` → `v1.0.0` após validação em produção).

### 3.2 Âmbito inicial (Fase 2.10) vs evolução (Fase 3)
- **Incluído agora (2.10):**
  - `Init(dsn, opts...)` e `NewClient(dsn, opts...)` (injecção de dependências explícita, sem obrigar estado global);
  - `CaptureException(err, opts...)` com captura automática de stack trace (`runtime.CallersFrames`) filtrando frames do próprio SDK, tratamento seguro de `error` nulo com tipo, snapshot/serialização imediata dos extras na goroutine do chamador e `recover()` em todo o caminho de captura (CTO #82);
  - `CaptureMessage(msg, level, opts...)`;
  - `Recover(next http.Handler) http.Handler` — middleware `net/http` que recupera panics, captura contexto HTTP sanitizado (sem body, sem cookies/Authorization), responde `500` genérico sem expor stack trace quando a resposta ainda não começou, e relança `http.ErrAbortHandler` se os headers/corpo já tiverem começado a ser escritos (CTO #84);
  - `Flush(timeout)` e `Close(timeout)` graciosos sem fugas de goroutines.
- **Reservado para a Fase 3 (não implementar ainda):** emissão de métricas (`Counter`/`Gauge`) para `/api/v1/ingest/metrics`.

### 3.3 Protocolo e garantias operacionais
- **Protocolo:** Sentry Envelope v7 (`ADR-017`): `POST /api/<public_id>/envelope/`, `Content-Type: application/x-sentry-envelope`, `Content-Encoding: gzip`, `X-Sentry-Auth: Sentry sentry_version=7, sentry_key=<key>, sentry_client=vigia.go/<version>`.
- **Batching e divisão automática acima de 900 KiB (CTO #84):** agrupa múltiplos itens `event` num envelope (até 20 itens por lote) e divide automaticamente lotes cujo payload descomprimido ultrapasse 900 KiB em vários envelopes, sem truncar silenciosamente; qualquer evento individual que ultrapasse 900 KiB ou não seja serializável é contabilizado explicitamente em `DroppedCount()`.
- **Isolamento contra crashes (CTO #82):** valores passados em `WithExtra` e `Breadcrumb.Data` (incluindo mapas, slices, structs e `http.Header`) são copiados e serializados no momento da captura na goroutine do chamador (eliminando data races e `concurrent map iteration and map write`), toda a captura é protegida por `recover()`, e cada lote no worker é isolado por `recover()` para um panic num `Transport` nunca terminar o worker.
- **Redacção local (CTO #83, #88, #89, #93):** `DefaultScrubber` redige URLs com credenciais embutidas na autoridade (`postgres://user:pass@host`, `redis://`, `mysql://`, `amqp://`), incluindo passwords com `#`, `%` ou `/` (ex.: base64 em `postgres://user:ab/cd@db:5432/x`), preservando intactos URLs normais com `@` no caminho (`https://app.ao/@joao/posts`, `https://registry.npmjs.org/@scope/pkg?x=1`) bem como o domínio e o caminho quando `@` aparece na query (`https://app.ao/perfil?email=a@b.com&id=5`); redige ainda URLs codificados dentro de parâmetros de query (`?next=postgres%3A%2F%2Fu%3Ahunter2%40db%2Fx`) com profundidade estritamente limitada (`maxURLScrubDepth = 2`, sem recursão livre nem risco de *stack overflow*), atribuições em texto livre incluindo chaves prefixadas (`password=...`, `DB_PASSWORD=...`, `POSTGRES_PASSWORD=...`, `APP_SECRET=...`, `passwd=...`, `pwd=...`, `?token=...`, `secret=...`, `api_key=...`), Bearer/Basic, chaves `vg_ing_`/`vg_cli_`, cartões Luhn, structs e `http.Header` em `WithExtra`; chaves curtas (`pin`, `nif`, `bi`, `cvv`, `cvc`, `ssn`, `pwd`) são comparadas por palavra inteira para não apagar falsos positivos como `shipping_id`, `mapping`, `manifest` e `significant`.
- **Fila limitada e não-bloqueante:** canal com capacidade limitada (default `100`); em saturação descarta novos eventos e incrementa contador interno (`DroppedCount()`), nunca bloqueando o request path do cliente.
- **Rate limits e retries:** respeita `429` com `X-Sentry-Rate-Limits` e `Retry-After` (pausa envio até ao fim da janela); tenta novamente erros `5xx` e falhas transitórias de rede com backoff exponencial + jitter (máximo 3 tentativas); descarta imediatamente erros `4xx` permanentes (excepto `429`).
- **Segurança no transporte:** cliente HTTP dedicado com timeouts explícitos e **sem seguir redireccionamentos** (impede fuga de `X-Sentry-Auth` para outro host).

---

## 4. Consequências

### Positivas
- Os clientes Go ganham uma opção ultra-leve, auditável, com zero dependências externas e redacção local activa por defeito.
- O `sentry-go` continua 100 % suportado para quem já o utiliza ou precisa de integrações de frameworks de terceiros.

### Negativas / Trade-offs aceites
- Não inclui integrações prontas de dezenas de frameworks (Gin, Echo, Fiber, etc.) no início — cobre `net/http` da stdlib, compatível com a maioria dos routers Go.

---

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| SDK bloquear ou causar panic na aplicação do cliente | Baixa / Crítico | Envio estritamente assíncrono em fila limitada não-bloqueante; `recover()` interno no worker; timeouts explícitos; testes de resiliência sob lentidão/indisponibilidade |
| Desalinhamento entre o formato de envelope do SDK e a ingestão do servidor | Média / Alto | Teste de contrato automatizado contra o `ingestion.Handler` e `issues.ComputeGrouping` reais no CI |
| Fuga de segredos ou PII antes de sair da rede do cliente | Baixa / Alto | `DefaultScrubber` activo por defeito (chaves sensíveis, Bearer/Basic, chaves Vigia, cartões Luhn, query strings, sem request body) com testes negativos |

---

## 6. Validação

- Testes unitários, de redacção (partilhando a mesma tabela de casos do servidor, incluindo URLs normais com `@` intactos, passwords com `/` e URLs codificados em query — CTO #83/#85/#89/#93), fuzzing (`FuzzScrubText` no SDK e no servidor com corrida curta no CI — CTO #88), isolamento contra panics/corridas (`-race`), divisão de lotes > 900 KiB e resiliência (servidor em baixo, lento, `5xx`, `429` + `X-Sentry-Rate-Limits`) dentro de `sdks/go`, corridos no CI em Go 1.24 (versão mínima declarada no `go.mod`) e na versão actual do servidor, juntamente com `golangci-lint` e `govulncheck` (CTO #84).
- Teste de contrato contra o pipeline real de ingestão e agrupamento (`tests/contract/gosdk/`), garantindo que 2 erros iguais agrupam no mesmo fingerprint e 1 erro distinto cria fingerprint separado, com stack trace `in_app` preservado e PII redigida.
