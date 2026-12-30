# ADR-006: Ingestão OpenTelemetry (logs e traces por OTLP)

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** Dev B
- **Revisão CTO:** Aceite em 2026-12-30 (comunicado pelo CEO)
- **Fase bloqueada:** Antes da Fase 9
- **Referências:** README §7.1, §7.9, §9.2, §17.1; TASKS Fase 9; ADR-004, ADR-005, ADR-009, ADR-017, ADR-022

---

## 1. Contexto

A Fase 9 recebe logs e traces. O OpenTelemetry é o formato que as linguagens do mercado já exportam, por isso não faz sentido inventar um protocolo nosso. Falta decidir por onde entra, como se autentica, que limites tem e o que responde a um exportador que repete pedidos sozinho.

Factos que pesam:

- Os exportadores OTLP mandam por omissão lotes de **até 512** spans ou logs. O nosso limite geral é de 500 itens por pedido (`INGEST_MAX_BATCH_ITEMS`): com ele, um SDK com a configuração de origem falharia sempre que tivesse carga.
- Num cliente HTTP, a especificação OTLP só manda repetir com `429`, `502`, `503` e `504`. Qualquer outro erro faz o cliente deitar o lote fora.
- Um span ou log OTLP não traz um identificador de entrega. Uma resposta perdida leva a repetir o pedido inteiro.
- A fila está no PostgreSQL (ADR-004): um pedido OTLP pode ter 10 MiB descomprimidos, grande demais para uma linha de `river_job`.
- As dependências necessárias (`go.opentelemetry.io/proto/otlp` e `protobuf`) já estão no `go.mod`, por causa do tracing interno da Fase 8.

## 2. Alternativas consideradas

### Opção A — OTLP/HTTP na própria `api` (escolhida)
- **Prós:** mesma porta, TLS, proxy, rate limit e autenticação da ingestão actual; funciona através de proxies de empresa; os tipos vêm da biblioteca oficial.
- **Contras:** um pouco mais de CPU por pedido do que gRPC.

### Opção B — OTLP/gRPC
- **Prós:** é a omissão de alguns SDKs.
- **Contras:** outra porta pública, outro caminho no proxy e uma segunda cadeia de autenticação e limites para manter igual à primeira. Todos os SDKs oficiais sabem usar HTTP. **Rejeitada**; reavaliar se um cliente não puder usar HTTP.

### Opção C — OpenTelemetry Collector à frente do Vigia
- **Prós:** traz recepção gRPC, *batching* e *tail sampling*.
- **Contras:** mais um processo com memória própria no VPS, e que não conhece as nossas chaves, quotas nem tenants: teria de confiar em cabeçalhos entre serviços. **Rejeitada** no nosso lado. O cliente pode ter o collector dele a exportar para nós.

### Opção D — Só um JSON nosso (`/ingest/logs`)
- **Contras:** obriga a escrever um exportador por linguagem. **Rejeitada como única entrada**; fica como entrada simples para quem não usa OpenTelemetry (§3.1).

## 3. Decisão

### 3.1 Endpoints

| Rota | Conteúdo |
|---|---|
| `POST /api/v1/ingest/otel/v1/traces` | `ExportTraceServiceRequest` |
| `POST /api/v1/ingest/otel/v1/logs` | `ExportLogsServiceRequest` |
| `POST /api/v1/ingest/logs` | JSON simples, até 500 logs; mesmo modelo e mesmo caminho interno |

- O cliente configura `OTEL_EXPORTER_OTLP_ENDPOINT=https://<host>/api/v1/ingest/otel` e o SDK acrescenta `/v1/traces` e `/v1/logs`.
- Aceita `application/x-protobuf` e `application/json`, com `gzip` ou sem compressão. Outro tipo: `415`. A resposta vem no formato do pedido.
- **Métricas OTLP ficam de fora:** `/v1/metrics` não existe e responde `404`. O ADR-007 só aceita `gauge` e `counter` delta, e os SDKs exportam por omissão contadores cumulativos e histogramas; convertê-los é outra decisão. A documentação diz para usar `OTEL_METRICS_EXPORTER=none`.
- Itens `transaction`, `span` e `log` dos SDKs Sentry **continuam descartados** como no ADR-017 §3.5. Aceitá-los multiplica o volume de clientes que hoje só mandam erros, sem que o tenham pedido. Reavaliar com procura real.

### 3.2 Autenticação
- Só chaves `vg_ing_` com scope de ingestão (ADR-005), em `Authorization: Bearer` ou `X-Vigia-Key`. Organização, projecto e ambiente vêm **sempre da credencial**; atributos como `deployment.environment` são dados e nunca escolhem o destino.
- Chaves DSN não servem aqui: são públicas. Sem CORS, portanto sem browsers.

### 3.3 Limites por pedido
- 1 MiB comprimido e 10 MiB descomprimido, com leitura limitada durante a descompressão.
- **Até 2 000 registos por pedido** nas rotas OTLP (variável própria, `OTLP_MAX_BATCH_ITEMS`). Acima: `413`.
- Por registo: até 64 atributos, chave até 128 caracteres, valor até 4 KiB, corpo do log até 16 KiB, profundidade até 6, e até 32 eventos por span. O excesso é cortado e contado em `dropped_attributes`; o registo não se perde.
- Tempo aceite: de 24 h atrás a 5 min à frente, como nas métricas. Fora disso o registo é rejeitado.
- `trace_id` com 16 bytes e `span_id` com 8, ambos diferentes de zero. Num span são obrigatórios; num log são opcionais e, se inválidos, ficam vazios.

### 3.4 Respostas

| Situação | Resposta |
|---|---|
| tudo aceite | `200` com corpo OTLP vazio |
| parte rejeitada | `200` com `partial_success` (número de rejeitados e motivo, sem conteúdo do cliente) |
| corpo inválido | `400` |
| chave inválida / sem scope | `401` / `403` |
| rate limit, quota ou fila cheia | `429` com `Retry-After` |
| Redis ou PostgreSQL indisponível | `503` com `Retry-After` |

- Nas rotas OTLP o corpo do erro é um `google.rpc.Status`, como manda a especificação. `/ingest/logs` usa o envelope de erro normal e `202`.
- Com a **quota diária** esgotada também se responde `429`: o cliente repete com espera crescente e desiste sozinho.

### 3.5 Processamento
1. Autenticar, aplicar rate limit e quota, e só depois ler o corpo.
2. Descodificar, validar e **redigir** com `internal/platform/redaction`: corpo, atributos do recurso, do registo e dos eventos, e nome do span. Nada entra na fila sem passar por aqui.
3. Dividir em jobs `ProcessLogs` e `ProcessSpans` de **até 500 registos ou 512 KiB**, inseridos numa só transacção: o pedido entra inteiro ou não entra.
4. O `worker` grava em lote dentro de `WithTenantTx`.

**Repetições:**
- O job leva um identificador para cada registo, criado na `api`. A chave primária das tabelas e `ON CONFLICT DO NOTHING` fazem com que correr o job duas vezes não duplique nada (ADR-004 §3.3).
- Um pedido repetido pelo cliente é reconhecido pelo hash do corpo com a credencial (`SET NX`, 10 minutos) e responde `200` sem voltar a gravar nem a contar. Se o enfileirar falhar, a chave é apagada para o cliente poder repetir.
- Um cliente que reagrupe os registos antes de repetir pode duplicar logs. É aceite. Os spans não duplicam: a chave deles vem de `trace_id` + `span_id`.

Os jobs usam a fila **`telemetry`**, nova, no `worker`, com concorrência 4. Assim uma rajada de logs não atrasa erros nem métricas, que ficam na fila `ingest`. O *backpressure* mede-se por fila.

### 3.6 Amostragem
- A decisão principal é do cliente (*head sampling*), com a configuração normal do SDK.
- No servidor há uma percentagem por projecto (100 % por omissão), aplicada por **hash do `trace_id`**: o mesmo trace tem a mesma resposta em todos os serviços e pedidos. Spans com estado de erro ficam sempre, e o trace é mostrado como parcial.
- Spans deixados fora da amostra não aparecem em `partial_success`: são uma escolha do projecto, não um erro. Contam-se à parte na utilização.
- *Tail sampling* fica de fora: obriga a guardar todos os spans em memória até o trace acabar.

### 3.7 Quotas (valores propostos, a confirmar pelo CEO)

| Recurso | Limite no plano `beta` |
|---|---|
| Logs aceites | 50 000 por dia, por organização |
| Spans aceites | 50 000 por dia, por organização |
| Ritmo | 5 000 registos por minuto, por organização |

Contadores e respostas seguem o ADR-009 §3.3. Só contam registos aceites.

## 4. Consequências

### Positivas
- Um cliente com OpenTelemetry liga-se com duas variáveis de ambiente e nenhum código nosso.
- Uma só autenticação e uma só cadeia de limites para toda a ingestão.

### Negativas / Trade-offs aceites
- Quem usa OTLP/gRPC tem de mudar o protocolo do exportador.
- Sem métricas OTLP e sem spans dos SDKs Sentry nesta fase.
- Logs podem duplicar no caso raro descrito em §3.5.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Logs trazem segredos e dados pessoais em texto livre | Alta / Alto | redacção obrigatória antes da fila, retenção curta (ADR-022), testes com segredos plantados em todos os campos |
| Protobuf feito para esgotar memória | Média / Alto | limites de bytes antes de descodificar, limites de contagem e profundidade depois, *fuzzing* do descodificador |
| Um cliente enche a fila ou o disco | Média / Alto | quota, ritmo por minuto, fila separada, *backpressure* |
| Actualização da biblioteca OTLP muda tipos | Baixa / Médio | só o pacote de descodificação conhece os tipos OTLP; o resto usa os nossos |

## 6. Validação / Protótipo / Benchmark

Para fechar a Fase 9:
1. Exportador oficial de Go, com a configuração de origem, a enviar traces e logs contra a `api` real; payloads gravados de outros dois SDKs como *fixtures*.
2. Testes de cada linha da tabela do §3.4, incluindo repetição do mesmo pedido e do mesmo job.
3. Teste cross-tenant e teste de redacção em todos os campos de texto.
4. *Fuzzing* dos dois descodificadores.
5. Carga local: 1 000 registos por segundo durante 1 minuto, sem atraso visível na fila `ingest`.

**Sinais para rever:** pedidos de gRPC ou métricas OTLP por clientes; mais de 1 % dos pedidos com `413`; atraso da fila `telemetry` acima de 1 minuto.
