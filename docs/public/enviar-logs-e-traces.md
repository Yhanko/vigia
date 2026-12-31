# Enviar logs e traces

> Documentação pública. O Vigia recebe logs e traces dos **SDKs oficiais OpenTelemetry** por OTLP/HTTP, e logs em JSON simples de qualquer linguagem. Não há SDK nosso para instalar.

## 1. Criar a chave

Em **Credenciais**, crie uma credencial do tipo **ingestão** (`vg_ing_…`). É **secreta**: guarde-a numa variável de ambiente do servidor e nunca a ponha num browser ou numa aplicação móvel. O DSN não serve aqui.

O projecto e o ambiente vêm sempre da chave. O atributo `deployment.environment` é guardado, mas não escolhe o destino.

## 2. Configurar o SDK OpenTelemetry

```dotenv
OTEL_EXPORTER_OTLP_ENDPOINT=https://<host-do-vigia>/api/v1/ingest/otel
OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<chave vg_ing_>
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
OTEL_SERVICE_NAME=loja
OTEL_METRICS_EXPORTER=none
```

- O protocolo tem de ser `http/protobuf` ou `http/json`. **gRPC não é suportado.**
- As métricas OTLP não são aceites (`404`), daí `OTEL_METRICS_EXPORTER=none`.
- Testado com os SDKs oficiais de Go, Python e Node.js.

## 3. Ou enviar logs em JSON simples

```bash
curl https://<host-do-vigia>/api/v1/ingest/logs \
  -H "Authorization: Bearer $VIGIA_KEY" -H "Content-Type: application/json" \
  -d '{"service":"loja","logs":[{"level":"error","message":"pagamento recusado","attributes":{"pedido":"123"}}]}'
```

Campos de cada log: `message`, `level` (`trace`, `debug`, `info`, `warn`, `error`, `fatal`), `timestamp` (RFC 3339; sem ele vale a hora de chegada), `service`, `traceId`, `spanId` e `attributes`. Até 500 logs por pedido. A resposta é `202` com `{"accepted":1,"rejected":0}`.

## 4. Limites

| Limite | Valor |
|---|---|
| Logs guardados | 50 000 por dia e por organização |
| Spans guardados | 50 000 por dia e por organização |
| Ritmo | 5 000 registos por minuto e por organização |
| Pedido | 2 000 registos (500 em JSON simples), 1 MiB comprimido, 10 MiB descomprimido |
| Por registo | 64 atributos, chave até 128 caracteres, valor até 4 KiB, corpo do log até 16 KiB, 32 eventos por span |
| Hora do registo | de 24 h atrás a 5 min à frente |
| Conservação | 7 dias |

O que passa dos limites **de um registo** é cortado, e o registo mostra quantos atributos perdeu. Um registo com hora fora do intervalo, ou um span sem `trace_id` e `span_id` válidos, é rejeitado e contado em `partial_success`.

| Resposta | O que fazer |
|---|---|
| `401` / `403` | confirmar a chave: tem de ser `vg_ing_`, activa e deste projecto |
| `413` | enviar menos registos de cada vez |
| `429` / `503` | nada: os SDKs esperam o tempo de `Retry-After` e repetem |

Um pedido repetido sem alterações dentro de 10 minutos não duplica dados.

## 5. Amostragem

Prefira amostrar no SDK (`OTEL_TRACES_SAMPLER=parentbased_traceidratio`). No Vigia pode ainda escolher a percentagem de traces guardados por projecto, em **Logs e traces → Traces**. Spans com erro são sempre guardados, pelo que um trace pode aparecer incompleto.

## 6. Dados sensíveis

Antes de guardar, o Vigia remove passwords, tokens, chaves, cartões e documentos que reconhece, e encurta os endereços IP. **Nenhum filtro reconhece tudo:** não escreva dados pessoais ou segredos nos logs.

## 7. Ligar erros a traces

Os SDKs Sentry já enviam o `trace_id` com cada erro. Quando o mesmo trace também chega por OpenTelemetry, o issue mostra **Ver trace deste evento**.
