# Limitações conhecidas do Vigia (MVP)

> Documentação pública. O Vigia é, nesta versão, **error tracking com alertas e notificações por email, Telegram e WhatsApp**. Esta página diz o que os SDKs Sentry enviam e o Vigia **não** usa, e os limites do plano do beta. Fonte técnica: ADR-017 (protocolo) e ADR-009 (limites).

## 1. O que não existe no MVP

Estes dados são **aceites com `200` e descartados**, para que o SDK não fique a repetir envios nem a encher logs com erros. Não contam para a quota.

| Funcionalidade do Sentry | No Vigia |
|---|---|
| Performance / tracing (`transaction`, `span`) | Descartados quando vêm dos SDKs Sentry. Traces entram por OpenTelemetry: [enviar logs e traces](enviar-logs-e-traces.md). |
| Session Replay (`replay_*`) | Não existe. |
| Profiling (`profile`, `profile_chunk`) | Não existe. |
| Release health / sessões (`session`, `sessions`) | Não existe. |
| Anexos e minidumps (`attachment`) | Descartados, incluindo crashes nativos. |
| Cron monitors (`check_in`) | Não existe. |
| User Feedback (`feedback`, `user_report`) | Não existe. |
| Logs e métricas do SDK (`log`, `otel_log`, `statsd`, `metric_buckets`) | Descartados. Logs entram por OpenTelemetry ou em JSON simples: [enviar logs e traces](enviar-logs-e-traces.md). |

Para estas categorias, cada resposta leva `X-Sentry-Rate-Limits: 3600:transaction;span;session;replay;profile;…:project:unsupported`, e os SDKs param de as enviar durante uma hora.

**Também não existe no MVP:** a API web do Sentry (`/api/0/` para issues, projectos, etc.), integrações de terceiros (Slack, Jira, GitHub), incidentes com timeline, webhooks de saída e notificações push. Só a parte `/api/0/` de upload de source maps é suportada.

## 2. Limites do plano do beta

| Limite | Valor | Ao exceder |
|---|---|---|
| Eventos de erro | 20 000 por dia e 100 000 por mês (UTC) | `429` até ao dia/mês seguinte |
| Ritmo | 600 eventos/min por DSN, 1 000/min por organização | `429` com `Retry-After` |
| Logs e spans | 50 000 de cada por dia; 5 000 registos/min por organização; 7 dias de conservação | `429` com `Retry-After` |
| Projectos activos | 10 | criação recusada |
| Mensagens WhatsApp | 200 por mês | o alerta segue por email |
| Notificações | 10 por hora por destino | as restantes entram num resumo |
| Source maps | 1 GiB por organização | upload recusado |

## 3. Limites por evento

| Limite | Valor |
|---|---|
| Pedido comprimido / descomprimido | 1 MiB / 10 MiB (`413`) |
| Evento | 1 MiB recebido, 256 KiB guardado (o excesso é truncado: `extra`, depois breadcrumbs, depois contexto das frames) |
| Excepções encadeadas | 10 (as mais recentes) |
| Frames por stack trace | 250 (as 50 mais externas e as 200 mais internas) |
| Breadcrumbs | 100 (os mais recentes) |
| Tags | 50; chave até 32 caracteres, valor até 200 |
| Mensagem / valor da excepção | 8 KiB |

Um evento truncado fica marcado no ecrã do issue.

## 4. Agrupamento

O agrupamento é próprio do Vigia (versão `v1`): tipo da excepção e frames da aplicação, sem números de linha. O mesmo erro em linhas ou builds diferentes fica no mesmo issue. O `fingerprint` enviado pelo SDK é respeitado. Pode haver diferenças pontuais face ao agrupamento do Sentry; não há fusão nem divisão manual de issues no MVP.

## 5. Retenção

| Dado | Retenção |
|---|---|
| Eventos de cada issue | 30 dias |
| Issues | até 90 dias depois do último evento |
| Histórico de notificações | 90 dias |
| Source maps | 90 dias sem uso |

## 6. SDKs suportados

Testados automaticamente na versão mínima abaixo (matriz de compatibilidade do Vigia). Versões mais antigas podem funcionar mas não são suportadas.

| Plataforma | SDK | Versão mínima |
|---|---|---|
| Node.js | `@sentry/node` | 8.0 |
| Browser / React / Vue | `@sentry/browser`, `@sentry/react`, `@sentry/vue` | 8.0 |
| Python | `sentry-sdk` | 2.0 |
| PHP / Laravel | `sentry/sentry`, `sentry/sentry-laravel` | 4.0 |
| Java / Spring Boot | `io.sentry:sentry`, `sentry-spring-boot` | 7.0 |
| .NET / ASP.NET Core | `Sentry`, `Sentry.AspNetCore` | 4.0 |
| Go | `sentry-go` | 0.27 |

React Native e Flutter estão na lista do ADR-017 mas ainda não entram na matriz automática.

## 7. Entrega de notificações

"Enviado" quer dizer que o fornecedor (servidor de email, Telegram, WhatsApp) aceitou a mensagem. Nenhum fornecedor garante a entrega no telemóvel ou na caixa de correio; por isso cada alerta tem histórico com o estado de cada envio.
