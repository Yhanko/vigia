# ADR-011: Tempo Real por SSE (autenticação, fan-out e retoma)

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-12-30)
- **Fase bloqueada:** Antes da Fase 4
- **Referências:** README §7.6, §7.7, §9.2, §10.4, §10.5; TASKS Fase 4; ADR-004, ADR-005, ADR-008

---

## 1. Contexto

A Fase 4 mostra incidentes, alertas e notificações na UI sem recarregar a página. O `EventSource` do browser não envia headers, pode haver várias réplicas da `api`, e o servidor HTTP tem um `WriteTimeout` global de 15 s que cortaria qualquer stream. O Redis tem 256 MB com `noeviction`: o que lá se guardar tem de ter limite.

## 2. Alternativas consideradas

### Opção A — SSE com ticket de uso único, Redis Streams para retoma e Pub/Sub para fan-out (escolhida)
- **Prós:** HTTP normal, passa em qualquer proxy; só precisamos do sentido servidor → cliente; retoma nativa por `Last-Event-ID`.
- **Contras:** o ticket é de uso único, por isso a religação automática do `EventSource` não serve e o cliente tem de pedir outro.

### Opção B — WebSocket
- **Contras:** bidireccional sem necessidade, protecção de `Origin` própria, mais estado e mais código. **Rejeitada**; rever só se surgir uma necessidade bidireccional.

### Opção C — Só polling
- **Contras:** atraso e carga proporcional ao número de separadores abertos. **Rejeitada** como mecanismo principal; fica como rede de segurança (§3.3).

## 3. Decisão

### 3.1 Autenticação
- **Browser:** `POST /api/v1/stream/ticket` (sessão + CSRF, `organizationId` no corpo, membership activa verificada) devolve um ticket de 256 bits do CSPRNG, válido **30 s** e de **uso único**. O Redis guarda só o SHA-256 do ticket, com `user_id`, `session_id` e `organization_id`; o consumo é `GETDEL`, atómico. O stream abre com `GET /api/v1/stream?ticket=…`.
- **Máquina-a-máquina:** `GET /api/v1/stream` com `Authorization: Bearer vg_cli_…` (scope de leitura). Recebe só eventos do projecto e ambiente da credencial, nunca notificações in-app de utilizadores.
- Uma `vg_cli_`, sessão ou outro token de longa duração na query é recusado com `400`. O valor de `ticket` nunca aparece em logs da `api`, do nginx ou do Caddy.
- O ticket e a organização vêm sempre do servidor. Um `organizationId` na query do stream é ignorado como fonte de autorização.

### 3.2 Revalidação e limites
- **De 60 em 60 s**, por ligação: sessão válida, membership activa, permissão de leitura, ou credencial não revogada nem expirada. Se falhar, `event: unauthorized` e fecho. Cada evento é filtrado pela permissão e, quando tem `user_id`, só vai para esse utilizador.
- Máximo de **5 ligações por utilizador**, **5 por credencial** e **100 por organização**; excedido → `429` com `Retry-After`. A contagem usa um `ZSET` em Redis com lease renovado no heartbeat, para que um processo morto não deixe lugares ocupados.
- Duração máxima de **1 h** por ligação, com variação aleatória de até 5 min, seguida de `event: reconnect`.
- Sem Redis, `/stream` e `/stream/ticket` respondem `503` com `Retry-After`.

### 3.3 Eventos, fan-out e retoma
- Cada evento é acrescentado a um Redis Stream por organização, `org:<id>:stream` (`MAXLEN ~ 500`, TTL de 1 h), e anunciado por Pub/Sub em `org:<id>:events`. O `id:` do SSE é o ID do Redis Stream.
- **Payload ≤ 1 KiB, sem dados sensíveis:** `type`, `resourceId`, `projectId`, `environmentId`, `severity`, `status`, `occurredAt`. O cliente vai buscar o detalhe à API, que aplica as permissões.
- **Tipos V1:** `incident.created`, `incident.updated`, `alert.state_changed`, `notification.created`.
- Publica-se **depois do commit**, em regime best-effort. A fonte de verdade é sempre a API: a UI volta a pedir as listas ao ligar, ao receber `event: reset` e, enquanto o stream estiver em baixo, a cada 60 s.
- **Retoma:** `Last-Event-ID` (header ou `lastEventId` na query, formato validado). A ordem é obrigatória: subscrever, guardar em buffer, ler o Stream com `XRANGE`, e só depois emitir o buffer sem repetir IDs. Se o ID pedido já não existir, enviar `event: reset`.
- Cada processo usa **uma** ligação Pub/Sub, com subscrições contadas por organização; nunca uma ligação Redis por cliente.

### 3.4 Transporte
- `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no`, sem compressão. O nginx do `web/` precisa de `proxy_buffering off` e de um `proxy_read_timeout` superior ao heartbeat nesta rota.
- Heartbeat (`: ping`) a cada **20 s**.
- `http.ResponseController.SetWriteDeadline` renovado antes de cada escrita (10 s), só nesta rota. O `WriteTimeout` global de 15 s **mantém-se** para tudo o resto.
- Buffer de 64 eventos por cliente. Um cliente lento é desligado; nunca atrasa os outros.
- No `SIGTERM`, os streams recebem `event: reconnect` e fecham logo, para não prenderem o graceful shutdown.
- O cliente liga-se de novo com um ticket novo, com backoff exponencial e jitter (1 s a 30 s).

## 4. Consequências

### Positivas
- Nenhum token de longa duração na URL; revogar uma sessão corta o stream em 60 s, no máximo.
- Várias réplicas da `api` sem sticky sessions.

### Negativas / Trade-offs aceites
- Um evento em tempo real pode perder-se se o Redis falhar entre o commit e a publicação. A UI recupera pela API.
- O cliente precisa de lógica própria de religação.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Fuga de eventos entre organizações | Baixa / Crítico | Canal derivado só da identidade validada; teste cross-tenant obrigatório |
| Esgotar ligações ou goroutines | Média / Alto | Limites da §3.2, buffer limitado, teste de fuga de goroutines |
| Encher o Redis | Baixa / Alto | 500 eventos × 1 KiB = 0,5 MB por organização; TTL de 1 h |
| Ticket capturado em logs | Baixa / Médio | Uso único, 30 s, redacção da query |

## 6. Validação obrigatória

1. Ticket usado duas vezes, em simultâneo e após 30 s: só o primeiro uso válido passa.
2. Cross-tenant: um utilizador da organização A nunca recebe eventos da B; uma `vg_cli_` só recebe os do seu projecto.
3. Membership removida e sessão revogada: a ligação fecha em 60 s ou menos (relógio injectável).
4. Stream aberto mais de 15 s com o servidor real e através do nginx; graceful shutdown com streams abertos.
5. Retoma sem perda nem repetição, com eventos publicados durante a leitura do histórico, e `reset` com ID expirado.
6. Duas instâncias da `api`: evento publicado numa chega ao cliente ligado à outra.

**Sinais para rever:** necessidade de enviar dados do cliente para o servidor pelo mesmo canal, ou mais de 5 000 ligações simultâneas.
