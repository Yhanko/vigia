# Runbook: abuso de ingestão

**Sintomas:** `vigia_ingest_events_total` muito acima do normal;
`vigia_ingest_rate_limited_total{reason="rate_limited"|"quota_exceeded"}` a
subir; um projecto concentra o tráfego; pedidos de IPs ou origens
inesperadas; a fila `ingest` a crescer ([backlog-da-fila.md](backlog-da-fila.md)).

O DSN é **público por natureza**: está no JavaScript de qualquer site que use
`@sentry/browser`. Um DSN copiado não é uma fuga de segredo. O abuso
controla-se com limites, filtros e, no limite, rotação.

## Primeiros 5 minutos

1. Que projecto e que origem:
   ```bash
   docker compose logs --since 15m api | grep -E '/api/[0-9]+/(envelope|store)/' | tail -50
   ```
   Os logs de pedido têm o padrão da rota e o ID público do projecto, nunca o
   corpo do evento.
2. Distinguir:
   - **um cliente com um bug** (loop de erros na própria app): a quota e o
     rate limit já o contêm (`429` com `X-Sentry-Rate-Limits`). Avisar o
     cliente; não é preciso intervir.
   - **tráfego hostil** (DSN usado por terceiros, payloads estranhos, muitos
     IPs): continuar abaixo.

## Conter

Por ordem, do menos para o mais disruptivo:

1. **Filtros de entrada do projecto** (origens permitidas, filtros do
   browser): o owner configura-os, ou nós com o consentimento dele.
2. **Bloqueio no proxy** de IPs ou intervalos claramente hostis (Caddy/
   firewall do VPS). Registar o que foi bloqueado e porquê.
3. **Rodar a chave do DSN do projecto** (`POST
   /organizations/{orgId}/credentials/{credentialId}/rotate`), com o owner
   avisado: a app dele tem de passar a usar o DSN novo, e os eventos com o
   antigo passam a ser recusados.
4. **Revogar** (`.../revoke`) só se o projecto estiver a ser usado
   como vector de ataque e o owner não responder.

## O que não fazer

- Não aumentar as quotas ou limites globais para "deixar passar": eles
  protegem os outros clientes do mesmo VPS.
- Não abrir nem copiar payloads de eventos para investigar. Os metadados
  (projecto, contagens, IP, user-agent) bastam.

## Depois

- Se o abuso veio de um bug do cliente, sugerir `sampleRate`/`beforeSend`
  no SDK.
- Se foi hostil, registar o padrão. Se se repetir, passa a regra automática.
