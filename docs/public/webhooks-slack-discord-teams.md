# Webhooks de Saída — Slack, Discord, Microsoft Teams e Endpoints Próprios

O Vigia envia notificações por webhook através de pedidos `POST` em HTTPS protegidos contra SSRF (`internal/platform/ssrf`), assinados com **HMAC-SHA256**.

## 1. Cabeçalhos e verificação da assinatura

Cada pedido enviado pelo Vigia inclui:

| Cabeçalho | Descrição |
|---|---|
| `X-Vigia-Event-Id` | Identificador único do evento (para idempotência no receptor) |
| `X-Vigia-Timestamp` | Timestamp Unix em segundos (UTC) |
| `X-Vigia-Signature` | `v1=<hmac_sha256_hex>` calculado sobre `"<X-Vigia-Timestamp>.<raw_body>"` (durante rotação de segredo pode conter duas assinaturas separadas por vírgula: `v1=<novo>,v1=<anterior>`) |

**Verificação recomendada no receptor:**
1. Rejeitar pedidos cujo `X-Vigia-Timestamp` tenha mais de 5 minutos de diferença do relógio actual (anti-replay).
2. Calcular `HMAC-SHA256(signing_secret, timestamp + "." + raw_body)` em hex minúsculas.
3. Comparar com `X-Vigia-Signature` em **tempo constante** (`hmac.Equal` / `crypto.timingSafeEqual`).

## 2. Handshake Challenge-Echo (`/verify`)

Ao criar um destino webhook, o estado inicial é `pending_verification`. Quando chamas `POST /api/v1/organizations/{orgId}/notification-destinations/{destinationId}/verify`, o Vigia envia:

```json
{
  "type": "vigia.challenge",
  "challenge": "<64-hex>",
  "timestamp": "1767110400"
}
```

O teu servidor deve responder `200 OK` com:

```json
{ "challenge": "<mesmo 64-hex>" }
```

## 3. Slack, Discord e Microsoft Teams

- **Slack Incoming Webhooks:** cria uma Incoming Webhook em `https://api.slack.com/apps` → copia o URL `https://hooks.slack.com/services/...`. O campo `text` do payload do Vigia é aceite directamente por adaptadores compatíveis ou por um pequeno proxy/workflow que valida `X-Vigia-Signature`.
- **Discord:** o mais simples é ligar o canal ao bot do Vigia ([alertas-no-discord.md](alertas-no-discord.md)). Para usar um webhook próprio, em *Server Settings → Integrations → Webhooks*, cria o webhook HTTPS; usa o adaptador Slack-compatível (`/slack`) ou um proxy leve que valida `X-Vigia-Signature` e mapeia `text` → `content`.
- **Microsoft Teams (Workflows / Power Automate):** cria um workflow *"When a Teams webhook request is received"* (HTTPS), valida `X-Vigia-Signature` no passo de validação e publica `subject` + `text` no canal alvo.

## 4. Segurança e limites

- **HTTPS obrigatório** em staging/produção; destinos em redes privadas, loopback, link-local ou metadata cloud são bloqueados pelo cliente `ssrf`.
- **Redireccionamentos desactivados** para evitar SSRF via 302.
- **Rotação de segredo sem downtime:** `POST .../rotate-secret` gera novo segredo e assina temporariamente com o novo e o anterior.
- **Rate limit por destino:** máximo 60 entregas/minuto por destino.
