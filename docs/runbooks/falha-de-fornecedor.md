# Runbook: falha de fornecedor de notificação

**Sintomas:** `vigia_notification_deliveries_total{channel,outcome="retry"|"failed"}`
a subir num canal; `vigia_notification_provider_latency_seconds` alta;
clientes dizem que não receberam alertas; jobs `retryable` na fila
`notifications`.

Fornecedores (ADR-018, ADR-019, ADR-020):

| Canal | Fornecedor | Recurso |
|---|---|---|
| email | Brevo (SMTP relay) | Amazon SES, por configuração (ADR-019) |
| Discord | API do Discord (`https://discord.com`) | nenhum; os destinatários têm outros canais |
| WhatsApp | ElectroSoftware (BSP) | nenhum no MVP; segue por email/Discord |

## Primeiros 5 minutos

1. Qual canal e desde quando: o painel de entregas por canal, ou
   ```bash
   docker compose logs --since 30m dispatcher | grep -i -E 'provider|deliver' | tail -100
   ```
   Os logs têm o código de erro do fornecedor, nunca o conteúdo da mensagem.
2. Ver a página de estado do fornecedor.
3. Distinguir **fornecedor em baixo** (timeouts, 5xx: o River volta a tentar
   com backoff, e não é preciso fazer nada além de vigiar) de **problema
   nosso** (401/403: credencial errada ou expirada; 4xx de validação: um
   deploy partiu o formato).

## Por canal

**Email (Brevo):**
- `401/535` → credencial SMTP revogada ou errada: rodar o segredo
  ([compromisso-de-credencial.md](compromisso-de-credencial.md) se houver
  suspeita de fuga) e reiniciar o `dispatcher`.
- Brevo em baixo por mais de 1 h ou a conta suspensa → mudar para o SES
  (ADR-019 §3.5): mudar o `SMTP_URL` para o SES e reiniciar o
  `dispatcher` (os eventos de entrega passam ao adaptador do SNS). O domínio tem de ter SPF/DKIM do SES já publicados.
- Muitos bounces ou queixas → parar e investigar antes de continuar a enviar
  (a reputação do domínio protege todos os clientes).

**Discord** ([discord.md](discord.md)):
- `discord_token_refused` (`401`) → token do bot revogado: gerar outro no portal
  do Discord, actualizar `secrets/discord_bot_token.txt` e reiniciar a `api` e o
  `dispatcher`. Os destinos dos clientes não são desligados, e os alertas repetem.
- `429` → limite do Discord; o dispatcher respeita o `Retry-After`.
- `discord_dm_closed`, `discord_missing_access`, `discord_unknown_channel` → o bot
  foi bloqueado ou removido: o destino fica inactivo e o responsável recebe um
  email. É normal.

**WhatsApp (ElectroSoftware):**
- ver [whatsapp-electrosoftware.md](whatsapp-electrosoftware.md);
- o `HealthMonitor` marca o canal em baixo com os eventos `connection_down`;
- quota mensal esgotada → `suppressed` com `quota_exceeded`. Não é falha
  do fornecedor; a mensagem segue por email/Discord (CTO #70).

## Comunicar

Se um canal estiver em baixo mais de 30 minutos, avisar os clientes
afectados pelos outros canais e pela página de estado. **Um alerta de erro
que não chega é o pior defeito do produto.**

## Depois

- Os jobs `retryable` drenam sozinhos quando o fornecedor volta; os
  `discarded` (tentativas esgotadas) ficam registados no histórico de
  entregas como `failed`. Não reenviar em massa alertas antigos sem decidir
  com o CEO: um alerta de há 6 horas pode confundir mais do que ajudar.
