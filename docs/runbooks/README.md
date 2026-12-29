# Runbooks do Vigia

Procedimentos de operação para o go-live do MVP (TASKS 2.9). Cada runbook
começa pelo **sintoma** e pelo **primeiro passo nos primeiros 5 minutos**.
O diagnóstico vem a seguir.

| Runbook | Quando abrir |
|---|---|
| [api-em-baixo.md](api-em-baixo.md) | `/health/ready` da API falha, 5xx, a ingestão não responde |
| [bd-em-baixo.md](bd-em-baixo.md) | PostgreSQL indisponível, lento ou sem disco |
| [backlog-da-fila.md](backlog-da-fila.md) | fila River a crescer, `429` de backpressure, alertas atrasados |
| [falha-de-fornecedor.md](falha-de-fornecedor.md) | email, Telegram ou WhatsApp a falhar ou a atrasar entregas |
| [abuso-de-ingestao.md](abuso-de-ingestao.md) | um DSN ou um IP a enviar volume anormal |
| [compromisso-de-credencial.md](compromisso-de-credencial.md) | um segredo, token, DSN ou conta pode ter sido exposto |
| [exposicao-de-dados-de-tenant.md](exposicao-de-dados-de-tenant.md) | dados de uma organização podem ter sido vistos por outra pessoa ou organização |
| [postgres-backup-restore.md](postgres-backup-restore.md) | backup, restore e verificação |
| [email-dns-spf-dkim-dmarc.md](email-dns-spf-dkim-dmarc.md) | configuração e verificação de DNS (SPF, DKIM, DMARC) e Brevo |
| [whatsapp-electrosoftware.md](whatsapp-electrosoftware.md) | operação do fornecedor de WhatsApp |

## Regras comuns

- **Primeiro estabilizar, depois investigar.** Um rollback para a imagem
  anterior (por SHA) vem antes de um diagnóstico longo.
- **Registar o incidente:** hora de início, o que se viu, cada acção com a hora.
  O registo é a base do post-mortem e de qualquer notificação legal.
- **Nunca copiar dados de clientes** (payloads, stack traces, emails, números)
  para chats, tickets ou ferramentas externas. Nos registos, usar IDs.
- **Comunicar:** um incidente com impacto em clientes passa ao CEO em menos
  de 30 minutos, mesmo sem causa conhecida.
- **Serviços do Compose:** `api`, `worker`, `dispatcher`, `db`, `redis`,
  `backup`, `web`. Os endpoints `/health/*` e `/metrics` ficam na porta de
  administração `9090`, só na rede interna (nunca publicada).

## Pendente antes do go-live

Os runbooks assumem o deploy em Docker Compose (README §22). Falta
o ADR-010 (estratégia de deploy, rollback por SHA, staging) e o **canal de
alerta externo independente** (§14.3). Quando existirem, os passos marcados
_"(ADR-010)"_ e _"(alerta externo)"_ passam a ter o comando exacto.
