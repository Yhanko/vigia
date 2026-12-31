# Runbooks do Vigia

Procedimentos de operação para o go-live do MVP (TASKS 2.9). Cada runbook
começa pelo **sintoma** e pelo **primeiro passo nos primeiros 5 minutos**.
O diagnóstico vem a seguir.

| Runbook | Quando abrir |
|---|---|
| [api-em-baixo.md](api-em-baixo.md) | `/health/ready` da API falha, 5xx, a ingestão não responde |
| [bd-em-baixo.md](bd-em-baixo.md) | PostgreSQL indisponível, lento ou sem disco |
| [backlog-da-fila.md](backlog-da-fila.md) | fila River a crescer, `429` de backpressure, alertas atrasados |
| [falha-de-fornecedor.md](falha-de-fornecedor.md) | email, Discord ou WhatsApp a falhar ou a atrasar entregas |
| [abuso-de-ingestao.md](abuso-de-ingestao.md) | um DSN ou um IP a enviar volume anormal |
| [compromisso-de-credencial.md](compromisso-de-credencial.md) | um segredo, token, DSN ou conta pode ter sido exposto |
| [exposicao-de-dados-de-tenant.md](exposicao-de-dados-de-tenant.md) | dados de uma organização podem ter sido vistos por outra pessoa ou organização |
| [timescale-degradado.md](timescale-degradado.md) | hypertables lentas, retenção parada, extensão com problemas |
| [pressao-de-disco.md](pressao-de-disco.md) | disco acima de 70 % ou a encher |
| [migration-falhada.md](migration-falhada.md) | o deploy parou nas migrations |
| [saturacao-de-workers.md](saturacao-de-workers.md) | workers vivos mas sem capacidade |
| [pool-de-ligacoes.md](pool-de-ligacoes.md) | dimensionar ligações, activar o PgBouncer |
| [pedidos-de-dados.md](pedidos-de-dados.md) | exportar ou eliminar dados a pedido de um cliente ou titular |
| [desempenho.md](desempenho.md) | recolher perfis de CPU e memória com o `pprof` |
| [monitorizacao-interna.md](monitorizacao-interna.md) | Prometheus, alertas internos, SLOs, traces |
| [resposta-a-incidentes.md](resposta-a-incidentes.md) | severidades, papéis, comunicação, [postmortem](modelo-postmortem.md) |
| [postgres-backup-restore.md](postgres-backup-restore.md) | backup, restore e verificação |
| [email-dns-spf-dkim-dmarc.md](email-dns-spf-dkim-dmarc.md) | configuração e verificação de DNS (SPF, DKIM, DMARC) e Brevo |
| [discord.md](discord.md) | criar e configurar o bot do Discord, registar os comandos, verificar com o bot real |
| [whatsapp-electrosoftware.md](whatsapp-electrosoftware.md) | operação do fornecedor de WhatsApp |
| [alerta-externo.md](alerta-externo.md) | monitorização externa independente e ensaio de alerta (§14.3) |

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

## Deploy, rollback e alerta externo (ADR-010)

- **Deploy por SHA:** `VIGIA_DOMAIN=<domínio> bash scripts/deploy.sh deploy <sha-40-hex>` (aplica migrations, sobe serviços e corre `scripts/smoke-test.sh`, com rollback automático em caso de falha).
- **Rollback manual:** `VIGIA_DOMAIN=<domínio> bash scripts/deploy.sh rollback [sha-40-hex]` (não reverte migrations destrutivas).
- **Alerta externo independente:** ver [alerta-externo.md](alerta-externo.md) (workflow `.github/workflows/external-watchdog.yml`).
- *(Proposta em [ADR-010](../adr/010-deploy-strategy.md); aguarda revisão final 🧭 CTO e ensaio em `staging`.)*
