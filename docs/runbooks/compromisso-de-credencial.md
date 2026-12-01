# Runbook: compromisso de credencial

**Quando abrir:** um segredo apareceu num commit, log, ticket, chat ou
screenshot; o gitleaks do CI falhou; um fornecedor avisou de uso estranho; um
utilizador diz que a conta foi usada por outra pessoa; um portátil com
acesso aos servidores foi perdido.

**Regra:** na dúvida, **rodar**. Rodar um segredo custa minutos, e
investigar uma fuga confirmada custa muito mais.

## Primeiros 15 minutos

1. Identificar **qual** credencial e **desde quando** pode estar exposta.
2. Rodar já (tabela abaixo). Não esperar pela confirmação do abuso.
3. Registar: hora, credencial, onde apareceu, quem rodou.
4. Avisar o CTO e o CEO.

## Como rodar cada credencial

| Credencial | Onde vive | Como rodar | Efeito |
|---|---|---|---|
| password do PostgreSQL (`postgres_password`, `postgres_app_password`) | `secrets/*.txt` | `ALTER ROLE ... PASSWORD`, actualizar o ficheiro, `docker compose up -d` dos serviços | reinício curto |
| password do Redis | `secrets/redis_password.txt` | actualizar o ficheiro, reiniciar `redis` e os serviços | reinício curto |
| `session_secret` | `secrets/session_secret.txt` | gerar outro (`openssl rand -hex 32`), reiniciar a `api` | **todas as sessões terminam**; todos voltam a fazer login |
| `api_key_pepper` | `secrets/api_key_pepper.txt` | **não rodar sem plano**: invalida todos os tokens de API e DSNs; decidir com o CTO | todos os clientes precisam de credenciais novas |
| `encryption_key` (envelope encryption, ADR-015) | `secrets/encryption_key.txt` | pôr uma chave nova (`k2:...`) na **primeira** linha do ficheiro (a primeira é a activa; as seguintes só desencriptam), reiniciar, re-encriptar, e só depois retirar a antiga | sem interrupção, se feito pela ordem |
| token do bot do Telegram | secret `telegram_bot_token` | `/revoke` no `@BotFather`, novo token, reiniciar o `dispatcher` | ligações existentes mantêm-se |
| SMTP Brevo / SES | secrets do email | revogar no painel do fornecedor, nova credencial, reiniciar o `dispatcher` | envio pára até ao reinício |
| token do webhook da ElectroSoftware | secret do WhatsApp | novo token com o fornecedor; o antigo deixa de ser aceite | ver [whatsapp-electrosoftware.md](whatsapp-electrosoftware.md) |
| chave privada `age` dos backups | cofre offline | gerar um par novo; a pública nova vai para `backup_age_recipient`; os backups antigos continuam legíveis com a antiga, que se destrói quando expirarem | ver [postgres-backup-restore.md](postgres-backup-restore.md) |
| token de API ou DSN de um cliente | BD (hash com pepper) | o owner, ou nós com o consentimento dele: `POST .../credentials/{credentialId}/rotate` ou `/revoke` | as apps do cliente precisam da credencial nova |
| conta de um utilizador | BD | reset da password (revoga **todas** as sessões dele); rever os membros e convites da organização | o utilizador volta a entrar |
| acesso SSH/VPS, GitHub, registo de imagens | fora do Vigia | revogar chaves e tokens; rever os acessos recentes | — |

## Investigar

- **Repositório:** se o segredo entrou num commit, rodá-lo é obrigatório;
  removê-lo do histórico não chega. O segredo considera-se público para sempre.
- **Uso indevido:** logs de acesso do proxy, `pg_stat_activity`, logs de
  auditoria da aplicação (logins, alterações de credenciais e membros),
  painel do fornecedor.
- Se houver **indícios de acesso a dados de clientes**, passar para
  [exposicao-de-dados-de-tenant.md](exposicao-de-dados-de-tenant.md).

## Depois

Post-mortem: como o segredo saiu, e o que impede que volte a sair (gitleaks,
redacção nos logs, segredos fora de ficheiros partilhados).
