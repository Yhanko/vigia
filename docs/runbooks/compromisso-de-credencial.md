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
| `api_key_pepper` | `secrets/api_key_pepper.txt` | **não rodar sem plano**; decidir com o CTO | **todos os tokens de API deixam de funcionar** e os clientes precisam de novos. Os índices `address_hmac` dos destinos também ficam inválidos: até o destino ser criado de novo, um "STOP" ou uma devolução de email não é reconhecido |
| `encryption_key` (envelope encryption, ADR-015) | `secrets/encryption_key.txt` | pôr uma chave nova (`k2:...`) na **primeira** linha do ficheiro (a primeira é a activa; as seguintes só desencriptam), reiniciar todos os serviços, re-encriptar (secção abaixo), e só depois retirar a antiga | sem interrupção, se feito pela ordem |
| token do bot do Telegram | secret `telegram_bot_token` | `/revoke` no `@BotFather`, novo token, reiniciar o `dispatcher` | ligações existentes mantêm-se |
| SMTP Brevo / SES | secrets do email | revogar no painel do fornecedor, nova credencial, reiniciar o `dispatcher` | envio pára até ao reinício |
| token do webhook da ElectroSoftware | secret do WhatsApp | novo token com o fornecedor; o antigo deixa de ser aceite | ver [whatsapp-electrosoftware.md](whatsapp-electrosoftware.md) |
| chave privada `age` dos backups | cofre offline | gerar um par novo; a pública nova vai para `backup_age_recipient`; os backups antigos continuam legíveis com a antiga, que se destrói quando expirarem | ver [postgres-backup-restore.md](postgres-backup-restore.md) |
| token de API ou DSN de um cliente | BD (hash com pepper) | o owner, ou nós com o consentimento dele: `POST .../credentials/{credentialId}/rotate` ou `/revoke` | as apps do cliente precisam da credencial nova |
| conta de um utilizador | BD | reset da password (revoga **todas** as sessões dele); rever os membros e convites da organização | o utilizador volta a entrar |
| acesso SSH/VPS, GitHub, registo de imagens | fora do Vigia | revogar chaves e tokens; rever os acessos recentes | — |

## Rodar a chave de encriptação

1. Acrescentar a chave nova na **primeira** linha de `secrets/encryption_key.txt`
   (`k3:` seguido do resultado de `openssl rand -hex 32`), sem apagar as outras,
   e reiniciar todos os serviços. O que for escrito a partir daqui usa a nova.
2. Passar tudo o que já existe para a chave nova. Pode correr com o Vigia em
   uso, e repetir-se se falhar a meio:

   ```bash
   docker compose --profile maintenance run --rm rewrap-keys
   ```

3. Só se terminar **sem erro**: apagar a chave antiga do ficheiro e reiniciar.
   Se disser que há valores que não consegue ler, não apagar nenhuma chave.
4. Os backups anteriores continuam a precisar da chave antiga: guardá-la no
   cofre offline até expirarem.

Ensaiado em `tests/resilience/rotation_integration_test.go`, tal como a rotação
de `api_key_pepper` e de `session_secret`.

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
