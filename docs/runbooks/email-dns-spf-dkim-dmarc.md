# Runbook: Email transaccional — SPF, DKIM, DMARC e Brevo

> Referências: [ADR-019](../adr/019-transactional-email-provider.md), [ADR-020](../adr/020-pluggable-providers.md), [falha-de-fornecedor.md](falha-de-fornecedor.md), README §7.7, TASKS 2.7 e 2.9.

O email é o canal principal de conta (verificação, recuperação de password,
convites, avisos de segurança) e o **recurso automático** quando o WhatsApp
ou o Telegram falham. Este guia cobre a autenticação do domínio de envio na
**Brevo** (SMTP relay) e a verificação obrigatória antes do go-live.

---

## 1. Arquitectura de domínio e remetentes

- **Subdomínio dedicado ao envio:** usar `mail.<dominio>` (ex.:
  `mail.vigia.ao`), nunca o domínio raiz directo, para isolar a reputação
  do envio transaccional do email corporativo.
- **Conta só transaccional:** sem listas de contactos, campanhas nem
  automações de marketing na Brevo.
- **Remetentes validados na Brevo:**
  - `Vigia <alertas@mail.<dominio>>` (`SMTP_FROM_ALERTS`) — alertas de erro;
  - `Vigia <conta@mail.<dominio>>` (`SMTP_FROM_ACCOUNT`) — emails de conta.
- **`Reply-To`:** endereço de suporte vigiado (ex.: `suporte@<dominio>`).
- **Tracking desligado:** desactivar *open tracking* e *click tracking* nas
  definições transaccionais da Brevo (ADR-019 §3.6). Reescrever links
  expõe os URLs dos issues e acrescenta pixels indesejados.
- **2FA obrigatório** para todos os utilizadores do painel Brevo.

---

## 2. Registos DNS obrigatórios

Substituir `<dominio>` pelo domínio real do Vigia e copiar os valores
exactos gerados no painel da Brevo (*Senders, Domains & Dedicated IPs →
Domains → Authenticate*).

### 2.1 Verificação do domínio (Brevo)

| Tipo | Host | Valor |
|---|---|---|
| `TXT` | `mail.<dominio>` | `brevo-code:<codigo-gerado-pela-brevo>` |

### 2.2 SPF

Publicar **um único** registo `v=spf1` no subdomínio de envio (múltiplos
registos SPF causam `permerror` na validação):

| Tipo | Host | Valor |
|---|---|---|
| `TXT` | `mail.<dominio>` | `v=spf1 include:spf.brevo.com ~all` |

> Se já existir outro mecanismo no mesmo subdomínio, combinar no mesmo
> registo mantendo o limite máximo de 10 lookups DNS do RFC 7208. Depois de
> validada a entregabilidade em produção (fase DMARC `quarantine`/`reject`),
> avaliar endurecer `~all` para `-all`.

### 2.3 DKIM

A Brevo autentica DKIM por chave de 2048 bits (habitualmente dois registos
`CNAME` ou um `TXT` `mail._domainkey`, conforme mostrado no painel):

| Tipo | Host (exemplo Brevo) | Valor |
|---|---|---|
| `CNAME` | `brevo1._domainkey.mail.<dominio>` | `b1.<dominio-sem-pontos>.dkim.brevo.com` |
| `CNAME` | `brevo2._domainkey.mail.<dominio>` | `b2.<dominio-sem-pontos>.dkim.brevo.com` |

*(Confirmar o nome exacto dos selectores no painel da Brevo — nunca
inventar valores.)*

### 2.4 DMARC (rollout progressivo)

Publicar o registo `_dmarc` no subdomínio de envio **e** confirmar a política
do domínio organizacional (`_dmarc.<dominio>`):

| Fase | Período | Registo em `_dmarc.mail.<dominio>` (`TXT`) |
|---|---|---|
| **1. Monitorização** | Semanas 1–4 após go-live | `v=DMARC1; p=none; rua=mailto:dmarc@<dominio>; adkim=r; aspf=r; pct=100` |
| **2. Quarentena** | Após 4 semanas com ≥ 99 % alinhado e 0 falsos positivos | `v=DMARC1; p=quarantine; rua=mailto:dmarc@<dominio>; adkim=s; aspf=s; pct=100` |
| **3. Rejeição** | Após 4 semanas em quarentena sem regressões | `v=DMARC1; p=reject; rua=mailto:dmarc@<dominio>; adkim=s; aspf=s; pct=100` |

> Garantir que a caixa `dmarc@<dominio>` existe e é lida semanalmente para
> rever relatórios agregados (`rua`).

---

## 3. Verificação dos registos DNS

Correr a partir de uma máquina externa (substituindo `<dominio>`):

```bash
# 1. Verificação Brevo e SPF (tem de devolver exactamente um v=spf1)
dig +short TXT mail.<dominio>

# 2. DKIM (confirmar os selectores indicados no painel Brevo)
dig +short CNAME brevo1._domainkey.mail.<dominio>
dig +short CNAME brevo2._domainkey.mail.<dominio>
dig +short TXT   mail._domainkey.mail.<dominio>

# 3. DMARC
dig +short TXT _dmarc.mail.<dominio>
```

No painel da Brevo, clicar **Authenticate this email domain** e confirmar
que verificação, DKIM e DMARC aparecem como **Verified**.

---

## 4. Verificação de entregabilidade em `staging` (obrigatória antes do go-live)

Conforme ADR-019 §6.3:

1. Configurar no `staging`:
   - `EMAIL_PROVIDER=smtp`
   - `EMAIL_EVENTS_PROVIDER=brevo`
   - `SMTP_URL=smtp://<login-smtp-brevo>@smtp-relay.brevo.com:587` (STARTTLS obrigatório; o adaptador recusa descer para texto simples)
   - `SMTP_PASSWORD_FILE=/run/secrets/smtp_password` (chave SMTP da Brevo)
   - `SMTP_FROM_ALERTS=Vigia <alertas@mail.<dominio>>`
   - `SMTP_FROM_ACCOUNT=Vigia <conta@mail.<dominio>>`
2. Enviar **um email de conta** (ex.: verificação de conta) e **um email de
   alerta** (ex.: botão *Testar regra*) para três caixas reais:
   - uma conta **Gmail**;
   - uma conta **Outlook / Microsoft 365**;
   - uma caixa de um **fornecedor angolano** (ou domínio local de cliente piloto).
3. Em cada caixa, confirmar:
   - chegou à **caixa de entrada** (não a Spam);
   - nos cabeçalhos originais (*Mostrar original / View message source*),
     `Authentication-Results` indica **`spf=pass`**, **`dkim=pass`** e
     **`dmarc=pass`**;
   - o domínio de assinatura `d=mail.<dominio>` alinha com o `From`;
   - nos emails de alerta existem os cabeçalhos `List-Unsubscribe` e
     `List-Unsubscribe-Post` (nos de conta **não** existem);
   - os links apontam directamente para o domínio do Vigia (nenhum link
     reescrito para domínios de tracking da Brevo).

Registar o resultado (data, domínio e resumo dos três testes, sem copiar
dados pessoais) no registo de preparação do go-live.

---

## 5. Webhook de bounces e queixas (Brevo)

O Vigia recebe eventos transaccionais em:

```text
POST /integrations/email/brevo/events
```

1. Gerar um token aleatório de 32 bytes (`openssl rand -hex 32`) e guardá-lo
   no Docker secret `brevo_webhook_token` (`BREVO_WEBHOOK_TOKEN_FILE`).
2. Configurar o webhook transaccional no painel da Brevo com os eventos:
   `hard_bounce`, `soft_bounce`, `blocked`, `invalid_email`, `spam`,
   `unsubscribed` e `delivered`.
3. **Allowlist de IPs no reverse proxy (obrigatório, ADR-019 §3.4):** como
   a Brevo não assina os webhooks com HMAC, restringir o caminho
   `/integrations/email/brevo/events` no reverse proxy (Caddy/Traefik) aos
   blocos CIDR oficiais de webhooks da Brevo (consultar a página oficial de
   IPs da Brevo a cada release). Pedidos de outros IPs devem receber `403`.
4. **Limiares de alerta interno:**
   - taxa de bounces **> 2 %** → investigar de imediato;
   - taxa de queixas (`spam`) **> 0,08 %** → investigar e pausar alertas se
     necessário para proteger a reputação do domínio.

---

## 6. Plano de recurso: Amazon SES (ADR-019 §3.5)

Para permitir uma troca rápida caso a entregabilidade da Brevo degrade ou a
conta seja suspensa:

1. Manter o domínio validado no Amazon SES (região UE ou África do Sul,
   fora do *sandbox*) com os registos DKIM próprios do SES publicados em
   DNS (podem coexistir com os da Brevo porque usam selectores distintos).
2. Caso seja necessário activar o recurso: acrescentar `include:amazonses.com`
   ao registo SPF de `mail.<dominio>`, trocar `SMTP_URL` e
   `SMTP_PASSWORD_FILE` para o relay SMTP do SES e reiniciar `api`, `worker`
   e `dispatcher` (ver [falha-de-fornecedor.md](falha-de-fornecedor.md)).

---

## 7. Checklist de fecho 👔 CEO / Operação

- [ ] Conta Brevo criada só para transaccional, com 2FA activo
- [ ] Subdomínio `mail.<dominio>` autenticado (verificação + SPF + DKIM + DMARC `p=none`)
- [ ] *Open tracking* e *click tracking* desligados na Brevo
- [ ] Remetentes `alertas@mail.<dominio>` e `conta@mail.<dominio>` validados
- [ ] Caixa `dmarc@<dominio>` e `Reply-To` de suporte activos e vigiados
- [ ] Webhook configurado com token CSPRNG + allowlist de IPs no proxy
- [ ] Entregabilidade validada em Gmail, Outlook e caixa local (`spf/dkim/dmarc=pass`)
- [ ] Brevo incluída como subcontratante na Política de Privacidade e no parecer jurídico (Lei n.º 22/11)
