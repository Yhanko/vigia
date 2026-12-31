# ADR-019: Fornecedor de email transaccional em produção — Brevo

- **Estado:** Aceite (decisão do CEO, 2026-11-28)
- **Data:** 2026-11-28
- **Responsável:** CEO (decisão); CTO (Claude) (desenho)
- **Revisão CTO:** Aprovado (2026-11-28)
- **Fase bloqueada:** Antes do go-live da Fase 2 (TASKS 2.7 email em produção, 2.9). O desenvolvimento usa SMTP com Mailpit e não depende deste ADR.
- **Referências:** ADR-020 (fornecedores trocáveis); README §7.7 (Email), §15, §26; TASKS 1.2 (emails de conta), 2.6, 2.7, 2.9; ADR-009; `docs/decisions/perguntas-ceo.md` (perguntas 5, 9 e 10)

---

## 1. Contexto

O Vigia envia dois tipos de email transaccional, com o mesmo fornecedor:

- **De conta** (desde a Fase 1): verificação de email, recuperação de password, convites, avisos de segurança e avisos de quota (ADR-009).
- **De alerta** (2.5–2.7): novo issue, regressão, pico e digest. É o canal da regra criada por defeito com cada projecto, e o **recurso** quando o WhatsApp (ADR-018) ou o Discord (ADR-045) falham. Com o WhatsApp num canal não oficial, o email é o canal que **tem** de chegar.

Restrições:

- **Volume do beta:** dezenas de milhares de emails por mês, no máximo (50 organizações, 15 membros cada, 10 alertas/hora por destino com digest).
- **Residência:** região única na Europa ou na África do Sul (pergunta 10), com parecer jurídico da Lei n.º 22/11 antes do go-live.
- **Entregabilidade:** SPF, DKIM e DMARC obrigatórios (README §7.7); os bounces e as queixas desactivam o destino.
- **Troca fácil:** o código já tem um adaptador **SMTP** genérico (Mailpit em dev).

## 2. Alternativas consideradas

### Opção A — Brevo (escolhida pelo CEO)
- **Prós:**
  - Empresa europeia (França), com dados na UE: simplifica a pergunta 10.
  - **SMTP relay** (`smtp-relay.brevo.com`, porta 587 com STARTTLS): o adaptador que já existe serve, e só muda a configuração.
  - Plano gratuito (cerca de 300 emails/dia) e planos pagos baratos para o volume do beta (preço a confirmar no §7).
  - Painel com logs de envio, autenticação de domínio (DKIM e DMARC) e webhooks de eventos transaccionais.
- **Contras:**
  - **Os webhooks não são assinados:** a protecção é por credencial (token ou basic auth) e por lista de IPs de origem (§3.4).
  - Plataforma orientada também para marketing; é preciso manter o transaccional separado e sem listas de marketing.
  - A reputação do IP partilhado é razoável, não a melhor do mercado.

### Opção B — Amazon SES
- **Prós:** o mais barato (~US$ 0,10 por 1 000 emails), regiões na UE e na África do Sul, eventos assinados pelo SNS.
- **Contras:** saída do *sandbox* por pedido à AWS, endpoint SNS a verificar, conta AWS a proteger. **Fica como plano de recurso** (§3.5).

### Opção C — Postmark
- **Contras:** mais caro e sem residência de dados na UE, segundo as comparações públicas. **Rejeitada.**

### Opção D — Resend
- **Rejeitada pelo CEO.**

### Opção E — Servidor SMTP próprio no VPS
- **Rejeitada:** reputação de IP do zero, listas negras, porta 25 muitas vezes bloqueada, e operação que não temos.

## 3. Decisão

### 3.1 Fornecedor
**Brevo**, por **SMTP relay** com TLS obrigatório:

- `smtp-relay.brevo.com:587` com STARTTLS, sem descer para texto simples;
- autenticação com uma **chave SMTP** própria do Vigia, gerada no painel da Brevo.

Conta **só para email transaccional**: sem listas de contactos, campanhas nem automações de marketing.

### 3.2 Domínio e autenticação
- **Subdomínio dedicado ao envio** (por exemplo `mail.<dominio-do-vigia>`), autenticado na Brevo:
  - registo de verificação da Brevo;
  - **DKIM** da Brevo;
  - **SPF** com o include indicado pelo painel da Brevo;
  - **DMARC** a começar em `p=none` com relatórios, a passar a `p=quarantine` depois de 4 semanas sem falhas de alinhamento.
- **Remetentes**, validados na Brevo:
  - `Vigia <alertas@mail.<dominio>>` para alertas;
  - `Vigia <conta@mail.<dominio>>` para os emails de conta;
  - `Reply-To` para um endereço de suporte vigiado.
- Header **`X-Mailin-Tag`** (`account` ou `alert`) para separar as estatísticas no painel. O tag é sempre um valor fixo do código, nunca dados de eventos.

### 3.3 Credenciais e configuração
- **Segredos:** `smtp_password` em Docker secret (`SMTP_PASSWORD_FILE`), com a chave SMTP da Brevo.
- **Variáveis:**
  - `SMTP_URL=smtp://<login-smtp-brevo>@smtp-relay.brevo.com:587`;
  - `SMTP_FROM_ALERTS` e `SMTP_FROM_ACCOUNT`.
  - Em dev, `SMTP_URL=smtp://mailpit:1025`, como hoje (README §26).
- **Conta Brevo:** 2FA obrigatório para todos os utilizadores do painel.
- Se a Brevo permitir restringir o SMTP e a API por IP de origem, fica restrito ao IP do VPS.
- **Código (ADR-020):** o envio usa o adaptador `notifications/providers/email/smtp` (`EMAIL_PROVIDER=smtp`); os eventos usam `notifications/providers/email/brevo` (`EMAIL_EVENTS_PROVIDER=brevo`). Trocar para a Resend ou para o SES é mudar estas variáveis e, para os eventos, acrescentar o adaptador do fornecedor.

### 3.4 Bounces, queixas e supressão
- **Webhook transaccional** da Brevo para **`POST /integrations/brevo/events`**, com os eventos:
  - `hard_bounce`, `soft_bounce`, `blocked`, `invalid_email`, `spam` (queixa) e `unsubscribed`;
  - `delivered`, para o histórico de entregas.
- **Autenticação, porque a Brevo não assina os webhooks:**
  - **token bearer** de 32 bytes aleatórios configurado no webhook, verificado em **tempo constante**; sem token ou com token errado → `401`;
  - **lista de IPs de origem** da Brevo (página oficial de IPs, revista a cada release), aplicada no proxy (Caddy/Traefik). Um IP fora da lista dá `403` e um registo de abuso;
  - **antes de escrever a comparação**, confirmar com uma entrega real em que header a Brevo envia o token.
- **Limites e idempotência:** body de 256 KiB; rate limit por IP; idempotência pelo `message-id` + evento.
- **Efeitos:**
  - `hard_bounce`, `invalid_email`, `blocked` ou `spam` → o destino de email fica `disabled`, com motivo, e o utilizador é avisado no próximo login e pelos outros canais que tiver;
  - `soft_bounce` → só conta; 5 seguidos em 72 h desactivam o destino;
  - `unsubscribed` → desliga só os **emails de alerta**, nunca os de conta.
  - O email **da própria conta** (`users.email`) não é apagado: fica marcado como não entregável, e os emails de conta passam a mostrar um aviso na UI.
- A **lista de bloqueio da Brevo** fica activa, como segunda linha.

### 3.5 Limites, monitorização e recurso
- **Limites:** o dispatcher (2.6) respeita os limites do plano Brevo (`SMTP_MAX_PER_SECOND` e máximo diário configuráveis) e trata os erros SMTP `421`, `450`, `451` e `454` como **retentáveis**.
- **No plano gratuito**, o máximo diário é baixo. Atingi-lo é um alerta interno para a Yhanko e nunca pode bloquear os emails de conta: estes têm prioridade sobre os de alerta.
- **Monitorização:**
  - **taxa de bounces** acima de 2 % → alerta interno;
  - **taxa de queixas** acima de 0,08 % → alerta interno.
- **Plano de recurso:** se a entregabilidade medida (§6) falhar, se a conta for suspensa ou se os limites não chegarem, passa-se para o **Amazon SES**. Muda o `SMTP_URL` e o adaptador de eventos passa a ser o do SNS.

### 3.6 Conteúdo
- **Templates versionados** com HTML e texto, acessíveis, em português (TASKS 2.6, 2.7), mantidos no repositório e **não** no editor de templates da Brevo.
- **Sem stack trace, payload do evento, IPs nem dados do utilizador final.** O alerta leva o projecto, o ambiente, o tipo, o título do issue (já redigido), a contagem e um link para o issue, que exige sessão.
- **Header injection:** nenhum valor vindo de eventos entra em headers. O `Subject` é construído a partir de um template, com o título cortado e sem `\r` nem `\n`. Os endereços são validados antes do envio.
- **Emails de alerta** levam `List-Unsubscribe` (com `List-Unsubscribe-Post: List-Unsubscribe=One-Click`), que aponta para desligar o destino de alertas no Vigia. Os emails de conta não o levam.
- **Desligar o *tracking*** de aberturas e cliques da Brevo nos emails transaccionais: reescreve os links (o link do issue passaria pela Brevo) e acrescenta pixels.

## 4. Consequências

### Positivas
- Fornecedor europeu, alinhado com a residência decidida pelo CEO.
- Sem código específico do fornecedor no envio: o adaptador SMTP que já existe serve em dev e em produção.
- Custo baixo ou nulo no beta.

### Negativas / Trade-offs aceites
- Webhook de eventos protegido por token e por IPs, não por assinatura.
- A entregabilidade depende da reputação do IP partilhado da Brevo e da configuração do nosso domínio.
- Os limites do plano gratuito obrigam a escolher o plano pago antes do go-live, se o volume real o pedir.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Emails de alerta ou de recuperação em spam | Média / Alto | Subdomínio dedicado, DKIM + SPF + DMARC, conta só transaccional, sem *tracking*, teste de entregabilidade (§6), recurso ao SES |
| Pedidos falsos ao webhook desactivam destinos | Baixa / Médio | Token em tempo constante, lista de IPs no proxy, idempotência, testes negativos |
| Limite diário do plano atingido | Média / Médio | Prioridade aos emails de conta, alerta interno, plano pago antes do go-live se for preciso |
| Fuga da chave SMTP | Baixa / Alto | Docker secret, restrição por IP se existir, 2FA no painel, rotação no runbook |
| Suspensão da conta por bounces ou queixas | Baixa / Alto | Desactivar destinos por bounce e queixa, alertas internos a 2 % e 0,08 %, confirmação de email no registo |
| Transferência internacional de dados (Lei n.º 22/11) | Média / Alto | A Brevo entra como subcontratante na política de privacidade e no parecer jurídico do go-live (pergunta 10) |

## 6. Validação / Protótipo / Benchmark

Antes do go-live (TASKS 2.9):

1. **Testes do adaptador SMTP** com o Mailpit:
   - HTML e texto;
   - `Subject` com `\r\n` injectado → recusado;
   - endereços inválidos;
   - erros `421` e `45x` → retentáveis;
   - erros `550` → permanentes;
   - STARTTLS obrigatório (sem descida para texto simples).
2. **Testes do webhook:**
   - token válido, errado e ausente;
   - `hard_bounce` → destino `disabled`;
   - `spam` → destino `disabled`;
   - `unsubscribed` → só desliga os alertas;
   - eventos repetidos → um só efeito;
   - body grande → recusado.
3. **Entregabilidade em `staging`:** enviar um email de conta e um de alerta para caixas Gmail, Outlook e de um fornecedor angolano. Os dois têm de chegar à caixa de entrada, com `dkim=pass`, `spf=pass` e `dmarc=pass` nos headers.
4. **DNS:** registos verificados com uma ferramenta pública e documentados no runbook (o guia de DNS da TASKS 2.7).

**Sinais para rever esta decisão:**
- taxa de entrada em spam acima de 5 % nas caixas de teste;
- bounces acima de 2 % durante duas semanas;
- a conta suspensa;
- os limites do plano a obrigar a um custo acima do SES por um factor de 5 ou mais.

## 7. Acções do CEO 👔

1. **Conta Brevo da Yhanko**, só para transaccional, com 2FA, e a escolha do plano (gratuito no beta fechado; pago antes do go-live, se o volume o pedir). O meio de pagamento é introduzido pelo CEO.
2. **Domínio do Vigia** e acesso ao DNS para o subdomínio de envio e os registos da Brevo (verificação, DKIM, SPF e DMARC).
3. **Endereço de suporte** vigiado, para o `Reply-To` e para os relatórios DMARC.
4. **Confirmar** que a Brevo entra como subcontratante no parecer jurídico da Lei n.º 22/11 (pergunta 10).
