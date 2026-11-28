# ADR-019: Fornecedor de email transaccional em produção

- **Estado:** Proposto (aguarda as decisões do CEO no §7)
- **Data:** 2026-11-28
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-11-28), sujeito às decisões do CEO no §7
- **Fase bloqueada:** Antes do go-live da Fase 2 (TASKS 2.7 email em produção, 2.9). O desenvolvimento usa SMTP com Mailpit e não depende deste ADR.
- **Referências:** README §7.7 (Email), §15 (fornecedores), §26; TASKS 1.2 (emails de conta), 2.6, 2.7, 2.9; ADR-009; `docs/decisions/perguntas-ceo.md` (perguntas 5, 9 e 10)

---

## 1. Contexto

O Vigia envia dois tipos de email transaccional, com o mesmo fornecedor:

- **De conta** (desde a Fase 1): verificação de email, recuperação de password, convites, avisos de segurança e avisos de quota (ADR-009).
- **De alerta** (2.5–2.7): novo issue, regressão, pico e digest. É o canal por defeito da regra criada com cada projecto, e o canal de recurso quando o WhatsApp esgota a quota ou o Telegram é bloqueado.

Restrições:

- **Volume do beta:** até 50 organizações e 15 membros cada. Com no máximo 10 alertas/hora por destino e digest, o volume realista fica nas **dezenas de milhares de emails por mês**, muito abaixo de 100 000.
- **Residência:** região única na Europa ou na África do Sul (pergunta 10), com parecer jurídico da Lei n.º 22/11 antes do go-live. O fornecedor de email recebe endereços de email e o texto dos alertas: é um subcontratante.
- **Entregabilidade:** um email de recuperação de password ou de alerta que cai em spam é um alerta perdido. SPF, DKIM e DMARC são obrigatórios (README §7.7), e os bounces e queixas têm de desactivar o destino.
- **Troca fácil:** o README §7.7 pede um adaptador de fornecedor. O código já tem um adaptador **SMTP** (Mailpit em dev, TASKS 1.2 e 2.7).
- **Sem operações dedicadas:** gerir um servidor de email próprio (IP, reputação, listas negras) está fora de questão.

## 2. Alternativas consideradas

### Opção A — Amazon SES (região da UE, ou Cape Town se o VPS ficar na África do Sul) (escolhida)
- **Prós:**
  - O mais barato: ~US$ 0,10 por 1 000 emails no preço avulso (~€ 0,099 na página da AWS em euros), ou seja, cêntimos por mês no volume do beta.
  - Regiões na UE e na África do Sul (Cape Town), alinhadas com a pergunta 10.
  - Interface **SMTP**: o adaptador que já existe serve, e só muda a configuração.
  - DKIM fácil (Easy DKIM), domínio MAIL FROM próprio, listas de supressão e eventos de bounce e queixa via SNS.
- **Contras:**
  - Arranque em *sandbox*: é preciso pedir acesso de produção à AWS, com justificação.
  - Bounces e queixas exigem um endpoint HTTPS para as notificações do SNS, com verificação da assinatura do SNS.
  - A reputação do IP partilhado é boa mas não é a melhor do mercado; a reputação do nosso domínio depende de nós.
  - Mais uma conta AWS a proteger (a raiz com MFA, um utilizador IAM só com `ses:SendRawEmail`).

### Opção B — Postmark
- **Prós:** a melhor entregabilidade transaccional do mercado; painel simples; webhooks de bounce fáceis; SMTP e API.
- **Contras:** mais caro (fontes de 2026: ~US$ 115–134/mês a 100 000 emails, embora o plano de entrada sirva o beta); **sem residência de dados na UE** segundo as comparações públicas, o que complica a pergunta 10. **Rejeitada para o beta**; volta a ser considerada se a entregabilidade do SES falhar.

### Opção C — Resend
- **Prós:** API e webhooks simples (assinados), região na UE, plano gratuito de 3 000/mês e pago desde ~US$ 20/mês; também tem SMTP.
- **Contras:** empresa mais recente; retenção de dados limitada fora do plano Enterprise; mais caro do que o SES com o mesmo resultado para nós. **Fica como plano de recurso** (§3.5).

### Opção D — Brevo, Mailgun, SendGrid
- **Prós:** fornecedores conhecidos, com região na UE (Brevo é europeia).
- **Contras:** orientados para marketing, com planos e painéis que não precisamos; sem vantagem sobre A ou C para email transaccional. **Rejeitadas.**

### Opção E — Servidor SMTP próprio no VPS
- **Rejeitada:** reputação de IP do zero, listas negras, porta 25 muitas vezes bloqueada pelos fornecedores de VPS, e operação que não temos.

## 3. Decisão

### 3.1 Fornecedor e região
**Amazon SES**, enviado por **SMTP** com TLS (STARTTLS na porta 587), na **mesma região do VPS**:

- VPS na Europa → **`eu-west-1` (Irlanda)**;
- VPS na África do Sul → **`af-south-1` (Cape Town)**, depois de confirmar que o SES tem interface SMTP nessa região na página oficial de endpoints.

Uma só região, sem *global endpoint*. Preço avulso (*à la carte*), sem os planos com taxa fixa da AWS, que não compensam com este volume.

### 3.2 Domínio e autenticação
- **Subdomínio dedicado ao envio** (por exemplo `mail.<dominio-do-vigia>`), para a reputação do envio não afectar o domínio principal.
- **Easy DKIM** (2048 bits) no subdomínio, **SPF** pelo domínio MAIL FROM próprio (`bounce.mail.<dominio>`), e **DMARC** a começar em `p=none` com relatórios. Passa a `p=quarantine` depois de 4 semanas sem falhas de alinhamento.
- **Remetentes:**
  - `Vigia <alertas@mail.<dominio>>` para alertas;
  - `Vigia <conta@mail.<dominio>>` para os emails de conta;
  - `Reply-To` para um endereço de suporte vigiado.
- **Configuration sets separados** para conta e alertas, para medir a entregabilidade de cada um e, se for preciso, separar a reputação mais tarde.

### 3.3 Credenciais e configuração
- **Utilizador IAM dedicado** só com `ses:SendRawEmail`, limitado à identidade do subdomínio e à região. As credenciais SMTP derivam dele.
- **Conta AWS:** raiz com MFA e sem chaves de acesso; alertas de facturação.
- **Segredos:** `smtp_password` em Docker secret (`SMTP_PASSWORD_FILE`). `SMTP_URL` aponta ao endpoint SMTP regional do SES, e `SMTP_FROM_ALERTS` e `SMTP_FROM_ACCOUNT` são variáveis normais. Em dev, `SMTP_URL=smtp://mailpit:1025`, como hoje (README §26).
- **Código:** nada específico do SES no envio. O adaptador SMTP genérico continua a ser o único, e trocar de fornecedor é mudar a configuração. Só os **eventos de bounce e queixa** (§3.4) têm um adaptador próprio.

### 3.4 Bounces, queixas e supressão
- **Eventos:** o *configuration set* publica `Bounce`, `Complaint` e `Reject` num tópico SNS, com uma subscrição HTTPS para **`POST /integrations/ses/events`**.
- **Verificação do pedido:**
  - verificar a **assinatura do SNS** (`SignatureVersion` 2, SHA256) antes de qualquer efeito;
  - o certificado só é descarregado de `https://sns.<região>.amazonaws.com/` (o host e o caminho são validados contra esse padrão antes do download, e o certificado fica em cache);
  - o `TopicArn` tem de ser o configurado;
  - a confirmação da subscrição só é feita para esse `TopicArn`;
  - limite de body de 256 KiB e rate limit por IP.
- **Efeitos:**
  - **bounce permanente** (`Permanent`) ou **queixa** → o destino de email fica `disabled`, com motivo, e o utilizador é avisado no próximo login e pelos outros canais que tiver;
  - **bounce temporário** → só conta; 5 seguidos em 72 h desactivam o destino.
  - O email **da própria conta** (`users.email`) não é apagado: fica marcado como não entregável, e os emails de conta passam a mostrar um aviso na UI.
- A **lista de supressão ao nível da conta SES** fica activa, como segunda linha.
- **Idempotência** pelo `MessageId` do SNS.

### 3.5 Limites, quota e recurso
- **Limites:** o SES impõe uma taxa máxima de envio por segundo e um máximo por 24 h (quota da conta). O dispatcher (2.6) respeita a taxa configurada (`SMTP_MAX_PER_SECOND`) e trata os erros de limite SMTP (`454`, `421`) como **retentáveis**.
- **Monitorização:**
  - **taxa de bounces** acima de 2 % → alerta interno; acima de 5 % é risco de suspensão pela AWS;
  - **taxa de queixas** acima de 0,08 % → alerta interno.
- **Plano de recurso:** se a AWS recusar o acesso de produção, se a entregabilidade medida (§6) falhar, ou se a conta for suspensa, passa-se para a **Resend** (região da UE). Muda o `SMTP_URL` e o adaptador de eventos passa a ser o webhook assinado da Resend.

### 3.6 Conteúdo
- **Templates versionados** com HTML e texto, acessíveis, em português (TASKS 2.6, 2.7).
- **Sem stack trace, payload do evento, IPs nem dados do utilizador final.** O alerta leva o projecto, o ambiente, o tipo, o título do issue (já redigido), a contagem e um link para o issue, que exige sessão.
- **Header injection:** nenhum valor vindo de eventos entra em headers. O `Subject` é construído a partir de um template, com o título cortado e sem `\r` nem `\n`. Os endereços são validados antes do envio.
- **Emails de alerta** levam `List-Unsubscribe` (com `List-Unsubscribe-Post: List-Unsubscribe=One-Click`), que aponta para desligar o destino de alertas. Os emails de conta não o levam, porque não são opcionais.

## 4. Consequências

### Positivas
- Custo quase nulo no beta, e uma região alinhada com a residência decidida pelo CEO.
- Sem código específico do fornecedor no envio: o adaptador SMTP que já existe serve em dev e em produção.
- Bounces e queixas desactivam os destinos, o que protege a reputação do domínio e o canal de recurso dos alertas.

### Negativas / Trade-offs aceites
- O acesso de produção ao SES depende de um pedido à AWS, que pode atrasar.
- O endpoint de eventos do SNS é mais uma superfície pública, protegida por assinatura.
- A entregabilidade é boa mas não a melhor; a reputação do nosso domínio depende de SPF, DKIM e DMARC bem feitos e de manter baixas as taxas de bounce.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| AWS recusa ou atrasa a saída do *sandbox* | Média / Alto | Pedir já (👔 §7), com a descrição do uso transaccional e do tratamento de bounces; recurso à Resend |
| Emails de alerta ou de recuperação em spam | Média / Alto | Subdomínio dedicado, DKIM + SPF + DMARC, conteúdo simples, teste de entregabilidade (§6) |
| Pedidos falsos ao endpoint do SNS desactivam destinos | Baixa / Médio | Verificação da assinatura SNS, validação do host do certificado e do `TopicArn`, testes negativos |
| SSRF pelo `SigningCertURL` | Baixa / Alto | Só `https://sns.<região>.amazonaws.com/...` é aceite, validado antes do pedido; `http.Client` com timeout e sem seguir redireccionamentos |
| Fuga das credenciais SMTP | Baixa / Alto | IAM limitado a `ses:SendRawEmail` na identidade e na região; Docker secret; rotação no runbook |
| Suspensão por taxa de bounces ou de queixas | Baixa / Alto | Desactivar destinos por bounce e queixa, alertas internos a 2 % e 0,08 %, confirmação de email no registo |
| Transferência internacional de dados (Lei n.º 22/11) | Média / Alto | A AWS entra como subcontratante na política de privacidade e no parecer jurídico do go-live (pergunta 10) |

## 6. Validação / Protótipo / Benchmark

Antes do go-live (TASKS 2.9):

1. **Testes do adaptador SMTP** com o Mailpit:
   - HTML e texto;
   - `Subject` com `\r\n` injectado → recusado;
   - endereços inválidos;
   - erros `421` e `454` → retentáveis;
   - erros `550` → permanentes.
2. **Testes do endpoint SNS:**
   - assinatura válida e inválida;
   - certificado de host errado;
   - `TopicArn` errado;
   - confirmação de subscrição;
   - bounce permanente → destino `disabled`;
   - queixa → destino `disabled`;
   - mensagens repetidas → um só efeito.
3. **Entregabilidade em `staging`:** enviar um email de conta e um de alerta para caixas Gmail, Outlook e de um fornecedor angolano. Os dois têm de chegar à caixa de entrada, com `dkim=pass`, `spf=pass` e `dmarc=pass` nos headers.
4. **DNS:** registos SPF, DKIM, DMARC e MAIL FROM verificados com uma ferramenta pública e documentados no runbook (o guia de DNS da TASKS 2.7).

**Sinais para rever esta decisão:**
- taxa de entrada em spam acima de 5 % nas caixas de teste;
- bounces acima de 2 % durante duas semanas;
- um cliente que exija residência numa região que o SES não cubra;
- volume acima de 1 M emails/mês (rever os planos da AWS).

## 7. Decisões e acções do CEO 👔

1. **Aprovar o Amazon SES** (recomendado), ou escolher a Resend desde o início (~US$ 20/mês, configuração um pouco mais simples).
2. **Região do VPS** (pergunta 5, Europa ou África do Sul): define a região do SES (`eu-west-1` ou `af-south-1`).
3. **Domínio do Vigia** e acesso ao DNS para criar o subdomínio de envio e os registos SPF, DKIM, DMARC e MAIL FROM.
4. **Conta AWS da Yhanko:** raiz com MFA e um meio de pagamento (o Claude não introduz dados de pagamento). Depois, **pedir a saída do *sandbox*** do SES; o CTO prepara o texto do pedido.
5. **Endereço de suporte** vigiado, para o `Reply-To` e para os relatórios DMARC.
6. **Confirmar** que a AWS entra como subcontratante no parecer jurídico da Lei n.º 22/11 (pergunta 10).
