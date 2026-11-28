# ADR-018: Fornecedor de WhatsApp (Cloud API da Meta vs BSP)

- **Estado:** Proposto (aguarda as decisões do CEO no §7)
- **Data:** 2026-11-28
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-11-28), sujeito às decisões do CEO no §7
- **Fase bloqueada:** Antes do canal WhatsApp da TASKS 2.7 (o email e o Telegram não dependem deste ADR)
- **Referências:** README §7.7 (WhatsApp), §15 (fornecedores); TASKS 2.6, 2.7; ADR-004, ADR-009, ADR-015; `docs/decisions/perguntas-ceo.md` (perguntas 4, 8, 9 e 10); `docs/decisions/business-defaults.md` §4 e §4.1

---

## 1. Contexto

O WhatsApp é o canal de alerta que mais diferencia o Vigia no mercado-alvo (startups e PMEs de Angola/PALOP, pergunta 1 do CEO). As restrições já fixadas:

- **Só a API oficial** (README §7.7). Bibliotecas não oficiais (WhatsApp Web automatizado) violam os termos da Meta e levam ao bloqueio do número.
- **Mensagens iniciadas pela empresa** (alertas) usam **templates aprovados** pela Meta. Os alertas são da categoria *utility*; o código de verificação do opt-in é da categoria *authentication*.
- **Custo por mensagem entregue.** Os números públicos (rate card a partir de 1 de Outubro de 2026, vistos em fontes secundárias) dão **~US$ 0,004** por mensagem *utility* e *authentication* na região "Rest of Africa", onde a Meta inclui Angola. Desde 1 de Outubro de 2026, as mensagens *utility* passaram a ser cobradas também dentro da janela de 24 h. **A confirmar no rate card oficial da Meta antes do go-live** (a Meta tem retirado países dos grupos "Rest of").
- **Quota do beta:** 200 mensagens WhatsApp/mês por organização (pergunta 4) e no máximo 10 notificações/hora por destino (`business-defaults.md` §4).
- **Volume do MVP:** até 50 organizações (pergunta 3), ou seja, no máximo ~10 000 mensagens/mês se todas esgotarem a quota. A ~US$ 0,004, isto dá **~US$ 40/mês** em tarifas da Meta no pior caso.
- **Equipa pequena e sem operações dedicadas:** cada fornecedor a mais é mais um contrato, mais uma conta a proteger e mais um subcontratante de dados na política de privacidade (Lei n.º 22/11, pergunta 10).

Sem esta decisão, o canal WhatsApp da 2.7 não pode começar e a Meta não pode iniciar a verificação da empresa, que costuma ser a tarefa mais lenta do go-live.

## 2. Alternativas consideradas

### Opção A — Cloud API da Meta, directamente (escolhida)
- **Prós:**
  - Sem taxa de intermediário: paga-se só a tarifa da Meta.
  - Um subcontratante a menos: o número e o texto do alerta vão só para a Meta, que de qualquer forma recebe tudo.
  - API REST simples (`graph.facebook.com`), webhooks assinados com `X-Hub-Signature-256` (HMAC-SHA256 com o *app secret*), versionada.
  - O Vigia já tem o que um BSP venderia a mais (inbox, campanhas, chatbot) ou não precisa disso: só envia alertas e códigos.
- **Contras:**
  - A verificação da empresa, a gestão do número, o token de *system user* e a aprovação dos templates ficam connosco.
  - O suporte da Meta é fraco e lento; não há um interlocutor comercial.
  - Os limites de envio e a classificação de qualidade do número (*quality rating*) são da nossa responsabilidade.

### Opção B — 360dialog (BSP com a Cloud API por baixo)
- **Prós:** sem margem sobre a tarifa da Meta (segundo o próprio fornecedor); apoio no *onboarding* e na verificação; API muito parecida com a Cloud API.
- **Contras:** taxa fixa a partir de **~€ 49/mês por número**, mais do que a tarifa da Meta no volume do beta; mais um subcontratante; mais uma conta a proteger. **Fica como plano de recurso** (§3.6).

### Opção C — Twilio
- **Prós:** fornecedor conhecido, boa documentação, apoio no registo do remetente.
- **Contras:** **~US$ 0,005 de margem por mensagem**, mais do que a própria tarifa da Meta na região; API própria (não é a Cloud API), por isso trocar de fornecedor depois custa mais; mais um subcontratante. **Rejeitada.**

### Opção D — Infobip, Gupshup ou outros BSPs com inbox
- **Prós:** presença em África e apoio comercial.
- **Contras:** preços sob consulta, orientados para atendimento e marketing que não usamos, contratos mais pesados. **Rejeitada para o MVP.**

### Opção E — Bibliotecas não oficiais (WhatsApp Web)
- **Rejeitada:** proibida pelo README §7.7 e pelos termos da Meta; risco de bloqueio do número e de perda de mensagens.

## 3. Decisão

### 3.1 Fornecedor
O Vigia usa a **Cloud API da Meta directamente**, com **um número de telefone dedicado** da Yhanko e um **WhatsApp Business Account (WABA)** em nome da Yhanko. A 360dialog é o plano de recurso (§3.6).

### 3.2 Contas e credenciais
- **Conta:** uma app Meta do tipo *Business*, ligada ao Business Manager da Yhanko depois da verificação da empresa (👔 CEO, §7).
- **Token:** token permanente de um *system user* com as permissões mínimas: `whatsapp_business_messaging`, e `whatsapp_business_management` só para gerir templates. Nunca um token de utilizador pessoal.
- **Segredos em Docker secrets** (`*_FILE`, README §26):
  - `whatsapp_access_token`
  - `whatsapp_app_secret` (verifica as assinaturas dos webhooks)
  - `whatsapp_verify_token` (handshake do webhook)
  - Variáveis normais: `WHATSAPP_PHONE_NUMBER_ID` e `WHATSAPP_WABA_ID`.
- **Rotação** do token de *system user* documentada no runbook; um token revogado leva o canal a `failed` com alerta interno, nunca a um silêncio.

### 3.3 Envio
- **Host fixo:** `graph.facebook.com`, com a **versão da Graph API fixada** na configuração (por exemplo `v24.0`) e revista a cada actualização da Meta. Nenhum URL vindo de dados.
- **`http.Client`** próprio com timeouts (o lint já proíbe `http.DefaultClient`).
- **Interface do canal** da 2.6: `Send(ctx, destination, message) (providerMessageID, error)`. O `wamid` devolvido pela Meta é o `providerMessageID`.
- **Classificação dos erros:**
  - **retentável:** `429`, `5xx`, timeout e os códigos de limite de envio da Meta;
  - **permanente:** template inválido ou pausado, parâmetros inválidos;
  - **destino inválido:** número sem WhatsApp, utilizador bloqueou o número, ou fora do opt-in.
  - Um destino inválido desactiva o destino e avisa o utilizador por email.
- **Idempotência:** a *idempotency key* da notificação (2.6) é guardada com o `wamid`; um retry depois de um `200` perdido não pode reenviar (consulta-se primeiro o estado).

### 3.4 Templates
- Submetidos em **português de Portugal** (`pt_PT`). Se a Meta não aprovar `pt_PT` para algum template, usa-se `pt_BR`.
- **`vigia_alerta_erro`** (categoria *utility*). Variáveis, todas truncadas aos limites da Meta e sem PII:
  - projecto;
  - ambiente;
  - tipo de alerta (novo / regressão / pico);
  - título do issue (já redigido pela ingestão), cortado a 60 caracteres;
  - contagem.
  - Botão com **URL** para a página do issue (só o ID; a página exige sessão).
- **`vigia_codigo_verificacao`** (categoria *authentication*): o código do opt-in, com o botão de copiar código que a Meta oferece para esta categoria.
- **Sem stack trace, mensagem completa, email, IP nem dados do utilizador final.** O título do issue pode conter dados vindos do cliente; por isso o corte e a redacção da ingestão são obrigatórios, e o template nunca leva mais nada do evento.
- Os templates e as suas versões ficam no repositório (`internal/modules/notifications/templates/whatsapp/`), e a submissão à Meta é um passo do runbook.

### 3.5 Opt-in, opt-out e webhooks
- **Opt-in verificado (README §7.7):**
  - o utilizador escreve o número, normalizado para E.164 (`+244…`), e recebe o código pelo template de autenticação;
  - o código tem 6 dígitos (CSPRNG), é guardado só como hash, expira em 10 min e aceita no máximo 5 tentativas;
  - no máximo 3 envios de código por número por hora e 5 por utilizador por dia, para não pagar SMS-bombing por WhatsApp.
- **Opt-out:** responder `PARAR` ou `STOP` (sem distinguir maiúsculas), ou desligar na UI, desactiva o destino de imediato.
- **Webhook `GET|POST /integrations/whatsapp/webhook`:**
  - o `GET` faz o handshake com `hub.verify_token`, comparado em tempo constante;
  - o `POST` verifica `X-Hub-Signature-256` sobre o **body cru**, em tempo constante, **antes** de fazer parse;
  - limite de body de 1 MiB e rate limit de 120 pedidos/min por IP (`business-defaults.md` §4);
  - processamento idempotente por `wamid` + estado;
  - estados `sent`, `delivered`, `read` e `failed` actualizam o histórico de entregas;
  - "entregue" significa entregue segundo a Meta, não lido (README §7.7).
- **Números encriptados em repouso** (ADR-015) e **mascarados** na UI (`+244 9•• ••• 123`). Para procurar um número sem o desencriptar, guarda-se um índice HMAC do número.

### 3.6 Quota, custo e recurso
- **Quota:** 200 mensagens/mês por organização (ADR-009), contadas **no envio aceite pela Meta**, incluindo os códigos de verificação.
  - A 80 % e a 100 %, avisa-se o owner por email (o mesmo mecanismo do ADR-009).
  - A 100 %, os alertas seguem por **Telegram e email** (`suppressed` com motivo `quota_exceeded` no WhatsApp).
- **Custo visível ao owner:** mensagens do mês × tarifa configurada (`WHATSAPP_PRICE_USD_PER_MESSAGE`, por defeito `0.004`), marcado como estimativa.
- **Plano de recurso:** se a verificação da Meta falhar ou demorar mais de **6 semanas**, ou se o número for bloqueado por qualidade, o CTO avalia a 360dialog. O adaptador isola tudo o que é específico da Cloud API (host, autenticação, formato do webhook), e a 360dialog usa um formato muito próximo, por isso a troca é só de adaptador.
- **Lançamento:** se o WhatsApp não estiver pronto no go-live, o MVP lança com email + Telegram (decisão do CEO na pergunta 8). O WhatsApp **não bloqueia o go-live**.

## 4. Consequências

### Positivas
- Custo mínimo: no pior caso do beta, ~US$ 40/mês em tarifas, sem taxas fixas.
- Nenhum subcontratante novo além da própria Meta.
- O adaptador fica pequeno (REST + um webhook) e testável com um servidor falso.

### Negativas / Trade-offs aceites
- A verificação da empresa, o número e os templates são trabalho nosso, com o suporte fraco da Meta.
- Os limites de envio por número começam baixos e só sobem com qualidade e volume. Num lançamento com muitas organizações a ligar o WhatsApp ao mesmo tempo, os primeiros dias podem ficar limitados.
- As tarifas mudam por decisão da Meta e por país; a estimativa de custo mostrada é aproximada.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Verificação da empresa recusada ou demorada | Média / Alto | Começar já (👔 §7); documentos e domínio consistentes; recurso à 360dialog após 6 semanas; lançar com email + Telegram |
| Template recusado ou recategorizado como *marketing* (mais caro) | Média / Médio | Texto estritamente informativo, sem promoção; templates revistos pelo CTO antes da submissão; alertar se a Meta mudar a categoria |
| Número bloqueado por má qualidade (utilizadores a bloquear) | Baixa / Alto | Opt-in verificado, anti-ruído (cooldown, 10/h, digest), opt-out imediato, quota por organização |
| Envio de códigos para números de terceiros (custo e abuso) | Média / Médio | Limites por número e por utilizador (§3.5); sessão autenticada e MFA para os papéis privilegiados |
| Webhook falsificado altera estados de entrega | Baixa / Médio | Assinatura HMAC verificada sobre o body cru, em tempo constante; testes negativos (assinatura inválida, replay, body grande) |
| Fuga do token de *system user* | Baixa / Crítico | Docker secret, permissões mínimas, rotação no runbook, nunca em logs (redacção já existente) |
| Transferência internacional de dados (Lei n.º 22/11) | Média / Alto | A Meta entra como subcontratante na política de privacidade e no parecer jurídico já pedido para o go-live (pergunta 10) |

## 6. Validação / Protótipo / Benchmark

Antes de activar o canal em `staging`:

1. **Testes do adaptador** contra um servidor falso da Graph API: sucesso, `429` com espera, `5xx`, timeout, template pausado, número sem WhatsApp, e retry depois de resposta perdida sem duplicar.
2. **Testes do webhook:** assinatura válida e inválida, body alterado, `verify_token` errado, body acima do limite, estados fora de ordem e estados repetidos.
3. **Opt-in:** código expirado, tentativas esgotadas, limites de envio por número e por utilizador, opt-out por `PARAR` e `STOP`.
4. **Ensaio real** com o número de teste da Meta: um alerta de cada tipo e um código, vistos num telemóvel, com o histórico de entregas a mostrar `delivered`.
5. **Custo:** comparar o custo estimado do mês com a factura da Meta no primeiro mês de beta.

**Sinais para rever esta decisão:** a verificação passa as 6 semanas; o número perde qualidade duas vezes num trimestre; o volume passa as 100 000 mensagens/mês (comparar tarifas de volume e BSPs); ou um cliente exige um número próprio por organização.

## 7. Decisões e acções do CEO 👔

1. **Aprovar a Cloud API directa** como fornecedor do WhatsApp (recomendado), ou escolher a 360dialog desde o início (~€ 49/mês por número, com apoio no *onboarding*).
2. **Iniciar a verificação da empresa** no Meta Business Manager em nome da Yhanko: documentos da empresa, domínio do Vigia com email e site activos, e uma pessoa responsável.
3. **Número de telefone dedicado** para o WhatsApp do Vigia, que não esteja já registado em nenhuma app WhatsApp, e o **nome de apresentação** ("Vigia" ou "Vigia by Yhanko"), que a Meta tem de aprovar.
4. **Meio de pagamento** na conta da Meta (cartão da empresa; o Claude não introduz dados de pagamento).
5. **Confirmar** que a Meta entra como subcontratante no parecer jurídico da Lei n.º 22/11 (pergunta 10).
