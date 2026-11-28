# ADR-018: Fornecedor de WhatsApp — ElectroSoftware (Evolution API)

- **Estado:** Aceite (decisão do CEO, 2026-11-28), com os riscos do §5 aceites pelo CEO
- **Data:** 2026-11-28
- **Responsável:** CEO (decisão); CTO (Claude) (desenho e salvaguardas)
- **Revisão CTO:** Aprovado com salvaguardas obrigatórias (2026-11-28). **O CTO recomendou a Cloud API oficial da Meta** (§2, opção B); o CEO decidiu pela ElectroSoftware.
- **Fase bloqueada:** Antes do canal WhatsApp da TASKS 2.7 (o email e o Telegram não dependem deste ADR)
- **Referências:** ADR-020 (fornecedores trocáveis); README §7.7 (WhatsApp, regra emendada por este ADR), §15; TASKS 2.6, 2.7; ADR-004, ADR-009, ADR-015; `docs/decisions/perguntas-ceo.md` (perguntas 4, 8 e 10); `docs/decisions/business-defaults.md` §4 e §4.1

---

## 1. Contexto

O WhatsApp é o canal de alerta que mais diferencia o Vigia em Angola/PALOP (pergunta 1 do CEO). A quota do beta é de 200 mensagens/mês por organização (pergunta 4), com o limite de 10 notificações/hora por destino (`business-defaults.md` §4).

O CEO escolheu a **ElectroSoftware**, um intermediário que fornece uma **instância própria da Evolution API** ligada a um número de WhatsApp. A documentação do fornecedor descreve:

- **Ligação do número:** por **QR code**, no painel `app.electrosoftwares.com/whatsapp`. Volta a ligar-se com `GET /instance/connect/{instancia}`.
- **Autenticação:** header `apikey`, com uma chave própria de cada instância.
- **Envio de texto:** `POST /message/sendText/{instancia}` com `{"number": "244900000000", "text": "..."}` (número internacional só com dígitos). Também há `sendMedia` (base64 ou URL).
- **Estado da ligação:** `GET /instance/connectionState/{instancia}` → `state` em `open | close | connecting`.
- **Webhook** configurado no painel, com os eventos `messages.upsert` (mensagens recebidas, incluindo ficheiros em base64 no body) e `connection.update`. **A documentação não descreve assinatura nem autenticação do webhook.**

**Facto técnico que determina o risco:** uma instância da Evolution API ligada por QR code usa o conector **Baileys**, que imita o cliente WhatsApp Web. **Não é a WhatsApp Business Platform oficial da Meta.** Consequências:

- O uso automatizado de uma conta WhatsApp por um cliente não oficial vai contra os termos do WhatsApp. **O número pode ser banido, sem aviso e sem recurso.**
- Não há templates aprovados, nem categorias de preço, nem estados de entrega garantidos pela Meta.
- A sessão do número (o equivalente a ter o WhatsApp Web aberto) fica nos servidores do intermediário.

## 2. Alternativas consideradas

### Opção A — ElectroSoftware, Evolution API ligada por QR code (escolhida pelo CEO)
- **Prós:**
  - Arranque imediato: sem verificação da empresa na Meta, sem aprovação de templates, sem número aprovado.
  - Sem tarifa por mensagem da Meta (o custo é o contrato com a ElectroSoftware, a confirmar no §7).
  - API REST muito simples; fornecedor local, com quem se pode falar.
  - Texto livre: as mensagens não ficam presas a templates.
- **Contras:**
  - **Não oficial:** risco de banimento do número, que deixa o canal parado até se ligar outro número.
  - Webhook sem assinatura documentada.
  - Sem estados de entrega (só "aceite pela instância").
  - Mais um subcontratante, que vê o conteúdo das mensagens e guarda a sessão do número.
  - Depende de o número continuar ligado (um telemóvel reiniciado ou a sessão expirada desliga o canal).

### Opção B — Cloud API oficial da Meta, directa (recomendada pelo CTO, não escolhida)
- **Prós:** oficial, sem risco de banimento por automação; webhooks assinados (`X-Hub-Signature-256`); estados `sent`, `delivered`, `read` e `failed`; ~US$ 0,004 por mensagem *utility* na região "Rest of Africa", ou seja, ~US$ 40/mês no pior caso do beta.
- **Contras:** verificação da empresa na Meta (lenta), templates aprovados, número dedicado aprovado. **Fica como caminho de migração** (§3.8).

### Opção C — BSP oficial (360dialog, Twilio)
- **Prós:** oficial, com apoio no *onboarding*.
- **Contras:** taxa fixa (~€ 49/mês por número na 360dialog) ou margem por mensagem (~US$ 0,005 na Twilio). Alternativa à opção B se a verificação directa falhar.

## 3. Decisão

### 3.1 Fornecedor e âmbito
- O canal WhatsApp do Vigia usa **uma instância da ElectroSoftware** ligada a **um número dedicado da Yhanko**.
- O número **não pode ser** o número principal da empresa nem um número pessoal: se for banido, só se perde o canal de alertas.
- **Uma só instância para toda a plataforma.** Os clientes não ligam números próprios; recebem alertas do número do Vigia.
- **O WhatsApp é um canal "beta" e nunca o único canal.** Todos os destinatários têm também email, e o dispatcher passa para email/Telegram quando o WhatsApp falhar (§3.6). O canal **não bloqueia o go-live** (decisão do CEO na pergunta 8).

### 3.2 Configuração e segredos
- `WHATSAPP_BASE_URL`:
  - só `https://`;
  - host validado no arranque contra uma allowlist fixa no código (o host da ElectroSoftware, a confirmar no §7);
  - nenhum URL vindo de dados ou da base de dados.
- `WHATSAPP_INSTANCE`: nome da instância.
- `WHATSAPP_API_KEY_FILE`: a `apikey`, em Docker secret, nunca no frontend nem em logs (a redacção existente cobre o header `apikey`; acrescentar o header à lista).
- `WHATSAPP_WEBHOOK_TOKEN_FILE`: segredo do webhook (§3.5), também em Docker secret.
- `http.Client` próprio com timeouts curtos (5 s), **sem seguir redireccionamentos** e sem proxy do ambiente.

### 3.3 Envio
- **Só texto:** `POST /message/sendText/{instancia}`. O `sendMedia` **não é usado**; os alertas não levam ficheiros.
- **Número:** E.164 guardado (`+244…`) convertido para só dígitos no adaptador. Só números **verificados** (§3.4).
- **Texto construído pelo nosso template**, sem PII nem stack trace:
  - projecto;
  - ambiente;
  - tipo (novo / regressão / pico);
  - título do issue (já redigido pela ingestão), cortado a 60 caracteres;
  - contagem;
  - link para o issue (o link exige sessão).
- **Limpeza do texto:** caracteres de controlo removidos e um máximo de 1 000 caracteres por mensagem. Os caracteres de formatação do WhatsApp (`*`, `_`, `~`, `` ` ``) vindos do evento são neutralizados, para não alterarem o aspecto da mensagem.
- **Interface do canal** da 2.6: `Send(ctx, destination, message) (providerMessageID, error)`. Se a resposta trouxer o ID da mensagem (`key.id`), ele é o `providerMessageID`; senão, fica vazio.
- **Estado:** `sent` significa **aceite pela instância**, não entregue (sem estados de entrega neste fornecedor). A UI mostra "enviado", nunca "entregue".
- **Classificação dos erros:**
  - **retentável:** `5xx`, `429` e timeout;
  - **permanente:** `4xx` de pedido inválido;
  - **instância desligada:** `state` diferente de `open`, ou erro de ligação da instância. A notificação não é retentada no WhatsApp: segue para o recurso (§3.6).
- **Idempotência:** a *idempotency key* da notificação (2.6) é marcada **antes** do envio. Um retry depois de um timeout só reenvia se a instância não tiver aceitado. Sem estados de entrega, isto pode dar uma mensagem repetida rara, o que é aceitável; o contrário, perder o alerta, não é.

### 3.4 Opt-in: é o utilizador quem envia a primeira mensagem
Mandar a primeira mensagem a um número que nunca falou connosco é dos sinais mais fortes de *spam* para o WhatsApp, e aumenta o risco de banimento. Por isso o opt-in é **iniciado pelo utilizador**:

1. Na UI, o utilizador escreve o número (normalizado para E.164). O Vigia mostra um código de 6 dígitos (CSPRNG, guardado só como hash, válido 10 min) e um link `https://wa.me/<numero-do-vigia>?text=VIGIA%20<codigo>`.
2. O utilizador envia `VIGIA <codigo>` do seu WhatsApp para o número do Vigia.
3. O webhook `messages.upsert` recebe a mensagem. Se o número de origem (`remoteJid`) coincidir com o número pedido e o código com o hash, o destino fica **verificado**, e o Vigia responde com uma confirmação.
4. No máximo 5 tentativas por código e 5 códigos por utilizador por dia.

Assim, prova-se que a pessoa controla o número e é ela quem abre a conversa.

**Opt-out:** responder `PARAR` ou `STOP` (sem distinguir maiúsculas), ou desligar na UI, desactiva o destino de imediato e envia uma confirmação.

### 3.5 Webhook `POST /integrations/whatsapp/webhook/{token}`
A documentação não descreve assinatura, por isso:

- **Segredo no caminho:** token de 32 bytes aleatórios (base64url), comparado em **tempo constante**. Um token errado devolve `404` (não revela que a rota existe). O token roda pelo runbook, com dois tokens válidos durante a troca.
- **Validações:**
  - se o painel permitir um header próprio ou assinatura, usa-se também (§7);
  - o campo `instance` tem de ser o nosso;
  - só se aceitam os eventos `messages.upsert` e `connection.update`; os outros são ignorados com `200`.
- **Limites:** body de **256 KiB** (as mensagens com ficheiros em base64 acima disso são recusadas com `413`) e rate limit de 120 pedidos/min por IP (`business-defaults.md` §4).
- **Dados mínimos:**
  - das mensagens recebidas só se lê o texto (`conversation` ou `extendedTextMessage.text`) para reconhecer `VIGIA <codigo>`, `PARAR` e `STOP`;
  - **nunca se guarda** o conteúdo das mensagens, os ficheiros nem o `pushName`;
  - mensagens com `fromMe = true` são ignoradas.
- **Idempotência** por `data.key.id`.
- **Teste negativo obrigatório:** token errado, `instance` errada, body grande, evento desconhecido, JSON inválido e mensagem repetida.

### 3.6 Saúde da instância e recurso
- **Verificação:** um job periódico (fila `maintenance`, de minuto a minuto) chama `GET /instance/connectionState` e regista a métrica `whatsapp_instance_state`. Os eventos `connection.update` actualizam o estado de imediato.
- **Estado diferente de `open` durante mais de 2 min:**
  - o canal fica **degradado**;
  - as notificações WhatsApp pendentes e novas passam para **email (e Telegram, se o utilizador tiver)**, com motivo `channel_unavailable`;
  - a Yhanko recebe um alerta interno por email.
- **Religar o número** é um procedimento manual do runbook, feito por um administrador da Yhanko no painel da ElectroSoftware. **O QR code nunca passa pelo Vigia** nem é mostrado aos clientes.
- **Banimento:** se o número for banido, o canal fica desligado para todos, com aviso aos owners. A recuperação é ligar um número novo e repetir o opt-in de todos os destinos, porque o número de origem muda. O runbook descreve os passos.

### 3.7 Quota e anti-ruído
- **Quota:** 200 mensagens/mês por organização (ADR-009), contadas no envio aceite. A 80 % e a 100 %, avisa-se o owner por email. A 100 %, os alertas seguem por email/Telegram (`suppressed` com motivo `quota_exceeded` no WhatsApp).
- **Ritmo global da instância**, para reduzir o risco de banimento:
  - no máximo **20 mensagens por minuto** em toda a plataforma, com um intervalo aleatório de 1–3 s entre mensagens;
  - o excedente espera na fila (não se perde).
- **Anti-ruído:** os limites da 2.5 aplicam-se também aqui (cooldown, 10/h por destino, digest).
- **Nunca** se enviam mensagens a números não verificados, nem mensagens em massa, nem marketing.

### 3.8 Caminho de migração para a API oficial
O adaptador segue o ADR-020: pacote `notifications/providers/whatsapp/electrosoftware`, escolhido por `WHATSAPP_PROVIDER=electrosoftware`, com as capacidades `OptInMode=user_initiated`, `DeliveryReceipts=false` e `MaxPerMinute=20`. A migração para a Meta é um adaptador novo (`whatsapp/metacloud`) e uma mudança de variável, sem alterar o domínio (ADR-020 §3.6). **O CTO revê esta decisão**, recomendando a migração para a Cloud API oficial (opção B) ou para um BSP (opção C), se acontecer **qualquer** destes casos:

- o número é banido ou suspenso **uma vez**;
- a instância fica desligada mais de 4 h somadas num mês;
- o beta passa as **20 organizações** com WhatsApp ligado;
- um cliente exige o canal oficial ou um contrato com SLA.

Para a migração ser rápida, **a verificação da empresa na Meta pode começar já, em paralelo**, sem custo (§7).

### 3.9 Emenda ao README §7.7
A regra "Só API oficial; bibliotecas não oficiais são proibidas" passa a: "**Por decisão do CEO (ADR-018), o MVP usa a ElectroSoftware (Evolution API, ligação por QR code), com as salvaguardas do ADR-018. Qualquer outro cliente não oficial continua proibido.**"

## 4. Consequências

### Positivas
- O WhatsApp pode entrar no MVP sem esperar pela verificação da Meta.
- Sem tarifa por mensagem da Meta; texto livre, sem aprovação de templates.
- Integração pequena (dois endpoints e um webhook), fácil de testar com um servidor falso.

### Negativas / Trade-offs aceites pelo CEO
- **Risco de banimento do número**, com o canal parado até se ligar outro número e repetir os opt-ins.
- Sem confirmação de entrega: "enviado" significa só que a instância aceitou.
- Webhook protegido por um segredo no URL, não por assinatura.
- A ElectroSoftware vê o texto dos alertas e os números dos utilizadores, e guarda a sessão do número.
- Como o canal pode cair, os utilizadores precisam sempre de email como recurso.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Banimento do número por automação não oficial | **Média** / Alto | Número dedicado; opt-in iniciado pelo utilizador; ritmo global baixo; só números verificados; anti-ruído; recurso a email/Telegram; migração para a API oficial ao primeiro banimento (§3.8) |
| Instância desligada (sessão expirada, telemóvel, fornecedor) | Média / Médio | Verificação de minuto a minuto, recurso automático a email, alerta interno, procedimento de religação no runbook |
| Webhook falsificado (sem assinatura) | Média / Médio | Segredo de 32 bytes no caminho, `404` para token errado, `instance` validada, rate limit, efeitos limitados a opt-in e opt-out, testes negativos |
| Opt-in falsificado por pedido forjado | Baixa / Médio | O código tem de vir do número pedido (`remoteJid`), é de uso único, expira e tem tentativas limitadas; o segredo do webhook impede pedidos de fora |
| Fuga da `apikey` | Baixa / Alto | Docker secret, só no servidor, redacção nos logs, rotação no runbook |
| SSRF ou envio para um host errado | Baixa / Alto | Host em allowlist validado no arranque, `https` obrigatório, sem redireccionamentos |
| Ficheiros grandes ou maliciosos no webhook | Média / Baixo | Limite de 256 KiB, ficheiros nunca descodificados nem guardados |
| Dados pessoais no intermediário (Lei n.º 22/11) | Média / Alto | Texto mínimo sem PII; a ElectroSoftware entra como subcontratante na política de privacidade e no parecer jurídico do go-live (pergunta 10); confirmar onde aloja e quanto tempo guarda as mensagens (§7) |
| Fornecedor descontinua o serviço | Baixa / Médio | Adaptador isolado; caminho de migração (§3.8) |

## 6. Validação / Protótipo / Benchmark

Antes de activar o canal em `staging`:

1. **Testes do adaptador** contra um servidor falso da Evolution API:
   - sucesso com e sem `key.id`;
   - `429`, `5xx` e timeout;
   - `4xx`;
   - instância com `state = close`;
   - host fora da allowlist recusado no arranque.
2. **Testes do webhook:** os casos negativos do §3.5; opt-in correcto; código errado, expirado e esgotado; número de origem diferente do pedido; `PARAR` e `STOP`; `fromMe = true` ignorado.
3. **Recurso:** instância desligada → a notificação sai por email com `channel_unavailable`, e o alerta interno é enviado.
4. **Ritmo:** 100 notificações em rajada → no máximo 20 por minuto enviadas, nenhuma perdida.
5. **Ensaio real** com o número dedicado: opt-in completo, um alerta de cada tipo visto num telemóvel, e opt-out.

**Sinais para rever esta decisão:** os do §3.8.

## 7. Acções do CEO 👔 e perguntas à ElectroSoftware

1. **Número dedicado** para a instância (não o número principal da empresa) e o nome de perfil do WhatsApp ("Vigia").
2. **Contrato com a ElectroSoftware**, com respostas por escrito a:
   - preço e limites (mensagens por minuto e por dia);
   - **host** exacto da API (para a allowlist);
   - **onde ficam alojados** os servidores e **quanto tempo guardam** as mensagens e a sessão;
   - se o webhook aceita um **header próprio ou assinatura**, e de que IPs chega;
   - se a resposta do `sendText` traz o ID da mensagem;
   - o que acontece e quanto tempo demoram se o número for banido;
   - SLA e contacto de suporte.
3. **(Recomendado, sem custo)** Iniciar já a verificação da empresa no Meta Business Manager, para a migração do §3.8 ser rápida se for precisa.
4. **Confirmar** que a ElectroSoftware entra como subcontratante no parecer jurídico da Lei n.º 22/11 (pergunta 10).
