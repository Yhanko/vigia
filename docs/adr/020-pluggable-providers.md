# ADR-020: Fornecedores externos trocáveis (portas e adaptadores, SOLID)

- **Estado:** Aceite
- **Data:** 2026-11-28
- **Responsável:** CTO (Claude), a pedido do CEO
- **Revisão CTO:** Aprovado (2026-11-28)
- **Fase bloqueada:** Antes de fechar a TASKS 2.6 (vale para todo o código novo a partir de agora)
- **Referências:** README §4.5 (fronteiras), §7.7; TASKS 2.4, 2.6, 2.7; ADR-001, ADR-018, ADR-019

---

## 1. Contexto

O CEO definiu a visão (2026-11-28): o Vigia começa com fornecedores escolhidos pelo custo e pela rapidez, e **vai trocá-los** com o tempo e conforme as necessidades:

- **email:** Brevo, mais tarde talvez Resend ou Amazon SES;
- **WhatsApp:** ElectroSoftware, mais tarde a Cloud API da Meta ou um BSP;
- **outros:** armazenamento dos source maps (disco, MinIO, S3), e no futuro SMS ou Web Push.

O Vigia também vai ser integrado noutros sistemas e APIs de startups. **Trocar de fornecedor não pode obrigar a mexer no resto do código.** Tem de ser:

1. acrescentar um adaptador novo, num pacote seu;
2. registá-lo numa linha;
3. mudar a configuração.

É o **princípio aberto/fechado**: o sistema fica aberto a fornecedores novos e fechado a alterações no domínio.

Os fornecedores não fazem as mesmas coisas, e as diferenças obrigam a desenhar isto de propósito:

- a ElectroSoftware aceita texto livre e não confirma entregas;
- a Meta exige templates aprovados e confirma entregas;
- a Brevo protege os webhooks com um token, o SES com uma assinatura do SNS;
- o opt-in do WhatsApp pela ElectroSoftware é iniciado pelo utilizador, e pela Meta é um código enviado por template.

Sem uma regra, cada diferença vira um `if provider == "brevo"` espalhado pelo domínio, e cada troca de fornecedor vira uma reescrita.

## 2. Alternativas consideradas

### Opção A — Portas e adaptadores, com fornecedor escolhido pela configuração (escolhida)
O domínio define interfaces pequenas (portas) e tipos neutros. Cada fornecedor é um adaptador num pacote próprio. Um registo no ponto de arranque (`cmd/vigia`) liga o nome configurado ao adaptador. As diferenças entre fornecedores são declaradas como **capacidades**, não descobertas pelo nome.
- **Prós:** troca por configuração; adaptadores testáveis isoladamente; vários fornecedores podem coexistir durante uma migração; o domínio não conhece nenhum fornecedor.
- **Contras:** um pouco mais de estrutura do que chamar o SDK directamente; é preciso desenhar os tipos neutros com cuidado.

### Opção B — Chamar cada fornecedor directamente no código do domínio
- **Rejeitada:** é o que o CEO quer evitar; cada troca mexe no dispatcher, nos testes e nos webhooks.

### Opção C — Uma camada genérica (por exemplo, um serviço de notificações de terceiros que agrega fornecedores)
- **Rejeitada para o MVP:** mais um fornecedor, mais um custo e mais um subcontratante de dados, para um problema que se resolve bem no código.

## 3. Decisão

### 3.1 Regras SOLID para todo o código do Vigia
Estas regras valem para todos os módulos, não só para as notificações.

- **S — responsabilidade única:** um adaptador só sabe falar com o seu fornecedor (transporte, autenticação, formato, classificação de erros). **Nunca** decide quotas, cooldowns, recursos a outro canal, retries nem quem recebe; isso é do domínio (dispatcher, alertas).
- **O — aberto/fechado:** fornecedor novo = pacote novo + uma linha no registo + configuração. **Proibido** comparar o nome do fornecedor fora do registo e do próprio adaptador (`if provider == "brevo"`); o domínio decide pelas **capacidades** (§3.4).
- **L — substituição de Liskov:** todos os adaptadores de uma porta passam a **mesma suite de testes de contrato** (§3.7). Se um adaptador não passa, não pode ser registado.
- **I — segregação de interfaces:** portas pequenas e separadas (enviar, verificar a saúde, receber webhooks). Um adaptador implementa só as que o fornecedor suporta; o domínio descobre o resto por *type assertion* da porta opcional e pelas capacidades.
- **D — inversão de dependências:**
  - as interfaces são definidas **do lado de quem as usa** (o domínio), como já diz o README §4.5;
  - os adaptadores dependem das portas, nunca o contrário;
  - as dependências chegam pelo construtor, **sem variáveis globais** nem `init()` com efeitos;
  - o único sítio que conhece todos os adaptadores é o ponto de arranque (`cmd/vigia`).

### 3.2 Estrutura de pacotes (notificações; o mesmo molde vale para as outras integrações)

```text
internal/modules/notifications/
├── port/                      # portas e tipos neutros; NÃO importa nada do domínio nem dos adaptadores
│   ├── sender.go              # Sender, HealthChecker, InboundHandler, Capabilities
│   ├── message.go             # OutboundMessage, Destination, SendResult
│   ├── events.go              # InboundEvent e os seus tipos normalizados
│   ├── errors.go              # DeliveryError e ErrorClass
│   └── porttest/              # suite de contrato que todos os adaptadores correm (§3.7)
├── dispatcher.go, render.go … # domínio: políticas, retries, recurso, quotas, templates
└── providers/
    ├── email/smtp/            # SMTP genérico (Mailpit em dev; serve a Brevo, o SES e a Resend por SMTP)
    ├── email/brevo/           # só os eventos (webhook de bounces e queixas)
    ├── email/ses/             # (futuro) eventos via SNS
    ├── discord/botapi/        # ADR-045
    ├── whatsapp/electrosoftware/
    └── whatsapp/metacloud/    # (futuro)
cmd/vigia/providers.go         # registo: nome configurado → construtor do adaptador
```

**Regras de importação**, impostas pelo `depguard` no CI:

- `notifications/port` não importa nada de `internal/modules`.
- `notifications/providers/**` só importa `notifications/port` e `internal/platform/**`; nunca o domínio nem outros adaptadores.
- O domínio (`notifications`, `alerts`, `identity`, …) **não importa** `notifications/providers/**`.
- Só `cmd/vigia` importa os adaptadores.

### 3.3 Portas
Forma indicativa; os nomes exactos ficam no código, mas a separação é obrigatória.

```go
// port/sender.go
type Sender interface {
    Channel() Channel           // email | discord | whatsapp
    Provider() string           // "brevo", "electrosoftware"… só para registo, métricas e histórico
    Capabilities() Capabilities
    Send(ctx context.Context, to Destination, msg OutboundMessage) (SendResult, error) // erros: *DeliveryError
}

type HealthChecker interface { // opcional: só os fornecedores com estado de ligação
    Health(ctx context.Context) (HealthStatus, error)
}

type InboundHandler interface { // opcional: só os fornecedores com webhooks
    Route() string                                      // ex.: "/integrations/whatsapp/electrosoftware"
    Verify(r *http.Request, body []byte) error          // token, assinatura, IPs, instância…
    Parse(body []byte) ([]InboundEvent, error)          // devolve eventos NORMALIZADOS
}
```

- **`OutboundMessage`** é neutro: tipo de alerta, projecto, ambiente, nível, título já redigido, contagem, link e *idempotency key*. O texto final de cada canal é feito pelo renderer do domínio (`render.go`), por canal e por versão de template.
- **O adaptador só converte o formato:**
  - a ElectroSoftware envia o texto renderizado;
  - a Meta põe os mesmos campos nos parâmetros do template aprovado;
  - o SMTP monta o MIME com HTML e texto.
- **`InboundEvent`** tem tipos normalizados:
  - `delivered`, `bounced_hard`, `bounced_soft`, `complaint` e `unsubscribed`;
  - `opt_in_reply` (o utilizador respondeu com o código) e `opt_out`;
  - `connection_up` e `connection_down`.
  - Leva só o endereço, o ID da mensagem do fornecedor e a hora. **O domínio nunca vê o JSON do fornecedor.**
- **`DeliveryError`** mantém as classes que já existem: retentável, permanente e destino inválido, mais "canal indisponível". O `RetryAfter` é opcional.

### 3.4 Capacidades em vez de nomes
Cada adaptador declara o que sabe fazer. O domínio decide a partir daqui e nunca a partir do nome:

| Capacidade | Exemplo ElectroSoftware | Exemplo Meta Cloud | Efeito no domínio |
|---|---|---|---|
| `DeliveryReceipts` | não | sim | A UI mostra "enviado" ou "entregue" |
| `RequiresApprovedTemplates` | não | sim | O renderer entrega campos ao template em vez de texto livre |
| `OptInMode` | `user_initiated` | `provider_code` | Fluxo de opt-in do §3.6 |
| `MaxPerMinute` | 20 | (limite da Meta) | O dispatcher limita o ritmo global desse fornecedor |
| `MaxBodyRunes` | 1 000 | (limite do template) | O renderer corta o texto |

Uma capacidade nova entra na tabela e no tipo `Capabilities`, com um valor por defeito seguro para os adaptadores que já existem.

### 3.5 Registo e configuração
- **Escolha por variável:** `EMAIL_PROVIDER=smtp`, `EMAIL_EVENTS_PROVIDER=brevo`, `DISCORD_PROVIDER=botapi`, `WHATSAPP_PROVIDER=electrosoftware` (ou `none`).
- **Configuração própria de cada adaptador**, com prefixo próprio (`BREVO_*`, `ELECTROSOFTWARE_*`, `META_WHATSAPP_*`). Validada **no arranque**: um nome desconhecido, uma configuração em falta ou um host fora da allowlist fazem o processo **recusar arrancar**. Nunca se descobre o erro no primeiro envio.
- **`cmd/vigia/providers.go`** é o único `switch` sobre nomes de fornecedores: um mapa `nome → construtor`. Acrescentar um fornecedor é uma entrada neste mapa.
- **Segredos sempre como ficheiro** (`*_FILE`, README §26), com nomes por fornecedor (`brevo_webhook_token`, `electrosoftware_api_key`, …).

### 3.6 Dados e migração entre fornecedores
- **Guardar o fornecedor** em cada notificação enviada (`notifications.provider`) e o ID da mensagem com o par `(provider, provider_message_id)`, para os webhooks de um fornecedor antigo continuarem a funcionar durante a troca.
- **Destinos neutros:** um email é um email e um número é um número E.164, seja qual for o fornecedor.
- **WhatsApp:** a verificação do número fica associada ao **número de origem** que a confirmou (`verified_sender`). Se a troca de fornecedor mudar o número do Vigia, os destinos pedem um novo opt-in, pelo `OptInMode` do fornecedor novo; se o número se mantiver, a verificação mantém-se.
- **Webhooks por fornecedor:** `/integrations/{canal}/{fornecedor}/…`, para o antigo e o novo poderem receber em paralelo.
- **Migração com coexistência:** o fornecedor novo é configurado, os testes de contrato passam, a troca faz-se pela variável e o antigo fica a receber webhooks até deixar de ter mensagens em curso. **Voltar atrás é mudar a variável de volta.**

### 3.7 Testes de contrato (Liskov)
`port/porttest` tem uma suite que **todos** os adaptadores de uma porta correm contra um servidor falso do seu fornecedor. Cobre:

- envio com sucesso e devolução do ID;
- a classificação dos erros (`429` e `5xx` → retentável, `4xx` → permanente, destino inválido, timeout);
- o respeito pelo `ctx` (cancelamento e prazo);
- nenhum segredo nem endereço completo nos logs;
- o `Verify` a recusar pedidos sem credencial ou com credencial errada;
- o `Parse` a devolver só eventos normalizados e a recusar JSON inválido;
- a idempotência dos eventos repetidos.

Um adaptador novo só é aceite com a suite verde.

### 3.8 O mesmo molde noutras integrações
- **Source maps (TASKS 2.4):** porta `ObjectStore` (`Put`, `Get`, `Delete`, `Stat`), com adaptadores `disk`, `minio` e `s3`, escolhidos por `ARTIFACT_STORE`.
- **Futuros:** SMS e Web Push (Fase 5), e qualquer API de terceiros que o Vigia consuma: porta no domínio, adaptador no seu pacote, registo no arranque, testes de contrato.
- **Já existentes:** as integrações da Fase 1 que já usam interfaces do lado do consumidor (`Mailer`, `ratelimit.Limiter`, `clock.Clock`) ficam como estão. O `Mailer` passa a usar a porta de email quando a 2.6 a criar.

## 4. Consequências

### Positivas
- Trocar de Brevo para Resend, ou de ElectroSoftware para Meta, é configuração e um adaptador novo, sem reescrever o dispatcher, os alertas nem os testes do domínio.
- Fornecedores podem coexistir durante uma migração, com volta atrás imediata.
- Cada adaptador é pequeno, isolado e testado pelo mesmo contrato.
- O domínio fica legível: não há ramos por fornecedor.

### Negativas / Trade-offs aceites
- Mais pacotes e um registo a manter.
- Os tipos neutros podem precisar de uma capacidade nova quando um fornecedor fizer algo que os outros não fazem.
- Uma funcionalidade muito específica de um só fornecedor só é usada se puder ser descrita como capacidade.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Ramos por fornecedor voltam ao domínio | Média / Médio | `depguard` (§3.2); revisão do CTO; regra do §3.1 (O) |
| Adaptador novo com comportamento diferente quebra o dispatcher | Média / Alto | Suite de contrato obrigatória (§3.7) |
| Configuração errada só descoberta em produção | Baixa / Alto | Validação no arranque, que recusa arrancar (§3.5) |
| Perda de webhooks durante a troca | Baixa / Médio | Rotas por fornecedor e coexistência (§3.6) |
| Interfaces grandes demais | Baixa / Médio | Portas opcionais separadas (§3.3); revisão do CTO |

## 6. Validação

1. `depguard` com as regras do §3.2, a falhar no CI se o domínio importar um adaptador ou um adaptador importar o domínio.
2. A suite `porttest` a correr para `smtp`, `botapi`, `electrosoftware` e `brevo` (eventos).
3. **Prova de troca:** um teste de integração arranca o dispatcher com `EMAIL_PROVIDER=smtp` e depois com um adaptador falso registado só no teste. Os dois passam pelos mesmos testes do domínio **sem alterar código do domínio**.
4. **Arranque:** `WHATSAPP_PROVIDER=desconhecido` → o processo recusa arrancar, com uma mensagem clara.

**Sinal para rever esta decisão:** se mais de duas capacidades novas forem precisas para um único fornecedor, rever se os tipos neutros estão no nível certo.
