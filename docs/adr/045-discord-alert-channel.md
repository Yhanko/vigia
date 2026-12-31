# ADR-045: Discord como canal de alertas

- **Estado:** Aceite
- **Data:** 2026-12-31
- **Responsável:** Dev B
- **Revisão CTO:** Aprovado à partida (2026-12-31), se cumprir os requisitos do pedido; confirmar na verificação final
- **Fase bloqueada:** nenhuma
- **Substitui:** o canal Telegram previsto em ADR-008, ADR-010, ADR-018, ADR-019 e ADR-020 (decisão do CEO de 2026-12-31)
- **Referências:** README §7.7; ADR-004, ADR-008, ADR-012, ADR-015, ADR-020, ADR-044

---

## 1. Contexto

O Discord substitui o Telegram. Os alertas chegam a uma pessoa, por mensagem privada, ou a um canal de um servidor. Há duas diferenças que importam: um canal pertence a um servidor que outra pessoa gere, e passa a ser possível avisar colegas que não têm conta no Vigia.

O risco principal é enviar mensagens a quem não as pediu, ou deixar que alguém ligue um canal ou uma conta que não é sua.

## 2. Alternativas consideradas

### Opção A — Um bot da plataforma e interacções por HTTP (escolhida)
- **Prós:** o cliente só carrega num botão; nenhum cliente nos entrega segredos; não há processo novo, porque o Discord chama um endpoint assinado.
- **Contras:** um problema com o nosso token afecta todos os clientes.

### Opção B — Um bot de cada cliente
- **Contras:** passávamos a guardar tokens com poder sobre servidores alheios. **Rejeitada.**

### Opção C — Processo permanente ligado ao gateway
- **Contras:** mais um processo com estado e com ligação aberta, só para receber três comandos e dois botões. **Rejeitada.**

### Opção D — Webhooks de canal criados pelo cliente
- **Contras:** não chegam a pessoas e o endereço é um segredo. **Rejeitada** para os clientes. É, no entanto, o que serve para os alertas internos da Yhanko (§3.7).

## 3. Decisão

### 3.1 Configuração
- `DISCORD_PROVIDER` (`none` por defeito, ou `botapi`), `DISCORD_APPLICATION_ID`, `DISCORD_PUBLIC_KEY` e o token em `secrets/discord_bot_token.txt` (`DISCORD_BOT_TOKEN_FILE`).
- O host é sempre `https://discord.com`. Não há variável que o mude, nem em desenvolvimento.
- O bot pede apenas "Ver canais" e "Enviar mensagens".
- `vigia discord register-commands` regista os comandos. Repetir não tem efeito.

### 3.2 Envio
- Adaptador `providers/discord/botapi` com o cliente `ssrf`, sem redireccionamentos. O token nunca aparece em erros nem em logs.
- Pessoa: `POST /users/@me/channels` e depois `POST /channels/{id}/messages`. Canal: só o segundo.
- O texto do evento vai dentro de um bloco de código, onde o Discord não interpreta menções, Markdown nem links, e sem acentos graves nem caracteres de direcção do texto. `allowed_mentions` vai sempre vazio. O único link é o do Vigia, escrito por nós fora do bloco.
- `nonce` de 24 caracteres, derivado por SHA-256 da `IdempotencyKey`, com `enforce_nonce`. O Discord só garante a unicidade durante alguns minutos; para lá disso vale a idempotência do ADR-004 §3.3.

### 3.3 Erros
| Resposta do Discord | Tratamento |
|---|---|
| 429 | Repete depois do maior valor entre `Retry-After` e `retry_after`. Se for global, o processo pára todos os envios até lá |
| 5xx, rede, tempo esgotado | Repete |
| 40003 (conversas abertas depressa de mais) | Repete mais tarde |
| 50007, 50278, 50033, 10003, 10013, 50001, 50013 | Destino inválido: pára e avisa o responsável por email |
| 401 | Problema do nosso token: repete de 5 em 5 minutos e **nunca** invalida destinos de clientes |
| 403 ou 404 sem um dos códigos acima | Não invalida o destino |
| Outros 4xx | Erro permanente desta mensagem |

O Discord bloqueia temporariamente um IP com 10 000 respostas 401, 403 ou 429 em 10 minutos. O disjuntor do canal, partilhado por todos os destinos Discord, e os intervalos do 401, do 403 e do 429 mantêm-nos longe disso. Uma resposta que diz quando voltar não abre o disjuntor: o canal ocupado de um cliente não pára os outros.

### 3.4 Entrada
- `POST /integrations/discord/botapi/interactions`. A assinatura Ed25519 sobre `timestamp + corpo` é verificada **antes** de ler o JSON. Falhou: 401.
- Recusam-se pedidos com mais de 5 minutos de diferença e, durante 15 minutos, qualquer repetição do mesmo identificador de interacção. Sem Redis, os comandos ficam indisponíveis: recusar é mais seguro do que aceitar uma repetição.
- O Discord espera no máximo 3 segundos. O trabalho tem 2 segundos; se não chegar, a pessoa vê um pedido para tentar de novo e nada fica gravado.
- O port ganha `Responder`, opcional, para fornecedores que esperam resposta no próprio pedido. O domínio devolve texto neutro e o adaptador traduz. O domínio não conhece nenhum fornecedor.
- Os pedidos de todos os clientes chegam dos mesmos IPs. Por isso, um `Responder` tem um limite por IP mais alto (1200/min) e, depois da assinatura, um limite por pessoa (20/min).

### 3.5 Ligações
- **Código:** 32 bytes aleatórios, 10 minutos, uma utilização, guardado em SHA-256. Quem o criou tem de continuar na organização e com a mesma permissão quando é usado.
- **Minha conta:** `/vigia ligar <código>`. O ID é o da interacção assinada, nunca o de um formulário.
- **Canal:** o mesmo comando, num servidor, por quem tem "Gerir servidor" ou "Administrador" segundo o payload assinado, e só se o bot puder escrever nesse canal. Recebe os alertas da organização ou de um só projecto. Só um canal da organização inteira pode ser alvo do escalonamento. Se o canal estiver ligado das duas formas, recebe cada alerta uma vez.
- **Colega:** quem gere destinos (`project:update`) indica nome, ID do Discord e, se existir, o membro do Vigia. Fica pendente até **esse ID** carregar em "Aceitar".
  - Com membro: recebe o que essa pessoa recebe.
  - Sem conta: recebe só os alertas da organização e pode ser alvo do escalonamento.
  - "Recusar" impede novos convites dessa organização, mesmo depois de apagado o colega. Fica apenas o HMAC do ID.
  - Um convite sem resposta é apagado ao fim de 30 dias.
  - Limites: 20 convites por dia e por organização; 3 por dia para o mesmo ID, somando todas as organizações.
- `/vigia parar` numa conversa privada desliga essa pessoa em todas as organizações. Num servidor desliga o canal, e só por quem o gere. `/vigia estado` mostra as ligações, com as mesmas regras.
- As respostas só são visíveis para quem escreveu.
- **Quem sai da organização** perde os destinos pessoais na mesma transacção. O envio volta a confirmar, no último momento, que a pessoa ainda é membro.

### 3.6 Dados
- O Discord (EUA) passa a tratar o ID da pessoa ou do canal e o texto do alerta, que não leva dados pessoais nem stack trace. É um subcontratante fora de Angola.
- IDs cifrados (ADR-015) e pesquisados por HMAC. Os ecrãs mostram só os últimos quatro algarismos.
- `notification_link_tokens` e `notification_refusals` são tabelas novas com RLS `ENABLE` e `FORCE`. A `vigia_definer` tem `SELECT` e `DELETE`.
- Ligar, convidar, aceitar, recusar, testar, parar e remover ficam no registo de auditoria, sem IDs.
- Os destinos entram na exportação. Os códigos e as recusas não, porque só contêm hashes.

### 3.7 Alertas internos
O watchdog externo e o Alertmanager usam um webhook de um canal da Yhanko, sem relação com o bot dos clientes: um problema no bot não pode calar o aviso desse problema.

### 3.8 Fim do Telegram
Os destinos Telegram são apagados pela migration. O histórico de envios mantém-se até ao fim da retenção de 90 dias.

## 4. Consequências
- **Positivas:** um só canal de conversa para pessoas e equipas; colegas sem conta também são avisados.
- **Negativas:** para receber mensagens privadas, a pessoa tem de estar num servidor com o bot e permitir mensagens dos membros. Quando não é possível, o ecrã di-lo.
- **Fora desta decisão:** reconhecer incidentes a partir do Discord.

## 5. Fontes
Documentação oficial do Discord, consultada em 2026-12-31: Interactions Overview, Receiving and Responding, Application Commands, Message, User, Rate Limits, Opcodes and Status Codes, Permissions e OAuth2.

## 6. Validação
Testes em `providers/discord/botapi`, `notifications`, `tests/e2e` e `tests/security`, com um Discord simulado. O que só se confirma com o bot real está em `docs/runbooks/discord.md`.
