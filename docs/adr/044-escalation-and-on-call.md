# ADR-044: Escalonamento de incidentes e turnos

- **Estado:** Aceite
- **Data:** 2026-12-31
- **Responsável:** Dev B
- **Revisão CTO:** Aprovado à partida (2026-12-31), se cumprir os requisitos do pedido; confirmar na verificação final
- **Fase bloqueada:** Fase 9
- **Referências:** README §7.8, §10.5; TASKS Fase 9; ADR-004, ADR-008, ADR-009, ADR-011, ADR-020

---

## 1. Contexto

Quando um incidente abre, o Vigia avisa uma vez os proprietários e administradores e os destinos partilhados. Se ninguém vir o aviso, nada mais acontece. Falta insistir com outras pessoas, por ordem, e saber quem está de serviço.

O risco principal é o contrário do habitual: avisar duas vezes, avisar sem fim ou, pior, deixar de avisar depois de um reinício.

## 2. Alternativas consideradas

### Opção A — Estado em PostgreSQL e um job periódico na fila que já existe (escolhida)
- **Prós:** o avanço de nível, os avisos na fila e a cronologia ficam na mesma transacção; sobrevive a reinícios; não há processo novo.
- **Contras:** precisão de cerca de 15 segundos.

### Opção B — Um job do River agendado para cada nível
- **Contras:** os jobs já agendados ficam com a política antiga e têm de ser cancelados ao reconhecer. Um job perdido ou descartado pára o escalonamento sem ninguém saber. **Rejeitada.**

### Opção C — Serviço externo (PagerDuty, Opsgenie)
- **Contras:** custo e mais um subcontratante de dados. Quem o usa já pode ligá-lo por webhook. **Rejeitada.**

## 3. Decisão

### 3.1 Política
- **Uma política por organização**, desligada por defeito. Tem severidade mínima, 1 a 10 níveis e 0 a 5 repetições.
- Cada nível tem 1 a 10 alvos e um **tempo de espera** de 1 a 1440 minutos. O nível 1 avisa quando o incidente abre; o seguinte avisa quando passa o tempo de espera do anterior sem que ninguém reconheça.
- Um alvo é uma **pessoa**, um **turno** ou um **destino partilhado** (webhook, Slack, Teams). Os destinos pessoais de outra pessoa não se podem escolher: chegam através dela.
- Depois do último nível, recomeça no primeiro até esgotar as repetições. O máximo absoluto são 60 avisos de nível por incidente; o escalonamento termina e fica escrito na cronologia que ninguém respondeu.
- O aviso inicial a proprietários e administradores não muda. O escalonamento acrescenta, não substitui.
- Uma alteração à política aplica-se também aos incidentes em curso, no passo seguinte. Desligá-la pára-os.

### 3.2 Turnos
- Rotação diária ou semanal entre 1 e 50 pessoas, com hora de passagem e fuso horário IANA. O dia da semana da passagem é o da data de início.
- A conta faz-se em **dias do calendário local**, nunca em múltiplos de 24 h. Assim, a passagem é sempre à mesma hora local. Se a hora não existir (Março) ou existir duas vezes (Outubro), há exactamente uma passagem, porque se compara o instante e não o relógio.
- Uma substituição troca a pessoa de serviço entre dois instantes. Se duas se sobrepuserem, vale a criada em último lugar.

### 3.3 Motor
- `incidents.Open` cria o estado (`incident_escalations`) **na transacção que abre ou reabre** o incidente. Se um incidente em aberto subir para a severidade mínima, começa nessa altura.
- O job `oncall.escalate` corre no `worker`, na fila `alerts`, a cada 15 segundos. Descobre o que está vencido por uma função `SECURITY DEFINER` que só devolve identificadores e trata cada incidente numa `WithTenantTx`.
- Em cada passo, bloqueia primeiro a linha do **incidente** e depois a do escalonamento, e volta a verificar o estado e a hora. O reconhecimento bloqueia a mesma linha: ou acontece antes e o nível já não avisa, ou depois e o aviso já tinha saído.
- Avisos na fila, cronologia e novo estado são gravados juntos. Um worker morto a meio não deixa nada; outro repete o passo. Dois workers não podem fazer o mesmo passo. Na entrega, vale a idempotência que já existe por `dispatch_id` (ADR-004 §3.3).

### 3.4 Quando não avisa
- **Silêncio ou manutenção:** o nível fica à espera e é verificado de minuto a minuto. Não se gasta nem se salta. A cronologia regista-o uma vez.
- **Pessoa que saiu, conta suspensa, turno vazio, destino removido, limite por hora esgotado:** se nenhum alvo do nível puder receber, passa logo ao nível seguinte e regista-o. Entre repetições espera sempre o tempo do nível, para não gastar todas de uma vez.
- Valem as quotas e o limite de 10 avisos por hora e por destino que já existem. O horário de silêncio de cada pessoa também vale para os destinos dela, mas o email da conta é sempre enviado.

### 3.5 Acesso e dados
- Permissão nova `oncall:manage`, para proprietários e administradores. Todos os membros podem ver a política e os turnos.
- Quatro tabelas com RLS `ENABLE` e `FORCE`. A `vigia_definer` tem `SELECT` e `DELETE` para a eliminação de clientes.
- Todas as alterações vão para o registo de auditoria. A exportação inclui a política, os turnos e as substituições; o estado interno fica de fora, porque a cronologia já o conta.
- A cronologia guarda identificadores de pessoas, nunca nomes nem moradas de entrega.

## 4. Consequências
- **Positivas:** um incidente sem resposta chega a mais alguém; o comportamento lê-se na cronologia.
- **Negativas:** mais uma consulta a cada 15 segundos, com índice parcial só sobre o que está activo.
- **Fora desta decisão:** várias políticas por organização, chamadas de voz e SMS.

## 5. Validação
Testes em `internal/modules/oncall` e `tests/resilience`: mudança de hora nos dois sentidos, reconhecer no momento da passagem de nível, worker morto a meio, dois workers em simultâneo, pessoa que saiu, turno vazio, silêncio, manutenção, limite de repetições e acesso entre organizações.
