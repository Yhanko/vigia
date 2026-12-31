# Escalonamento e turnos

Quando um incidente abre, o Vigia avisa logo os proprietários, os administradores e as integrações da organização. O **escalonamento** insiste: se ninguém reconhecer o incidente, avisa outras pessoas, nível a nível.

Configura-se em **Incidentes → Escalonamento**. Só proprietários e administradores podem alterar; todos os membros podem ver quem está de serviço.

## 1. Criar um turno (opcional)

Um turno diz quem está de serviço em cada momento. Clica em **Novo turno** e indica:

- a **rotação**, diária ou semanal;
- o **primeiro dia** e a **hora da passagem**. Num turno semanal, a passagem é sempre no dia da semana do primeiro dia;
- o **fuso horário**, por exemplo `Africa/Luanda`. A passagem mantém a mesma hora local quando o relógio muda;
- as **pessoas**, pela ordem em que entram.

Para uma troca pontual, usa **Quem substitui** no turno e escolhe o início e o fim. No fim, a rotação continua como estava. Se duas substituições se sobrepuserem, vale a última criada.

## 2. Definir os níveis

Liga o escalonamento, escolhe a severidade a partir da qual começa e acrescenta os níveis. Cada nível tem:

- **quem avisar**: pessoas, turnos ou integrações (webhook, Slack, Teams);
- **os minutos à espera** de resposta antes de passar ao seguinte.

O nível 1 é avisado quando o incidente abre. **Repetições** diz quantas vezes a lista recomeça depois do último nível, até 5. Depois disso pára e a cronologia do incidente diz que ninguém respondeu.

Exemplo: nível 1, turno «Primário», 10 minutos; nível 2, a pessoa responsável, 15 minutos; 1 repetição. Se ninguém reconhecer, há avisos aos 0, 10, 25 e 35 minutos, e termina aos 50.

## 3. Parar

O escalonamento pára quando alguém **reconhece** ou **resolve** o incidente. Se o incidente voltar a abrir, recomeça no nível 1.

## O que convém saber

- As pessoas recebem o aviso no Vigia, no email da conta e nos destinos que ligaram (Telegram, WhatsApp, navegador). O horário de silêncio de cada pessoa vale para esses destinos, mas não para o email da conta.
- Durante um **silêncio** ou uma **janela de manutenção**, o escalonamento fica à espera e continua no mesmo nível quando terminar.
- Se num nível não houver ninguém para avisar (a pessoa saiu da organização, o turno está vazio ou a integração foi desligada), passa logo ao nível seguinte. A cronologia do incidente regista-o.
- Cada destino recebe no máximo 10 avisos por hora. As quotas do plano também contam.
- A passagem de nível pode atrasar até cerca de 15 segundos.
- Uma alteração aos níveis vale também para os incidentes em curso. Um turno usado num nível só pode ser apagado depois de o tirares de lá.
