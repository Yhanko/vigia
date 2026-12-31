# Alertas no Discord

O Vigia envia alertas para a tua conta do Discord, para um canal do teu servidor e para colegas. Tudo se faz em **Notificações → Discord**.

## Ligar a minha conta

1. No Vigia, carrega em **Ligar a minha conta**. Aparece um comando, como `/vigia ligar …`.
2. No Discord, escreve esse comando numa conversa privada com o bot do Vigia, ou num servidor onde ele esteja.
3. O bot responde "Conta ligada". Só tu vês a resposta.

O comando serve uma vez e dura 10 minutos. Não o partilhes: quem o usar fica a receber os teus alertas.

Para receberes mensagens privadas, tens de estar num servidor com o bot e permitir mensagens privadas dos membros desse servidor (*Definições de privacidade* do servidor).

## Ligar um canal

Precisas de ser proprietário ou administrador no Vigia e de ter a permissão **Gerir servidor** no Discord.

1. No Vigia, carrega em **adiciona o bot ao servidor** e escolhe o servidor. O bot pede só para ver canais e enviar mensagens.
2. Escolhe se o canal recebe os alertas de toda a organização ou de um projecto, e carrega em **Ligar um canal**.
3. Escreve o comando no canal que vai receber os alertas.

Num canal privado, dá primeiro ao bot acesso a esse canal. Todas as pessoas que vêem o canal vêem os alertas.

## Adicionar um colega

Serve também para quem não tem conta no Vigia.

1. Pede ao colega o ID do Discord: *Definições → Avançadas → Modo de programador*; depois, botão direito no próprio nome → **Copiar ID do utilizador**.
2. No Vigia, preenche o nome e o ID. Se o colega for membro da organização, escolhe-o na lista.
3. O colega recebe uma mensagem do bot com **Aceitar** e **Recusar**. Não recebe alertas antes de aceitar.

| Colega | O que recebe |
|---|---|
| Membro do Vigia | Os alertas que essa pessoa já recebe |
| Sem conta | Os alertas da organização. Pode também ser alvo do [escalonamento](escalonamento-e-turnos.md) |

Se o bot não conseguir enviar o convite, o ecrã diz porquê e podes reenviar. Quem recusa não pode ser convidado de novo pela mesma organização, mas pode ligar a própria conta, se tiver uma. Um convite sem resposta é apagado ao fim de 30 dias.

Limites: 20 convites por dia em cada organização e 3 por dia para a mesma pessoa.

## Ver e parar

| Comando | Numa conversa privada | Num canal |
|---|---|---|
| `/vigia estado` | Mostra o que está ligado à tua conta | Mostra o que está ligado ao canal |
| `/vigia parar` | Pára tudo o que recebes, em todas as organizações | Desliga o canal |

Num canal, os dois exigem **Gerir servidor**. Também podes remover uma ligação no Vigia. Quem sai da organização deixa de receber na sua conta.

## Se os alertas deixarem de chegar

Se o bot for removido do servidor, ou bloqueado, o Vigia desliga o destino e avisa por email quem o ligou. Resolve a causa e liga outra vez.

## O que o Discord recebe

O ID da tua conta ou do canal e o texto do alerta: projecto, ambiente, título do erro e um link. O detalhe fica no Vigia, atrás do teu login. O Discord guarda as mensagens fora de Angola.
