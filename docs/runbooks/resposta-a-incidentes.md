# Processo de resposta a incidentes (README §14.6)

Para um problema concreto, abrir primeiro o runbook dele. Este documento diz
quem faz o quê, quando se comunica e como se fecha.

## 1. Severidade

| Nível | Quando | Primeira resposta | Actualizações |
|---|---|---|---|
| **SEV1** | dados de clientes expostos ou perdidos; plataforma inteira em baixo; ingestão a perder eventos | 15 min, a qualquer hora | de 30 em 30 min |
| **SEV2** | uma função essencial em baixo (alertas, um canal, login) ou degradada para muitos clientes | 1 h, em horário alargado (7h–23h de Luanda) | de 2 em 2 h |
| **SEV3** | degradação com alternativa; um cliente afectado | próximo dia útil | na resolução |

Na dúvida entre dois níveis, escolher o mais grave. Uma suspeita de exposição
de dados é **sempre SEV1**, mesmo sem confirmação.

## 2. Papéis

Com equipa pequena, uma pessoa pode ter vários papéis, mas cada papel tem um nome escrito no registo.

- **Responsável do incidente:** decide e mantém o registo. Por defeito, o CTO.
- **Quem executa:** faz o diagnóstico e as acções.
- **Comunicação:** o CEO fala com clientes, autoridades e imprensa. Mais ninguém o faz sem ele pedir.

## 3. Passos

1. **Declarar:** severidade, hora e responsável, no registo. Declarar cedo custa pouco.
2. **Conter:** parar o dano antes de procurar a causa (rollback, desligar a função, revogar a credencial).
3. **Comunicar:** SEV1 e SEV2 chegam ao CEO em menos de 30 minutos.
4. **Recuperar:** seguir o runbook. Uma acção de cada vez, cada uma com a hora.
5. **Confirmar:** o sintoma desapareceu para o cliente, não só na métrica. Vigiar 30 minutos.
6. **Fechar:** registar a hora da resolução e marcar o postmortem.

**Registo:** hora em UTC, quem, o que viu ou fez, resultado. Só IDs; nunca
dados de clientes nem segredos.

## 4. Comunicação aos clientes

Dizer o que está afectado, desde quando, o que o cliente deve fazer e quando
há notícias. Não especular sobre a causa nem prometer hora de resolução.

> Desde as {hora} UTC, {função} está {indisponível/lenta}. {Os eventos
> enviados neste período são/não são guardados.} Estamos a tratar do problema e damos
> notícias às {hora}.

Se houver dados pessoais envolvidos, seguir
[exposicao-de-dados-de-tenant.md](exposicao-de-dados-de-tenant.md): há prazos legais.

## 5. Postmortem

Obrigatório em SEV1 e SEV2, em **5 dias úteis**, com o
[modelo](modelo-postmortem.md). É sem culpa: descreve o que o sistema
permitiu, não quem errou. Cada acção tem dono e prazo e entra no `TASKS.md`.
O CTO confirma as acções 30 dias depois.
