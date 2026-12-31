# Runbook: bot do Discord (ADR-045)

Um só bot serve todos os clientes. O canal dos alertas internos usa um webhook à parte ([monitorizacao-interna.md](monitorizacao-interna.md)).

## 1. Criar a aplicação 👔

No [portal do Discord](https://discord.com/developers/applications), com uma conta da Yhanko que tenha autenticação em dois passos:

1. **New Application**. Copiar *Application ID* e *Public Key*.
2. **Bot → Reset Token**. Guardar o token só em `secrets/discord_bot_token.txt`.
3. **Bot:** deixar desligados os três *Privileged Gateway Intents* e ligar *Public Bot*, para os clientes o poderem adicionar.
4. **Installation:** só *Guild Install*. Em *Install Link*, escolher *None*: o link certo é o do ecrã do Vigia.

## 2. Configurar o Vigia

No `.env` do servidor:

```
DISCORD_PROVIDER=botapi
DISCORD_APPLICATION_ID=<Application ID>
DISCORD_PUBLIC_KEY=<Public Key>
```

O `secrets/discord_bot_token.txt` tem de ser legível pelo utilizador `65532`. Fazer o deploy: sem um destes valores, a `api` e o `dispatcher` recusam arrancar.

Só depois de a `api` estar no ar, no portal, em **General Information → Interactions Endpoint URL**:

```
https://<domínio>/integrations/discord/botapi/interactions
```

O Discord faz logo um PING assinado e outro com assinatura errada, e só guarda o endereço se as respostas estiverem certas.

## 3. Registar os comandos

Uma vez, e sempre que os comandos mudem. Repetir não faz mal.

```bash
docker compose -f compose.yaml -f compose.prod.yaml exec api /vigia discord register-commands
```

## 4. Verificar com o bot real

Os testes usam um Discord simulado. Isto só se confirma com o verdadeiro, num servidor de teste:

- [ ] o portal aceita o endereço das interacções;
- [ ] `/vigia ligar`, `/vigia estado` e `/vigia parar` aparecem e respondem, em privado e num canal;
- [ ] as respostas só são visíveis para quem escreveu;
- [ ] quem não tem "Gerir servidor" não liga um canal;
- [ ] um convite chega, "Aceitar" responde e os botões desaparecem;
- [ ] um erro com `@everyone` e com um link no título não menciona ninguém nem cria um link, no computador e no telemóvel;
- [ ] bloquear o bot, e removê-lo do servidor, desliga o destino e envia o email (códigos 50007 e 50001);
- [ ] duas mensagens com o mesmo `nonce` dão uma só;
- [ ] a mensagem de teste chega em poucos segundos.

## 5. Problemas

| Sintoma | Causa provável |
|---|---|
| "A aplicação não respondeu" | A `api` demorou mais de 3 s ou não é acessível de fora |
| O portal recusa o endereço | `DISCORD_PUBLIC_KEY` errada, ou o relógio do servidor atrasado mais de 5 minutos |
| "Não foi possível concluir agora" | Redis ou base de dados indisponível: nada foi gravado |
| `discord_token_refused` nos logs | Token revogado: [compromisso-de-credencial.md](compromisso-de-credencial.md) |
| Os comandos não aparecem | Falta o passo 3, ou o bot foi adicionado sem o link do ecrã |

O Discord bloqueia durante algum tempo um IP com 10 000 respostas 401, 403 ou 429 em 10 minutos. O Vigia abranda antes disso; se acontecer, pôr `DISCORD_PROVIDER=none`, reiniciar o `dispatcher` e procurar a causa.

Com mais de 100 servidores, o Discord exige que a aplicação seja verificada. Pedir antes de lá chegar.
