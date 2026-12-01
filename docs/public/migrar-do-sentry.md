# Migrar do Sentry para o Vigia em 2 minutos

> Documentação pública. O Vigia recebe erros dos **SDKs oficiais Sentry** (licença MIT): não há SDK novo para instalar nem código para mudar. Só se troca o **DSN**.
>
> *Sentry é uma marca da Functional Software, Inc. O Vigia não é afiliado nem endossado pela Sentry; "compatível com SDKs Sentry" descreve apenas o protocolo que aceitamos.*

## 1. Criar o projecto e copiar o DSN (1 minuto)

1. Entre no Vigia, abra a organização e crie um projecto (**Projectos → Novo projecto**).
2. Em **Credenciais**, crie uma credencial do tipo **DSN** e copie-a. Tem este formato:

   ```text
   https://<chave_publica>@<host-do-vigia>/<id_do_projecto>
   ```

   A chave do DSN é pública e só serve para **enviar erros** desse projecto: não lê dados nem dá acesso à conta. Pode ir para o código do frontend.
3. Para SDKs de browser, indique na credencial as **origens permitidas** (ex.: `https://loja.exemplo.ao`). Pedidos de outras origens são recusados.

## 2. Trocar o DSN na aplicação (1 minuto)

Mantenha o SDK que já usa. Mude só o valor do DSN (de preferência numa variável de ambiente, ex.: `SENTRY_DSN`).

**Node.js** (`@sentry/node` ≥ 8.0)
```js
Sentry.init({ dsn: process.env.SENTRY_DSN, environment: "production", release: "loja@1.4.2" });
```

**Browser, React, Vue** (`@sentry/browser`, `@sentry/react`, `@sentry/vue` ≥ 8.0)
```js
Sentry.init({ dsn: "https://<chave_publica>@<host-do-vigia>/<id_do_projecto>", environment: "production" });
```

**Python, Django, Flask, FastAPI** (`sentry-sdk` ≥ 2.0)
```python
sentry_sdk.init(dsn=os.environ["SENTRY_DSN"], environment="production")
```

**PHP / Laravel** (`sentry/sentry` ≥ 4.0, `sentry/sentry-laravel` ≥ 4.0)
```dotenv
SENTRY_LARAVEL_DSN=https://<chave_publica>@<host-do-vigia>/<id_do_projecto>
```

**Java / Spring Boot** (`io.sentry:sentry`, `sentry-spring-boot` ≥ 7.0)
```properties
sentry.dsn=https://<chave_publica>@<host-do-vigia>/<id_do_projecto>
```

**.NET / ASP.NET Core** (`Sentry`, `Sentry.AspNetCore` ≥ 4.0)
```json
{ "Sentry": { "Dsn": "https://<chave_publica>@<host-do-vigia>/<id_do_projecto>" } }
```

**Go** (`github.com/getsentry/sentry-go` ≥ 0.27)
```go
sentry.Init(sentry.ClientOptions{Dsn: os.Getenv("SENTRY_DSN"), Environment: "production"})
```

Reinicie a aplicação. O primeiro erro aparece em **Issues** em poucos segundos e o alerta "novo issue em produção" (criado com o projecto) avisa os donos da organização por email; ligue o Telegram e o WhatsApp em **Notificações** para os receber também.

## 3. Confirmar que funciona

Provoque um erro de teste, por exemplo em Node:

```js
Sentry.captureException(new Error("Teste do Vigia"));
await Sentry.flush(5000);
```

Deve ver o issue "Error: Teste do Vigia" no projecto. Se não aparecer, veja a secção 6.

## 4. Source maps (JavaScript minificado)

O Vigia aceita o upload por **Debug IDs** do `sentry-cli` e dos plugins de bundler (`@sentry/vite-plugin`). Aponte-os para o Vigia com um token de CLI (`vg_cli_…`, com permissão `sourcemaps:write`):

```bash
SENTRY_URL=https://<host-do-vigia> SENTRY_AUTH_TOKEN=vg_cli_... SENTRY_ORG=<org> SENTRY_PROJECT=<projecto> \
  npx @sentry/cli sourcemaps inject ./dist && npx @sentry/cli sourcemaps upload ./dist
```

A API antiga de *release files* (`releases files upload-sourcemaps`) não é suportada: use Debug IDs.

## 5. Opções do SDK que deve rever

| Opção | Recomendação no Vigia |
|---|---|
| `tracesSampleRate`, `profilesSampleRate`, `replaysSessionSampleRate` | Pode deixar: esses dados são aceites e **descartados** (ver limitações). Para poupar rede, ponha `0`. |
| `sendDefaultPii` | Deixe `false`. O Vigia redige palavras-passe, tokens, cartões e IPs, mas o melhor dado pessoal é o que nunca sai da aplicação. |
| `release`, `environment` | Defina sempre: os alertas por defeito só olham para `production`, e "resolver numa release" precisa da release. |
| `beforeSend` | Continua a funcionar como no Sentry. |

## 6. Problemas comuns

| Sintoma | Causa provável |
|---|---|
| `401` / `403` | DSN errado, credencial revogada ou origem do browser não permitida. |
| `429` com `X-Sentry-Rate-Limits` | Limite de ritmo (600 eventos/min por DSN, 1 000/min por organização) ou quota diária/mensal esgotada. Os SDKs respeitam o cabeçalho e voltam a enviar sozinhos. |
| `429 … :backpressure` | O Vigia está a proteger a fila de ingestão; o SDK espera 60 s e tenta de novo. |
| `413` | Evento acima de 1 MiB (por exemplo `extra` enorme). |
| O erro aparece mas sem nomes de ficheiro legíveis | Faltam os source maps (secção 4). |

Limites, o que não é suportado e as retenções: [Limitações conhecidas](./limitacoes-conhecidas.md).
