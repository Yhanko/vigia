# Envelopes reais dos SDKs oficiais (TASKS 2.9)

Fixtures de regressão do parser, do normalizador e do agrupamento `v1`, usadas
por `sdk_fixtures_test.go`. Cada pasta `<sdk>-<versão>` tem o que um SDK
oficial enviou de facto, com a app da matriz (`tests/contract/sentry/<sdk>`):
`MatrixAlpha` duas vezes (têm de agrupar juntas) e `MatrixBeta` uma vez.

| Pasta | SDK | Versão |
|---|---|---|
| `node-8.0.0`, `node-11.22.0` | `@sentry/node` | mínima e a mais recente em 2026-12-01 |
| `browser-8.0.0` | `@sentry/browser` | mínima da matriz (ADR-017 §3.10) |
| `python-2.0.0`, `python-3.0.2` | `sentry-sdk` | mínima e a mais recente em 2026-12-01 |
| `php-4.0.0` | `sentry/sentry` (`sentry-laravel`) | mínima da matriz (ADR-017 §3.10) |
| `java-7.0.0` | `io.sentry:sentry` (`sentry-java`) | mínima da matriz (ADR-017 §3.10) |
| `dotnet-4.0.0` | `Sentry` (`sentry-dotnet`) | mínima da matriz (ADR-017 §3.10) |
| `go-0.27.0`, `go-0.50.0` | `sentry-go` | mínima e a mais recente em 2026-12-01 |

Os ficheiros:

- `NNN.envelope`: o corpo descomprimido; o teste volta a comprimi-lo quando
  `content_encoding` é `gzip` (o `sentry-sdk` Python envia sempre gzip);
- `NNN.meta.json`: caminho, `Content-Encoding`, `User-Agent` e tipos de item;
- `expected.json`: o resumo esperado (golden).

**Anonimização:** depois de gravados, os caminhos absolutos da máquina
foram trocados por `/app`, `/venv`, `/go`, `/sdk`, e o `server_name` por
`matrix-host`; os `length` dos itens foram recalculados. Nunca se grava aqui
um envelope de um cliente real nem dados pessoais.

**Gravar uma versão nova:** correr a app da matriz com `SENTRY_DSN` a apontar
para um servidor HTTP local que guarde o corpo e os cabeçalhos de cada pedido,
anonimizar como acima, e correr
`go test ./internal/modules/ingestion -run TestRecordedSDKEnvelopes -update-sdk-golden`.
Rever o diff do `expected.json`: uma impressão digital diferente numa pasta
existente quebra o agrupamento dos issues que já existem (ADR-017 §3.9).
