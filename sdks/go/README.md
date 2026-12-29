# Vigia Go SDK (`github.com/Yhanko/vigia/sdks/go`)

SDK oficial em Go para a plataforma **Vigia** (ADR-021, TASKS 2.10).

- **Zero dependências externas** (apenas a biblioteca padrão do Go; compatível com Go 1.24+).
- **Protocolo de envelopes compatível com a ingestão do Vigia** (ADR-017, `gzip`, `X-Sentry-Auth`), com divisão automática de lotes acima de 900 KiB em vários envelopes e contabilização explícita em `DroppedCount()` de eventos que não possam ser enviados.
- **Redacção local activa por defeito:** filtra URLs com credenciais (`postgres://user:pass@host`, `redis://`, `mysql://`, `amqp://`), atribuições em texto livre (`password=...`, `passwd=...`, `pwd=...`, `?token=...`, `secret=...`, `api_key=...`), tokens `Bearer`/`Basic`, chaves `vg_ing_`/`vg_cli_`, cartões de pagamento (Luhn), cabeçalhos `Authorization`/`Cookie`, structs e `http.Header` em `WithExtra`, com comparação por palavra em chaves curtas (`pin`, `nif`, `bi`) para preservar nomes legítimos (`shipping_id`, `mapping`, `manifest`, `significant`).
- **Segurança contra falhas na aplicação:** snapshot e serialização imediata de `WithExtra` no momento da captura (sem data races em mapas mutáveis), `recover()` em toda a captura e isolamento por lote no worker; no middleware `Recover`, se a resposta HTTP já tiver começado a ser escrita, o panic é capturado e relançado como `http.ErrAbortHandler` para o `net/http` abortar a resposta truncada.
- **Resiliência e não-bloqueio:** fila limitada em memória, batching, retry com backoff exponencial + jitter, respeito nativo por `429` + `X-Sentry-Rate-Limits` / `Retry-After`.

---

## Instalação

```bash
go get github.com/Yhanko/vigia/sdks/go@v0.1.0
```

*(Até à primeira publicação em produção, os clientes Go podem também usar `github.com/getsentry/sentry-go` com o DSN do Vigia.)*

---

## Início rápido

```go
package main

import (
	"errors"
	"net/http"
	"os"
	"time"

	vigia "github.com/Yhanko/vigia/sdks/go"
)

func main() {
	if err := vigia.Init(
		os.Getenv("VIGIA_DSN"),
		vigia.WithEnvironment("production"),
		vigia.WithRelease("billing-api@1.0.0"),
	); err != nil {
		panic(err)
	}
	defer vigia.Close(3 * time.Second)

	// Captura explícita de erros e mensagens
	vigia.CaptureException(errors.New("order 1001 failed"), vigia.WithTag("service", "billing"))
	vigia.CaptureMessage("worker started", vigia.LevelInfo)

	// Middleware net/http: recupera panics sem vazar stack trace para o cliente HTTP
	mux := http.NewServeMux()
	mux.HandleFunc("/checkout", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           vigia.Recover(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	_ = srv.ListenAndServe()
}
```

Para injecção explícita de dependências (sem estado global), usar `vigia.NewClient(dsn, opts...)`.

---

## Opções principais

| Opção | Default | Descrição |
|---|---|---|
| `WithEnvironment(env)` | `"production"` | Ambiente associado aos eventos |
| `WithRelease(rel)` | `""` | Versão/release da aplicação |
| `WithQueueSize(n)` | `100` | Capacidade da fila limitada em memória |
| `WithBatchSize(n)` | `10` (máx. `20`) | Máximo de eventos agrupados por envelope |
| `WithBatchInterval(d)` | `1s` | Intervalo máximo antes de enviar lote parcial |
| `WithHTTPTimeout(d)` | `5s` | Timeout explícito por pedido HTTP (sem redirects) |
| `WithMaxRetries(n)` | `2` | Tentativas extra em erros `5xx`/rede |
| `WithScrubber(s)` | `DefaultScrubber{}` | Redactor local personalizado (`Scrubber`) |
| `WithErrorHandler(fn)` | `nil` | Callback opcional para erros internos de envio |

---

## Versionamento semântico e publicação (monorepo Go)

O SDK é um módulo Go independente (`sdks/go/go.mod`) sem dependências de `internal/`.
As releases seguem SemVer com prefixo de sub-módulo Go:

```bash
# 1. Validar testes com -race no sub-módulo
cd sdks/go && go vet ./... && go test -race -count=1 ./...

# 2. Actualizar SDKVersion em sdks/go/doc.go e criar a tag anotada em main
git tag -a sdks/go/v0.1.0 -m "Release Vigia Go SDK v0.1.0"
git push origin sdks/go/v0.1.0
```

Ver exemplo completo em [examples/http-server/main.go](examples/http-server/main.go).
