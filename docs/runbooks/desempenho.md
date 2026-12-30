# Runbook: perfis de CPU e memória

Medir antes de optimizar (README §13.10). O profiler do Go está desligado por
omissão e, quando ligado, só escuta em `127.0.0.1` dentro do contentor.

1. Ligar no processo a estudar, com `VIGIA_PPROF: "true"` no seu `environment`, e
   recriar só esse serviço. O log mostra `pprof enabled`.
2. Recolher o perfil a partir da rede do próprio contentor:
   ```bash
   docker run --rm --network container:$(docker compose ps -q api) -v "$PWD:/out" -w /out golang:1.27.5 go tool pprof -proto -output=cpu.pb.gz "http://127.0.0.1:6060/debug/pprof/profile?seconds=30"
   ```
   Para memória usar `/debug/pprof/heap`, para goroutines `/debug/pprof/goroutine`.
3. Ler: `go tool pprof -top cpu.pb.gz`.
4. Tirar a variável e recriar o serviço.

Os perfis mostram nomes de funções e não dados de clientes, mas não se publicam: o
repositório é público.
