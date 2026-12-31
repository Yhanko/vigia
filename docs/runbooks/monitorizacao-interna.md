# Monitorização interna (README §14)

Três camadas, cada uma cobre a falha da anterior:

1. **Métricas** em `:9090/metrics` de cada processo, só na rede `backend`.
2. **Prometheus + Alertmanager + Grafana** (`compose.monitoring.yaml`, opcional): SLOs e alertas internos.
3. **Watchdog externo** ([alerta-externo.md](alerta-externo.md)): obrigatório, corre fora do VPS.

## Activar

1. Criar em `secrets/` os ficheiros `ops_discord_webhook_url.txt` (o webhook de
   um canal da equipa: *Definições do canal → Integrações → Webhooks*; **nunca** o
   bot dos clientes) e `grafana_admin_password.txt`. Têm de ser legíveis pelos
   utilizadores `65534` e `472` dos contentores.
2. Subir:
   ```bash
   docker compose -f compose.monitoring.yaml up -d
   ```
3. Abrir o Grafana por túnel SSH: `ssh -L 3001:127.0.0.1:3001 <vps>`, dashboard **Vigia: SLOs da plataforma**.

É um projecto do Compose separado, para o `scripts/deploy.sh` não o remover.
Precisa da plataforma já a correr, porque se liga à rede `vigia_backend`
(`VIGIA_BACKEND_NETWORK` muda o nome).

## Alterar regras

As regras estão em `infrastructure/monitoring/prometheus/rules.yml`. Cada
alerta novo leva `runbook` e um caso em `rules_test.yml`:

```bash
docker run --rm --network none -v "$PWD/infrastructure/monitoring:/m:ro" -w /m/prometheus --entrypoint promtool prom/prometheus:v3.13.7 test rules rules_test.yml
```

## Traces (OpenTelemetry)

Desligados por defeito. `OTEL_EXPORTER_OTLP_ENDPOINT` aponta para um
collector OTLP/HTTP acessível na rede `backend` (o `worker` não tem saída para
a internet) e `OTEL_TRACES_SAMPLER_ARG` define a fracção amostrada (0 a 1,
por defeito 0,05). O `trace_id` aparece nos logs JSON. O texto SQL, os
argumentos, os URLs reais e os cabeçalhos nunca entram nos spans.

## Erros da plataforma no próprio Vigia (dogfooding)

`VIGIA_SELF_DSN_FILE` aponta para um ficheiro com o DSN de um projecto
interno. Só saem os registos de nível `error`, redigidos, no máximo cerca de
10 por minuto por processo, para que uma falha na ingestão não se alimente a
si própria. No `worker`, o host do DSN tem de ser `api:8080`.
