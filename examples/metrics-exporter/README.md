# Exemplos de Envio de Métricas (Host, Aplicação, BD e Infraestrutura)

Exemplos mínimos para empurrar métricas de **host**, **aplicação**, **PostgreSQL**, **Redis** e **Docker** (README §7.4) para o Vigia usando uma chave de ingestão (`vg_ing_...`) em `POST /api/v1/ingest/metrics` e eventos operacionais em `POST /api/v1/ingest/events`.

## Pré-requisitos

1. Cria uma chave `ingest` (`vg_ing_...`) no projecto pretendido em **Definições → API Credentials**.
2. Exporta as variáveis de ambiente:

```bash
export VIGIA_URL="https://api.vigia.example"
export VIGIA_INGEST_KEY="vg_ing_..."
export VIGIA_HOST="$(hostname -s)"
```

## 1. Script shell de exemplo (`push_metrics.sh`)

Envia um lote comprimido em `gzip` com métricas de host (CPU, memória, disco), aplicação (pedidos, erros, latência) e infraestrutura (ligações PostgreSQL, memória Redis, contentores Docker activos):

```bash
./examples/metrics-exporter/push_metrics.sh
```

## 2. Boas práticas de cardinalidade (ADR-007)

- Usa apenas `gauge` ou `counter` (delta positivo).
- Mantém labels de baixa cardinalidade (`host`, `service`, `env`, `instance`, `mount`, `status_class`).
- Nunca envies `user_id`, `email`, `request_id`, `trace_id`, `session_id`, endereços IP ou UUIDs em labels — pontos com labels proibidos são rejeitados com `400 VALIDATION_FAILED`.
- Envia `Idempotency-Key` e `event_id` determinístico por ponto para permitir retries seguros em caso de `429`/`503`.
