# Vigia Host Agent (`vigia-agent`)

O `vigia-agent` é o agente leve em Go (binário estático único, zero dependências externas) para recolher métricas de sistema Linux e enviá-las para a API de ingestão do Vigia (`POST /api/v1/ingest/metrics`) usando uma chave `vg_ing_...`.

---

## Métricas recolhidas (README §7.4)

| Métrica | Tipo | Origem Linux | Descrição |
|---|---|---|---|
| `host.cpu.utilization` | `gauge` | `/proc/stat` | Percentagem de utilização de CPU (0–100) entre duas amostras |
| `host.memory.utilization` | `gauge` | `/proc/meminfo` | Percentagem de memória utilizada (`1 - MemAvailable/MemTotal`) |
| `host.memory.used_bytes` | `gauge` | `/proc/meminfo` | Memória utilizada em bytes |
| `host.load.1m` | `gauge` | `/proc/loadavg` | Load average de 1 minuto |
| `host.disk.utilization` | `gauge` | `syscall.Statfs` | Percentagem de utilização do ponto de montagem (por omissão `/`) |
| `host.network.rx_bytes` | `counter` | `/proc/net/dev` | Delta de bytes recebidos (exclui `lo`) |
| `host.network.tx_bytes` | `counter` | `/proc/net/dev` | Delta de bytes transmitidos (exclui `lo`) |

---

## Configuração (flags ou variáveis de ambiente)

| Flag | Variável de ambiente | Obrigatório | Por omissão | Descrição |
|---|---|---|---|---|
| `--endpoint` | `VIGIA_ENDPOINT` | Sim | — | URL base do Vigia (ex.: `https://vigia.exemplo.ao`). Exige HTTPS fora de loopback |
| `--ingest-key-file` | `VIGIA_INGEST_KEY_FILE` | Sim* | — | Caminho de ficheiro com a chave `vg_ing_...` (recomendado, modo `0400`) |
| `--ingest-key` | `VIGIA_INGEST_KEY` | Sim* | — | Chave `vg_ing_...` (evitar em argumentos CLI; preferir ficheiro) |
| `--interval` | `VIGIA_INTERVAL` | Não | `30s` | Intervalo de recolha (`5s`..`5m`) |
| `--host-label` | `VIGIA_HOST_LABEL` | Não | `os.Hostname()` | Valor da label `host` (sem PII) |
| `--disk-path` | `VIGIA_DISK_PATH` | Não | `/` | Ponto de montagem monitorizado |
| `--ca-file` | `VIGIA_CA_FILE` | Não | — | Bundle PEM de CA privada para validar o servidor |
| `--client-cert` | `VIGIA_CLIENT_CERT` | Não | — | Certificado X.509 do cliente para **mTLS opcional** |
| `--client-key` | `VIGIA_CLIENT_KEY` | Não | — | Chave privada PEM do cliente para **mTLS opcional** |
| `--queue-size` | `VIGIA_QUEUE_SIZE` | Não | `200` | Máximo de lotes retidos em memória durante falhas de rede |

---

## mTLS Opcional (autenticação mútua de agentes)

Quando `--client-cert` e `--client-key` são fornecidos, o `vigia-agent` apresenta o certificado cliente durante o handshake TLS 1.2+ (mTLS). No Caddy de produção, é possível exigir certificado cliente num subdomínio dedicado de agentes:

```caddyfile
agents.{$VIGIA_DOMAIN} {
    tls {
        client_auth {
            mode require_and_verify
            trusted_ca_cert_file /etc/caddy/agent-ca.pem
        }
    }
    reverse_proxy api:8080
}
```

---

## Exemplo de unidade `systemd` hardened

```ini
[Unit]
Description=Vigia Host Metrics Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/local/bin/vigia-agent \
  --endpoint=https://vigia.exemplo.ao \
  --ingest-key-file=/run/credentials/vigia-agent.service/ingest_key \
  --interval=30s
LoadCredential=ingest_key:/etc/vigia-agent/ingest.key
Restart=always
RestartSec=5s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
MemoryMax=64M
CPUQuota=15%

[Install]
WantedBy=multi-user.target
```

---

## Resiliência e segurança

- **Fila limitada em memória:** em caso de queda da rede ou do servidor, retém até `--queue-size` lotes e descarta os mais antigos — nunca causa OOM no host monitorizado.
- **Backpressure:** respeita `429 Too Many Requests` / `503 Service Unavailable` e o cabeçalho `Retry-After`, com backoff exponencial + jitter.
- **Redacção local:** labels passam pela política de chaves sensíveis antes de sair do host; credenciais nunca são escritas em logs.
- **Graceful shutdown:** em `SIGINT`/`SIGTERM`, faz flush com timeout curto (5 s) antes de terminar.
