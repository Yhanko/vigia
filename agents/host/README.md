# vigia-agent

Envia métricas de um servidor Linux (CPU, memória, disco, rede, carga) para o Vigia. Só lê `/proc` e o espaço dos discos, não abre portas e não recebe comandos. Decisões no [ADR-042](../../docs/adr/042-host-agent.md).

> Precisa do endpoint `/api/v1/ingest/metrics` (Fase 3).

## Instalar

```bash
cd agents/host
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o vigia-agent ./cmd/vigia-agent

sudo useradd --system --no-create-home --shell /usr/sbin/nologin vigia-agent
sudo install -m 0755 vigia-agent /usr/local/bin/
sudo install -d -m 0750 -o root -g vigia-agent /etc/vigia-agent
sudo install -m 0640 -o root -g vigia-agent /dev/null /etc/vigia-agent/ingest_key
sudo nano /etc/vigia-agent/ingest_key      # colar a chave vg_ing_… do projecto
printf 'VIGIA_AGENT_URL=https://vigia.example.com\nVIGIA_AGENT_INGEST_KEY_FILE=/etc/vigia-agent/ingest_key\n' \
  | sudo tee /etc/vigia-agent/agent.env >/dev/null
sudo install -m 0644 packaging/vigia-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now vigia-agent
journalctl -u vigia-agent -f
```

## Configuração

| Variável | Obrigatória | Descrição |
|---|---|---|
| `VIGIA_AGENT_URL` | sim | Endereço do Vigia, em `https` (`http` só para loopback) |
| `VIGIA_AGENT_INGEST_KEY_FILE` | sim | Ficheiro com a chave `vg_ing_`. Recusado se outros utilizadores o puderem ler |
| `VIGIA_AGENT_HOST` | não | Label `host`; por defeito, o hostname |
| `VIGIA_AGENT_INTERVAL` | não | Entre `10s` e `1h`; por defeito `60s` |
| `VIGIA_AGENT_CA_FILE` | não | CA própria, para instalações com certificado interno |
| `VIGIA_AGENT_CLIENT_CERT_FILE` e `VIGIA_AGENT_CLIENT_KEY_FILE` | não | Certificado de cliente (mTLS), exigido por um proxy à frente do Vigia |

## Métricas

`host.cpu.utilization`, `host.memory.used_ratio`, `host.memory.available_bytes`, `host.swap.used_ratio`, `host.load1`, `host.uptime_seconds`, `host.disk.used_ratio` e `host.disk.free_bytes` (por `mount`), `host.network.receive_bytes` e `host.network.transmit_bytes` (contadores delta, por `interface`).

Os rácios vão de 0 a 1. CPU e rede aparecem a partir da segunda amostra. Overlay, `tmpfs` e interfaces de contentores são ignorados, com o máximo de 16 discos e 16 interfaces.

## Se o Vigia estiver em baixo

As amostras ficam em memória (até 10 000 pontos ou 24 h) e são reenviadas com espera crescente. Um reinício do agente perde as que estiverem por enviar.
