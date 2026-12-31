# ADR-042: Agente de Host (`vigia-agent`)

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-12-30); revisão independente pelo Dev B no fim da Fase 10
- **Fase bloqueada:** Fase 10
- **Referências:** README §3.3, §4.4, §7.4, §24.2 #7; TASKS Fases 3 e 10; ADR-007, ADR-021

---

## 1. Contexto

A Fase 3 aceita métricas por push, mas o cliente tem de escrever o seu próprio envio para saber o CPU, a memória ou o disco de um servidor. O agente corre em máquinas de clientes: tem de ser pequeno, só de leitura e incapaz de as prejudicar.

## 2. Alternativas consideradas

- **Opção A — Binário Go próprio, só com a biblioteca padrão (escolhida).** Pequeno, sem dependências para auditar, contrato igual ao da API.
- **Opção B — OpenTelemetry Collector ou `node_exporter`.** Mais métricas, mas maior e com configuração difícil para o público do Vigia. Continuam possíveis pela ingestão OTLP da Fase 9. **Rejeitada como caminho principal.**

## 3. Decisão

- **Módulo Go autónomo em `agents/host`**, sem dependências externas, como o `sdks/go`. Binário `vigia-agent`, **Linux** (`amd64`, `arm64`) na V1.
- **Só envia; nunca recebe:** sem portas abertas, sem execução remota de comandos, sem actualização automática, sem configuração vinda do servidor.
- **Só lê** `/proc` e o espaço dos sistemas de ficheiros. Corre com utilizador próprio sem privilégios e uma unidade `systemd` endurecida.
- **Métricas V1** (gauges, salvo indicação): `host.cpu.utilization`, `host.memory.used_ratio`, `host.memory.available_bytes`, `host.swap.used_ratio`, `host.load1`, `host.disk.used_ratio` e `host.disk.free_bytes` (label `mount`), `host.network.receive_bytes` e `host.network.transmit_bytes` (counter delta, label `interface`), `host.uptime_seconds`.
- **Labels limitados:** `host` (configurável, hostname por defeito) mais o indicado acima; máximo de 16 mounts e 16 interfaces. **Não recolhe** processos, linhas de comando, utilizadores, IPs nem variáveis de ambiente.
- **Credencial:** `vg_ing_` lida de um ficheiro, recusado se for legível por outros utilizadores. Nunca por argumento, onde apareceria em `ps`.
- **Envio:** só `https` (excepto loopback), TLS 1.2+, sem redirects; CA própria e certificado de cliente (mTLS) opcionais. A verificação TLS não se desliga.
- **Falhas:** fila em memória com tecto de 10 000 pontos, que descarta os mais antigos; backoff com jitter; respeita `Retry-After`; `401` e `403` abrandam para uma tentativa por 5 min. Pontos com mais de 24 h são descartados (ADR-007).
- `event_id` fixo por ponto, para que a repetição não conte duas vezes.
- Intervalo de 60 s por defeito, mínimo de 10 s.

## 4. Consequências

### Positivas
- Instalação de um ficheiro, sem superfície de ataque de entrada.

### Negativas / Trade-offs aceites
- Sem Windows nem macOS na V1; um reinício perde os pontos em fila.
- O mTLS do lado do servidor configura-se no Caddy e só faz sentido em instalações próprias.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Agente comprometido no cliente | Baixa / Alto | Sem privilégios, sem entrada, credencial só de escrita |
| Explosão de séries por mounts ou interfaces efémeras | Média / Médio | Filtros (`veth*`, `docker*`, `overlay`, `tmpfs`) e tectos |
| Fuga da credencial | Baixa / Médio | Ficheiro com permissões verificadas; nunca em logs |

## 6. Validação obrigatória

Leitura de `/proc` com ficheiros de exemplo, incluindo truncados e com valores a recuar; fila cheia; `429`, `401`, `5xx` e servidor parado; ausência da credencial em logs e erros; teste de contrato contra a API real da Fase 3.
