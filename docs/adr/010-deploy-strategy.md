# ADR-010: Estratégia de Deploy, Reverse Proxy (TLS), Rollback e Alerta Externo

- **Estado:** Aceite
- **Data:** 2026-12-29
- **Responsável:** Desenvolvedor (Gemini) — proposta baseada nas decisões do CEO (pergunta 5) e do CTO (CTO #68, ADR-019)
- **Revisão CTO:** Aprovado (2026-12-30)
- **Fase bloqueada:** Antes do go-live da Fase 2 (TASKS 2.9)
- **Referências:** README §14.3, §16.2–16.6, §22; TASKS 2.9; ADR-003, ADR-004, ADR-018, ADR-019; `docs/decisions/perguntas-ceo.md` (perguntas 3, 5, 10, 11); `docs/runbooks/whatsapp-electrosoftware.md`; `docs/runbooks/email-dns-spf-dkim-dmarc.md`

---

## 1. Contexto

O CEO aprovou como alvo inicial de produção e staging um **VPS Linux dedicado** (4 vCPU, 8–16 GB RAM, 160–250 GB NVMe, região única na Europa ou África do Sul) correndo **Docker Compose endurecido**, com TLS automático, backups encriptados em object storage S3-compatível e um canal de alerta externo independente (`perguntas-ceo.md` #3, #5, #10, #11).

Para abrir o go-live mínimo da Fase 2 (TASKS 2.9) sem expor dados sensíveis dos clientes nem criar dívida operacional, precisamos de fixar:

1. **Reverse proxy e TLS:** qual o proxy na frente de `api` e `web`, política TLS mínima, cabeçalhos de segurança, redacção de logs do webhook do WhatsApp (CTO #68) e allowlist de IPs da Brevo (ADR-019 §3.4).
2. **Isolamento de rede e firewall do host:** garantir que PostgreSQL, Redis e a porta interna `:9090` (`/metrics`, `/health/*`) nunca ficam acessíveis fora da rede interna Docker.
3. **Ciclo de deploy imutável por SHA e rollback:** promover exactamente a mesma imagem construída no CI de `staging` para `production`, correr `vigia migrate up` antes de substituir os containers, validar com *smoke test* automatizado e reverter automaticamente ou num comando se falhar.
4. **Canal de alerta externo independente (§14.3):** monitorizar o Vigia de fora do próprio VPS para que uma falha total da plataforma ou do dispatcher continue a notificar a equipa.

---

## 2. Alternativas consideradas

### 2.1 Reverse proxy e TLS

#### Opção A — Caddy 2 (escolhida)
- **Prós:** TLS automático (Let's Encrypt / ZeroSSL com renovação nativa e TLS 1.2+ por defeito), configuração declarativa curta e legível (`Caddyfile`), suporte nativo a `log_skip` por matcher (cumpre CTO #68 em 2 linhas) e `remote_ip` para allowlist da Brevo (ADR-019 §3.4), baixo consumo de memória (~30–60 MiB), imagem Alpine oficial fixável por versão e digest.
- **Contras:** ecossistema de middlewares mais pequeno do que Traefik/Nginx em cenários multi-cluster (não aplicável a VPS único com Compose).

#### Opção B — Traefik
- **Prós:** descoberta dinâmica via Docker labels, suporte maduro a Let's Encrypt e métricas.
- **Contras:** exige montar `/var/run/docker.sock` no proxy de borda (superfície de ataque desnecessária se o proxy for comprometido) ou manter configuração estática + dinâmica mais verbosa. **Rejeitada** pela exposição do socket Docker e maior complexidade para 2 serviços (`api` e `web`).

#### Opção C — Nginx + Certbot
- **Prós:** amplamente conhecido.
- **Contras:** exige processo/cron separado para renovação ACME, recarga manual de certificados e configuração mais extensa para redacção selectiva de logs. **Rejeitada.**

### 2.2 Orquestração e promoção de artefactos

#### Opção A — Docker Compose (`compose.yaml` + `compose.prod.yaml`) + GHCR por SHA (escolhida)
- **Prós:** reutiliza integralmente o `compose.yaml` endurecido já testado no CI (`tests/deploy/compose_test.go`), elimina desvios entre dev/staging/prod, imagens imutáveis por SHA em GHCR (`ghcr.io/yhanko/vigia:<sha>`), rollback instantâneo mudando o SHA e re-aplicando `compose`.
- **Contras:** um único nó (downtime breve de segundos durante recriação de container, mitigado pelo shutdown gracioso já implementado). Alinhado com o SLO inicial de 99,5 % e com a regra do README §16.5 (sem Kubernetes prematuro).

#### Opção B — Kubernetes / k3s
- **Contras:** complexidade operacional desproporcional para 1 VPS e < 50 organizações no beta. **Rejeitada** (README §16.5).

### 2.3 Canal de alerta externo independente (§14.3)

#### Opção A — Workflow agendado externo (GitHub Actions) + serviço de uptime SaaS secundário (escolhida)
- **Prós:** corre completamente fora do VPS do Vigia (infraestrutura independente), zero custo adicional para começar, alerta por canal independente (webhook do Discord/email próprio via segredos separados do Vigia) quando `/api/v1/status` falha, devolve erro ou o certificado TLS está a menos de 14 dias de expirar. Pode ser complementado com UptimeRobot / Healthchecks.io para probes de minuto a minuto.
- **Contras:** o cron do GitHub Actions tem granularidade mínima de 5 minutos e jitter ocasional; por isso recomenda-se combinar com um monitor externo gratuito (ex.: Healthchecks.io / UptimeRobot) a cada 1–3 minutos apontado para `/api/v1/status`.

---

## 3. Decisão

### 3.1 Topologia de produção e staging (`compose.yaml` + `compose.prod.yaml`)
- Produção e staging usam **o mesmo ficheiro base** `compose.yaml` acrescido do overlay `compose.prod.yaml`:
  - **`caddy`** (`caddy:2.11.9-alpine`, fixado por digest) é o **único** serviço que publica portas públicas (`80:80` e `443:443`), com `read_only: true`, `cap_drop: ALL`, `cap_add: [NET_BIND_SERVICE]`, `no-new-privileges:true`, limites de CPU/memória/PIDs e volumes dedicados para certificados/dados ACME.
  - **`api`** e **`web`** deixam de publicar portas no host (`ports: !reset []`) e só recebem tráfego através do `caddy` na rede `edge` (`web` usa `networks: !override [edge]`); `api` configura `APP_ENV=production` (ou `staging`) e `TRUSTED_PROXIES` restrito à sub-rede privada do Docker para o cálculo correcto de `ClientIP` (CTO #21).
  - **`db`**, **`redis`**, **`worker`**, **`migrate`** e **`backup`** permanecem exclusivamente na rede `backend` (`internal: true`), sem portas publicadas e sem acesso à internet.
  - **`dispatcher`** liga-se à rede `backend` (para PostgreSQL e Redis) e à rede dedicada **`egress`** (com saída para a internet e sem portas publicadas) para entregar notificações por SMTP/Brevo, Discord e ElectroSoftware (CTO #76).
  - **`mailpit`** é desactivado no overlay de produção (`profiles: ["dev-only"]`).
  - A porta de administração **`9090`** (`/health/live`, `/health/ready`, `/metrics`) nunca é publicada nem encaminhada pelo `Caddyfile`.

### 3.2 Regras obrigatórias do `Caddyfile` (`infrastructure/docker/caddy/Caddyfile`)
1. **TLS 1.2+ obrigatório:** `protocols tls1.2 tls1.3`, redireccionamento automático HTTP → HTTPS.
2. **Segurança no proxy:** cabeçalhos defensivos na borda (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`), remoção de `Server` (`-Server`).
3. **Protecção do token de webhook WhatsApp (CTO #68):** `log_skip` obrigatório no matcher `path /integrations/whatsapp/electrosoftware/webhook/*` para o token no caminho nunca aparecer nos access logs do Caddy.
4. **Allowlist de IPs da Brevo (ADR-019 §3.4):** a rota `/integrations/email/brevo/events` só aceita pedidos vindos dos blocos CIDR configurados em `BREVO_WEBHOOK_ALLOWED_IPS` (default fail-closed se vazio em produção; devolve `403` a qualquer outro IP).
5. **Roteamento:** `/api/*`, `/integrations/*` e `/api/{public_id}/envelope/` + `/store/` (ingestão Sentry) encaminham para `api:8080`; restantes caminhos servem a SPA em `web:8080`.
6. **Bloqueio de rotas internas:** `/metrics` e `/health/*` devolvem `404` na borda pública.

### 3.3 Firewall do host (`infrastructure/host/firewall-ufw.sh`)
- Política por defeito: `deny incoming`, `allow outgoing`.
- Portas permitidas de entrada: **apenas** `SSH` (chave pública apenas, `PasswordAuthentication no`), `80/tcp` e `443/tcp`.
- Nenhum serviço interno publica portas no host (mesmo em `127.0.0.1` em produção), evitando o contorno de UFW pelo `iptables` do Docker.

### 3.4 Pipeline de deploy por SHA, staging e rollback
- **Build imutável, validação em staging e promoção por digest (`.github/workflows/deploy.yml` + `scripts/ci/*`, CTO #81, #91, #94):**
  - O job `prepare` (`timeout-minutes: 40`) valida todos os parâmetros via `env:` (`ACTION` em `deploy|rollback`, `TARGET_SHA` com exactamente 40 caracteres hexadecimais) e chama `scripts/ci/wait-ci-green.sh`, que aguarda até **35 minutos** (`2 100 s`, acima do timeout de 30 min do job `integration`) até `ci.yml` terminar com sucesso para esse SHA exacto.
  - Os três scripts de registry partilham `scripts/ci/registry-lib.sh` (CTO #94): **apenas** quando o registry responde explicitamente que a tag não existe (`not found` / `manifest unknown` / `name unknown` / `404`) é que permitem construir ou criar uma tag; em qualquer erro de rede, DNS, timeout, autenticação (`401`/`403`), erro 5xx ou erro desconhecido, abortam imediatamente (*fail-closed*) com mensagem clara para nunca arriscar substituir uma tag existente.
  - Em **`staging`** (`build-images`), faz checkout exacto do `TARGET_SHA` e chama `scripts/ci/build-or-reuse-images.sh`: para cada imagem (`vigia`, `vigia-web`, `vigia-backup`), se a tag `:<sha>` já existir no GHCR, reutiliza-a sem reconstruir nem sobrescrever; constrói apenas as imagens confirmadamente ausentes (permitindo repetir um build interrompido a meio sem nunca substituir uma tag).
  - Após um deploy real em `staging` com `smoke-test.sh` verde (`steps.check.outputs.configured == 'true'`), o job `deploy` chama `scripts/ci/mark-staging-verified.sh`, que grava a marca imutável `staging-ok-<sha>` por digest no GHCR (recusando substituir digests diferentes ou prosseguir em erro de rede/autenticação). **Um deploy ignorado por falta de segredos/servidor nunca marca o SHA.**
  - Em **`main` / `production`** (`promote-images`), **não há rebuild**: `scripts/ci/promote-images.sh` exige a marca `staging-ok-<sha>`, valida que `:<sha>` e `:staging-ok-<sha>` têm o mesmo digest SHA-256, reutiliza `:prod-<sha>` se já existir com o mesmo digest, recusa sobrescrever se existir digest diferente (ou em erro de rede/autenticação), e promove exactamente esse digest (`imagetools create -t ...:prod-<sha> ...@sha256:...`).
- **Configuração versionada por SHA, `--project-directory` e recriação de Caddy/Redis (`scripts/deploy.sh`, `scripts/ci/release-files.sh`, CTO #80, #90, #92):**
  1. Antes de invocar `scripts/deploy.sh`, o job `deploy` faz checkout do `TARGET_SHA` e usa `scripts/ci/release-files.sh` (fonte única partilhada com o ensaio real) para empacotar e enviar **todos** os ficheiros não-secretos montados pelo Compose (`compose.yaml`, `compose.prod.yaml`, `infrastructure/docker/caddy/Caddyfile` e `infrastructure/docker/redis/redis.conf` — rejeitando sempre `secrets/` e `.env`) para **`${STATE_DIR}/releases/<sha>/`** no servidor sem sobrescrever os ficheiros activos, além de actualizar `scripts/deploy.sh`, `scripts/smoke-test.sh` e `scripts/ci/release-files.sh`.
  2. `deploy.sh` e `smoke-test.sh` passam `--project-directory "${DEPLOY_DIR}"` em **todos** os comandos `docker compose` (incluindo `pull` e `run --rm migrate` com os compose files de `${STATE_DIR}/releases/<sha>/`) para garantir que `.env`, `./secrets/` e os volumes relativos resolvem sempre na pasta de deploy.
  3. `deploy.sh` faz snapshot dos ficheiros activos do `current_sha` em `${STATE_DIR}/releases/<current_sha>/` se ainda não existir.
  4. Faz `docker compose pull` e `docker compose run --rm migrate` (apenas migrations *expand/contract*, README §16.3; o healthcheck do `db` usa `pg_isready -q -h 127.0.0.1 -p 5432` para garantir que o PostgreSQL já aceita TCP após o `initdb`). Se qualquer passo falhar, aborta sem tocar nos serviços nem nos ficheiros activos nem nos ficheiros de estado.
  5. Activa os ficheiros de `${STATE_DIR}/releases/<sha>/`, calcula `VIGIA_CADDYFILE_SHA256` e `VIGIA_REDISCONF_SHA256` (passados como labels em `compose.prod.yaml`), executa `up -d` e, sempre que o `Caddyfile` ou o `redis.conf` tiverem mudado, recria explicitamente `caddy` / `redis` (`--force-recreate`) para garantir que montam o novo ficheiro em vez de ficarem presos ao inode antigo.
  6. Aguarda `/vigia healthcheck` e executa `scripts/smoke-test.sh` (estado público `/api/v1/status`, `/health/ready` interno, confirmação de que `/metrics` devolve `404` na borda, headers TLS/HSTS, e envio opcional de evento sintético de teste).
  7. Só após sucesso completo actualiza `previous_sha` e `current_sha` de forma atómica.
  8. **Rollback automático e manual:** qualquer falha após o início de `up -d` (ou `scripts/deploy.sh rollback [sha]`) repõe os ficheiros de `${STATE_DIR}/releases/<prev_sha>/`, recalcula os hashes de `Caddyfile`/`redis.conf`, recria `caddy`/`redis` se mudaram, e repõe as imagens do SHA anterior sem alterar `previous_sha` (em rollback automático) e sem reverter migrations (README §16.3).

### 3.5 Backups offsite
- O serviço `backup` (já implementado em `compose.yaml`, encriptação streaming por chave pública `age`) escreve backups diários no volume `backups`.
- Um cron/timer no host sincroniza apenas os ficheiros encriptados `.dump.age` + `.sha256` para object storage S3-compatível (Cloudflare R2 / S3 / Backblaze B2) com credenciais *write-only* / retenção gerida por lifecycle. A chave privada `age` nunca entra no VPS nem no bucket.

### 3.6 Canal de alerta externo independente (§14.3)
- **Watchdog externo (`.github/workflows/external-watchdog.yml` + `infrastructure/monitoring/external-watchdog.sh`):** corre em infraestrutura externa ao VPS (GitHub Actions a cada 10 minutos + opção de correr em cron secundário/UptimeRobot).
- Verifica:
  - `GET https://<domínio>/api/v1/status` → HTTP `200` e JSON válido em < 5 s;
  - `GET https://<domínio>/metrics` → bloqueado (`404`/`403`, nunca `200`);
  - Validade do certificado TLS ≥ 14 dias.
- Em caso de falha (após 2 tentativas consecutivas para evitar falsos positivos), envia alerta por um **canal externo independente** (webhook de um canal do Discord da Yhanko, ADR-045 §3.7, ou outro webhook dedicado configurado em segredos do GitHub, fora do VPS do Vigia).

---

## 4. Consequências

### Positivas
- Uma só topologia Compose testada automaticamente no CI (`tests/deploy/compose_test.go`), reduzindo o risco de configuração manual errada no VPS.
- Rollback determinístico por SHA, testável em staging antes de ir para produção.
- Zero exposição pública de `db`, `redis`, `mailpit` ou `:9090`, e conformidade nativa com CTO #68 (webhook WhatsApp sem logs) e ADR-019 §3.4 (IPs Brevo).
- Falha total do VPS continua a disparar alerta externo.

### Negativas / Trade-offs aceites
- VPS único significa um ponto único de falha de hardware (mitigado por backups encriptados offsite e RTO ≤ 2 h definido em `slos-capacity.md`).
- Deploy via Compose tem uma janela de indisponibilidade curta (alguns segundos) durante o *recreate* do container `api`, mitigada pelo shutdown gracioso; *rolling/blue-green* sem queda fica para a Fase 8.

---

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Exposição acidental de PostgreSQL, Redis ou `/metrics` | Baixa / Crítico | `compose.prod.yaml` remove portas do host; `tests/deploy/compose_test.go` falha no CI se qualquer porta proibida aparecer; firewall UFW só abre 22/80/443 |
| Fuga do token do webhook WhatsApp nos logs do Caddy | Baixa / Alto | `log_skip` obrigatório no `Caddyfile` + teste automático no `tests/deploy/` + teste canário pós-deploy (runbook WhatsApp §1.3) |
| Migration incompatível impedir rollback de código | Média / Alto | Regra `expand/contract` (README §16.3) + backup `age` antes de migrations críticas + validação prévia em staging |
| Compromisso das credenciais SSH de deploy no GitHub | Baixa / Alto | Utilizador Linux de deploy dedicado sem `sudo` irrestrito, GitHub Environments (`staging`/`production`) com aprovação manual para produção |
| Alerta externo falhar em silêncio | Baixa / Médio | Registo de execuções no GitHub Actions + recomendação de segundo probe gratuito (UptimeRobot/Healthchecks.io) |

---

## 6. Validação / Critérios de aprovação

1. **Testes automatizados (`tests/deploy/`):** validam `compose.prod.yaml`, `Caddyfile`, `deploy.yml` (usando `scripts/ci/release-files.sh`), `scripts/deploy.sh` e os scripts de registry (`scripts/ci/*`, incluindo cenários `not found`, erro de rede e `401 Unauthorized` — CTO #94) em cada PR/commit.
2. **Ensaio completo no CI (`TestFullProductionDeployRehearsal_CTO92`, tag `integration`):** corre numa pasta vazia preenchida apenas por `scripts/ci/release-files.sh` + `.env` + `secrets/` de teste, com `compose.yaml`, `compose.prod.yaml`, `deploy.sh`, `smoke-test.sh`, registry OCI local e migrations ligadas, provando 1.º deploy, 2.º deploy, deploy falhado com rollback automático e rollback manual.
3. **`docker compose -f compose.yaml -f compose.prod.yaml config --quiet`** verde no CI.
4. **Ensaio em `staging` (antes do go-live):** deploy por SHA → `scripts/smoke-test.sh` verde → teste canário de logs do Caddy (`0` ocorrências) → `scripts/deploy.sh rollback` ensaiado com sucesso → alerta externo disparado propositadamente e recebido.

**Sinais para rever esta decisão (Fase 8):**
- Necessidade de zero-downtime estrito durante deploys (> 99,9 % SLO contratual);
- Tráfego de ingestão ou carga de BD a exigir separação física de `ingestion`/`worker`/`db` em múltiplos nós.
