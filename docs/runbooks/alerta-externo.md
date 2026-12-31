# Runbook: Canal de alerta externo independente (§14.3, ADR-010)

> Referências: [ADR-010](../adr/010-deploy-strategy.md), [api-em-baixo.md](api-em-baixo.md), README §14.3, TASKS 2.9.

Se o VPS do Vigia cair ou o `dispatcher` parar, a própria plataforma **não
consegue** avisar que está em baixo. Por isso é obrigatório manter um
monitor externo independente fora do VPS.

---

## 1. O que é monitorizado externamente

O script `infrastructure/monitoring/external-watchdog.sh` (executado pelo
workflow `.github/workflows/external-watchdog.yml` de 10 em 10 minutos, fora
do VPS) valida:

1. `GET https://<domínio>/api/v1/status` → HTTP `200` com resposta JSON válida (2 tentativas com 5 s de intervalo).
2. `GET https://<domínio>/metrics` → bloqueado (`404`/`403`, nunca `200`).
3. Validade do certificado TLS ≥ 14 dias.

---

## 2. Configuração antes do go-live 👔 CEO / Operação

1. No repositório GitHub (*Settings → Secrets and variables → Actions*):
   - **Variable:** `VIGIA_PUBLIC_URL` = `https://<domínio-de-produção>`
   - **Secrets (canal independente do bot/dispatcher do Vigia):**
     - `WATCHDOG_DISCORD_WEBHOOK_URL` (webhook de um canal do Discord da equipa, sem relação com o bot dos clientes), **e/ou**
     - `WATCHDOG_ALERT_WEBHOOK_URL` (webhook externo de alertas/pager).
2. *(Recomendado para detecção em 1–3 min)* Configurar também um monitor
   gratuito externo (UptimeRobot ou Healthchecks.io) apontado para
   `https://<domínio>/api/v1/status`, com aviso por email secundário e
   Discord, cobrindo o intervalo entre execuções do cron do GitHub.

---

## 3. Ensaio obrigatório antes do go-live

1. Disparar manualmente `.github/workflows/external-watchdog.yml` (*Run workflow*) com o `staging` operacional → confirmar saída `WATCHDOG OK`.
2. Parar temporariamente `caddy` ou `api` em `staging` (`docker compose -f compose.yaml -f compose.prod.yaml stop api`).
3. Correr `external-watchdog` novamente → confirmar que falha e que o alerta `[VIGIA ALERTA EXTERNO]` chega ao canal independente em menos de 1 minuto.
4. Voltar a subir a `api` e confirmar recuperação.
