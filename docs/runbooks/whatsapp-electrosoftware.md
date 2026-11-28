# Runbook — WhatsApp (ElectroSoftware / Evolution API)

> Referências: [ADR-018](../adr/018-whatsapp-electrosoftware.md), [ADR-020](../adr/020-pluggable-providers.md), CTO #68.

## 1. Protecção do token de webhook nos logs do reverse proxy (obrigatório)

O webhook da Evolution API (ElectroSoftware) autentica-se por **token de 256 bits no caminho**:

```text
POST /integrations/whatsapp/electrosoftware/webhook/{token}
```

A aplicação Vigia regista apenas o padrão da rota (`{token}`), nunca o valor real. Contudo, um reverse proxy por omissão (Caddy, Traefik, Nginx) regista `request.uri` / `RequestPath` completo nos logs de acesso — o que exporia o segredo.

**Antes de activar `WHATSAPP_PROVIDER=electrosoftware` em `staging` ou `production`, é obrigatório configurar o reverse proxy para excluir ou redactar este caminho nos access logs.**

### 1.1 Caddy (`Caddyfile`)

Exclui o registo de acesso para o caminho do webhook (ou substitui o URI antes de gravar):

```caddyfile
api.vigia.ao {
    # Opção A (recomendada): omitir o caminho do webhook dos logs de acesso
    @whatsapp_webhook path /integrations/whatsapp/electrosoftware/webhook/*
    log_skip @whatsapp_webhook

    # Opção B (alternativa se a política exigir log de status/latência sem o token):
    log {
        output file /var/log/caddy/vigia-access.log
        format filter {
            wrap json
            fields {
                request>uri regexp /integrations/whatsapp/electrosoftware/webhook/[^/?]+ /integrations/whatsapp/electrosoftware/webhook/[REDACTED]
                request>headers>Apikey delete
            }
        }
    }

    reverse_proxy vigia-api:8080
}
```

### 1.2 Traefik (static + dynamic config)

No Traefik, desactiva o access log especificamente na rota do webhook ou aplica filtro + redacção:

```yaml
# traefik.yml (static)
accessLog:
  format: json
  fields:
    defaultMode: keep
    headers:
      names:
        Apikey: drop
        Authorization: drop
  filters:
    # Mantém logs normais, mas nunca usar Path com segredos em middlewares sem redacção.
    minDuration: "0ms"
```

```yaml
# dynamic/vigia.yml — router dedicado para o webhook com accessLog desactivado
http:
  routers:
    vigia-whatsapp-webhook:
      rule: "Host(`api.vigia.ao`) && PathPrefix(`/integrations/whatsapp/electrosoftware/webhook/`)"
      service: vigia-api
      entryPoints:
        - websecure
      tls:
        certResolver: letsencrypt
      observability:
        accessLogs: false
```

### 1.3 Verificação pós-deploy (obrigatória)

1. Enviar um `POST` de teste para `/integrations/whatsapp/electrosoftware/webhook/TEST_CANARY_TOKEN_12345`.
2. Verificar os logs do proxy (`grep TEST_CANARY_TOKEN_12345 /var/log/caddy/*` ou `docker logs traefik`): **tem de devolver 0 linhas**.
3. Verificar os logs da aplicação Vigia: o token **nunca** pode aparecer.

---

## 2. Bloqueio de arranque em `staging` e `production` até confirmação do host (ADR-018 §7, CTO #68)

Por política de segurança anti-SSRF (ADR-018 §3.2 e §7):

- A `allowedHosts` compilada em `internal/modules/notifications/providers/whatsapp/electrosoftware/electrosoftware.go` começa **vazia**.
- Enquanto o host oficial da API não for **confirmado por escrito pela ElectroSoftware**, o adaptador **recusa arrancar em `staging` e `production`** (tanto o `Sender` como o `InboundHandler`).
- Em `development`, apenas `127.0.0.1`, `::1` e `localhost` são aceites (para o servidor falso dos testes locais).

### Procedimento para activar em `staging` / `production`

1. Obter confirmação escrita da ElectroSoftware com o host HTTPS exacto da API.
2. Adicionar **apenas esse host** a `allowedHosts` em `internal/modules/notifications/providers/whatsapp/electrosoftware/electrosoftware.go` (um commit revisto pelo CTO).
3. Configurar os segredos via `*_FILE` (`ELECTROSOFTWARE_API_KEY_FILE`, `ELECTROSOFTWARE_WEBHOOK_TOKEN_FILE`) e a regra de redacção no proxy (§1).
4. Validar o teste de canário de logs (§1.3) antes de abrir tráfego real.

---

## 3. Rotação do token de webhook sem downtime

1. Gerar novo token CSPRNG (32 bytes em hex): `openssl rand -hex 32`.
2. Mover o token actual para o ficheiro `ELECTROSOFTWARE_WEBHOOK_TOKEN_PREV_FILE` e escrever o novo em `ELECTROSOFTWARE_WEBHOOK_TOKEN_FILE`.
3. Reiniciar o serviço Vigia (ambos os tokens são aceites em tempo constante durante a janela de transição).
4. Actualizar o URL do webhook no painel da ElectroSoftware para o novo token.
5. Remover o ficheiro `ELECTROSOFTWARE_WEBHOOK_TOKEN_PREV_FILE` e reiniciar.
