# ADR-041: Canais Nativos Slack e Microsoft Teams

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-12-30); revisão independente pelo Dev B no fim da Fase 10
- **Fase bloqueada:** Fase 10
- **Referências:** README §3.3, §7.7, §11.2, §12; TASKS Fases 5 e 10; ADR-012, ADR-015, ADR-020

---

## 1. Contexto

Na Fase 5, o Slack e o Teams podem receber webhooks genéricos, mas não entendem o formato do Vigia nem respondem ao Challenge-Echo. Falta um canal nativo, com mensagem legível e sem intermediários.

## 2. Alternativas consideradas

### Opção A — Incoming webhooks de cada plataforma (escolhida)
- **Prós:** o cliente cria o URL na sua conta; não é preciso publicar uma aplicação nem guardar tokens com acesso ao workspace.
- **Contras:** só envia; não há botões de "reconhecer" dentro do Slack.

### Opção B — Aplicação Slack com OAuth e bot do Teams
- **Contras:** exige registo e revisão das aplicações pelas plataformas e guarda tokens mais poderosos. **Adiada**; é um adaptador novo quando houver procura (ADR-020).

## 3. Decisão

- Dois canais, `slack` e `teams`, com os adaptadores `providers/slack` e `providers/teams`. Não precisam de configuração na instalação: só são usados pelos destinos que cada organização cria.
- **O URL é um segredo:** cifrado, nunca devolvido, nem em logs, erros ou histórico.
- **Hosts em allowlist**, validados ao criar **e** em cada envio, só `https`, porta 443, sem redirects:
  - Slack: `hooks.slack.com`, caminho `/services/…`;
  - Teams: sufixos `.logic.azure.com` e `.api.powerplatform.com`, com assinatura (`sig`) na query. Os antigos `webhook.office.com` não são aceites.
- Os envios passam pelo cliente `ssrf`, a partir do `dispatcher`.
- **Conteúdo não confiável nunca vira formatação:** no Slack, `&`, `<` e `>` escapados, sem `mrkdwn` nos campos do evento (impede `<!channel>` e links falsos). No Teams, Adaptive Card com `TextBlock` e o Markdown escapado. O único link é o do Vigia.
- **Erros:** `429` → repetir segundo `Retry-After`; `5xx` e rede → repetir; `404`, `410` e, no Slack, `no_service`, `channel_is_archived` ou `invalid_token` → destino inválido; restantes `4xx` → permanente.
- **Activação:** o destino nasce `pending_verification` e passa a `active` quando uma mensagem de teste é aceite. Criar destinos da organização exige `project:update`.
- "Aceite pela plataforma" não é "entregue": sem `DeliveryReceipts`.

## 4. Consequências

### Positivas
- Nenhuma conta nem aprovação externa necessária do lado do Vigia.
- O domínio não ganha ramos por fornecedor.

### Negativas / Trade-offs aceites
- Sem acções dentro do Slack ou do Teams.
- Se a Microsoft mudar os hosts, é preciso actualizar a allowlist.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Fuga do URL | Média / Alto | Cifra, redacção, testes de contrato com o URL como segredo |
| Uso do canal para SSRF | Baixa / Alto | Allowlist e cliente `ssrf` |
| Erro do cliente que menciona `@channel` | Média / Médio | Escape e texto simples |

## 6. Validação obrigatória

Suite `porttest` nos dois adaptadores; URL ausente de todos os erros; hosts parecidos recusados (`hooks.slack.com.evil.io`, `userinfo@`, porta, IP); menções e links hostis no título saem como texto.
