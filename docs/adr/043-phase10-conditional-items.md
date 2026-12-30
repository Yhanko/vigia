# ADR-043: Critérios para os Itens Condicionais da Fase 10

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-12-30)
- **Fase bloqueada:** Nenhuma
- **Referências:** README §3.3, §8.5, §19; TASKS Fase 10; ADR-003, ADR-007, ADR-017, ADR-020

---

## 1. Contexto

O TASKS.md prevê quatro itens "só se" houver medições, procura ou aplicações que os justifiquem. Nenhuma dessas condições existe: ainda não há clientes em produção.

## 2. Alternativas consideradas

- **Construir já:** meses de trabalho e mais superfície de ataque sem utilizadores. **Rejeitada.**
- **Fixar o sinal que abre cada um (escolhida).**

## 3. Decisão

| Item | Abre quando | Caminho preparado |
|---|---|---|
| **ClickHouse** | Depois das optimizações do ADR-003: telemetria > 100 GB, **ou** P95 de `/metrics/query` > 1 s durante 7 dias, **ou** ingestão sustentada > 2 000 pontos/s | Interface `TelemetryStore`. Exige isolamento por *row policy* e utilizador por organização, com teste cross-tenant, antes de receber dados |
| **SDK Node** | 3 clientes precisarem de algo que os SDKs Sentry não fazem | Contrato do SDK Go (ADR-021); npm com *provenance* |
| **Session replay e profiling** | 5 clientes pedirem **e** parecer jurídico favorável: o replay grava o ecrã de utilizadores finais | A ingestão aceita e descarta estes itens (ADR-017); mascaramento por defeito obrigatório |
| **Push FCM/APNs** | Existirem aplicações móveis do Vigia | Adaptador do ADR-020; até lá, Web Push (Fase 5) |

Abrir um destes itens precisa de medição ou pedidos registados, ADR próprio e autorização do CEO.

## 4. Consequências

- **Positivas:** nenhum código sem utilizador; a decisão futura é objectiva.
- **Negativas:** quem precisar de um destes itens hoje não o tem.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Sinal atingido sem ninguém reparar | Média / Médio | Rever a tabela em cada revisão trimestral de capacidade |

## 6. Validação

Os números saem das métricas da Fase 8 e do load test da Fase 3; ajustam-se se a medição real os contrariar.
