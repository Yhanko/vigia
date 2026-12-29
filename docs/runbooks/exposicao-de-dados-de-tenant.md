# Runbook: exposição de dados de tenant

**Quando abrir:** um utilizador vê issues, eventos, membros ou destinos de
outra organização; um teste cross-tenant falha em produção; uma notificação
foi entregue a quem não devia; dados de clientes apareceram fora do sistema
(backup acessível, log com payload, export enviado à pessoa errada);
indícios de acesso indevido depois de um
[compromisso de credencial](compromisso-de-credencial.md).

**É o incidente mais grave do Vigia.** Os eventos de erro contêm dados
pessoais e segredos dos clientes dos nossos clientes (README §8,
`docs/security/data-classification.md`).

## Primeiros 15 minutos

1. **Conter antes de investigar:**
   - se é um defeito da aplicação: rollback para a versão anterior
     (`VIGIA_DOMAIN=<domínio> bash scripts/deploy.sh rollback`, ADR-010). Se o
     defeito for antigo, pôr a funcionalidade afectada
     fora do ar (ou toda a `api`) até haver correcção. **A indisponibilidade
     é preferível à exposição contínua;**
   - se é um ficheiro, backup ou bucket acessível: retirar o acesso já;
   - se é uma credencial: rodar ([compromisso-de-credencial.md](compromisso-de-credencial.md)).
2. **Preservar provas:** não apagar logs nem dados; copiar os logs
   relevantes (proxy, aplicação, auditoria) para um sítio seguro, só com
   acesso do CTO.
3. **Avisar o CEO de imediato.** A decisão de notificar clientes e
   autoridades é dele, com apoio jurídico.

## Investigar

Responder, por esta ordem, e registar as respostas:

1. **O quê:** que tipo de dados (eventos, stack traces, emails, números de
   telefone, membros, credenciais)?
2. **De quem:** que organizações foram expostas, e a quem (outra
   organização, um utilizador, público)?
3. **Desde quando e até quando:** o deploy que introduziu o defeito, e o
   momento da contenção.
4. **Foi de facto acedido?** Logs de acesso e de auditoria: que
   utilizadores ou IPs pediram os recursos afectados.

Onde procurar o defeito: as políticas RLS e o `WithTenantTx` (ADR-008), as
funções `SECURITY DEFINER`, as consultas sem `organization_id`, as caches
partilhadas, e a resolução de destinatários das notificações.

## Notificar

- **Clientes afectados:** decisão do CEO; mensagem factual (o que foi
  exposto, quando, a quem, o que foi feito, o que o cliente deve fazer, por
  exemplo rodar os segredos que apareciam nos seus eventos).
- **Autoridade (APD, Lei n.º 22/11) e outras jurisdições dos clientes:** o
  prazo e a forma vêm do parecer jurídico do go-live (TASKS 2.9). Até ele
  existir, **contactar o jurídico no próprio dia**.
- Nunca minimizar nem especular na comunicação. Dizer o que se sabe e
  quando haverá nova actualização.

## Corrigir e fechar

- A correcção leva **um teste que reproduz a exposição** (cross-tenant
  devolve `404`) antes de ir para produção.
- Rever se o mesmo padrão existe noutros endpoints.
- Post-mortem completo, guardado com as provas, com as acções e os prazos.
