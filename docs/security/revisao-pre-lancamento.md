# Revisão de segurança antes do lançamento

- **Data:** 2026-12-31
- **Quem reviu:** Dev B, a pedido do CTO. Falta a verificação final do CTO.
- **Código revisto:** branch `dev-b`, com as Fases 1 a 10.
- **Referências:** ADR-012 §6.6 (collectors), TASKS 2.9 e Fase 6, `threat-model.md`.

Este documento é público. Só descreve falhas já corrigidas.

## 1. Como foi feita

Leitura do código, com o OWASP API Security Top 10 (2023) como guia, e um teste para cada correcção. Os testes correm no CI. Não houve teste de intrusão por uma equipa externa nem ensaios contra um servidor publicado.

## 2. Collectors (ADR-012 §6.6)

| Tema | O que foi verificado | Testes |
|---|---|---|
| SSRF | Cada endereço é validado e a ligação é feita ao IP validado. São recusados endereços privados, reservados, de metadados e escritos de forma disfarçada. O proxy do ambiente é ignorado | `TestSSRFBlockedAddressesTable`, `TestSSRFPGXDialer` |
| DNS rebinding | O nome é resolvido uma vez, todos os IPs têm de ser públicos e o IP é verificado de novo ao ligar | `TestSSRFMultiIPAndDNSRebinding` |
| Redirects | Desligados por omissão, no máximo 3, cada um validado, e nunca com credenciais | `TestSSRFRedirectsAndCredentialStripping` |
| Credenciais | Encriptadas e presas à organização. Mudar o destino obriga a escrevê-las de novo. Só seguem por HTTPS | `TestDeterministicEventIDAndTargetChangeDetection`, `TestValidateHTTPGetJSONConfig` |
| SQL só de leitura | O cliente não escreve SQL. Os nomes são validados e citados, a transacção é `READ ONLY` com tempo limite, e contas com escrita ou superutilizador são recusadas | `TestValidatePGIdentifierAndBuildSafeReadOnlyQuery`, `TestDBCollectorCursor` |
| Limites | Tamanho, profundidade, número de valores, tempo, 2 execuções por organização e desactivação ao fim de 20 falhas | `TestPullHTTPGetJSON_SSRFRedactionLimitsAndOverlap`, `TestSSRFDecompressedSizeLimit`, `TestHTTPCollectorCursor` |
| Isolamento | RLS nas tabelas, e cada execução corre no contexto da sua organização | `TestPhase6_PullCollectors_ADR012_Integration`, `TestTenantIsolationCatalog` |

**Encontrado e corrigido** (`a152bf9`):

- Um segredo escrito num cabeçalho, no URL ou num campo desconhecido ficava visível na configuração. Agora é recusado, e a mensagem diz para usar as credenciais.
- Um documento JSON pequeno mas com milhões de valores gastava muita memória. Há agora um máximo de 250 000.
- O botão de teste não contava para o limite de execuções em simultâneo.
- Faltavam duas gamas IPv6 reservadas na lista de endereços recusados.

## 3. Produto

| OWASP API (2023) | O que foi verificado | Testes |
|---|---|---|
| API1 e API5: autorização por objecto e por função | Permissão pedida ao RBAC em cada operação, RLS em todas as tabelas de clientes, `404` para o que é de outra organização | `TestTenantIsolationCatalog`, `TestAPIWalk`, `TestDSNRejectedOnEveryAPIV1Route` |
| API2: autenticação | Argon2id com limite antes do cálculo, sessões em cookie `HttpOnly` com rotação, CSRF com token e `Origin`, MFA, códigos de uso único, chaves guardadas como HMAC | `TestRateLimitBeforeHashAndAccountIPLockoutIsolation`, `TestSessionLifecycleRotationCSRFExpiryAndNoSecretLeaks`, `TestTOTPAtomicAntiReplay_CTO30`, `TestGenerateParseAndVerifySecretKeys` |
| API2: SSO | Assinatura, emissor, audiência, validade, `nonce`, PKCE, pedido de uso único e preso ao browser, domínio provado por DNS e verificado todos os dias | `TestSingleSignOn`, `TestVerifyRejects`, `TestVerifyReplayAndMalformedInput`, `TestExchangeRejectsBadSignatures` |
| API3: campos a mais | Campos desconhecidos recusados no JSON; segredos mostrados uma só vez; auditoria com IP mascarado | `TestAPIWalk` |
| API4: consumo de recursos | Limites de tamanho, profundidade, registos e tempo; quotas por plano; limites de pedidos por sessão, IP e chave | `TestFase2IngestBackpressureUnderSDKBursts`, `TestOneBundleAtATime` |
| API6: abuso de fluxos | Convites, emails de conta, destinos e testes de envio com limite | `TestEmailVerificationGuards_CTO27`, `TestIntegrationsCountInThePlan` |
| API7: SSRF | Webhooks, Slack, Teams, Web Push, monitores e SSO usam o mesmo cliente dos collectors | testes do §2 |
| API8: configuração | Cabeçalhos, CSP, CORS por lista, tempos limite, processos sem privilégios, portas internas fechadas | `TestAccountMailerRequiresEncryption`, varrimento Trivy |
| API9: inventário | Rotas registadas comparadas com a OpenAPI | `TestAPIWalk` |
| API10: dados de terceiros | Webhooks de entrada autenticados antes de lidos, com 256 KiB no máximo; respostas de fornecedores com limite | `TestNotificationsDomainDispatcherInboundAndCTO61` |

**Outros temas:**

- **Webhooks de saída:** só HTTPS na porta 443, sem redirects, assinados com data, com prova de posse do endereço (`TestPhase5_WebhooksAndWebPush_Integration`).
- **Uploads de source maps:** caminhos, links e bombas ZIP recusados; conteúdo encriptado e nunca servido de volta (`TestExtractBundleMapsAndSecurityLimits`).
- **Segredos e logs:** os logs têm o padrão da rota, sem parâmetros nem corpos; a redacção corre na entrada dos eventos, logs e traces (`TestSecretsInOtherSpellings`, gitleaks).
- **`agents/host`:** só lê `/proc` e o espaço dos discos, não abre portas, lê a chave de um ficheiro privado e exige HTTPS (`TestLoadRejects`, `TestServerDownKeepsSamplesAndHidesKey`).
- **Interface web:** sem HTML vindo de dados e sem tokens guardados no browser.

**Encontrado e corrigido:**

| Falha | Correcção | Teste |
|---|---|---|
| O tempo de resposta do registo e da recuperação da palavra-passe permitia saber se uma conta existe | O email é enviado depois da resposta (`cf7c8c5`) | `TestAccountEmailsDoNotDelayTheAnswer` |
| Os códigos MFA errados só contavam por sessão e por IP | Também contam por conta: 10 em 15 minutos (`cf7c8c5`) | `TestMFAFailuresPerAccount` |
| Renovar a sessão dava novas tentativas para confirmar a identidade | A contagem acompanha a sessão renovada (`cf7c8c5`) | `TestReauthLockoutSurvivesRefresh` |
| Os emails de conta aceitavam um servidor SMTP sem encriptação | STARTTLS obrigatório fora de desenvolvimento (`cf7c8c5`) | `TestRequireTLS`, `TestAccountMailerRequiresEncryption` |
| Uma organização podia enviar convites sem limite | 100 em 24 horas (`cf7c8c5`) | `TestEmailVerificationGuards_CTO27` |
| Um source map preparado para isso gastava a memória do processo | Limite de linhas e segmentos, e um ficheiro de cada vez (`b6f83f3`) | `TestSourceMapWithTooManyMappings`, `TestOneBundleAtATime` |
| O `assemble` dos source maps mostrava erros internos ao cliente, e uma falha da base de dados aparecia como chave inválida | `500` e `503` sem detalhes (`b6f83f3`) | `TestInternalFailuresStayInternal` |
| A redacção não reconhecia algumas grafias de segredos (`api-key`, `senha`, JSON dentro de texto) | Reconhecidas (`5f6e61e`) | `TestSecretsInOtherSpellings` |

No SSO, no `agents/host`, nas chaves, nos webhooks e no stream não foi encontrada nenhuma falha.

## 4. Risco que fica

- A redacção reconhece nomes e formatos conhecidos. Um segredo em texto livre, sem nome, pode ficar guardado. O cliente deve filtrá-lo no SDK.
- Os certificados SAML são aceites depois da data de validade, como é hábito nesse protocolo. A confiança vem de o administrador ter indicado esse certificado.
- Os limites de pedidos protegem contra abuso, não contra um ataque distribuído de grande volume. Isso cabe ao fornecedor de rede.
- A revisão foi feita por quem também escreveu parte do código. Recomenda-se um teste de intrusão externo antes de abrir a clientes maiores.

## 5. Falta fazer no servidor

Confirmar na instalação real os cabeçalhos, o TLS, as portas abertas e os limites de pedidos por trás do proxy. Está na secção "Lançamento" do `TASKS.md`.
