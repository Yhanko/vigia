# ADR-040: SSO Empresarial (OIDC e SAML)

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-12-30); revisão independente pelo Dev B no fim da Fase 10
- **Fase bloqueada:** Fase 10
- **Referências:** README §3.3, §10.3, §12; TASKS Fase 10; ADR-005, ADR-008, ADR-012, ADR-015

---

## 1. Contexto

No Vigia, um utilizador é **global** e pode pertencer a várias organizações. A sessão também é global. O SSO é configurado por uma organização, com um fornecedor de identidade (IdP) que ela controla. Sem cuidado, o administrador da organização A configuraria um IdP que afirma ser `vitima@b.com` e entraria na organização B. Este é o risco principal da decisão.

## 2. Alternativas consideradas

### Opção A — OIDC e SAML dentro do Vigia, com domínio verificado por DNS (escolhida)
- **Prós:** sem novo subcontratante de dados; o IdP só pode falar por domínios que a organização provou controlar.
- **Contras:** SAML é um protocolo com histórico de falhas; depende de uma biblioteca e de testes próprios.

### Opção B — Serviço externo de identidade (WorkOS, Auth0, Keycloak à parte)
- **Contras:** custo, mais um subcontratante de dados ou mais um serviço para operar. **Rejeitada** para já.

### Opção C — Só OIDC
- **Contras:** o TASKS.md pede SAML e muitos IdP empresariais ainda o usam. **Rejeitada.**

## 3. Decisão

### 3.1 Bibliotecas
- OIDC: `github.com/coreos/go-oidc/v3` e `golang.org/x/oauth2`. SAML: `github.com/crewjam/saml` ≥ 0.6.5.
- **Nunca** validar assinaturas XML ou JWT com código próprio. `govulncheck` no CI cobre as duas.

### 3.2 Domínios verificados (a barreira principal)
- Uma ligação SSO só fica activa com pelo menos um domínio verificado por registo DNS `TXT` em `_vigia-sso.<domínio>`, com valor aleatório de 256 bits.
- Um domínio verificado pertence a **uma** organização. Domínios de email público (gmail.com, outlook.com, …) são recusados.
- Em cada login, o email afirmado pelo IdP tem de estar num domínio verificado **dessa** ligação. Sem excepção.
- Quem controla o domínio já consegue repor passwords por email; assim, o SSO não dá poder novo. Por isso, **quem tem TOTP no Vigia continua a ter de o usar** depois do SSO.
- O domínio é verificado de novo a cada 24 h. Ao fim de 7 dias sem o registo, deixa de contar.

### 3.3 Contas
- A identidade é `(ligação, subject)`, nunca o email. O email só serve para a primeira ligação.
- **Conta existente com email verificado:** é ligada no primeiro login, com aviso por email ao titular.
- **Conta existente com email por verificar:** pode ter sido criada por outra pessoa à espera da vítima. A password é inutilizada, as sessões e o TOTP são revogados, e só depois se liga.
- **Conta nova:** criada com password inutilizável e email verificado.
- **Membership:** criada só na organização da ligação, com o papel por defeito `viewer` ou `member`. **Nunca `admin` nem `owner`**, e nunca a partir de um claim do IdP. Um membro removido ou suspenso não volta a entrar por SSO. Conta para o limite de membros do plano.

### 3.4 Fluxo
1. `POST /auth/sso/start` com o email. Cria um pedido em Redis (10 min, uso único) e um cookie de ligação ao browser (`HttpOnly`, `Secure`, `SameSite=Lax`).
2. O utilizador autentica-se no IdP.
3. O callback (OIDC `GET`, SAML `POST`) valida a resposta, consome o pedido e redirecciona para `APP_URL/sso/complete#code=…`, com um código de uso único de 60 s.
4. A UI faz `POST /auth/sso/exchange` com o código. O servidor confirma `Origin`, código **e** cookie, e só então cria a sessão, com a mesma resposta do login normal (incluindo o passo de MFA).

O cookie não é exigido no passo 3 porque o `POST` do SAML vem de outro site e o browser não o envia; é exigido no passo 4. Isto impede que um atacante faça a vítima entrar na conta dele.

### 3.5 Validações obrigatórias
- **OIDC:** `code` com PKCE `S256`; `state` e `nonce`; `iss`, `aud`, `azp`, `exp`, `iat`; algoritmos em allowlist (`RS256`, `ES256` e superiores; nunca `none` nem HMAC). `email_verified` tem de ser verdadeiro quando existe. Issuer sempre `https`, e o `iss` do documento tem de ser igual ao configurado.
- **SAML:** só SP-initiated (`InResponseTo` obrigatório e correspondente). `Response` ou `Assertion` assinada com um certificado configurado, e só se lê o que a assinatura cobre; RSA/ECDSA com SHA-256 ou superior; SHA-1 recusado. `Audience`, `Recipient`, `Destination`, `NotBefore` e `NotOnOrAfter` com 60 s de tolerância. ID da asserção guardado em Redis para impedir repetição. Exactamente uma asserção. Corpo ≤ 256 KiB.
- **SAML configura-se por campos** (entity ID, URL de SSO, certificados), nunca por URL de metadata. Nenhum pedido sai do servidor.
- **Pedidos ao IdP OIDC só pelo `internal/platform/ssrf`** (ADR-012 §3.2), incluindo discovery, JWKS e token.

### 3.6 Administração
- Só `owner`, com reautenticação. Criar, alterar, activar, verificar domínio e apagar ficam no `audit_logs`, sem segredos. O `client_secret` é cifrado (ADR-015) e nunca devolvido.
- Mudar o issuer, o entity ID ou os certificados **desactiva** a ligação até um teste bem sucedido, e mudar o issuer ou o entity ID apaga as identidades ligadas: o mesmo `subject` noutro IdP é outra pessoa.
- Rate limit em `start` (por IP e por domínio), callback e `exchange`. Os erros do IdP nunca são mostrados em bruto.

### 3.7 Fora do âmbito
Obrigar toda a organização a usar SSO, SCIM, logout único e login iniciado pelo IdP. O login por password continua disponível, também como recurso se o IdP falhar.

## 4. Consequências

### Positivas
- O IdP de uma organização não consegue afirmar identidades fora dos domínios dela.
- OIDC e SAML partilham o mesmo caminho a partir da identidade validada.

### Negativas / Trade-offs aceites
- Retirar alguém do IdP não fecha a sessão já aberta no Vigia; é preciso remover o membro.
- Quem entra só por SSO reautentica-se repetindo o SSO.

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| Entrar na conta de outra organização por um IdP hostil | Média / Crítico | Domínio verificado, `(ligação, subject)`, TOTP mantido |
| Contorno de assinatura em SAML | Baixa / Crítico | Biblioteca mantida, uma só asserção, testes com XML malicioso, `govulncheck` |
| Login CSRF ou roubo do código | Média / Alto | Cookie ligado ao browser, código de 60 s e uso único, `Origin` |
| SSRF pela discovery | Média / Crítico | Cliente `ssrf` |

## 6. Validação obrigatória

1. Organização A com IdP que afirma um email de domínio não verificado, ou verificado pela B: recusado nos dois protocolos.
2. OIDC: `alg=none`, HMAC com a chave pública, `aud`, `iss`, `nonce` ou `state` errados, código repetido, discovery para um IP privado.
3. SAML: asserção sem assinatura, assinada por outra chave, embrulhada (XSW), com comentário no `NameID`, com `InResponseTo` errado, expirada, repetida, com SHA-1.
4. `exchange` sem cookie, com o cookie de outro browser, repetido e após 60 s.
5. Conta por verificar criada antes pelo atacante: a password antiga deixa de funcionar.
6. Membro removido: não volta a entrar. O papel nunca passa de `member`.
7. Cross-tenant com ligação `vigia_app` em todas as tabelas novas.
