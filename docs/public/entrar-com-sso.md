# Entrar com a conta da empresa (SSO)

Os membros da organização podem entrar no Vigia com o fornecedor de identidade da empresa: Microsoft Entra ID, Google Workspace, Okta, Keycloak ou outro que fale **OpenID Connect** ou **SAML 2.0**.

Só o **proprietário** da organização configura o SSO, em **Membros e Equipas → Entrada por SSO**. O Vigia pede uma autenticação recente antes de cada alteração.

## 1. Provar o domínio

1. Adiciona o domínio dos emails da empresa, por exemplo `exemplo.co.ao`.
2. Cria no DNS o registo `TXT` indicado: nome `_vigia-sso.exemplo.co.ao`, valor `vigia-sso=…`.
3. Clica em **Verificar**. O registo pode demorar algumas horas a aparecer.

Deixa o registo no DNS. O Vigia confirma-o todos os dias e, ao fim de 7 dias sem ele, o domínio deixa de contar. Domínios de email público (gmail.com, outlook.com, …) não são aceites. Um subdomínio é outro domínio e tem de ser provado à parte.

## 2. Ligar o fornecedor

| | O que copias para o fornecedor | O que copias para o Vigia |
|---|---|---|
| **OpenID Connect** | Endereço de regresso (redirect URI) | Issuer, client ID e client secret |
| **SAML 2.0** | Entity ID do Vigia e endereço ACS | Entity ID, URL de SSO e certificado de assinatura (PEM) |

O fornecedor tem de enviar o **email** do utilizador. No OpenID Connect, o Vigia pede `openid email profile`. No SAML, envia-o como `NameID` ou num atributo `email`. A resposta SAML tem de ser assinada com SHA-256 ou superior.

Escolhe o papel de quem entra pela primeira vez: **Leitor** ou **Membro**. O SSO nunca dá o papel de administrador; esse muda-se à mão.

## 3. Testar e activar

1. Clica em **Preparar teste** e abre a ligação noutro separador.
2. Entra no fornecedor com uma conta de um domínio verificado.
3. Volta ao Vigia, clica em **Actualizar estado** e depois em **Activar SSO**.

Mudar o fornecedor, o segredo ou os certificados desliga o SSO até um novo teste.

## O que convém saber

- A palavra-passe continua a funcionar, também se o fornecedor falhar.
- Quem tem autenticação em dois passos no Vigia continua a usá-la depois do SSO.
- Quem entra pela primeira vez passa a membro da organização e conta para o limite do plano. O titular de uma conta já existente recebe um aviso por email.
- **Quando alguém sai da empresa, remove-o também no Vigia.** Bloqueá-lo no fornecedor impede novas entradas por SSO, mas não fecha uma sessão já aberta nem impede a entrada por palavra-passe. Um membro removido não volta a entrar por SSO.
- A entrada começa sempre no Vigia. Os atalhos do portal do fornecedor (*IdP-initiated*) não funcionam.
