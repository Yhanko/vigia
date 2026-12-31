# Requisitos legais (README §17.3)

**Estado: por rever por um jurista.** Este documento junta o que a equipa apurou
em fontes públicas em 2026-12-31 e liga-o ao que a plataforma faz. Não é parecer
jurídico. As decisões já tomadas estão em
[perguntas-ceo.md](../decisions/perguntas-ceo.md) (perguntas 9 e 10).

## Leis aplicáveis em Angola

| Lei | Assunto |
|---|---|
| Lei n.º 22/11, de 17 de Junho | Protecção de dados pessoais; a autoridade é a Agência de Protecção de Dados (APD) |
| Lei n.º 23/11, de 20 de Junho | Comunicações electrónicas e serviços da sociedade da informação |
| Lei n.º 7/17, de 16 de Fevereiro | Protecção das redes e sistemas informáticos |

Uma revisão da Lei n.º 22/11 esteve em consulta pública entre 17 de Março e 17 de
Abril de 2025. Não encontrámos confirmação de que tenha sido aprovada: o jurista
tem de dizer qual o texto em vigor.

## Papéis

- **Dados dos utilizadores do painel** (nome, email, sessões, auditoria): o
  responsável é o Vigia.
- **Dados que os clientes enviam** (erros, logs, métricas): o responsável é o
  cliente, e o Vigia é subcontratante. O cliente escolhe o que envia e tem de ter
  base legal para isso.
- **Fornecedores do Vigia** (alojamento, Brevo, Discord, ElectroSoftware/WhatsApp):
  subcontratantes, a listar na política de privacidade.
- **Discord (EUA):** trata, fora de Angola, o ID da pessoa ou do canal e o texto do
  alerta, que não leva stack trace nem dados do utilizador final. Só é usado com quem ligou a conta ou
  aceitou o convite, e deixa de o ser com `/vigia parar` (ADR-045 §3.6).
- **Colegas sem conta no Vigia:** quem os adiciona indica o nome e o ID do Discord.
  Não recebem alertas antes de aceitar, e o convite sem resposta é apagado ao fim
  de 30 dias. De quem recusa fica só um HMAC do ID, para não ser convidado outra vez.

## Exigências e o que já existe

| Exigência | Na plataforma | Falta |
|---|---|---|
| Transferência para fora de Angola: notificação prévia à APD se o país tiver protecção adequada, autorização da APD se não tiver | Região única fora de Angola (decisão do CEO) | Parecer sobre o país do VPS e dos fornecedores; processo na APD |
| Registo do tratamento na APD | — | Confirmar se é notificação ou autorização, e submeter |
| Acesso e portabilidade | Exportação da organização em NDJSON, cifrada, 7 dias ([pedidos-de-dados.md](../runbooks/pedidos-de-dados.md)) | Prazo legal de resposta |
| Apagamento | Por pessoa (`data-erasures`), por projecto e por organização, com purga 14 dias depois | Confirmar que 14 dias, mais 14 em backups, são aceitáveis |
| Minimização e dados sensíveis | Redacção antes de guardar e lista de dados proibidos ([data-classification.md](data-classification.md)) | — |
| Conservação limitada | Retenção por plano, audit logs com prazo próprio (ADR-009) | Prazo mínimo legal dos audit logs |
| Segurança do tratamento | Isolamento por RLS, cifra de segredos, MFA, auditoria, backups cifrados | — |
| Violação de dados | Procedimento em [exposicao-de-dados-de-tenant.md](../runbooks/exposicao-de-dados-de-tenant.md) | As fontes dizem que a Lei n.º 22/11 não obriga a comunicar violações; confirmar a Lei n.º 23/11. O contrato com o cliente deve prever a comunicação de qualquer modo |
| Informação ao titular | — | Política de privacidade, termos e acordo de subcontratação publicados |

A APD já aplica coimas: em 2024 foi noticiada uma de 150 000 USD por transferência
de dados para o Reino Unido sem o processo devido. As fontes divergem quanto aos
valores máximos, e uma refere também pena de prisão.

## Residência de dados

Não há escolha de região por cliente. Os dados, as réplicas e os backups ficam na
região única do VPS. Um cliente que exija dados em Angola não pode ser aceite até
existir uma segunda região.

## Perguntas ao jurista

1. Que texto da lei está em vigor, e quando muda?
2. O Vigia notifica a APD ou pede autorização? Em que papel, para que dados?
3. O país do alojamento e os dos fornecedores (incluindo os EUA, por causa do
   Discord) são considerados adequados?
4. Quais os prazos de resposta aos titulares e de conservação dos audit logs?
5. Há dever de comunicar violações, a quem e em que prazo?
6. Clientes com titulares na União Europeia obrigam-nos ao RGPD?

## Fontes

- [Texto da Lei n.º 22/11 (lex.ao)](https://lex.ao/docs/assembleia-nacional/2011/lei-n-o-22-11-de-17-de-junho/)
- [CMS: data protection and cyber security laws in Angola](https://cms.law/en/int/expert-guides/cms-expert-guide-to-data-protection-and-cyber-security-laws/angola)
- [DLA Piper: Data Protection in Angola](https://www.dlapiperdataprotection.com/?c=AO&t=law)
- [PLMJ/RVA: Personal Data and Cybersecurity in Angola (2024)](https://plmj.com/xms/files/03_Novidades_legislativas/2024/N_Colab_RVA-PLMJ_EN_Personal_Data_and_Cybersecurity_in_Angola.pdf)
