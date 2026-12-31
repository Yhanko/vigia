# ADR-012: Segurança dos Pedidos de Saída e dos Collectors Pull

- **Estado:** Aceite
- **Data:** 2026-12-30
- **Responsável:** CTO (Claude)
- **Revisão CTO:** Aprovado (2026-12-30)
- **Fase bloqueada:** Antes da Fase 6 (a §3.1 e a §3.2 valem também para as Fases 5 e 7)
- **Referências:** README §4.4, §7.2, §7.3, §11.2, §17.3; TASKS Fases 5, 6 e 7; ADR-004, ADR-008, ADR-009, ADR-010, ADR-015, ADR-016

---

## 1. Contexto

Webhooks, uptime checks e collectors fazem o servidor ligar-se a endereços escolhidos por clientes. É o maior risco de SSRF da plataforma. O `db_readonly` acrescenta outro: credenciais de bases de dados de terceiros e leitura de dados que podem conter informação pessoal.

Em produção, o `worker` está só na rede `backend` (`internal: true`), **sem saída para a internet**. Só o `dispatcher` tem a rede `egress` (CTO #76). Correr collectors ou checks no `worker` obrigaria a dar-lhe saída, e o `worker` processa toda a telemetria.

## 2. Alternativas consideradas

### Opção A — Processo próprio com saída (`vigia fetcher`) e `db_readonly` sem SQL do cliente (escolhida)
- **Prós:** o `worker` continua isolado; um pico de checks lentos não atrasa a ingestão; não há SQL do cliente para validar.
- **Contras:** mais um contentor; quem precisa de `JOIN` ou de cálculos tem de criar uma view na sua BD.

### Opção B — Correr tudo no `worker` com a rede `egress`
- **Contras:** dá saída para a internet ao processo que trata os dados de todos os clientes. **Rejeitada.**

### Opção C — Aceitar SQL escrito por administradores e validá-lo com um parser
- **Contras:** a validação de SQL falha em casos raros (funções com efeitos, `COPY`, `dblink`). **Rejeitada.**

## 3. Decisão

### 3.1 Processo `vigia fetcher`
- Subcomando novo que consome só as filas River **`collectors`** e **`checks`**. Redes `backend` e `egress`, sem portas publicadas, com o mesmo endurecimento do `worker`. O `worker` não consome estas filas e continua sem saída.
- Os dados recolhidos entram na fila `ingest` e seguem o pipeline normal. O `fetcher` não escreve telemetria directamente.
- O pedido externo corre **fora** de qualquer transacção: ler a configuração, fechar a transacção, fazer o pedido, abrir outra para gravar.
- Camada adicional: regras de firewall no host (`DOCKER-USER`) que bloqueiam, a partir da rede `egress`, os intervalos privados e `169.254.0.0/16`. Entram em script e runbook.

### 3.2 Cliente `internal/platform/ssrf` (único caminho de saída para destinos de clientes)
- Resolve o DNS, valida **todos** os IP devolvidos (um IP proibido recusa o destino) e liga ao IP validado, mantendo o nome para TLS e `Host`. A verificação repete-se no `Control` do `net.Dialer`, sobre o endereço final.
- Bloqueia por `netip`: não especificado, loopback, privados, CGNAT `100.64.0.0/10`, link-local, metadata, multicast, reservados, documentação e benchmark, `0.0.0.0/8`, `240.0.0.0/4`, ULA, e os IPv4 embutidos em IPv6 (mapped, compatible, NAT64 `64:ff9b::/96` e `64:ff9b:1::/48`, 6to4, Teredo). Formas decimal, octal, hex e abreviadas são recusadas como host inválido.
- Só `http` e `https`, sem `userinfo`; TLS 1.2+ sempre verificado, sem opção para desligar. Ignora `HTTP_PROXY` e afins. Sem keep-alive partilhado entre organizações.
- Portas HTTP: 80, 443, 8080 e 8443.
- Redirects desligados por defeito. Quando permitidos: máximo 3, cada um revalidado por inteiro, sem passar de `https` para `http` e sem reenviar credenciais para outra origem.
- Limites de tempo total e de tamanho **depois** de descomprimir. Os erros devolvidos têm código estável (`BLOCKED_ADDRESS`, `DNS_FAILED`, `TIMEOUT`, `TLS_FAILED`, `TOO_LARGE`, …) sem o IP resolvido nem o corpo da resposta.
- Exporta também um dialer para o `pgx`, com as mesmas regras.
- Os testes locais precisam de loopback: a excepção entra só por construtor, a partir de código de teste. Não existe variável de ambiente que a active.

### 3.3 `http_get_json`
- Só `GET`, `https` obrigatório quando há credenciais, sem redirects quando há credenciais. Timeout de 10 s por defeito (máximo 30 s), resposta ≤ 5 MiB, profundidade JSON ≤ 16 e no máximo 250 000 valores (5 MiB de valores pequenos ocupam mais de 100 MiB depois de lidos).
- Headers permitidos: `Accept`, `Authorization`, `X-API-Key` e `X-*` próprios do cliente. Recusados: `Host`, `Cookie`, hop-by-hop, `X-Forwarded-*`, `Metadata*`, `X-aws-*`, `X-Google-*` e valores com CR/LF. Um segredo entra só nas credenciais cifradas: na configuração, que todos os membros lêem, um header ou parâmetro do URL com nome de segredo é recusado, tal como um campo desconhecido.
- **Mapping:** subconjunto próprio de JSONPath (`$.a.b`, `[n]`, `[*]`), sem filtros, scripts nem recursão `..`, com máximo de 32 campos.

### 3.4 `db_readonly`
- **V1: só PostgreSQL** (13+).
- **O cliente nunca escreve SQL.** Regista `schema`, `view` ou tabela, lista de colunas, coluna de cursor e coluna de desempate. O Vigia gera a única query possível, com identificadores validados e citados e valores parametrizados:
  ```sql
  SELECT <colunas> FROM <schema>.<view>
  WHERE (<cursor>, <desempate>) > ($1, $2)
  ORDER BY <cursor>, <desempate> LIMIT <n>
  ```
- **Ligação:** campos separados, nunca uma connection string livre. TLS `verify-full` obrigatório, com CA própria opcional. Portas 1024–65535. Ligação pelo dialer da §3.2, sem hosts alternativos. As variáveis `PG*`, `pgpass` e `service` do ambiente não podem influenciar a ligação.
- **Sessão:** uma ligação por execução, transacção `READ ONLY`, `statement_timeout` de 10 s (máximo 30 s), `lock_timeout` de 2 s, `LIMIT` ≤ 1 000 e no máximo 10 MiB lidos.
- O `/test` **e cada execução** recusam superusers, roles com `BYPASSRLS` e roles com escrita na view indicada, também quando só foi concedida em algumas colunas. A documentação recomenda uma view dedicada e um utilizador só com `SELECT`.

### 3.5 Cursor e deduplicação
- `eventId` determinístico: SHA-256 de `collector_id`, origem (URL ou tabela e colunas de cursor), cursor e desempate. Repetir uma página não duplica dados. Um item sem cursor ou desempate é recusado: a posição na página não o identifica.
- O cursor avança na **mesma transacção** que enfileira os itens. Se falhar, a página repete-se.
- Para apanhar linhas confirmadas com atraso, cada execução relê os últimos 60 s do cursor quando este é temporal; a deduplicação elimina as repetições.
- Essa releitura é uma segunda query, separada das linhas novas: não ocupa o lugar delas nem move o cursor, que **nunca recua**. Os valores guardados são convertidos para o tipo real da coluna. Datas mais de 24 h no futuro não movem o cursor.
- Mudar a origem reinicia o cursor; um resultado obtido com a origem ou o cursor anteriores é descartado.
- A data de cada item é a do campo `occurred_at` mapeado ou, sem ele, a do cursor temporal; só na falta das duas é a hora da recolha.

### 3.6 Credenciais, permissões e auditoria
- Segredos cifrados com o `EnvelopeEncrypter` (ADR-015), ligados à organização e ao collector. A API devolve só `hasCredentials`. Mudar o host ou a porta obriga a enviar a credencial de novo, para que ninguém a desvie para outro servidor.
- `collector:manage` só para `owner` e `admin`, com reautenticação ao criar ou alterar credenciais e destinos. Criação, alteração, `/test`, `/run` e eliminação auditadas sem segredos.
- `/test` devolve no máximo 3 itens já mapeados e **redigidos**, nunca a resposta original. Limite de 10 por minuto por organização, somado ao `/run`. O `/test` corre na `api` e conta para as 2 execuções simultâneas da organização.

### 3.7 Limites e falhas
- Plano beta: **10 collectors por organização**, intervalo mínimo de **60 s**, **2** execuções simultâneas por organização e **10** no total. Os dados contam para as quotas de métricas e eventos.
- Redacção e política de dados proibidos aplicadas antes de enfileirar.
- Falhas com backoff exponencial até 1 h. Ao fim de **20 consecutivas**, o collector fica desactivado e os owners são avisados. Métricas `vigia_collector_failures_total` (por código) e `vigia_collector_cursor_lag_seconds`, sem IDs de cliente nos labels.

## 4. Consequências

### Positivas
- Um só ponto de saída para auditar, usado por webhooks, checks e collectors.
- Sem SQL de clientes, desaparece a classe de falhas mais perigosa do `db_readonly`.

### Negativas / Trade-offs aceites
- BD em redes privadas ou sem TLS válido não são suportadas na V1; o caminho para esses casos é o envio por push.
- Mais um processo no VPS (cerca de 128 MB).

## 5. Riscos e mitigação

| Risco | Probabilidade / Impacto | Mitigação |
|---|---|---|
| DNS rebinding | Média / Crítico | Ligação ao IP validado e nova verificação no `Control` |
| Servidor PostgreSQL malicioso envia dados sem fim | Média / Alto | Limite de bytes na ligação, timeout total, memória limitada |
| Fuga da credencial de um cliente | Baixa / Crítico | Cifra, nunca devolvida, reenvio obrigatório ao mudar o destino, redacção nos logs |
| Collectors lentos bloqueiam checks | Média / Médio | Filas separadas com concorrência própria |

## 6. Validação obrigatória

1. Suite SSRF da §3.2 em tabela, com fuzzing do parser de endereços, rebinding (primeira resposta pública, segunda privada) e redirects para endereços internos.
2. PostgreSQL real em teste: escrita recusada, superuser recusado, `PG*` no ambiente sem efeito, timeout, resposta gigante.
3. Identificadores hostis (`"`, `;`, `--`, Unicode) recusados ou citados sem efeito.
4. Falha entre a leitura e o commit: nenhuma linha perdida nem duplicada. Linhas com o mesmo `updated_at` em páginas diferentes: todas lidas uma vez.
5. Em `compose.prod.yaml`: o `worker` não chega à internet, o `fetcher` chega, e o `fetcher` não tem portas publicadas.
6. Revisão de segurança dedicada pelo CTO, critério de saída da Fase 6.

**Sinais para rever:** pedidos repetidos de MySQL ou SQL Server, ou de BD em redes privadas (nesse caso, um agente do lado do cliente).
